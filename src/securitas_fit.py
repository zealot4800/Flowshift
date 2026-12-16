"""Fit and select a Securitas strategy using held-out validation flows."""

import time

import numpy as np

from . import dataset
from .classifier import probabilities, scores
from .obfuscation import defender_classifier
from .obfuscators.securitas.transform import Securitas
from .securitas_agent import ACTION_BYTES, build_agent

SAMPLES = 3                # strategies drawn from the agent at each checkpoint, besides its greedy output
SELECTION_MARGIN = .02     # checkpoints this close to the lowest validation accuracy: take the cheapest
MIN_GAIN = .005            # validation accuracy drop that resets the patience count
PARAMETERS = dict(iterations=4000, batch_size=256, rollouts=4, learning_rate=1e-3, confidence_weight=.6,
                  byte_penalty=.2, similarity_reward=.2, fragment_probability=.7, icmp_probability=.48,
                  validation_interval=50, patience=20, validation_flows=2000)


def sequence_distance(original, observed):
    """|p^ - p| / |p| of the signed packet sizes, the shorter sequence padded with zeros."""
    before = original[:, 2] * (1 - 2 * original[:, 1])
    after = observed[:, 2] * (1 - 2 * observed[:, 1])
    shared = min(len(before), len(after))
    difference = np.concatenate([after[:shared] - before[:shared], before[shared:], after[shared:]])
    return np.linalg.norm(difference) / np.linalg.norm(before)


def balanced_rows(labels, classes, total, rng):
    """At most `total` rows, the same number from every class (all of a smaller class)."""
    per_class = max(1, total // len(classes))
    return np.concatenate([rng.choice(rows, min(len(rows), per_class), replace=False)
                           for c in range(len(classes)) if len(rows := np.flatnonzero(labels == c))])


def fit(config, parameters, length):
    import tensorflow as tf

    seed = config['model']['split_seed']
    rng = np.random.default_rng(seed)
    windows, labels, classes = dataset.load(config, 'train')
    validation, validation_labels, _ = dataset.load(config, 'val')
    proxy = defender_classifier(config).export()
    clock, proxy['clock'] = proxy['clock'], None    # flows are reclocked once, for the loss and the proxy alike
    shaper = Securitas(np.zeros(length, dtype=np.int64), parameters['fragment_probability'],
                       parameters['icmp_probability'], seed)

    def observe(flows, strategies, seeds):
        """What the eavesdropper sees of each flow under its own strategy, with the byte ratio and distance."""
        seen, ratio, distance = [], [], []
        for flow, strategy, s in zip(flows, strategies, seeds):
            before = dataset.reclock(flow, clock)
            after = dataset.reclock(shaper.apply(flow, np.random.default_rng(s), strategy=strategy)[0], clock)
            seen.append(after)
            ratio.append(after[:, 2].sum() / before[:, 2].sum() - 1)
            distance.append(sequence_distance(before, after))
        return seen, np.asarray(ratio), np.asarray(distance)

    # A fixed, class-balanced set of validation flows judges the greedy strategy a*.
    held = balanced_rows(validation_labels, classes, parameters['validation_flows'], np.random.default_rng(seed + 1))
    held_flows, held_labels = [validation[r] for r in held], validation_labels[held]
    held_seeds = np.random.default_rng(seed + 2).integers(2**32, size=len(held))
    held_bytes = sum(int(dataset.reclock(flow, clock)[:, 2].sum()) for flow in held_flows)

    sample, update = build_agent(length, shaper.split, parameters['learning_rate'], seed)

    def judge(strategy):
        seen, _, _ = observe(held_flows, np.broadcast_to(strategy, (len(held), length)), held_seeds)
        accuracy = scores(held_labels, probabilities(proxy, seen).argmax(axis=1), classes)['balanced_accuracy']
        return float(accuracy), float((sum(int(s[:, 2].sum()) for s in seen) - held_bytes) / held_bytes)

    def checkpoint(iteration, training):
        drawn = [sample(tf.constant(1), tf.constant(length), tf.constant(True)).numpy()[0],
                 *sample(tf.constant(SAMPLES), tf.constant(length), tf.constant(False)).numpy()]
        records = []
        for kind, choice in enumerate(drawn):
            strategy = ACTION_BYTES[choice]
            accuracy, overhead = judge(strategy)
            records.append((dict(iteration=iteration, candidate='greedy' if kind == 0 else f'sample {kind}',
                                 accuracy=accuracy, overhead=overhead), strategy))
        top, strategy = min(records, key=lambda r: (r[0]['accuracy'], r[0]['overhead']))
        print(f'  securitas step {iteration}: training confidence {training[0]:.3f}, byte ratio {training[1]:+.1%}, '
              f'distance {training[2]:.2f} | greedy a*: {np.count_nonzero(records[0][1])} of {length} active, '
              f'validation accuracy {records[0][0]["accuracy"]:.2%}, overhead {records[0][0]["overhead"]:+.2%}; '
              f'best ({top["candidate"]}, mean {strategy[strategy > 0].mean() if strategy.any() else 0:.0f} B): '
              f'{top["accuracy"]:.2%}, {top["overhead"]:+.2%} ({time.monotonic() - start:.0f} s)', flush=True)
        return records

    rollouts = parameters['rollouts']
    flows_per_step = max(1, parameters['batch_size'] // rollouts)
    weights = 1 / np.bincount(labels, minlength=len(classes))[labels]
    weights /= weights.sum()                                              # class-balanced batches
    start, recent = time.monotonic(), []
    history, strategies = [], []
    for record, strategy in checkpoint(0, (np.nan,) * 3):
        history.append(record)
        strategies.append(strategy)
    lowest, stale = min(r['accuracy'] for r in history), 0
    for iteration in range(1, parameters['iterations'] + 1):
        selected = rng.choice(len(windows), flows_per_step, p=weights)
        steps = min(length, max(len(windows[r]) for r in selected))
        chosen = sample(tf.constant(flows_per_step * rollouts), tf.constant(steps), tf.constant(False)).numpy()
        rows = np.repeat(selected, rollouts)
        seeds = np.repeat(rng.integers(2**32, size=flows_per_step), rollouts)  # rollouts of a flow share ICMP draws
        seen, ratio, distance = observe([windows[r] for r in rows], ACTION_BYTES[chosen], seeds)
        confidence = probabilities(proxy, seen)[np.arange(len(rows)), labels[rows]]
        loss = (parameters['confidence_weight'] * confidence + parameters['byte_penalty'] * ratio
                - parameters['similarity_reward'] * distance)
        group = loss.reshape(-1, rollouts)
        advantage = (group - (group.sum(axis=1, keepdims=True) - group) / (rollouts - 1)).ravel()
        advantage /= advantage.std() + 1e-8
        used = np.zeros(chosen.shape, dtype=np.float32)
        for index, r in enumerate(rows):                                  # only actions that touched a packet
            reach = min(steps, len(windows[r]))
            used[index, :reach] = windows[r][:reach, 1] == 0
        update(tf.constant(chosen), tf.constant(advantage, dtype=tf.float32), tf.constant(used))
        recent.append((confidence.mean(), ratio.mean(), distance.mean()))
        if iteration % parameters['validation_interval'] and iteration < parameters['iterations']:
            continue
        records = checkpoint(iteration, np.mean(recent, axis=0))
        recent = []
        for record, strategy in records:
            history.append(record)
            strategies.append(strategy)
        if min(r['accuracy'] for r, _ in records) < lowest - MIN_GAIN:
            lowest, stale = min(r['accuracy'] for r, _ in records), 0
        else:
            stale += 1
            if stale >= parameters['patience']:
                print(f'  securitas: no better a* in {stale} checks, stopping at step {iteration}', flush=True)
                break
    # The comparison's rule: of the strategies within the margin of the lowest surrogate accuracy, the cheapest.
    floor = min(r['accuracy'] for r in history)
    chosen = min((i for i, r in enumerate(history) if r['accuracy'] <= floor + SELECTION_MARGIN),
                 key=lambda i: history[i]['overhead'])
    print(f'  securitas: a* is the {history[chosen]["candidate"]} of step {history[chosen]["iteration"]}: validation accuracy '
          f'{history[chosen]["accuracy"]:.2%}, overhead {history[chosen]["overhead"]:+.2%}', flush=True)
    return dict(strategy=strategies[chosen].tolist(), selected=history[chosen], history=history)
