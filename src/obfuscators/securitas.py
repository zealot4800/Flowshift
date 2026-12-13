"""Securitas (NSDI'26) applied to packet traces.

Following the paper and its released code (github.com/xgr19/Securitas), one
strategy a = (a_1, ..., a_n) is learned per dataset and applied to every flow by
packet number (Algorithm 1). Each a_i is one of 0, 8, ..., 88 payload bytes
(M = 88, in the 8-byte steps IP fragment offsets need); 0 leaves the packet
alone, as does an inbound packet. For an outbound p_i with a_i > 0, either p_i
is split into two IP fragments, the first carrying a_i payload bytes
(probability Pr, fixed per position by a fixed seed), or a fake small-TTL packet
with a_i payload bytes is inserted right after it; a fake packet draws an ICMP
time-exceeded reply with probability 0.48, arriving before the next inbound
packet. A split that is not possible falls back to a fake packet. Nothing is
delayed.

The strategy comes from an LSTM agent (32 hidden units) that reads its previous
action, trained with the policy gradient to minimise (Section 5.2)

    w_c Confidence(f'(p^)) + w_b ByteRatio(p, p^) - w_s Distance(p, p^)

with the released code's weights 0.6, 0.2, 0.2 and its sign: distance from the
original flow is rewarded, for transfer to unseen attackers. f' is the
defender's surrogate, never the attacker's classifier. As the released code
keeps its best checkpoint, a* is the best of the candidates taken at each
checkpoint on validation flows with the surrogate. The candidates are the
agent's greedy output LSTM(0, 0) and SAMPLES strategies drawn from it: a* is
applied by position to every flow, so one drawn sequence shapes each flow as
the trained, stochastic agent does, while the greedy output collapses an agent
that mixes sizes into one size everywhere.

Two changes to the released training make the gradient usable on flows of up
to 5000 packets, where the loss is one number per flow and varies far more
between flows than between strategies:
- each flow of a batch is shaped by ROLLOUTS sampled strategies that share its
  ICMP draws, and each is judged against the others on the same flow (a
  leave-one-out baseline), with advantages scaled to unit spread. The released
  code gives every sequence the batch-mean loss and uses no baseline.
- the LSTM, its input embedding and its output layer are shared by all packet
  positions, plus a learned logit offset per position. The released code has an
  input embedding and output layer per position, so positions that few flows
  reach would keep their random initial choice instead of following what the
  many flows that reach earlier positions teach. What a position's own embedding
  can tell the released agent is given to the shared one directly: besides the
  previous action, the LSTM reads which operation its action will trigger there
  (fragment or fake packet, fixed by the seed) and the position's log2 bucket.
"""
import time

import numpy as np

from . import DEFENDER, cached, defender_classifier
from .. import dataset
from ..classifier import probabilities, scores
from ..config import policy_parameters

ACTION_BYTES = np.arange(0, 89, 8, dtype=np.int64)  # 0 (no change), 8, ..., M = 88 payload bytes
IP_HEADER = 20
ICMP_BYTES = 56            # time exceeded: IP and ICMP headers, then the dropped packet's IP header and 8 bytes
HIDDEN = 32
BUCKETS = 16               # log2 buckets of the packet position: 0, 1, 2-3, 4-7, ...
VERSION = 'securitas-v4'
SAMPLES = 3                # strategies drawn from the agent at each checkpoint, besides its greedy output
SELECTION_MARGIN = .02     # checkpoints this close to the lowest validation accuracy: take the cheapest
MIN_GAIN = .005            # validation accuracy drop that resets the patience count
PARAMETERS = dict(iterations=4000, batch_size=256, rollouts=4, learning_rate=1e-3, confidence_weight=.6,
                  byte_penalty=.2, similarity_reward=.2, fragment_probability=.7, icmp_probability=.48,
                  validation_interval=50, patience=20, validation_flows=2000)


class Securitas:
    def __init__(self, strategy, fragment_probability, icmp_probability, seed):
        self.strategy = np.asarray(strategy, dtype=np.int64)    # payload bytes per packet position
        self.split = np.random.default_rng(seed).random(len(self.strategy)) < fragment_probability
        self.icmp = icmp_probability

    def apply(self, trace, rng, label=None, strategy=None):
        strategy = self.strategy if strategy is None else strategy
        n = len(trace)
        limit = min(n, len(strategy))
        sizes = trace[:limit, 2]
        action = np.where(trace[:limit, 1] == 0, strategy[:limit], 0)    # outbound packets only
        active = action > 0
        first = IP_HEADER + action
        split = self.split[:limit] & active & (first < sizes)
        rows = np.flatnonzero(split)
        head = trace[rows].copy()
        head[:, 2] = first[rows]
        tail = trace[rows].copy()
        tail[:, 2] = trace[rows, 2] - action[rows]                        # second fragment repeats the IP header
        kept = np.concatenate([np.flatnonzero(~split), np.arange(limit, n)])
        made = np.flatnonzero(active & ~split)
        fakes = np.column_stack([trace[made, 0], np.zeros(len(made), dtype=np.int64), first[made]])
        # ICMP replies: before the next inbound packet, when there is one.
        inbound = np.flatnonzero(trace[:, 1] == 1)
        following = np.searchsorted(inbound, made)
        answered = made[(rng.random(len(made)) < self.icmp) & (following < len(inbound))]
        next_inbound = inbound[np.searchsorted(inbound, answered)]
        until = trace[next_inbound, 0]
        replies = np.column_stack([trace[answered, 0] + (rng.random(len(answered)) * (until - trace[answered, 0])).astype(np.int64),
                                   np.ones(len(answered), dtype=np.int64), np.full(len(answered), ICMP_BYTES)])
        observed = np.concatenate([trace[kept], head, tail, fakes, replies])
        source = np.concatenate([kept, rows, rows, np.full(len(fakes) + len(replies), -1)])
        # Keep packet order: by time, then by the packet each row belongs to, fragments head first.
        anchor = np.concatenate([kept, rows, rows + .2, made + .5, next_inbound - .25])
        order = np.lexsort((anchor, observed[:, 0]))
        return observed[order], source[order]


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

    tf.keras.utils.set_random_seed(seed)
    count = len(ACTION_BYTES)
    embed = tf.keras.layers.Embedding(count, HIDDEN)
    cell = tf.keras.layers.LSTMCell(HIDDEN)
    head = tf.keras.layers.Dense(count)
    offset = tf.Variable(tf.zeros((length, count)))       # each position's own preference over the actions
    # What the agent knows of each position: the operation it triggers there and where it is in the flow.
    context = tf.keras.layers.Embedding(2 * BUCKETS, HIDDEN)
    where = np.minimum(np.floor(np.log2(np.arange(length) + 1)), BUCKETS - 1).astype(np.int32)
    position = tf.constant(2 * where + shaper.split.astype(np.int32))
    unrolled = tf.keras.layers.RNN(cell, return_sequences=True)
    optimizer = tf.keras.optimizers.Adam(parameters['learning_rate'], global_clipnorm=1.)

    @tf.function(input_signature=[tf.TensorSpec([], tf.int32), tf.TensorSpec([], tf.int32), tf.TensorSpec([], tf.bool)])
    def sample(batch, steps, greedy):
        state = [tf.zeros((batch, HIDDEN)), tf.zeros((batch, HIDDEN))]
        previous = tf.zeros((batch,), dtype=tf.int32)                     # LSTM(0, 0)
        chosen = tf.TensorArray(tf.int32, size=steps)
        for step in tf.range(steps):
            output, state = cell(embed(previous) + context(position[step]), state)
            logits = head(output) + offset[step]
            if greedy:
                previous = tf.argmax(logits, axis=1, output_type=tf.int32)
            else:
                previous = tf.cast(tf.random.categorical(logits, 1)[:, 0], tf.int32)
            chosen = chosen.write(step, previous)
        return tf.transpose(chosen.stack())

    @tf.function(input_signature=[tf.TensorSpec([None, None], tf.int32), tf.TensorSpec([None], tf.float32),
                                  tf.TensorSpec([None, None], tf.float32)])
    def update(chosen, advantage, used):
        steps = tf.shape(chosen)[1]
        with tf.GradientTape() as tape:
            previous = tf.concat([tf.zeros_like(chosen[:, :1]), chosen[:, :-1]], axis=1)
            logits = head(unrolled(embed(previous) + context(position[:steps]))) + offset[:steps]
            log_p = -tf.nn.sparse_softmax_cross_entropy_with_logits(labels=chosen, logits=logits)
            loss = tf.reduce_mean(advantage * tf.reduce_sum(log_p * used, axis=1))   # policy gradient (Eq. 6)
        variables = [*embed.trainable_variables, *context.trainable_variables, *cell.trainable_variables,
                     *head.trainable_variables, offset]
        optimizer.apply_gradients(zip(tape.gradient(loss, variables), variables))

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


def candidates(config, link_bps):
    settings = policy_parameters(config, 'securitas')
    unknown = set(settings) - set(PARAMETERS)
    if unknown:
        raise ValueError(f'unknown securitas settings: {", ".join(sorted(unknown))}')
    parameters = PARAMETERS | settings
    if parameters['rollouts'] < 2 or parameters['iterations'] < 1 or parameters['batch_size'] < parameters['rollouts']:
        raise ValueError('securitas needs at least 2 rollouts, 1 iteration and a batch of at least one flow')
    length = int(config['data'].get('window_packets', dataset.WINDOW_PACKETS))
    seed = config['model']['split_seed']
    signature = dict(version=VERSION, classifier=DEFENDER, parameters=parameters, length=length, seed=seed,
                     cell_clock=dataset.cell_clock(config))
    fitted = cached(config, 'securitas', signature, lambda: fit(config, parameters, length))
    strategy = np.asarray(fitted['strategy'])
    label = (f'{np.count_nonzero(strategy)} of {len(strategy)} positions active, Pr {parameters["fragment_probability"]}, '
             f'a* {fitted["selected"]["candidate"]} of step {fitted["selected"]["iteration"]}')
    return {label: Securitas(strategy, parameters['fragment_probability'], parameters['icmp_probability'], seed)}
