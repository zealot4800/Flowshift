"""Securitas (NSDI'26) applied to packet traces.

Following the paper, one strategy a = (a_1, ..., a_n) with a_i in [0, M] is
learned per environment and applied to every session by packet number
(Algorithm 1). For an outbound packet p_i with a_i > 0, either p_i is split
into two IP fragments, the first of a_i bytes (probability Pr, fixed per
position by a fixed seed), or a fake small-TTL packet of a_i bytes is inserted
right after it; a fake packet draws an ICMP time-exceeded reply with
probability 0.48, arriving before the next inbound packet. A split that is not
possible falls back to a fake packet. Nothing is delayed.

The strategy is produced by an LSTM agent (32 hidden units) trained with the
policy gradient on  Confidence(f'(p^)) + ByteRatio(p, p^) + Similar(p, p^),
where f' is a proxy classifier, not the attacker's (Section 5.2). Here f' is a
separate one-hidden-layer network fitted on the same training flows.
"""
import numpy as np

from . import cached
from .. import dataset
from ..classifier import matrix, probabilities
from ..config import policy_parameters

MAX_BYTES = 88                # M
IP_HEADER, MIN_PACKET, ICMP_BYTES = 20, 28, 56
VERSION = 'securitas-v1'


class Securitas:
    def __init__(self, strategy, fragment_probability, icmp_probability, seed):
        self.strategy = np.asarray(strategy, dtype=np.int64)
        self.split = np.random.default_rng(seed).random(len(self.strategy)) < fragment_probability
        self.icmp = icmp_probability

    def apply(self, trace, rng, label=None, strategy=None):
        strategy = self.strategy if strategy is None else strategy
        n, steps = len(trace), np.arange(len(trace)) % len(strategy)
        action = np.where(trace[:, 1] == 0, strategy[steps], 0)             # outbound packets only
        first = IP_HEADER + (action - IP_HEADER) // 8 * 8                   # fragment offsets are multiples of 8
        split = self.split[steps] & (action >= MIN_PACKET) & (first < trace[:, 2] - IP_HEADER)
        fake = (action > 0) & ~split
        rows = np.flatnonzero(split)
        head = trace[rows].copy()
        head[:, 2] = first[rows]
        tail = trace[rows].copy()
        tail[:, 2] = trace[rows, 2] - first[rows] + IP_HEADER                # second fragment repeats the IP header
        kept = np.flatnonzero(~split)
        made = np.flatnonzero(fake)
        fakes = np.column_stack([trace[made, 0], np.zeros(len(made), dtype=np.int64), np.maximum(action[made], MIN_PACKET)])
        # ICMP replies: before the next inbound packet, when there is one.
        inbound = np.flatnonzero(trace[:, 1] == 1)
        following = np.searchsorted(inbound, made)
        answered = made[(rng.random(len(made)) < self.icmp) & (following < len(inbound))]
        until = trace[inbound[np.searchsorted(inbound, answered)], 0]
        replies = np.column_stack([trace[answered, 0] + (rng.random(len(answered)) * (until - trace[answered, 0])).astype(np.int64),
                                   np.ones(len(answered), dtype=np.int64), np.full(len(answered), ICMP_BYTES)])
        observed = np.concatenate([trace[kept], head, tail, fakes, replies])
        source = np.concatenate([kept, rows, rows, np.full(len(fakes) + len(replies), -1)])
        # Keep packet order: by time, then by the packet each row belongs to, fragments head first.
        anchor = np.concatenate([kept, rows, rows + .2, made + .5, np.full(len(replies), n)])
        order = np.lexsort((anchor, observed[:, 0]))
        return observed[order], source[order]


def _proxy(features, labels, classes, seed):
    """f': a classifier other than the attacker's, as exported arrays."""
    import tensorflow as tf

    mean, scale = features.mean(axis=0), features.std(axis=0) + 1e-6
    weights = 1 / np.bincount(labels, minlength=classes)[labels]
    tf.keras.utils.set_random_seed(seed + 1)
    model = tf.keras.Sequential([tf.keras.Input((features.shape[1],)), tf.keras.layers.Dense(64, activation='tanh'),
                                 tf.keras.layers.Dense(classes)])
    model.compile(tf.keras.optimizers.Adam(1e-3), tf.keras.losses.SparseCategoricalCrossentropy(from_logits=True))
    model.fit((features - mean) / scale, labels, sample_weight=weights / weights.mean(), epochs=15, batch_size=256, verbose=0)
    return dict(weights=model.get_weights(), mean=mean, scale=scale)


def fit(config, environment, parameters, length):
    import tensorflow as tf

    seed = config['model']['split_seed']
    rng = np.random.default_rng(seed)
    windows, labels, classes = dataset.load(config, environment, 'train')
    original = matrix(windows)
    proxy = _proxy(original, labels, len(classes), seed)
    shaper = Securitas(np.zeros(length, dtype=np.int64), parameters['fragment_probability'], parameters['icmp_probability'], seed)

    tf.keras.utils.set_random_seed(seed)
    embed = tf.keras.layers.Embedding(MAX_BYTES + 1, 16)
    cell = tf.keras.layers.LSTMCell(32)
    head = tf.keras.layers.Dense(MAX_BYTES + 1)
    unrolled = tf.keras.layers.RNN(cell, return_sequences=True)
    optimizer = tf.keras.optimizers.Adam(1e-3)

    @tf.function
    def sample(batch, greedy):
        state = [tf.zeros((batch, 32)), tf.zeros((batch, 32))]
        previous = tf.zeros((batch,), dtype=tf.int32)
        actions = tf.TensorArray(tf.int32, size=length)
        for step in tf.range(length):
            output, state = cell(embed(previous), state)
            logits = head(output)
            previous = (tf.argmax(logits, axis=1, output_type=tf.int32) if greedy
                        else tf.cast(tf.random.categorical(logits, 1)[:, 0], tf.int32))
            actions = actions.write(step, previous)
        return tf.transpose(actions.stack())

    @tf.function
    def update(actions, advantage, used):
        with tf.GradientTape() as tape:
            shifted = tf.concat([tf.zeros_like(actions[:, :1]), actions[:, :-1]], axis=1)
            logits = head(unrolled(embed(shifted)))
            chosen = -tf.nn.sparse_softmax_cross_entropy_with_logits(labels=actions, logits=logits)
            loss = tf.reduce_mean(advantage * tf.reduce_sum(chosen * used, axis=1))   # policy gradient
        variables = embed.trainable_variables + cell.trainable_variables + head.trainable_variables
        optimizer.apply_gradients(zip(tape.gradient(loss, variables), variables))

    per_class = max(1, parameters['batch_size'] // len(classes))
    baseline = None
    for iteration in range(parameters['iterations']):
        rows = np.concatenate([rng.choice(np.flatnonzero(labels == c), per_class) for c in range(len(classes))])
        actions = sample(tf.constant(len(rows)), tf.constant(False)).numpy()
        shaped = [shaper.apply(windows[r], rng, strategy=a)[0] for r, a in zip(rows, actions)]
        confidence = probabilities(proxy, shaped)[np.arange(len(rows)), labels[rows]]
        byte_ratio = np.asarray([s[:, 2].sum() / windows[r][:, 2].sum() - 1 for s, r in zip(shaped, rows)])
        distance = np.linalg.norm((matrix(shaped) - original[rows]) / proxy['scale'], axis=1) / np.sqrt(original.shape[1])
        loss = confidence + parameters['byte_penalty'] * byte_ratio + parameters['similarity_reward'] / (1 + distance)
        baseline = loss.mean() if baseline is None else .9 * baseline + .1 * loss.mean()
        used = np.zeros(actions.shape, dtype=np.float32)
        for index, r in enumerate(rows):                                    # only actions that touched a packet
            count = min(length, len(windows[r]))
            used[index, :count] = windows[r][:count, 1] == 0
        update(tf.constant(actions), tf.constant((loss - baseline).astype(np.float32)), tf.constant(used))
        if (iteration + 1) % 20 == 0:
            print(f'  securitas {environment} step {iteration + 1}: proxy confidence {confidence.mean():.2f}, '
                  f'extra bytes {byte_ratio.mean():+.1%}', flush=True)
    return sample(tf.constant(1), tf.constant(True)).numpy()[0].tolist()   # a* = LSTM(0, 0)


def candidates(config, environment, link_bps, flows):
    parameters = {k: v for k, v in policy_parameters(config, environment, 'securitas').items()
                  if k in ('iterations', 'batch_size', 'byte_penalty', 'similarity_reward', 'fragment_probability', 'icmp_probability')}
    signature = dict(version=VERSION, parameters=parameters, length=dataset.WINDOW_PACKETS)
    strategy = cached(config, environment, 'securitas', signature,
                      lambda: fit(config, environment, parameters, dataset.WINDOW_PACKETS))
    label = f'{int(np.count_nonzero(strategy))} of {len(strategy)} positions active, Pr {parameters["fragment_probability"]}'
    return {label: Securitas(strategy, parameters['fragment_probability'], parameters['icmp_probability'],
                             config['model']['split_seed'])}
