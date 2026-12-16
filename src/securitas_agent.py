"""Securitas' recurrent policy, strategy sampling, and gradient update."""

import numpy as np

ACTION_BYTES = np.arange(0, 89, 8, dtype=np.int64)  # 0 (no change), 8, ..., M = 88 payload bytes
HIDDEN = 32
BUCKETS = 16               # log2 buckets of the packet position: 0, 1, 2-3, 4-7, ...


def build_agent(length, fragment_mask, learning_rate, seed):
    """Create the TensorFlow functions that sample and update the policy."""
    import tensorflow as tf

    tf.keras.utils.set_random_seed(seed)
    count = len(ACTION_BYTES)
    embed = tf.keras.layers.Embedding(count, HIDDEN)
    cell = tf.keras.layers.LSTMCell(HIDDEN)
    head = tf.keras.layers.Dense(count)
    offset = tf.Variable(tf.zeros((length, count)))       # each position's own preference over the actions
    # What the agent knows of each position: the operation it triggers there and where it is in the flow.
    context = tf.keras.layers.Embedding(2 * BUCKETS, HIDDEN)
    where = np.minimum(np.floor(np.log2(np.arange(length) + 1)), BUCKETS - 1).astype(np.int32)
    position = tf.constant(2 * where + fragment_mask.astype(np.int32))
    unrolled = tf.keras.layers.RNN(cell, return_sequences=True)
    optimizer = tf.keras.optimizers.Adam(learning_rate, global_clipnorm=1.)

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

    return sample, update
