"""Apply a fitted Securitas strategy to a packet trace."""

import numpy as np

IP_HEADER = 20
ICMP_BYTES = 56            # time exceeded: IP and ICMP headers, then the dropped packet's IP header and 8 bytes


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
