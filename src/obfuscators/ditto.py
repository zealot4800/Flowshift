"""ditto (NDSS'22) applied to packet traces.

Following the paper, each direction of the protected link carries an endless
repetition of a fixed pattern of packet sizes at a constant rate. Pattern state
i is the ((i+1)*100/L)-th percentile of the packet sizes expected on the link
and the largest state is the MTU (Section V). A real packet waits in the queue
of the next-larger state and leaves, padded to that size, in the next free slot
of that state; a slot with no real packet waiting carries a chaff packet
(Section VI). What the eavesdropper sees is therefore the pattern itself,
whatever the traffic.

The size distribution and the rate come from training traffic only. ditto's
evaluation runs links at up to 70% load, so the rate is set to load the link to
`target_utilization` for a reference flow, times the number of flows sharing
the tunnel, and never above what the link can carry. Flow rates here span
several orders of magnitude, so the reference flow is a candidate setting (the
mean load, or the 75th or 90th percentile flow): a low rate wastes less
chaff but makes fast flows wait. Chaff is charged while the tunnel still holds
real packets.
"""
import numpy as np

from . import MTU
from .. import dataset
from ..config import policy_parameters

RATE_PERCENTILES = (75, 90)
_fitted = {}


class Ditto:
    def __init__(self, pattern, rate_pps, window_seconds, window_packets):
        self.pattern, self.rate = np.asarray(pattern, dtype=np.int64), float(rate_pps)
        self.states = np.unique(self.pattern)
        # What a tap on the link records in one observation window: the pattern, in both directions.
        slots = min(window_packets // 2, int(window_seconds * self.rate))
        times = np.repeat(np.rint(np.arange(slots) * 1e9 / self.rate).astype(np.int64), 2)
        self.view = np.column_stack([times, np.tile([0, 1], slots), np.repeat(self.pattern[np.arange(slots) % len(self.pattern)], 2)])

    def _direction(self, times_ns, sizes):
        """Slot index of every real packet in one link direction (FIFO per pattern state)."""
        length, slot = len(self.pattern), np.empty(len(sizes), dtype=np.int64)
        state = self.states[np.searchsorted(self.states, sizes)]          # next-larger pattern state
        earliest = np.ceil(times_ns * self.rate / 1e9).astype(np.int64)    # first slot not before arrival
        for size in self.states:
            mine = np.flatnonzero(state == size)
            if not len(mine):
                continue
            offsets = np.flatnonzero(self.pattern == size)                 # this state's slots in one period
            ready = (earliest[mine] // length) * len(offsets) + np.searchsorted(offsets, earliest[mine] % length)
            order = np.arange(len(mine))
            turn = np.maximum.accumulate(ready - order) + order            # one packet per slot, in arrival order
            slot[mine] = (turn // len(offsets)) * length + offsets[turn % len(offsets)]
        return slot

    def apply(self, trace, rng, label=None):
        slots = {d: self._direction(trace[trace[:, 1] == d, 0], np.minimum(trace[trace[:, 1] == d, 2], MTU)) for d in (0, 1)}
        count = int(max(slot.max() for slot in slots.values() if len(slot))) + 1   # both directions run until the tunnel is empty
        index = np.repeat(np.arange(count), 2)
        observed = np.column_stack([np.rint(index * 1e9 / self.rate).astype(np.int64), np.tile([0, 1], count),
                                    self.pattern[index % len(self.pattern)]])
        source = np.full(2 * count, -1, dtype=np.int64)
        for direction, slot in slots.items():
            source[2 * slot + direction] = np.flatnonzero(trace[:, 1] == direction)
        return observed, source, self.view


def candidates(config, environment, link_bps, flows):
    parameters = policy_parameters(config, environment, 'ditto')
    key = (config['data']['root'], environment, parameters['pattern_length'])
    if key not in _fitted:                                                 # training traffic only
        windows, _, _ = dataset.load(config, environment, 'train')
        sizes = np.minimum(np.concatenate([w[:, 2] for w in windows]), MTU)
        length = parameters['pattern_length']
        pattern = np.ceil(np.percentile(sizes, [(i + 1) * 100 / length for i in range(length)])).astype(int)
        pattern[-1] = MTU
        seconds = [max(w[-1, 0] / 1e9, 1e-3) for w in windows]
        rates = [w[w[:, 1] == d, 2].sum() / s for w, s in zip(windows, seconds) for d in (0, 1)]
        levels = {'mean load': float(sizes.sum() / 2 / sum(seconds)),
                  **{f'{q}th-percentile flow': float(np.percentile(rates, q)) for q in RATE_PERCENTILES}}
        _fitted[key] = pattern.tolist(), levels
    pattern, levels = _fitted[key]
    ceiling = link_bps / 8 / np.mean(pattern)                              # the link cannot carry more
    options = {}
    for name, byte_rate in levels.items():
        rate = min(ceiling, max(1., flows * byte_rate / np.mean(pattern) / parameters['target_utilization']))
        label = f'pattern {pattern} B at {rate:.0f} packets/s per direction ({name})'
        if not any(f'at {rate:.0f} packets/s' in existing for existing in options):
            options[label] = Ditto(pattern, rate, dataset.WINDOW_SECONDS, dataset.WINDOW_PACKETS)
    return options
