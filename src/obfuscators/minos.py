import numpy as np

from ..config import policy_parameters

PROXY_HEADER_BYTES = 8
FRONT_WINDOWS = (500, 1000)                       # the paper's two windows
DUMMY_BYTES = (64, 256, 512, 1024, 1500)          # the paper fixes no dummy size for IP traffic
PADDING_BYTES = (0, 32)                           # none, or 16 B on average (Appendix A)


class Minos:
    def __init__(self, front_window, insertion_probability, padding_max_bytes, dummy_bytes):
        self.window, self.probability = front_window, insertion_probability
        self.padding, self.dummy = padding_max_bytes, dummy_bytes

    def apply(self, trace, rng, label=None):
        real = trace.copy()
        real[:, 2] += PROXY_HEADER_BYTES
        if self.padding:
            real[:, 2] += rng.integers(0, self.padding + 1, len(real))
        before = np.flatnonzero(rng.random(min(self.window, len(trace))) < self.probability)
        dummies = np.column_stack([trace[before, 0], rng.integers(0, 2, len(before)), np.full(len(before), self.dummy)])
        observed = np.concatenate([dummies, real])
        source = np.concatenate([np.full(len(dummies), -1), np.arange(len(trace))])
        order = np.argsort(observed[:, 0], kind='stable')  # a dummy precedes its packet
        return observed[order], source[order]


def candidates(config, link_bps):
    probability = policy_parameters(config, 'minos')['insertion_probability']
    return {f'window {window}, dummy {dummy} B, padding <= {padding} B': Minos(window, probability, padding, dummy)
            for window in FRONT_WINDOWS for dummy in DUMMY_BYTES for padding in PADDING_BYTES}
