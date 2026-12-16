"""Apply Blanket's blind padding, delay, and dummy-packet generator."""
import numpy as np

from ..obfuscation import DEFENDER, MTU, cached
from .. import dataset
from ..config import policy_parameters

ALPHAS = (100, 500, 1000)                 # injected packets per 5000-packet trace (paper Tables 2-3)
DUMMY_SIZES = np.asarray((64, 256, 512, 1024, 1500))
MAX_PADDING_BYTES, MAX_DELAY_MS = 64, 20.
PARAMETERS = 10
VERSION = 'blanket-blind-v1'


def _squash(x):
    return 1 / (1 + np.exp(-x))


class Blind:
    def __init__(self, theta, alpha, length):
        theta = np.asarray(theta, dtype=np.float64)
        self.alpha, self.length = alpha, length
        self.skew = float(np.exp(np.clip(theta[0], -1.5, 1.5)))   # >1 concentrates dummies at the trace front
        self.forward = float(_squash(theta[1]))
        weights = np.exp(theta[2:7] - theta[2:7].max())
        self.sizes = weights / weights.sum()
        self.padded = float(_squash(theta[7]))
        self.padding = int(round(MAX_PADDING_BYTES * _squash(theta[8])))
        self.delay_ns = MAX_DELAY_MS * 1e6 * float(_squash(theta[9]))

    def apply(self, trace, rng, label=None):
        n = len(trace)
        # G(z): blind vectors over all trace positions, used as packets arrive.
        positions = (self.length * rng.random(self.alpha) ** self.skew).astype(np.int64)
        directions = (rng.random(self.alpha) >= self.forward).astype(np.int64)
        sizes = rng.choice(DUMMY_SIZES, self.alpha, p=self.sizes)
        padding = np.where(rng.random(self.length) < self.padded, rng.integers(0, self.padding + 1, self.length), 0)[:n]
        delays = rng.exponential(self.delay_ns, self.length)[:n] if self.delay_ns >= 1 else np.zeros(n)
        real = trace.copy()
        real[:, 2] = np.maximum(real[:, 2], np.minimum(real[:, 2] + padding, MTU))
        shifted = real[:, 0] + delays.astype(np.int64)
        for direction in (0, 1):                                   # packets of a direction keep their order
            mask = real[:, 1] == direction
            shifted[mask] = np.maximum.accumulate(shifted[mask])
        real[:, 0] = shifted
        fire = positions < n
        dummies = np.column_stack([shifted[positions[fire]], directions[fire], sizes[fire]])
        observed = np.concatenate([dummies, real])
        source = np.concatenate([np.full(len(dummies), -1), np.arange(n)])
        order = np.argsort(observed[:, 0], kind='stable')
        return observed[order], source[order]


def candidates(config, link_bps):
    from ..blanket_fit import fit

    parameters = policy_parameters(config, 'blanket')
    signature = dict(version=VERSION, classifier=DEFENDER, parameters=parameters, link_bps=link_bps, length=dataset.WINDOW_PACKETS)
    generators = cached(config, 'blanket', signature, lambda: fit(config, parameters, link_bps))
    return {f'{alpha} injected packets per 5000': Blind(generators[str(alpha)]['theta'], alpha, dataset.WINDOW_PACKETS)
            for alpha in ALPHAS}
