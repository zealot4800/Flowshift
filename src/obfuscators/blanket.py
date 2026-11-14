"""BLANKET (USENIX Security'21) blind adversarial perturbations on packet traces.

As in the paper, one perturbation generator G(z) is trained against the
classifier on training flows and then applied blindly: every vector it emits
covers the 5000 packet positions of a trace and is drawn without looking at
the traffic it will perturb (longer tunnel traces repeat it per 5000 packets). It combines the paper's three perturbations:
`alpha` injected dummy packets (position, direction, size), padding of real
packets, and bounded delays. The paper trains G by gradient descent through a
sequence DNN; the classifier here consumes flow statistics, so G is a small
parametric sampler trained by the cross-entropy method on the same objective
(classifier error, minus byte and duration penalties).
"""
from multiprocessing import get_context

import numpy as np

from . import MTU, cached, measure
from .. import dataset
from ..classifier import Classifier
from ..config import policy_parameters

ALPHAS = (100, 500, 1000)                 # injected packets per 5000-packet trace (paper Tables 2-3)
DUMMY_SIZES = np.asarray((64, 256, 512, 1024, 1500))
MAX_PADDING_BYTES, MAX_DELAY_MS = 64, 20.
PARAMETERS = 10
VERSION = 'blanket-blind-v1'
_state = {}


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
        # G(z): blind vectors over every 5000-position block of the trace, used as packets arrive.
        blocks = -(-n // self.length)
        count, span = self.alpha * blocks, self.length * blocks
        positions = ((self.length * rng.random(count) ** self.skew).astype(np.int64)
                     + np.repeat(np.arange(blocks) * self.length, self.alpha))
        directions = (rng.random(count) >= self.forward).astype(np.int64)
        sizes = rng.choice(DUMMY_SIZES, count, p=self.sizes)
        padding = np.where(rng.random(span) < self.padded, rng.integers(0, self.padding + 1, span), 0)[:n]
        delays = rng.exponential(self.delay_ns, span)[:n] if self.delay_ns >= 1 else np.zeros(n)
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


def _worker_start(config, environment, rows, seed, link_bps):
    windows, _, _ = dataset.load(config, environment, 'train')
    _state.update(windows=[windows[i] for i in rows], seed=seed, link_bps=link_bps)


def _worker_score(job):
    """Statistics of the training batch under one candidate generator."""
    theta, alpha = job
    blind, windows = Blind(theta, alpha, dataset.WINDOW_PACKETS), _state['windows']
    features, added, original, slower = [], 0., 0., []
    for index, flow in enumerate(windows):
        rng = np.random.default_rng((_state['seed'], index))       # same triggers z for every candidate
        seen, extra, fct = measure(flow, np.ones(len(flow), dtype=bool), blind.apply(flow, rng), _state['link_bps'])
        features.append(dataset.features(seen))
        added += extra
        original += flow[:, 2].sum()
        slower.append(fct)
    return np.log1p(np.asarray(features, dtype=np.float32)), added / original, float(np.mean(slower))


def fit(config, environment, parameters, link_bps):
    """Cross-entropy search for the generator that most degrades the classifier on training flows."""
    seed = config['model']['split_seed']
    rng = np.random.default_rng(seed)
    _, labels, classes = dataset.load(config, environment, 'train')
    per_class = max(1, parameters['batch_size'] // len(classes))
    rows = np.sort(np.concatenate([rng.choice(np.flatnonzero(labels == c), min(per_class, int((labels == c).sum())), replace=False)
                                   for c in range(len(classes))]))
    truth = labels[rows]
    classifier = Classifier.load(config, environment)
    fitted = {}
    with get_context('spawn').Pool(initializer=_worker_start, initargs=(config, environment, rows, seed, link_bps)) as pool:
        for alpha in ALPHAS:
            mean, spread, best = np.zeros(PARAMETERS), np.full(PARAMETERS, 1.5), (np.inf, None, None)
            for _ in range(parameters['iterations']):
                candidates = mean + spread * rng.standard_normal((parameters['population'], PARAMETERS))
                results = pool.map(_worker_score, [(theta, alpha) for theta in candidates])
                losses = []
                for theta, (features, bytes_added, slower) in zip(candidates, results):
                    predicted = classifier.model.predict((features - classifier.mean) / classifier.scale,
                                                         batch_size=1024, verbose=0).argmax(axis=1)
                    accuracy = float(np.mean([(predicted[truth == c] == c).mean() for c in np.unique(truth)]))
                    loss = accuracy + parameters['byte_penalty'] * bytes_added + parameters['duration_penalty'] * slower
                    losses.append(loss)
                    if loss < best[0]:
                        best = loss, theta.tolist(), accuracy
                elite = candidates[np.argsort(losses)[:max(2, parameters['population'] // 4)]]
                mean, spread = elite.mean(axis=0), elite.std(axis=0) + .05
            fitted[str(alpha)] = dict(theta=best[1], training_accuracy=best[2])
            print(f'  blanket {environment} alpha={alpha}: training accuracy {best[2]:.1%}', flush=True)
    return fitted


def candidates(config, environment, link_bps, flows):
    parameters = policy_parameters(config, environment, 'blanket')
    signature = dict(version=VERSION, parameters=parameters, link_bps=link_bps, length=dataset.WINDOW_PACKETS)
    generators = cached(config, environment, 'blanket', signature, lambda: fit(config, environment, parameters, link_bps))
    return {f'{alpha} injected packets per 5000': Blind(generators[str(alpha)]['theta'], alpha, dataset.WINDOW_PACKETS)
            for alpha in ALPHAS}
