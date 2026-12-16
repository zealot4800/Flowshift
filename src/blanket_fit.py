"""Fit Blanket's generator on training flows using the surrogate classifier."""

from multiprocessing import get_context

import numpy as np

from . import dataset
from .obfuscation import defender_classifier, measure
from .obfuscators.blanket import ALPHAS, PARAMETERS, Blind

_state = {}


def _worker_start(windows, seed, link_bps, clock):
    _state.update(windows=windows, seed=seed, link_bps=link_bps, clock=clock)


def _worker_score(job):
    """Statistics of the training batch under one candidate generator."""
    theta, alpha = job
    blind, windows = Blind(theta, alpha, dataset.WINDOW_PACKETS), _state['windows']
    features, added, original, slower = [], 0., 0., []
    for index, flow in enumerate(windows):
        rng = np.random.default_rng((_state['seed'], index))       # same triggers z for every candidate
        seen, extra, fct = measure(flow, blind.apply(flow, rng), _state['link_bps'], _state['clock'])
        features.append(dataset.features(dataset.reclock(seen, _state['clock'])))
        added += extra
        original += flow[:, 2].sum()
        slower.append(fct)
    return np.log1p(np.asarray(features, dtype=np.float32)), added / original, float(np.mean(slower))


def fit(config, parameters, link_bps):
    """Cross-entropy search for the generator that most degrades the classifier on training flows."""
    seed = config['model']['split_seed']
    rng = np.random.default_rng(seed)
    windows, labels, classes = dataset.load(config, 'train')
    per_class = max(1, parameters['batch_size'] // len(classes))
    rows = np.sort(np.concatenate([rng.choice(np.flatnonzero(labels == c), min(per_class, int((labels == c).sum())), replace=False)
                                   for c in range(len(classes))]))
    truth, batch = labels[rows], [windows[i] for i in rows]   # workers get only the batch, not the whole split
    del windows
    classifier = defender_classifier(config)
    fitted = {}
    with get_context('spawn').Pool(initializer=_worker_start, initargs=(batch, seed, link_bps, classifier.clock)) as pool:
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
            print(f'  blanket alpha={alpha}: training accuracy {best[2]:.1%}', flush=True)
    return fitted
