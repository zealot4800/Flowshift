"""Estimate Ditto's packet size pattern and traffic rates from training flows."""

import numpy as np

from . import dataset
from .dataset import MTU

RATE_PERCENTILES = (75, 90)
_fitted = {}


def fit_profile(config, pattern_length):
    key = (config['data']['root'], pattern_length)
    if key not in _fitted:                                                 # training traffic only
        windows, _, _ = dataset.load(config, 'train')
        sizes = np.minimum(np.concatenate([w[:, 2] for w in windows]), MTU)
        pattern = np.ceil(np.percentile(sizes, [(i + 1) * 100 / pattern_length for i in range(pattern_length)])).astype(int)
        pattern[-1] = MTU
        seconds = [max(w[-1, 0] / 1e9, 1e-3) for w in windows]
        rates = [w[w[:, 1] == d, 2].sum() / s for w, s in zip(windows, seconds) for d in (0, 1)]
        levels = {'mean load': float(sizes.sum() / 2 / sum(seconds)),
                  **{f'{q}th-percentile flow': float(np.percentile(rates, q)) for q in RATE_PERCENTILES}}
        _fitted[key] = pattern.tolist(), levels
    return _fitted[key]
