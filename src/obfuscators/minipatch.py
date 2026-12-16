"""Apply MiniPatch patches at packet burst boundaries."""
import numpy as np

from ..obfuscation import DEFENDER, cached
from .. import dataset
from ..config import policy_parameters

VERSION = 'minipatch-v1'


def inject(trace, patches):
    """Algorithm 1: add each patch at the next same-direction burst tail."""
    n, directions = len(trace), trace[:, 1]
    tail = np.ones(n, dtype=bool)
    tail[:-1] = directions[:-1] != directions[1:]
    tails = [np.flatnonzero(tail & (directions == d)) for d in (0, 1)]
    rows, used = [], set()
    for position, count, size in patches:
        direction = 0 if count > 0 else 1
        slot = np.searchsorted(tails[direction], position)
        if not count or slot == len(tails[direction]):
            continue                                   # the flow ended before this patch was due
        at = int(tails[direction][slot])
        if (at, direction) in used:
            continue                                   # duplicated injection location
        used.add((at, direction))
        rows.append(np.column_stack([np.full(abs(count), trace[at, 0]), np.full(abs(count), direction),
                                     np.full(abs(count), size), np.full(abs(count), at)]))
    if not rows:
        return trace, np.arange(n)
    dummies = np.concatenate(rows)
    order = np.argsort(np.concatenate([np.arange(n), dummies[:, 3] + .5]), kind='stable')
    observed = np.concatenate([trace, dummies[:, :3]])[order]
    return observed, np.concatenate([np.arange(n), np.full(len(dummies), -1)])[order]


class Patched:
    def __init__(self, per_class):
        self.per_class = per_class

    def apply(self, trace, rng, label):
        return inject(trace, self.per_class[label])


def candidates(config, link_bps):
    from ..minipatch_fit import fit

    parameters = {k: v for k, v in policy_parameters(config, 'minipatch').items()
                  if k in ('iterations', 'max_queries', 'fit_flows_per_service', 'success_threshold')}
    signature = dict(version=VERSION, classifier=DEFENDER, parameters=parameters, length=dataset.WINDOW_PACKETS)
    perturbations = cached(config, 'minipatch', signature, lambda: fit(config, parameters))
    return {f'at most {budget} patch packets': Patched([[tuple(p) for p in service['patches']] for service in services])
            for budget, services in perturbations.items()}
