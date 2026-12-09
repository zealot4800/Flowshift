"""Minipatch (IEEE TIFS 2022) adversarial patches on packet traces.

As in the paper, the sender knows which service it is running and holds one
perturbation per service: up to PATCHES mini-patches <p, b>, each injecting
|b| dummy packets of direction sign(b) at the tail of the nearest
same-direction burst at or after packet position p, so no burst is split and
nothing is delayed. A perturbation is found with black-box queries only (to
the defender's surrogate classifier), by
dual annealing (T0 = 5230, qv = 2.62, qa = -1000) that minimises the
classifier's mean confidence in the true class over training traces of that
service, stopping once `success_threshold` of them are misclassified. The four
budgets are the paper's (at most 8, 32, 128 or 512 dummy packets).

Tor cells have one size; IP packets do not, so each mini-patch also carries
the size of its dummy packets, optimised with the other two values.
"""
from multiprocessing import get_context

import numpy as np
from scipy.optimize import dual_annealing

from . import DEFENDER, cached, defender_classifier
from .. import dataset
from ..classifier import probabilities
from ..config import policy_parameters

PATCHES = 8                        # M_alpha
PATCH_PACKETS = (1, 4, 16, 64)     # M_beta, giving budgets of 8, 32, 128 and 512 packets
SIZE_RANGE = (64, 1500)
VERSION = 'minipatch-v1'
_state = {}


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


def _decode(vector):
    values = np.rint(np.asarray(vector)).astype(np.int64).reshape(-1, 3)
    return [tuple(int(v) for v in row) for row in values]


def _worker_start(exported, per_service):
    _state.update(exported=exported, per_service=per_service)


def _worker_fit(job):
    """Algorithm 2 for one service and one packet bound."""
    label, packets, parameters, flows, annealing_seed = job
    correct = probabilities(_state['exported'], flows).argmax(axis=1) == label
    flows = [f for f, keep in zip(flows, correct) if keep][:_state['per_service']]   # X_w^f
    if not flows:
        return label, packets, [], 0.
    bound = float(np.median([len(f) for f in flows]))                               # q = 0.5 injection bound
    best = dict(energy=np.inf, vector=None, success=0.)

    def energy(vector):
        p = probabilities(_state['exported'], [inject(f, _decode(vector))[0] for f in flows])
        value, success = float(p[:, label].mean()), float((p.argmax(axis=1) != label).mean())
        if value < best['energy']:
            best.update(energy=value, vector=np.array(vector), success=success)
        return value

    dual_annealing(energy, [(0, bound), (-packets, packets), SIZE_RANGE] * PATCHES,
                   maxiter=parameters['iterations'], maxfun=parameters['max_queries'],
                   initial_temp=5230., visit=2.62, accept=-1e3, seed=annealing_seed,
                   callback=lambda x, f, context: best['success'] >= parameters['success_threshold'])
    return label, packets, _decode(best['vector']), best['success']


def fit(config, parameters):
    classes = config['data']['categories']
    exported = defender_classifier(config).export()
    per_service, seed = parameters['fit_flows_per_service'], config['model']['split_seed']
    windows, labels, _ = dataset.load(config, 'train')
    traces = {}                           # per service: candidate training traces and the annealing seed
    for label in range(len(classes)):
        rng = np.random.default_rng((seed, label))
        members = np.flatnonzero(labels == label)
        chosen = rng.choice(members, min(len(members), 4 * per_service), replace=False)
        traces[label] = [windows[i] for i in chosen], int(rng.integers(2**31))
    del windows                           # workers get only these traces, not the whole split
    arguments = (exported, per_service)
    jobs = [(label, packets, parameters, *traces[label]) for packets in PATCH_PACKETS for label in range(len(classes))]
    fitted = {str(PATCHES * packets): [None] * len(classes) for packets in PATCH_PACKETS}
    with get_context('spawn').Pool(min(len(jobs), 24), initializer=_worker_start, initargs=arguments) as pool:
        for label, packets, patches, success in pool.imap_unordered(_worker_fit, jobs):
            fitted[str(PATCHES * packets)][label] = dict(patches=patches, training_success=success)
            print(f'  minipatch {classes[label]} <= {PATCHES * packets} packets: '
                  f'{success:.0%} of training traces misclassified', flush=True)
    return fitted


def candidates(config, link_bps):
    parameters = {k: v for k, v in policy_parameters(config, 'minipatch').items()
                  if k in ('iterations', 'max_queries', 'fit_flows_per_service', 'success_threshold')}
    signature = dict(version=VERSION, classifier=DEFENDER, parameters=parameters, length=dataset.WINDOW_PACKETS)
    perturbations = cached(config, 'minipatch', signature, lambda: fit(config, parameters))
    return {f'at most {budget} patch packets': Patched([[tuple(p) for p in service['patches']] for service in services])
            for budget, services in perturbations.items()}
