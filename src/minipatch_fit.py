"""Search MiniPatch's per-service patches using the surrogate classifier."""

from multiprocessing import get_context

import numpy as np
from scipy.optimize import dual_annealing

from . import dataset
from .classifier import probabilities
from .obfuscation import defender_classifier
from .obfuscators.minipatch import inject

PATCHES = 8                        # M_alpha
PATCH_PACKETS = (1, 4, 16, 64)     # M_beta, giving budgets of 8, 32, 128 and 512 packets
SIZE_RANGE = (64, 1500)
_state = {}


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
