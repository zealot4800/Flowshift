"""PackMorph (IFIP Networking) applied to packet traces.

Online, the architecture of the paper is kept: the sender knows the service
class of its flow, buffers each epoch's packets, and releases them in the next
epoch under an action vector with three rules. The sizing rule pads a packet,
or fragments it, to its target size; the volume rule adds dummy packets when
the epoch holds fewer packets than its target and defers the excess when it
holds more; the timing rule spaces the epoch's packets with target gaps. The
first packet of an epoch carries the synchronisation header.

Offline, the morphing library is built from training flows alone, with no
classifier or other learned model:

1. Profiles. A flow is described, per direction, by the quantile functions of
   its packet sizes, inter-packet gaps and packets per epoch. The profile mu_c
   of a class is the average of its flows' quantile functions, which is their
   Wasserstein barycentre: the single distribution closest to all of them.
2. Transformation maps. Morphing class s towards class t with strength alpha
   sends a value at rank u of mu_s to the value at rank u of the profile a
   fraction alpha of the way from mu_s to mu_t. This rank-preserving map is the
   optimal transport plan between the two distributions: the least total
   change that produces the target distribution, and no change at alpha = 0.
   Sizes, gaps and volume each have their own strength: the shift vector
   Delta = [size, iat, vol] of the paper. With no timing or volume shift,
   packets are not buffered at all.
3. Target selection. For every source class, each target and shift vector on
   a grid is applied to sample training flows and the cheapest one (bandwidth
   plus FCT overhead) is kept, subject to a divergence constraint: at least
   `divergence_threshold` of the morphed flows must lie closer to another
   class's envelope than to their own, by a safety margin. An envelope is the
   per-statistic median and spread of a class's training flows over the flow
   statistics of `dataset.features`. One library is built per margin in
   MARGINS; they are PackMorph's candidate settings.
"""
import bisect
import itertools
from multiprocessing import get_context

import numpy as np

from . import MTU, cached, measure
from .. import dataset
from ..config import policy_parameters

QUANTILES = 64
GRID = (np.arange(QUANTILES) + .5) / QUANTILES
LEVELS = (0., .25, .5, 1.)               # grid of each component of the shift vector
MARGINS = (1., 1.5, 2., 3.)              # how many times nearer another class's envelope than its own
HEADER_BYTES, SYNC_BYTES = 40, 16        # per extra fragment; per epoch
MAX_FRAGMENTS, MAX_DEFER_EPOCHS = 8, 2
VERSION = 'packmorph-v5'
_state = {}


def describe(flow, epoch_ns):
    """Quantile functions [direction][sizes, log gaps, log(1 + packets per epoch)] of one flow."""
    result = np.zeros((2, 3, QUANTILES))
    epochs = int(flow[-1, 0] // epoch_ns) + 1
    for direction in (0, 1):
        packets = flow[flow[:, 1] == direction]
        gaps = np.diff(packets[:, 0]) / 1e9 if len(packets) > 1 else np.array([dataset.WINDOW_SECONDS])
        counts = np.bincount(packets[:, 0] // epoch_ns, minlength=epochs)
        for index, values in enumerate((packets[:, 2] if len(packets) else np.zeros(1),
                                        np.log(np.maximum(gaps, 1e-6)), np.log1p(counts))):
            result[direction, index] = np.quantile(values, GRID)
    return result


def transport(values, source, target, random):
    """Rank-preserving map from the `source` to the `target` quantile function (ties spread at random)."""
    low, high = np.searchsorted(source, values, 'left'), np.searchsorted(source, values, 'right')
    return np.interp((low + random * np.maximum(high - low, 1)) / QUANTILES, GRID, target)


class Plan:
    """The action-vector generator for one source class, target class and shift vector."""
    def __init__(self, source, target, shift, epoch_ns):
        source, target = np.asarray(source), np.asarray(target)
        size, gap, volume = ((1 - strength) * source[:, index] + strength * target[:, index]
                             for index, strength in enumerate(shift))
        self.epoch, self.timed, self.counted = epoch_ns, shift[1] > 0, shift[2] > 0
        self.sizes = source[:, 0], size
        self.gaps = np.minimum(np.exp(gap) * 1e9, epoch_ns)                  # nanoseconds, within one epoch
        self.counts = [np.expm1(source[d, 2]).tolist() for d in (0, 1)], np.expm1(volume)

    def _sizing(self, sizes, direction, rng):
        """Sizing rule: per packet, the sizes of the pieces it leaves as."""
        source, target = self.sizes[0][direction], self.sizes[1][direction]
        target = np.clip(np.rint(transport(sizes, source, target, rng.random(len(sizes)))), 1, MTU).astype(np.int64)
        payload = np.maximum(sizes - HEADER_BYTES, 1)
        room = np.maximum(target - HEADER_BYTES, 8)
        pieces = np.where(target < sizes, np.minimum(-(-payload // room), MAX_FRAGMENTS), 1)
        owner = np.repeat(np.arange(len(sizes)), pieces)
        first = np.concatenate(([0], np.cumsum(pieces)[:-1]))
        order = np.arange(len(owner)) - first[owner]
        share = payload[owner] // pieces[owner] + (order < payload[owner] % pieces[owner])
        return owner, np.where(pieces[owner] > 1, share + HEADER_BYTES, np.maximum(sizes, target)[owner])

    def morph(self, times, sizes, direction, rng):
        """One direction of a flow: (release time, size, packet index or -1 for a dummy) rows."""
        owner, split = self._sizing(sizes, direction, rng)
        epochs = (times // self.epoch)[owner]
        if not (self.timed or self.counted):                                 # sizing only: nothing is buffered
            split = split.copy()
            first = np.flatnonzero(np.diff(epochs, prepend=-1))
            split[first] = np.minimum(split[first] + SYNC_BYTES, np.maximum(split[first], MTU))
            return np.column_stack([times[owner], split, owner])
        source_counts, target_counts = self.counts[0][direction], self.counts[1][direction]
        arrived = np.searchsorted(epochs, np.arange(int(times[-1] // self.epoch) + 2))
        rows, queue, epoch = [], [], 0                                       # queue holds (piece, epochs waited)
        while epoch < len(arrived) - 1 or queue:
            if epoch < len(arrived) - 1:
                queue += [(piece, 0) for piece in range(arrived[epoch], arrived[epoch + 1])]
            waiting = goal = len(queue)
            if self.counted:
                # Volume rule: the epoch's target packet count, by rank among the source class's epochs.
                low, high = bisect.bisect_left(source_counts, waiting), bisect.bisect_right(source_counts, waiting)
                goal = np.interp((low + rng.random() * max(high - low, 1)) / QUANTILES, GRID, target_counts)
                goal = int(goal) + (rng.random() < goal - int(goal))
            overdue = sum(1 for _, waited in queue if waited >= MAX_DEFER_EPOCHS)
            sent = min(waiting, max(goal, overdue))                           # overflow is deferred to the next epoch
            real, queue = [piece for piece, _ in queue[:sent]], [(piece, waited + 1) for piece, waited in queue[sent:]]
            total, start = max(goal, sent), (epoch + 1) * self.epoch
            if total:
                carried = np.full(total, -1, dtype=np.int64)
                size = np.rint(np.interp(rng.random(total), GRID, self.sizes[1][direction])).clip(HEADER_BYTES, MTU)
                if self.timed:
                    # Timing rule: target gaps, squeezed into the epoch when they do not fit.
                    release = np.cumsum(np.interp(rng.random(total), GRID, self.gaps[direction]))
                    release -= release[0]
                    if release[-1] >= self.epoch:
                        release *= (self.epoch - 1) / release[-1]
                    release += rng.random() * (self.epoch - 1 - release[-1]) + start
                    slots = np.sort(rng.choice(total, sent, replace=False))   # real packets keep their order
                else:
                    # No timing shift: packets keep their spacing, one epoch later; dummies fall anywhere.
                    release = np.concatenate([np.maximum(times[owner[real]] + self.epoch, start),
                                              start + rng.random(total - sent) * (self.epoch - 1)])
                    order = np.argsort(release, kind='stable')
                    release, slots = release[order], np.flatnonzero(order < sent)
                carried[slots], size[slots] = owner[real], split[real]
                size[0] = min(size[0] + SYNC_BYTES, max(size[0], MTU))        # synchronisation header
                rows.append(np.column_stack([release.astype(np.int64), size.astype(np.int64), carried]))
            epoch += 1
        return np.concatenate(rows)


class PackMorph:
    def __init__(self, library, epoch_ns):
        self.plans = [Plan(entry['source'], entry['target'], entry['shift'], epoch_ns) for entry in library]

    def apply(self, trace, rng, label):
        parts = []
        for direction in (0, 1):
            rows = np.flatnonzero(trace[:, 1] == direction)
            if len(rows):
                out = self.plans[label].morph(trace[rows, 0], trace[rows, 2], direction, rng)
                source = np.where(out[:, 2] >= 0, rows[np.maximum(out[:, 2], 0)], -1)
                parts.append(np.column_stack([out[:, 0], np.full(len(out), direction), out[:, 1], source]))
        merged = np.concatenate(parts)
        merged = merged[np.argsort(merged[:, 0], kind='stable')]
        return merged[:, :3], merged[:, 3]


def _worker_start(profiles, centre, spread, samples, epoch_ns, link_bps, seed):
    _state.update(profiles=profiles, centre=centre, spread=spread, samples=samples, epoch=epoch_ns, link=link_bps, seed=seed)


def _worker_search(job):
    """Cost and divergence of every shift vector for one (source class, target class)."""
    source, target = job
    profiles, flows = _state['profiles'], _state['samples'][source]
    options = []
    for shift in itertools.product(LEVELS, repeat=3):
        if not any(shift):
            continue
        plan = PackMorph([dict(source=profiles[source], target=profiles[target], shift=shift)], _state['epoch'])
        added = original = 0.
        slower, nearer = [], []
        for index, flow in enumerate(flows):
            rng = np.random.default_rng((_state['seed'], index))             # same randomness for every option
            seen, extra, fct = measure(flow, np.ones(len(flow), dtype=bool), plan.apply(flow, rng, 0), _state['link'])
            added, original = added + extra, original + flow[:, 2].sum()
            slower.append(fct)
            deviation = np.abs(np.log1p(dataset.features(seen)) - _state['centre']) / _state['spread']
            distance = np.minimum(deviation, 10.).mean(axis=1)               # to every class envelope
            nearer.append(distance[source] / np.delete(distance, source).min())
        options.append(dict(target=target, shift=list(shift), cost=added / original + float(np.mean(slower)),
                            divergence=[float(np.mean(np.asarray(nearer) > margin)) for margin in MARGINS]))
    return source, options


def fit(config, environment, parameters, link_bps):
    """Build the morphing library from training flows; no classifier is involved."""
    epoch_ns, seed = int(parameters['epoch_ms'] * 1e6), config['model']['split_seed']
    windows, labels, classes = dataset.load(config, environment, 'train')
    rng, count = np.random.default_rng(seed), len(classes)
    descriptors = np.asarray([describe(flow, epoch_ns) for flow in windows])
    profiles = np.asarray([descriptors[labels == c].mean(axis=0) for c in range(count)])          # barycentres
    statistics = np.log1p(np.asarray([dataset.features(flow) for flow in windows]))
    centre = np.asarray([np.median(statistics[labels == c], axis=0) for c in range(count)])
    spread = np.asarray([np.abs(statistics[labels == c] - centre[c]).mean(axis=0) for c in range(count)])
    spread = np.maximum(spread, .05 * np.abs(statistics - np.median(statistics, axis=0)).mean(axis=0) + 1e-6)
    samples = [[windows[i] for i in rng.choice(np.flatnonzero(labels == c),
                                               min(int((labels == c).sum()), parameters['fit_flows_per_class']), replace=False)]
               for c in range(count)]
    options = [[] for _ in range(count)]
    jobs = [(source, target) for source in range(count) for target in range(count) if source != target]
    with get_context('spawn').Pool(min(len(jobs), 24), initializer=_worker_start,
                                   initargs=(profiles, centre, spread, samples, epoch_ns, link_bps, seed)) as pool:
        for source, found in pool.imap_unordered(_worker_search, jobs):
            options[source] += found
    libraries = {}
    for index, margin in enumerate(MARGINS):
        library = []
        for source in range(count):
            feasible = [o for o in options[source] if o['divergence'][index] >= parameters['divergence_threshold']]
            best = (min(feasible, key=lambda o: (o['cost'], o['target'], o['shift'])) if feasible
                    else max(options[source], key=lambda o: (o['divergence'][index], -o['cost'])))
            print(f'  packmorph {environment}, margin {margin}: {classes[source]} -> {classes[best["target"]]}, '
                  f'shift [size, iat, vol] = {best["shift"]}, {best["divergence"][index]:.0%} of training flows leave '
                  f'their envelope, cost {best["cost"]:+.1%}', flush=True)
            library.append(dict(source=profiles[source].tolist(), target=profiles[best['target']].tolist(), shift=best['shift'],
                                target_class=classes[best['target']], divergence=best['divergence'][index], cost=best['cost']))
        libraries[str(margin)] = library
    return libraries


def candidates(config, environment, link_bps, flows):
    parameters = policy_parameters(config, environment, 'packmorph')
    signature = dict(version=VERSION, parameters=parameters, link_bps=link_bps, length=dataset.WINDOW_PACKETS)
    libraries = cached(config, environment, 'packmorph', signature, lambda: fit(config, environment, parameters, link_bps))
    options = {}
    for margin, library in libraries.items():
        label = f'margin {margin}: ' + ', '.join(f'{name} -> {entry["target_class"]} {entry["shift"]}'
                                                 for name, entry in zip(config['data']['categories'], library))
        options[label] = PackMorph(library, int(parameters['epoch_ms'] * 1e6))
    return options
