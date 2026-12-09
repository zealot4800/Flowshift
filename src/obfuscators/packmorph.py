"""PackMorph (IFIP Networking) applied to packet traces.

Online, the paper's Plan-Act-Verify cycle runs once per epoch at the sender,
which knows the service class of its flow and morphs it towards a decoy class:

* Act. A real packet leaves the moment it arrives, never held. The sizing rule
  pads it, or fragments it into equal pieces that all fall in the size bin its
  plan assigns (a packet that cannot be cut that way is left whole). Dummy
  packets planned for this epoch are sent at random instants. Where a
  direction has been silent for longer than the decoy's typical longest gap,
  a dummy fills the silence (gap rule), never after the flow's last real
  packet. An epoch with any action carries the synchronisation header.
* Verify. The sender counts what it has emitted per (direction, size bin) and
  compares it with what the decoy profile calls for at this point of the flow.
* Plan. The shortfall becomes the next epoch's dummy packets (volume rule).

Dummies, from either rule, only take (direction, size bin) cells the decoy
itself uses, at sizes typical of it there. Every added byte is paid from
credit the flow earns at its class's credit rate on two things: each real byte
it sends, and the decoy's typical byte rate over the flow's lifetime. The
second lets a sparse flow (chat, an idle device) afford the dummies that make
it look like a busier decoy; without it such a flow earns almost nothing.

Offline, the morphing library is built from training flows alone, with no
classifier or other learned model:

1. Profiles. For each class: the share of packets in every (direction, size
   bin) cell averaged over its flows, the packet sizes typical of each cell,
   the median over its flows of the longest gap per direction and of the byte
   rate, its share of all training bytes and flows, and up to EXEMPLARS example
   flows kept as their flow statistics (`dataset.features`).
2. Transformation maps. For each (source, decoy) pair a linear program finds
   the least-byte way to turn the source's cell distribution into the decoy's:
   how much of each cell to pad up, to fragment down, and how many dummies to
   add (the morphing matrix of Wright et al., extended with fragmentation).
3. Hiding curves. For each source class and each of its DECOYS nearest
   classes (by the distance between the classes' median flow statistics; on
   datasets with more classes a far decoy is costly to reach and rarely
   chosen, and every pair costs a curve), sample training flows are
   morphed at rising credit rates; at each rate the share hidden (most of the
   NEIGHBOURS example flows nearest to the morphed flow belong to one other
   class) and the bandwidth and FCT overhead are recorded.
4. Plan. One (decoy, credit rate) per class, or no morphing, chosen jointly to
   maximise the efficiency the comparison scores, E = G / (1 + BW + FCT):
   every class weighs the same in the class-balanced privacy gain G, while its
   overhead weighs by its share of all bytes (BW) and of all flows (FCT). So a
   light class is hidden even at a high rate of its own, and a heavy class
   that is costly to hide may be left as it is. The fractional program is
   solved exactly by Dinkelbach's method over the recorded curves.
"""
from multiprocessing import get_context

import numpy as np
from scipy.optimize import linprog

from . import MTU, cached, measure
from .. import dataset
from ..config import policy_parameters

EDGES = np.asarray(dataset.SIZE_BINS)
BINS = len(EDGES) - 1
CELLS = 2 * BINS                              # (direction, size bin)
HEADER_BYTES, SYNC_BYTES = 40, 16             # per extra fragment; per epoch with an action
MAX_FRAGMENTS = 8
SLACK = MAX_FRAGMENTS + SYNC_BYTES            # the first piece also carries the split remainder and maybe the header
CREDIT_RATES = (.01, .02, .03, .04, .05, .06, .07, .08, .1, .12, .14, .17, .2, .24, .28, .34, .4, .48, .58, .7,
                .84, 1., 1.2, 1.45, 1.7, 2., 2.4, 2.9, 3.5, 4.2, 5., 6., 7.2, 8.6, 10.)   # steps of about 1.2x
ENOUGH_HIDDEN = .99      # a curve stops once this share of flows is hidden ...
MOST_OVERHEAD = 1.       # ... or once the class alone would add this much to the whole dataset's overhead
EXEMPLARS, NEIGHBOURS = 600, 5
DECOYS = 5               # candidate decoys per source class: its nearest classes
VERSION = 'packmorph-v11'
_state = {}


def cells(directions, sizes):
    return directions * BINS + np.searchsorted(EDGES, np.minimum(sizes, MTU), 'right') - 1


def hidden(flows, source, examples):
    """Share of flows that look like another class: most of their nearest example flows belong to one class, not `source`.

    "Mostly not `source`" is not enough: a flow whose neighbours are split between classes resembles
    none of them, and a classifier, which has to name some class, often still names the source.
    """
    seen = [dataset.reclock(flow, examples.get('clock')) for flow in flows]  # as a classifier sees them
    statistics = (np.log1p(np.asarray([dataset.features(flow) for flow in seen])) - examples['centre']) / examples['scale']
    gap = np.abs(statistics[:, None, :] - examples['statistics'][None, :, :]).mean(axis=2)
    nearest = examples['labels'][np.argsort(gap, axis=1)[:, :NEIGHBOURS]]
    votes = np.stack([(nearest == label).sum(axis=1) for label in range(int(examples['labels'].max()) + 1)], axis=1)
    return float(np.mean((votes.argmax(axis=1) != source) & (votes.max(axis=1) > NEIGHBOURS / 2)))


def longest_gap(flows, direction):
    """Median over flows of the longest gap (ns) between packets in one direction; inf if it never has two."""
    gaps = [np.diff(flow[flow[:, 1] == direction, 0]).max() for flow in flows if (flow[:, 1] == direction).sum() > 1]
    return float(np.median(gaps)) if gaps else float('inf')


def plan(source, decoy):
    """Linear program: the least-byte reshaping of the source cell distribution into the decoy's."""
    moves, cost, bounds = 2 * BINS * BINS, [], []
    pieces = np.ones((2, BINS, BINS))
    share = (decoy['share'] + 1e-3) / (decoy['share'] + 1e-3).sum()
    for direction in range(2):
        for i in range(BINS):
            for j in range(BINS):
                have, want = source['mean'][direction * BINS + i], decoy['mean'][direction * BINS + j]
                price, limit = max(want - have, 0.) if j > i else 0., (0, None)
                if j < i:                                               # fragment into smaller packets
                    room = want - HEADER_BYTES
                    count = np.ceil((have - HEADER_BYTES) / room) if room >= 8 else np.inf
                    if count > MAX_FRAGMENTS:
                        limit = (0, 0)
                    else:
                        pieces[direction, i, j], price = count, HEADER_BYTES * (count - 1)
                cost.append(price)
                bounds.append(limit)
    cost += [*decoy['mean'], 0.]                                         # dummies per cell, then total emitted
    bounds += [(0, None)] * (CELLS + 1)
    conserve, match = np.zeros((CELLS, moves + CELLS + 1)), np.zeros((CELLS, moves + CELLS + 1))
    for direction in range(2):
        for i in range(BINS):
            for j in range(BINS):
                column = (direction * BINS + i) * BINS + j
                conserve[direction * BINS + i, column] = 1
                match[direction * BINS + j, column] = pieces[direction, i, j]
    match[:, moves:moves + CELLS] = np.eye(CELLS)
    match[:, -1] = -share
    solution = linprog(cost, A_eq=np.vstack([conserve, match]), b_eq=np.concatenate([source['share'], np.zeros(CELLS)]),
                       bounds=bounds, method='highs')
    if solution.status:
        raise ValueError(f'morphing plan failed: {solution.message}')
    move = solution.x[:moves].reshape(CELLS, BINS)
    stay = np.tile(np.eye(BINS), (2, 1))
    total = move.sum(axis=1, keepdims=True)
    move = np.where(total > 1e-12, move / np.maximum(total, 1e-12), stay)
    # `share` is smoothed so the program always has a solution; dummies follow the decoy's own `profile`.
    return dict(move=move.tolist(), share=share.tolist(), profile=np.asarray(decoy['share']).tolist(),
                expand=float(solution.x[-1]), low=decoy['low'], high=decoy['high'], gap=decoy['gap'], pace=decoy['pace'])


class Morph:
    """Plan-Act-Verify for one source class."""
    def __init__(self, entry, epoch_ns):
        self.epoch, self.rate = epoch_ns, entry['rate']
        self.move = np.cumsum(entry['move'], axis=1)
        self.share, self.expand = np.asarray(entry['share']), entry['expand']
        self.profile = np.asarray(entry['profile'])
        self.gap = np.asarray(entry['gap'], dtype=np.float64)
        self.low, self.high = np.asarray(entry['low']), np.asarray(entry['high'])
        self.allowance = self.rate * entry['pace'] * epoch_ns / 1e9    # credit per epoch of the flow's lifetime

    def _sizing(self, directions, sizes, rng):
        """Sizing rule: the pieces each real packet would leave as, and what that costs.

        A packet planned into a smaller bin is cut into the number of equal
        pieces nearest its target size for which every piece stays in that bin;
        if no count up to MAX_FRAGMENTS does, it leaves whole.
        """
        cell = cells(directions, sizes)
        goal = directions * BINS + np.minimum((rng.random(len(sizes))[:, None] > self.move[cell]).sum(axis=1), BINS - 1)
        target = np.rint(self.low[goal] + rng.random(len(sizes)) * (self.high[goal] - self.low[goal])).astype(np.int64)
        payload, edge = sizes - HEADER_BYTES, goal % BINS
        top = EDGES[edge + 1] - 1 - SLACK - HEADER_BYTES                    # largest piece payload inside the goal bin
        bottom = np.maximum(EDGES[edge] - HEADER_BYTES, 8)                  # smallest
        fewest = -(-payload // np.maximum(top, 1))
        most = np.minimum(payload // bottom, MAX_FRAGMENTS)
        ideal = np.rint(payload / np.maximum(target - HEADER_BYTES, 8)).astype(np.int64)
        count = np.clip(ideal, fewest, np.maximum(most, fewest))
        down = (goal < cell) & (top >= bottom) & (fewest <= most) & (count >= 2)
        pieces = np.where(down, count, 1)
        padded = np.where(goal > cell, np.maximum(sizes, np.minimum(target, MTU)), sizes)
        return pieces, padded, (padded - sizes) + HEADER_BYTES * (pieces - 1)

    def _dummies(self, direction, number, rng):
        """Cells and sizes of `number` dummies in one direction (or both, for None), drawn from the decoy profile."""
        weights = self.profile.copy()
        if direction is not None:
            weights[np.arange(CELLS) // BINS != direction] = 0
        if number == 0 or weights.sum() <= 0:
            return np.zeros(0, dtype=np.int64), np.zeros(0, dtype=np.int64)
        cell = rng.choice(CELLS, number, p=weights / weights.sum())
        return cell, np.rint(self.low[cell] + rng.random(number) * (self.high[cell] - self.low[cell])).astype(np.int64)

    def apply(self, trace, rng):
        if self.rate == 0:                                              # a class left as it is
            return trace, np.arange(len(trace))
        times, directions, sizes = trace.T
        pieces, padded, price = self._sizing(directions, sizes, rng)
        epochs = times // self.epoch
        first = np.searchsorted(epochs, np.arange(int(epochs[-1]) + 3))
        finish = int(times[-1])                                         # no gap filling after the last real packet
        last = np.full(2, int(times[0]))                                # latest emission per direction
        credit, emitted, rows, dummies = 0., np.zeros(CELLS), [], np.zeros((0, 3), dtype=np.int64)
        for epoch in range(len(first) - 1):
            real = np.arange(first[epoch], first[epoch + 1])
            if epochs[0] <= epoch <= epochs[-1]:                       # credit for time, while the flow lasts
                credit += self.allowance
            header = SYNC_BYTES if not len(dummies) else 0             # owed by the epoch's first action
            if len(dummies):
                dummies[0, 2] += SYNC_BYTES
                rows.append(np.column_stack([dummies, np.full(len(dummies), -1)]))
            # Act: reshape each real packet if the credit earned so far pays for it.
            use = np.zeros(len(real), dtype=bool)
            marked = -1                                                 # the packet carrying the header
            for k, (cost, earned) in enumerate(zip(price[real].tolist(), (self.rate * sizes[real]).tolist())):
                if cost and cost + header <= credit:
                    credit -= cost + header
                    use[k], marked, header = True, (k if header else marked), 0
                credit += earned
            count = np.where(use, pieces[real], 1)
            owner = np.repeat(real, count)
            share = (sizes[owner] - HEADER_BYTES) // np.repeat(count, count)
            lead = np.concatenate(([0], np.cumsum(count)[:-1]))         # first piece of each packet
            size = np.where(np.repeat(count, count) > 1, share + HEADER_BYTES, np.where(np.repeat(use, count), padded[owner], sizes[owner]))
            split = count > 1
            size[lead[split]] += (sizes[real][split] - HEADER_BYTES) - share[lead[split]] * count[split]
            if marked >= 0:
                size[lead[marked]] += SYNC_BYTES
            rows.append(np.column_stack([times[owner], directions[owner], size, owner]))
            emitted += np.bincount(cells(directions[owner], size), minlength=CELLS)
            # Gap rule: no silence in a direction longer than the decoy's typical longest gap.
            stop = min((epoch + 1) * self.epoch, finish)
            for direction in (0, 1):
                gap = self.gap[direction]
                sent = np.concatenate([times[owner][directions[owner] == direction], dummies[dummies[:, 1] == direction, 0]])
                if np.isfinite(gap) and gap > 0:
                    fill, at = [], last[direction]
                    for moment in [*np.sort(sent).tolist(), stop]:
                        while moment - at > gap and at + gap < stop:
                            at = int(at + gap)
                            fill.append(at)
                        at = max(at, moment)
                    cell, size = self._dummies(direction, len(fill), rng)
                    due = size.copy()
                    if len(due):
                        due[0] += header                                    # the epoch's first action carries the header
                    paid = np.cumsum(due) <= credit                         # in time order, while credit lasts
                    paid &= np.cumsum(~paid) == 0
                    if paid.any():
                        fill, size = np.asarray(fill[:len(cell)], dtype=np.int64)[paid], size[paid]
                        size[0] += header
                        credit -= size.sum()
                        header = 0
                        np.add.at(emitted, cell[paid], 1)
                        rows.append(np.column_stack([fill, np.full(len(fill), direction), size, np.full(len(fill), -1)]))
                        sent = np.concatenate([sent, fill])
                if len(sent):
                    last[direction] = max(last[direction], int(sent.max()))
            if epoch >= len(first) - 2 or first[epoch + 1] == 0:
                dummies = dummies[:0]
                continue
            # Verify what was emitted against the decoy's profile; plan the shortfall as dummies.
            short = np.maximum(self.share * self.expand * first[epoch + 1] - emitted, 0) * (self.profile > 0)
            count = short.astype(np.int64) + (rng.random(CELLS) < short - short.astype(np.int64))
            cell = rng.permutation(np.repeat(np.arange(CELLS), count))
            size = np.rint(self.low[cell] + rng.random(len(cell)) * (self.high[cell] - self.low[cell])).astype(np.int64)
            paid = np.cumsum(size) + SYNC_BYTES <= credit              # volume rule, within earned credit
            cell, size = cell[paid], size[paid]
            credit -= size.sum() + (SYNC_BYTES if len(cell) else 0)
            np.add.at(emitted, cell, 1)
            at = np.sort((epoch + 1) * self.epoch + (rng.random(len(cell)) * (self.epoch - 1)).astype(np.int64))
            dummies = np.column_stack([at, cell // BINS, size])
        out = np.concatenate(rows)
        out = out[np.argsort(out[:, 0], kind='stable')]
        return out[:, :3], out[:, 3]


class PackMorph:
    def __init__(self, library, epoch_ns):
        self.morphs = [Morph(entry, epoch_ns) for entry in library]

    def apply(self, trace, rng, label):
        return self.morphs[label].apply(trace, rng)


def _worker_start(profiles, examples, samples, epoch_ns, link_bps, seed):
    _state.update(profiles=profiles, examples=examples, samples=samples, epoch=epoch_ns, link=link_bps, seed=seed)


def _worker_search(job):
    """Hiding curve of one (source, decoy): share hidden, bandwidth and FCT overhead at rising credit rates."""
    source, decoy = job
    profiles, flows = _state['profiles'], _state['samples'][source]
    entry, curve = plan(profiles[source], profiles[decoy]), []
    for rate in CREDIT_RATES:
        morph = Morph(dict(entry, rate=rate), _state['epoch'])
        added = original = 0.
        slower, seen = [], []
        for index, flow in enumerate(flows):
            rng = np.random.default_rng((_state['seed'], index))             # same randomness at every rate
            observed, extra, fct = measure(flow, morph.apply(flow, rng), _state['link'], _state['examples'].get('clock'))
            added, original = added + extra, original + flow[:, 2].sum()
            slower.append(fct)
            seen.append(observed)
        point = dict(rate=rate, bandwidth=added / original, fct=float(np.mean(slower)),
                     hidden=hidden(seen, source, _state['examples']))
        curve.append(point)
        overall = profiles[source]['byte_share'] * point['bandwidth'] + profiles[source]['flow_share'] * point['fct']
        if point['hidden'] >= ENOUGH_HIDDEN or overall > MOST_OVERHEAD:
            break
    return source, decoy, entry, curve


def choose(options, profiles):
    """One option per class maximising sum(gain) / (1 + sum(overhead)): Dinkelbach's method, exact.

    An option's gain is the share of its class's flows it hides beyond those hidden unmorphed; its
    overhead is its bandwidth weighted by the class's share of all bytes plus its FCT weighted by
    the class's share of all flows. The estimated E is proportional to the ratio.
    """
    gain = [np.asarray([o['gain'] for o in found]) for found in options]
    cost = [np.asarray([p['byte_share'] * o['bandwidth'] + p['flow_share'] * o['fct'] for o in found])
            for found, p in zip(options, profiles)]
    ratio, picked = 0., None
    for _ in range(100):
        picked = [int(np.argmax(g - ratio * c)) for g, c in zip(gain, cost)]  # first best: the cheaper on ties
        value = sum(g[i] for g, i in zip(gain, picked)) / (1 + sum(c[i] for c, i in zip(cost, picked)))
        if value <= ratio + 1e-12:
            break
        ratio = value
    return [found[i] for found, i in zip(options, picked)], ratio


def fit(config, parameters, link_bps):
    """Build the morphing library from training flows; no classifier is involved."""
    epoch_ns, seed = int(parameters['epoch_ms'] * 1e6), config['model']['split_seed']
    windows, labels, classes = dataset.load(config, 'train')
    rng, count = np.random.default_rng(seed), len(classes)
    statistics = np.log1p(np.asarray([dataset.features(flow) for flow in windows]))
    centre = np.median(statistics, axis=0)
    spread = np.abs(statistics - centre).mean(axis=0)
    scale = np.where(spread == 0, np.inf, spread + 1e-6)  # constant features carry no signal (see classifier.train)
    kept = np.concatenate([rng.choice(np.flatnonzero(labels == c), min(int((labels == c).sum()), EXEMPLARS), replace=False)
                           for c in range(count)])
    examples = dict(statistics=(statistics[kept] - centre) / scale, labels=labels[kept], centre=centre, scale=scale,
                    clock=dataset.cell_clock(config))
    volume = np.asarray([flow[:, 2].sum() for flow in windows], dtype=np.float64)
    lasting = np.asarray([max(int(flow[-1, 0] - flow[0, 0]), epoch_ns) for flow in windows]) / 1e9
    profiles, samples = [], []
    for c in range(count):
        members = np.flatnonzero(labels == c)
        packets = np.concatenate([windows[i] for i in members])
        cell = cells(packets[:, 1], packets[:, 2])
        middle = np.tile((EDGES[:-1] + np.minimum(EDGES[1:], MTU)) / 2, 2)
        low, high, mean = middle.copy(), middle.copy(), middle.copy()
        for index in np.unique(cell):
            low[index], high[index] = np.percentile(packets[cell == index, 2], [10, 90])
            mean[index] = packets[cell == index, 2].mean()
        share = np.mean([np.bincount(cells(windows[i][:, 1], windows[i][:, 2]), minlength=CELLS) / len(windows[i])
                         for i in members], axis=0)
        profiles.append(dict(share=share, low=low.tolist(), high=high.tolist(), mean=mean,
                             gap=[longest_gap([windows[i] for i in members], d) for d in (0, 1)],
                             pace=float(np.median(volume[members] / lasting[members])),        # bytes per second
                             byte_share=float(volume[members].sum() / volume.sum()), flow_share=len(members) / len(labels)))
        samples.append([windows[i] for i in rng.choice(members, min(len(members), parameters['fit_flows_per_class']),
                                                         replace=False)])
    centres = np.asarray([np.median(examples['statistics'][examples['labels'] == c], axis=0) for c in range(count)])
    decoys = [[int(d) for d in np.argsort(np.abs(centres - centres[source]).mean(axis=1), kind='stable') if d != source][:DECOYS]
              for source in range(count)]
    jobs = [(source, decoy) for source in range(count) for decoy in decoys[source]]
    curves = {}
    arguments = (profiles, examples, samples, epoch_ns, link_bps, seed)
    with get_context('spawn').Pool(min(len(jobs), 24), initializer=_worker_start, initargs=arguments) as pool:
        for source, decoy, entry, curve in pool.imap_unordered(_worker_search, jobs):
            curves[source, decoy] = entry, curve
    # Every class may also be left unmorphed; gains count only flows hidden beyond those already hidden then.
    unmorphed = [hidden(samples[c], c, examples) for c in range(count)]
    options = []
    for source in range(count):
        found = [dict(decoy=source, rate=0., bandwidth=0., fct=0., hidden=unmorphed[source], gain=0.)]
        for decoy in sorted(decoys[source]):
            found += [dict(point, decoy=decoy, gain=point['hidden'] - unmorphed[source]) for point in curves[source, decoy][1]]
        options.append(found)
    picked, ratio = choose(options, profiles)
    library = []
    for source, best in enumerate(picked):
        decoy = best['decoy'] if best['rate'] else min(decoys[source])     # an unmorphed class keeps a plan unused
        entry = curves[source, decoy][0]
        if best['rate']:
            print(f'  packmorph: {classes[source]} -> {classes[decoy]}, credit rate {best["rate"]:.0%}: '
                  f'{best["hidden"]:.0%} of training flows hidden ({unmorphed[source]:.0%} unmorphed), '
                  f'its bandwidth {best["bandwidth"]:+.1%} on {profiles[source]["byte_share"]:.1%} of all bytes', flush=True)
        else:
            print(f'  packmorph: {classes[source]} left as it is ({unmorphed[source]:.0%} of training flows hidden unmorphed, '
                  f'{profiles[source]["byte_share"]:.1%} of all bytes)', flush=True)
        library.append(dict(entry, rate=best['rate'], decoy=classes[best['decoy']], hidden=best['hidden'],
                            bandwidth=best['bandwidth'], fct=best['fct']))
    baseline = 1 - np.mean(unmorphed)
    if baseline > 1 / count:
        print(f'  packmorph: estimated E {ratio / (count * (baseline - 1 / count)):.3f} '
              f'(nearest-neighbour accuracy on training samples {baseline:.0%} unmorphed)', flush=True)
    return library


def candidates(config, link_bps):
    parameters = policy_parameters(config, 'packmorph')
    signature = dict(version=VERSION, parameters=parameters, link_bps=link_bps, length=dataset.WINDOW_PACKETS,
                     data={key: value for key, value in config['data'].items() if key != 'root'})
    if len(config['data']['categories']) - 1 > DECOYS:   # fewer classes: every decoy is tried, as before
        signature['decoys'] = DECOYS
    library = cached(config, 'packmorph', signature, lambda: fit(config, parameters, link_bps))
    label = ', '.join(f'{name} -> {entry["decoy"]} at {entry["rate"]:.0%} credit' if entry['rate'] else f'{name} as is'
                      for name, entry in zip(config['data']['categories'], library))
    return {label: PackMorph(library, int(parameters['epoch_ms'] * 1e6))}
