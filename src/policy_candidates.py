"""FlowShift's candidate policies, from the classes' traffic distributions.

  1. Profiles: per class, and per cluster of a class's flows, the distributions a classifier sees:
     packet sizes per (direction, size bin) cell, inter-arrival times (IAT) and burst lengths
     (packets in a row in one direction) per direction, and byte rate.
  2. Candidates: `candidate_count` policies per class. A policy is a target profile, the least-byte
     plan reshaping the class into it (`plan`), a credit rate (the budget), a gap level (the target's
     IAT quantile beyond which a silence is filled with dummies) and bursts on or off (dummies spread
     out, or sent in runs as long as the target's). Targets come from GENERATORS:
       exemplar  another class, or a cluster of its flows: real traffic by construction
       mixture   a blend of 2-3 exemplars: between classes, where a classifier is least sure
       anchor    the class itself with its sizes flattened toward uniform: generic padding
     The knobs follow a Sobol sequence, so the space is covered evenly. Targets the plan cannot reach
     within the largest credit rate are dropped, and credit rates are drawn up to about twice the
     plan's cost, beyond which more credit buys little.

Classes in `fixed_classes` are left as they are and are never targets.
"""
import numpy as np
from scipy.cluster.vq import kmeans2
from scipy.optimize import linprog
from scipy.stats import qmc

from .dataset import MTU
from .obfuscators.flowshift import BINS, CELLS, EDGES, HEADER_BYTES, MAX_FRAGMENTS, cells

CREDIT = (.01, 10.)                           # credit rates are drawn log-uniformly from this range
IAT_QUANTILES = (10, 90, 99, 100)             # per direction: spacing inside a burst, then the GAP_LEVELS
GAP_LEVELS = ('p90', 'p99', 'longest')
GENERATORS = dict(exemplar=.6, mixture=.25, anchor=.15)   # shares of the targets
CLUSTERS, CLUSTER_FLOWS = 16, 20              # exemplar clusters per class: at most, and flows per cluster: about at least
UNMORPHED = dict(rate=0., generator='none', target='none')


def profile(flows, epoch_ns):
    """What a set of flows looks like: sizes per cell, IAT quantiles and burst length per direction, byte rate."""
    packets = np.concatenate(flows)
    cell = cells(packets[:, 1], packets[:, 2])
    middle = np.tile((EDGES[:-1] + np.minimum(EDGES[1:], MTU)) / 2, 2)
    low, high, mean = middle.copy(), middle.copy(), middle.copy()
    for index in np.unique(cell):
        low[index], high[index] = np.percentile(packets[cell == index, 2], [10, 90])
        mean[index] = packets[cell == index, 2].mean()
    share = np.mean([np.bincount(cells(f[:, 1], f[:, 2]), minlength=CELLS) / len(f) for f in flows], axis=0)
    iat, run = [], []
    for direction in (0, 1):
        # Medians over the flows with two packets or more in the direction; inf (no gap rule) if none has.
        gaps = [np.percentile(np.diff(f[f[:, 1] == direction, 0]), IAT_QUANTILES) for f in flows
                if (f[:, 1] == direction).sum() > 1]
        iat.append(np.median(gaps, axis=0) if gaps else np.full(len(IAT_QUANTILES), np.inf))
        lengths = []
        for f in flows:
            starts = np.flatnonzero(np.diff(f[:, 1], prepend=-1))
            mine = f[starts, 1] == direction
            if mine.any():
                lengths.append(np.diff(np.append(starts, len(f)))[mine].mean())
        run.append(float(np.median(lengths)) if lengths else 1.)
    volume = np.asarray([f[:, 2].sum() for f in flows], dtype=np.float64)
    lasting = np.asarray([max(int(f[-1, 0] - f[0, 0]), epoch_ns) for f in flows]) / 1e9
    return dict(share=share, low=low, high=high, mean=mean, iat=np.asarray(iat), run=np.asarray(run),
                pace=float(np.median(volume / lasting)))              # bytes per second


def mix(parts, weights):
    """Profile of a blend of profiles: the flows of each in proportion to its weight."""
    weights = np.asarray(weights)
    held = weights[:, None] * np.asarray([p['share'] for p in parts])     # each part's packets in each cell
    total = held.sum(axis=0)
    sizes = {key: np.where(total > 0, (held * np.asarray([p[key] for p in parts])).sum(axis=0) / np.maximum(total, 1e-12),
                           parts[0][key])                                 # a cell no part uses keeps its default
             for key in ('low', 'high', 'mean')}
    iat = np.exp(np.tensordot(weights, np.log(np.maximum([p['iat'] for p in parts], 1.)), axes=1))   # geometric
    return dict(sizes, share=total, iat=iat, run=weights @ np.asarray([p['run'] for p in parts]),
                pace=float(weights @ np.asarray([p['pace'] for p in parts])))


def flatten(source, amount):
    """The class itself, its sizes `amount` of the way to uniform over the cells of the directions it uses."""
    used = np.repeat(source['share'].reshape(2, BINS).sum(axis=1) > 0, BINS)
    return dict(source, share=(1 - amount) * source['share'] + amount * used / used.sum())


def service_profiles(windows, labels, classes, fixed, standard, epoch_ns, rng):
    """Every class's profile and its share of bytes and flows; the exemplar targets: each class not
    `fixed`, whole and as k-means clusters of its flows' `standard` statistics."""
    volume = np.asarray([flow[:, 2].sum() for flow in windows], dtype=np.float64)
    profiles, exemplars = [], []
    for c in range(len(classes)):
        members = np.flatnonzero(labels == c)
        profiles.append(dict(profile([windows[i] for i in members], epoch_ns), byte_share=float(volume[members].sum() / volume.sum()),
                             flow_share=len(members) / len(labels)))
        if c in fixed:
            continue
        exemplars.append(dict(name=classes[c], source=c, profile=profiles[c]))
        clusters = min(CLUSTERS, len(members) // CLUSTER_FLOWS)
        if clusters > 1:
            _, assigned = kmeans2(standard[members], clusters, minit='++', rng=rng)
            for cluster in range(clusters):
                part = members[assigned == cluster]
                if len(part) >= CLUSTER_FLOWS // 2:
                    exemplars.append(dict(name=f'{classes[c]}#{cluster}', source=c,
                                          profile=profile([windows[i] for i in part], epoch_ns)))
    return profiles, exemplars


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
    # `need` is the plan's cost as a share of the source's bytes: the credit rate that pays for all of it.
    return dict(move=move.tolist(), share=share.tolist(), profile=np.asarray(decoy['share']).tolist(),
                expand=float(solution.x[-1]), low=np.asarray(decoy['low']).tolist(), high=np.asarray(decoy['high']).tolist(),
                pace=float(decoy['pace']), need=float(solution.fun / max(np.dot(source['share'], source['mean']), 1.)))


def generate(source, profiles, exemplars, fixed, count, seed):
    """The policies of one class: 0 leaves it as it is, the rest are its candidates. The same in every process."""
    found = [UNMORPHED]
    if source in fixed:
        return found
    rng = np.random.default_rng((seed, source))
    others = [e for e in exemplars if e['source'] != source]
    targets = [('exemplar', e['name'], e['profile']) for e in others]
    for _ in range(round(len(others) * GENERATORS['mixture'] / GENERATORS['exemplar'])):
        picked = rng.choice(len(others), min(int(rng.integers(2, 4)), len(others)), replace=False)
        weights = rng.dirichlet(np.full(len(picked), 2.))
        targets.append(('mixture', ' + '.join(f'{w:.2f} {others[i]["name"]}' for i, w in zip(picked, weights)),
                        mix([others[i]['profile'] for i in picked], weights)))
    for amount in np.linspace(.1, 1., max(round(len(others) * GENERATORS['anchor'] / GENERATORS['exemplar']), 1)):
        targets.append(('anchor', f'flatten {amount:.2f}', flatten(profiles[source], amount)))
    plans = []
    for generator, name, target in targets:
        try:
            entry = plan(profiles[source], target)
        except ValueError:
            continue
        if entry['need'] <= CREDIT[1]:                      # reachable within the largest credit rate
            plans.append((generator, name, target, entry))
    if not plans:
        return found
    knobs = qmc.Sobol(4, rng=rng).random_base2(int(np.ceil(np.log2(max(count, 1)))))[:count]
    for pick, credit, level, bursts in knobs:
        generator, name, target, entry = plans[int(pick * len(plans))]
        top = min(CREDIT[1], max(2 * entry['need'], 2 * CREDIT[0]))
        level = int(level * len(GAP_LEVELS))
        found.append(dict(entry, generator=generator, target=name, rate=float(CREDIT[0] * (top / CREDIT[0]) ** credit),
                          gap=target['iat'][:, 1 + level].tolist(), gap_level=GAP_LEVELS[level],
                          burst=[max(int(round(r)), 1) if bursts >= .5 else 1 for r in target['run']],
                          spacing=target['iat'][:, 0].tolist()))
    return found
