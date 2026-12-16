"""FlowShift's policy search: the candidates of `policy_candidates` measured and chosen.

  3. Screening: each candidate morphs a few training flows of its class and scores by how little the
     surrogate believes the class. The first Pareto fronts (more hidden, less overhead) go on to the
     next round, which uses more flows (`screen_flows`, `shortlist`).
  4. Validation: the finalists morph validation flows. A flow counts as hidden only if the surrogate
     and a nearest-neighbour judge (`hidden`) both name another class, so a policy cannot win by
     fooling only the network it was screened with.
  5. Choice: Dinkelbach's method gives the best ratio of hiding gained to overhead over all classes
     (`choose`); each class keeps a bank of up to `bank_size` policies with distinct targets that
     score close to its best at that ratio, or stays as it is if nothing pays.

Only the defender's surrogate classifier is used, never the attacker's.
"""
from multiprocessing import get_context
import os

import numpy as np

from .obfuscation import defender_classifier, measure
from . import dataset
from .classifier import probabilities
from .obfuscators.flowshift import Morph
from .policy_candidates import GENERATORS, generate, service_profiles

EXEMPLARS, NEIGHBOURS = 600, 5                # nearest-neighbour judge: example flows per class, neighbours asked
BANK_MARGIN = .05                             # a bank's policies score within this of the class's best
_state = {}


def overhead(option, profile):
    """A class's overhead on the whole dataset: its bandwidth by its share of bytes, its FCT by its share of flows."""
    return profile['byte_share'] * option['bandwidth'] + profile['flow_share'] * option['fct']


def hidden(flows, source, examples):
    """Per flow: does it look like another class? Most of its nearest example flows belong to one class, not `source`.

    "Mostly not `source`" is not enough: a flow whose neighbours are split between classes resembles
    none of them, and a classifier, which has to name some class, often still names the source.
    """
    seen = [dataset.reclock(flow, examples.get('clock')) for flow in flows]  # as a classifier sees them
    statistics = (np.log1p(np.asarray([dataset.features(flow) for flow in seen])) - examples['centre']) / examples['scale']
    votes = []
    for row in statistics:              # one flow at a time: all distances at once are large with many classes
        gap = np.abs(row - examples['statistics']).mean(axis=1)
        nearest = examples['labels'][np.argpartition(gap, NEIGHBOURS)[:NEIGHBOURS]]
        votes.append(np.bincount(nearest, minlength=int(examples['labels'].max()) + 1))
    votes = np.asarray(votes)
    return (votes.argmax(axis=1) != source) & (votes.max(axis=1) > NEIGHBOURS / 2)


def _worker_start(state):
    _state.update(state)


def _worker_score(job):
    """Some policies of one class on its sample flows: share hidden, bandwidth and FCT overhead.

    Screening scores how little the surrogate believes the class (1 - its probability, smoother on few
    flows); validation counts the flows both the surrogate and the nearest-neighbour judge put elsewhere.
    """
    source, indices, flows, final = job
    if _state.get('source') != source:                      # kept while a process scores one class
        _state.update(source=source, policies=generate(source, **_state['generation']))
    found, rows = _state['policies'], []
    original = sum(float(flow[:, 2].sum()) for flow in flows)
    for index in indices:
        if index >= len(found):
            continue
        morph, seen, added, slower = Morph(found[index], _state['epoch']), [], 0., []
        for number, flow in enumerate(flows):
            rng = np.random.default_rng((_state['seed'], source, number))       # the same randomness for every policy
            observed, extra, fct = measure(flow, morph.apply(flow, rng), _state['link'], _state['examples']['clock'])
            seen.append(observed)
            added += extra
            slower.append(fct)
        p = probabilities(_state['surrogate'], seen)
        hide = (p.argmax(axis=1) != source) & hidden(seen, source, _state['examples']) if final else 1 - p[:, source]
        rows.append(dict(index=int(index), generator=found[index]['generator'], target=found[index]['target'],
                         hidden=float(np.mean(hide)), bandwidth=added / original, fct=float(np.mean(slower)),
                         **(dict(policy=found[index]) if final else {})))
    return source, rows


def _score(pool, chosen, samples, final, workers):
    """Per class, the rows of its chosen policies by index."""
    size = max(1, -(-sum(len(indices) for indices in chosen.values()) // (4 * workers)))
    jobs = [(source, indices[start:start + size], samples[source], final)
            for source, indices in chosen.items() for start in range(0, len(indices), size)]
    found = {source: {} for source in chosen}
    for source, rows in pool.imap_unordered(_worker_score, jobs):
        found[source].update((row['index'], row) for row in rows)
    return found


def shortlist(rows, keep, profile):
    """Indices of the policies on the first Pareto fronts (more hidden, less overhead) until there are `keep`;
    always 0, the class unmorphed."""
    index = np.asarray([row['index'] for row in rows])
    hide = np.asarray([row['hidden'] for row in rows])
    cost = np.asarray([overhead(row, profile) for row in rows])
    left, picked = np.arange(len(rows)), {0}
    while len(left) and len(picked) <= keep:
        order = left[np.lexsort((-hide[left], cost[left]))]               # cheapest first, then most hidden
        best = np.maximum.accumulate(hide[order])
        front = order[hide[order] > np.concatenate(([-np.inf], best[:-1]))]
        picked.update(int(i) for i in index[front])
        left = np.setdiff1d(left, front)
    return sorted(picked)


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
    """Per class in category order: its name, bank and search report, from training and validation
    flows and the defender's surrogate."""
    epoch_ns, seed = int(parameters['epoch_ms'] * 1e6), config['model']['split_seed']
    windows, labels, classes = dataset.load(config, 'train')
    validation, validation_labels, _ = dataset.load(config, 'val')
    rng, count = np.random.default_rng(seed), len(classes)
    unknown = set(parameters.get('fixed_classes', [])) - set(classes)
    if unknown:
        raise ValueError(f'fixed_classes {sorted(unknown)} are not categories')
    fixed = {classes.index(name) for name in parameters.get('fixed_classes', [])}
    for c in range(count):
        if not (labels == c).any() or not (validation_labels == c).any():
            raise ValueError(f'{classes[c]} needs training and validation flows')
    statistics = np.log1p(np.asarray([dataset.features(flow) for flow in windows]))
    centre = np.median(statistics, axis=0)
    spread = np.abs(statistics - centre).mean(axis=0)
    scale = np.where(spread == 0, np.inf, spread + 1e-6)  # constant features carry no signal (see classifier.train)
    standard = (statistics - centre) / scale
    kept = np.concatenate([rng.choice(np.flatnonzero(labels == c), min(int((labels == c).sum()), EXEMPLARS), replace=False)
                           for c in range(count)])
    examples = dict(statistics=standard[kept], labels=labels[kept], centre=centre, scale=scale, clock=dataset.cell_clock(config))
    profiles, exemplars = service_profiles(windows, labels, classes, fixed, standard, epoch_ns, rng)
    samples = {}
    for split, flows, owners, size in (('train', windows, labels, max(parameters['screen_flows'])),
                                       ('val', validation, validation_labels, parameters['validation_flows'])):
        samples[split] = [[flows[i] for i in rng.choice(np.flatnonzero(owners == c), min(size, int((owners == c).sum())),
                                                        replace=False)] for c in range(count)]
    del windows, validation
    print(f'  flowshift: {len(exemplars)} exemplar profiles from {count - len(fixed)} classes', flush=True)
    state = dict(generation=dict(profiles=profiles, exemplars=exemplars, fixed=fixed, count=parameters['candidate_count'],
                                 seed=seed),
                 examples=examples, surrogate=defender_classifier(config).export(), epoch=epoch_ns, link=link_bps, seed=seed)
    workers = min(24, os.cpu_count() or 1)
    chosen = {c: list(range(parameters['candidate_count'] + 1)) for c in range(count) if c not in fixed}
    with get_context('spawn').Pool(workers, initializer=_worker_start, initargs=(state,)) as pool:
        for round_, (flows, keep) in enumerate(zip(parameters['screen_flows'], parameters['shortlist'])):
            found = _score(pool, chosen, {c: samples['train'][c][:flows] for c in chosen}, False, workers)
            if not round_:
                screened = found
            chosen = {c: shortlist(list(found[c].values()), keep, profiles[c]) for c in chosen}
            print(f'  flowshift: screening round {round_ + 1}: {sum(map(len, found.values()))} policies on {flows} training '
                  f'flows each, {sum(map(len, chosen.values()))} kept', flush=True)
        final = _score(pool, {c: chosen.get(c, [0]) for c in range(count)}, samples['val'], True, workers)
    options = []
    for c in range(count):
        rows = [final[c][index] for index in sorted(final[c])]               # rows[0]: the class unmorphed
        options.append([dict(row, gain=row['hidden'] - rows[0]['hidden']) for row in rows])
    picked, ratio = choose(options, profiles)
    report, banks = {}, []
    for c, found in enumerate(options):
        value = np.asarray([o['gain'] - ratio * overhead(o, profiles[c]) for o in found])
        bank = []
        if picked[c]['index']:
            for i in np.argsort(-value, kind='stable'):
                if len(bank) == parameters['bank_size'] or value[i] < value.max() - BANK_MARGIN:
                    break
                if found[i]['index'] and found[i]['target'] not in {o['target'] for o in bank}:
                    bank.append(found[i])
        bank = bank or [found[0]]
        banks.append(bank)
        report[classes[c]] = {generator: dict(
            generated=sum(r['generator'] == generator for r in screened.get(c, {}).values()),
            best_screened=max((r['hidden'] for r in screened.get(c, {}).values() if r['generator'] == generator), default=None),
            finalists=sum(o['generator'] == generator for o in found),
            banked=sum(o['generator'] == generator for o in bank)) for generator in GENERATORS}
        name, unmorphed = classes[c], found[0]['hidden']
        if not bank[0]['index']:
            print(f'  flowshift: {name} left as it is ({unmorphed:.0%} of validation flows hidden unmorphed, '
                  f'{profiles[c]["byte_share"]:.1%} of all bytes)', flush=True)
            continue
        print(f'  flowshift: {name}: {len(bank)} policies, {np.mean([o["hidden"] for o in bank]):.0%} of validation flows '
              f'hidden ({unmorphed:.0%} unmorphed) on {profiles[c]["byte_share"]:.1%} of all bytes; best after screening: '
              + ', '.join(f'{g} {r["best_screened"]:.2f}' for g, r in report[name].items() if r['best_screened'] is not None),
              flush=True)
        for o in bank:
            print(f'      -> {o["target"]} ({o["generator"]}), credit {o["policy"]["rate"]:.0%}, gaps {o["policy"]["gap_level"]}, '
                  f'bursts {"on" if max(o["policy"]["burst"]) > 1 else "off"}: {o["hidden"]:.0%} hidden, '
                  f'bandwidth {o["bandwidth"]:+.1%}, FCT {o["fct"]:+.1%}', flush=True)
    gain = sum(np.mean([o['gain'] for o in bank]) for bank in banks)
    cost = sum(np.mean([overhead(o, profiles[c]) for o in bank]) for c, bank in enumerate(banks))
    baseline = 1 - np.mean([found[0]['hidden'] for found in options])   # judges' accuracy on unmorphed validation flows
    if baseline > 1 / count:
        print(f'  flowshift: estimated E {gain / (1 + cost) / (count * (baseline - 1 / count)):.3f} '
              f'(a judge names the class of {baseline:.0%} of unmorphed validation flows)', flush=True)
    return [dict(name=classes[c], report=report[classes[c]],
                 bank=[dict(o['policy'], hidden=o['hidden'], bandwidth=o['bandwidth'], fct=o['fct']) for o in bank])
            for c, bank in enumerate(banks)]
