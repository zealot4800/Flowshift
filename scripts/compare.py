"""Score obfuscators on held-out dataset flows: accuracy, bandwidth and FCT overhead.

Every obfuscator rewrites the same test flows, one flow at a time, and goes
through the same steps; only the obfuscator differs.

No defender has the attacker's classifier. Obfuscators are fitted on training
flows with, at most, the defender's surrogate classifier; where an obfuscator
offers several settings, one is chosen on validation flows with the surrogate
by a shared rule. The attacker's classifier scores the test flows only.

Accuracy is class-balanced (mean per-class recall) of the attacker's classifier
on what the eavesdropper sees. Bandwidth overhead is the bytes the defence adds
over the flows' own bytes, summed over all test flows (the saved results also
hold the mean of per-flow ratios). FCT is the time until a flow's last real
byte leaves a fixed-rate FIFO link; overhead is the mean per-flow increase.
"""
import argparse
import fcntl
import json
from pathlib import Path

import numpy as np

from packmorph import dataset
from packmorph.classifier import Classifier, scores
from packmorph.config import add_dataset_arguments, load_config
from packmorph.obfuscators import OBFUSCATORS, defender_classifier, measure

SELECTION_MARGIN = .02  # among settings this close to the lowest validation accuracy, take the cheapest:
                        # the smallest bandwidth overhead plus FCT overhead


def score(obfuscator, windows, labels, classes, classifier, seed, link_bps):
    rng = np.random.default_rng(seed)
    seen, added, fct = [], [], []
    for flow, label in zip(windows, labels):
        observed, extra, slower = measure(flow, obfuscator.apply(flow, rng, int(label)), link_bps, classifier.clock)
        added.append(extra)
        fct.append(slower)
        seen.append(observed)
    result, original = scores(labels, classifier.predict(seen), classes), np.asarray([flow[:, 2].sum() for flow in windows])
    return dict(accuracy=result['balanced_accuracy'], plain_accuracy=result['accuracy'],
                bandwidth_overhead=float(np.sum(added) / original.sum()), fct_overhead=float(np.mean(fct)),
                bandwidth_overhead_per_flow_mean=float(np.mean(np.asarray(added) / original)))


def run(config, methods, link_mbps):
    seed, link_bps = config['model']['split_seed'], link_mbps * 1e6
    windows, labels, classes = dataset.load(config, 'test')
    validation, validation_labels, _ = dataset.load(config, 'val')
    attacker, surrogate = Classifier.load(config, 'attacker'), defender_classifier(config)
    plain = scores(labels, attacker.predict(windows), classes)
    rows = {'no defence': dict(accuracy=plain['balanced_accuracy'], plain_accuracy=plain['accuracy'],
                               bandwidth_overhead=0., fct_overhead=0.)}
    for method in methods:
        options = OBFUSCATORS[method].candidates(config, link_bps)
        setting = next(iter(options))
        if len(options) > 1:  # same rule for every obfuscator: validation flows, surrogate classifier
            trial = {label: score(o, validation, validation_labels, classes, surrogate, seed, link_bps)
                     for label, o in options.items()}
            floor = min(t['accuracy'] for t in trial.values())
            setting = min((label for label, t in trial.items() if t['accuracy'] <= floor + SELECTION_MARGIN),
                          key=lambda label: trial[label]['bandwidth_overhead'] + trial[label]['fct_overhead'])
        rows[method] = dict(score(options[setting], windows, labels, classes, attacker, seed, link_bps), setting=setting)
    print(f'\n{Path(config["data"]["root"]).name}: {len(windows)} test flows, {len(classes)} classes, {link_mbps:g} Mbps link')
    print(f'{"obfuscator":<12} {"accuracy":>9} {"bandwidth":>10} {"FCT":>9}  setting')
    for name, row in rows.items():
        print(f'{name:<12} {row["accuracy"]:>9.2%} {row["bandwidth_overhead"]:>+10.2%} {row["fct_overhead"]:>+9.2%}  {row.get("setting", "")}', flush=True)
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('methods', nargs='*', default=['all'], help=f'any of: {", ".join(OBFUSCATORS)}, or all')
    add_dataset_arguments(parser)
    parser.add_argument('--link-mbps', type=float, default=100., help='link rate of the FCT model')
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        methods = tuple(OBFUSCATORS) if 'all' in args.methods else tuple(args.methods)
        unknown = [m for m in methods if m not in OBFUSCATORS]
        if unknown:
            raise ValueError(f'unknown obfuscator: {", ".join(unknown)}')
        results = run(config, methods, args.link_mbps)
        path = Path(config['output_dir']) / 'comparison' / 'test.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        # Runs of different obfuscators on one dataset may finish together: merge under a lock.
        with open(path.with_suffix('.lock'), 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            saved = json.loads(path.read_text()) if path.exists() else {}
            if saved.get('link_mbps') == args.link_mbps:  # keep the rows of obfuscators not rerun now
                results = saved.get('results', {}) | results
            partial = path.with_suffix('.json.partial')
            partial.write_text(json.dumps(dict(link_mbps=args.link_mbps, split='test', results=results), indent=2) + '\n')
            partial.replace(path)
        print(f'\nSaved {path}')
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Comparison stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
