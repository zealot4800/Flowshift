"""Score obfuscators on held-out dataset flows: accuracy, bandwidth and FCT overhead.

Every obfuscator sees the same tunnel traces and goes through the same steps;
only the obfuscator differs. For each number of concurrent flows N, a target
flow is merged by time with N-1 randomly drawn co-travelling flows and the
obfuscator defends that tunnel. Where an obfuscator offers several settings,
one is chosen on the validation split by a shared rule.

Accuracy is class-balanced (mean per-class recall): the baseline classifier is
shown the tunnel and is right when it names the target flow's class. Bandwidth
overhead is the bytes the defence adds over the tunnel's own bytes, summed over
all test flows (the saved results also hold the mean of per-flow ratios). FCT is the
time until the target flow's last byte leaves a fixed-rate FIFO link; overhead
is the mean per-flow increase against the same tunnel without the defence.
"""
import argparse
import json
from pathlib import Path

import numpy as np

from packmorph import dataset
from packmorph.classifier import Classifier, scores
from packmorph.config import add_dataset_arguments, load_config
from packmorph.obfuscators import OBFUSCATORS, measure

SELECTION_MARGIN = .02  # among settings this close to the lowest validation accuracy, take the cheapest:
                        # the smallest bandwidth overhead plus FCT overhead


def tunnels(windows, labels, flows, seed):
    """One tunnel per flow: (trace, target mask). Co-travelling flows are drawn class-uniformly."""
    rng, result, everyone = np.random.default_rng((seed, flows)), [], np.arange(len(labels))
    for index, flow in enumerate(windows):
        classes = rng.integers(0, int(labels.max()) + 1, flows - 1)
        parts = [flow, *(windows[rng.choice(np.flatnonzero((labels == c) & (everyone != index)))] for c in classes)]
        trace = np.concatenate(parts)
        target = np.arange(len(trace)) < len(flow)
        order = np.argsort(trace[:, 0], kind='stable')
        result.append((trace[order], target[order]))
    return result


def score(obfuscator, traces, labels, classes, classifier, seed, link_bps):
    rng = np.random.default_rng(seed)
    seen, added, original, fct = [], [], [], []
    for (trace, target), label in zip(traces, labels):
        observed, extra, slower = measure(trace, target, obfuscator.apply(trace, rng, int(label)), link_bps)
        original.append(float(trace[:, 2].sum()))
        added.append(extra)
        fct.append(slower)
        seen.append(observed)
    result = scores(labels, classifier.predict(seen), classes)
    return dict(accuracy=result['balanced_accuracy'], plain_accuracy=result['accuracy'],
                bandwidth_overhead=float(np.sum(added) / np.sum(original)), fct_overhead=float(np.mean(fct)),
                bandwidth_overhead_per_flow_mean=float(np.mean(np.asarray(added) / np.asarray(original))))


def run(config, methods, flow_counts, link_mbps):
    results = {}
    seed, link_bps = config['model']['split_seed'], link_mbps * 1e6
    for environment in config['data']['environments']:
        windows, labels, classes = dataset.load(config, environment, 'test')
        val_windows, val_labels, _ = dataset.load(config, environment, 'val')
        classifier = Classifier.load(config, environment)
        results[environment] = {}
        print(f'\n{environment}: {len(windows)} test flows, {len(classes)} classes, {link_mbps:g} Mbps link')
        for flows in flow_counts:
            traces = tunnels(windows, labels, flows, seed)
            plain = scores(labels, classifier.predict([trace for trace, _ in traces]), classes)
            rows = {'no defence': dict(accuracy=plain['balanced_accuracy'], plain_accuracy=plain['accuracy'],
                                       bandwidth_overhead=0., fct_overhead=0.)}
            validation = None
            for method in methods:
                options = OBFUSCATORS[method].candidates(config, environment, link_bps, flows)
                setting = next(iter(options))
                if len(options) > 1:  # same rule for every obfuscator, on validation flows only
                    validation = validation or tunnels(val_windows, val_labels, flows, seed)
                    trial = {label: score(o, validation, val_labels, classes, classifier, seed, link_bps)
                             for label, o in options.items()}
                    floor = min(t['accuracy'] for t in trial.values())
                    setting = min((label for label, t in trial.items() if t['accuracy'] <= floor + SELECTION_MARGIN),
                                  key=lambda label: trial[label]['bandwidth_overhead'] + trial[label]['fct_overhead'])
                rows[method] = dict(score(options[setting], traces, labels, classes, classifier, seed, link_bps), setting=setting)
            results[environment][str(flows)] = rows
            print(f'  {flows} flow{"s" if flows > 1 else ""} per tunnel')
            print(f'    {"obfuscator":<12} {"accuracy":>9} {"bandwidth":>10} {"FCT":>9}  setting')
            for name, row in rows.items():
                print(f'    {name:<12} {row["accuracy"]:>9.2%} {row["bandwidth_overhead"]:>+10.2%} {row["fct_overhead"]:>+9.2%}  {row.get("setting", "")}', flush=True)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('methods', nargs='*', default=['all'], help=f'any of: {", ".join(OBFUSCATORS)}, or all')
    add_dataset_arguments(parser)
    parser.add_argument('--flows', type=int, nargs='+', default=list(range(1, 9)),
                        help='numbers of concurrent flows per tunnel to evaluate (default: 1 to 8)')
    parser.add_argument('--link-mbps', type=float, default=100., help='link rate of the FCT model')
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        methods = tuple(OBFUSCATORS) if 'all' in args.methods else tuple(args.methods)
        unknown = [m for m in methods if m not in OBFUSCATORS]
        if unknown or min(args.flows) < 1:
            raise ValueError(f'unknown obfuscator: {", ".join(unknown)}' if unknown else '--flows values must be at least 1')
        results = run(config, methods, args.flows, args.link_mbps)
        path = Path(config['output_dir']) / 'comparison' / 'test.json'
        saved = json.loads(path.read_text()) if path.exists() else {}
        if saved.get('link_mbps') == args.link_mbps:  # keep rows of obfuscators and flow counts not rerun now
            for environment, by_flows in saved['environments'].items():
                for flows, rows in by_flows.items():
                    results.setdefault(environment, {}).setdefault(flows, {})
                    results[environment][flows] = rows | results[environment][flows]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(dict(link_mbps=args.link_mbps, split='test', environments=results), indent=2) + '\n')
        print(f'\nSaved {path}')
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Comparison stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
