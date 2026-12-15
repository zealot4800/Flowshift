"""Rank obfuscators by efficiency E: privacy gained per unit of communication cost.

For each dataset, read the comparison results (<output_dir>/comparison/test.json,
written by flowshift-compare) and score every obfuscator:

    G = (A0 - A) / (A0 - 1/K)     privacy gain
    E = G / (1 + BW + FCT)        efficiency

A0 is the attacker's class-balanced accuracy with no defence, A its accuracy on
the obfuscated flows, and K the number of classes, so 1/K is chance. G is the
share of the way from A0 down to chance that the obfuscator covers: 0 means no
protection, 1 means the attacker is reduced to guessing; it is negative if the
obfuscator helps the attacker. BW and FCT are the bandwidth and FCT overheads as
fractions (+0.31 for +31%). E equals G for a free obfuscator and falls as the
added cost grows: an obfuscator reaching chance at +100% total overhead scores
0.5. The datasets' rankings are then averaged into one overall ranking.

    python scripts/efficiency.py                    every dataset with results
    python scripts/efficiency.py iot-sentinel df    only these
    python scripts/efficiency.py --config my.yaml   a standalone configuration
"""
import argparse
import json
from pathlib import Path

import numpy as np

from flowshift.config import DATASET_CONFIGS, load_config

BASELINE = 'no defence'


def efficiency(row, baseline, classes):
    """Privacy gain G and efficiency E of one obfuscator's results row; None where undefined."""
    chance = 1 / classes
    if baseline <= chance:  # the undefended attacker is already at chance: nothing to protect
        return None, None
    gain = (baseline - row['accuracy']) / (baseline - chance)
    return gain, gain / (1 + row['bandwidth_overhead'] + row['fct_overhead'])


def score(config):
    """Rows of one dataset's comparison, best efficiency first; None if it has no results yet."""
    path = Path(config['output_dir']) / 'comparison' / 'test.json'
    if not path.exists():
        return None, path
    saved = json.loads(path.read_text())
    results = saved['results']
    if BASELINE not in results:
        raise ValueError(f'{path} has no "{BASELINE}" row; rerun flowshift-compare')
    baseline, classes = results[BASELINE]['accuracy'], len(config['data']['categories'])
    rows = []
    for method, row in results.items():
        if method == BASELINE:
            continue
        gain, value = efficiency(row, baseline, classes)
        rows.append(dict(method=method, accuracy=row['accuracy'], bandwidth_overhead=row['bandwidth_overhead'],
                         fct_overhead=row['fct_overhead'], gain=gain, efficiency=value))
    rows.sort(key=lambda r: -np.inf if r['efficiency'] is None else -r['efficiency'])
    for rank, row in enumerate(rows, 1):
        row['rank'] = rank if row['efficiency'] is not None else None
    return dict(baseline_accuracy=baseline, classes=classes, link_mbps=saved['link_mbps'],
                rows=rows), path


def overall(datasets):
    """Mean efficiency and mean rank of each obfuscator over the datasets where it has a score."""
    by_method = {}
    for result in datasets.values():
        for row in result['rows']:
            if row['efficiency'] is not None:
                by_method.setdefault(row['method'], []).append((row['efficiency'], row['rank']))
    summary = [dict(method=method, datasets=len(values), mean_efficiency=float(np.mean([e for e, _ in values])),
                    mean_rank=float(np.mean([r for _, r in values])))
               for method, values in by_method.items()]
    return sorted(summary, key=lambda s: (-s['mean_efficiency'], s['mean_rank']))


def percent(value):
    return f'{value:>+9.1%}'


def report(name, result):
    print(f'\n{name}: {result["classes"]} classes, undefended accuracy {result["baseline_accuracy"]:.2%}, '
          f'chance {1 / result["classes"]:.2%}, {result["link_mbps"]:g} Mbps link')
    print(f'{"rank":>4}  {"obfuscator":<12} {"accuracy":>9} {"bandwidth":>9} {"FCT":>9} {"gain G":>7} {"E":>7}')
    for row in result['rows']:
        gain = '    n/a' if row['gain'] is None else f'{row["gain"]:>7.3f}'
        value = '    n/a' if row['efficiency'] is None else f'{row["efficiency"]:>7.3f}'
        rank = '-' if row['rank'] is None else row['rank']
        print(f'{rank:>4}  {row["method"]:<12} {row["accuracy"]:>9.2%} {percent(row["bandwidth_overhead"])} '
              f'{percent(row["fct_overhead"])} {gain} {value}')


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('datasets', nargs='*', metavar='dataset',
                        help=f'any of: {", ".join(DATASET_CONFIGS)} (default: all)')
    parser.add_argument('--config', type=Path, action='append', default=[], help='standalone YAML configuration (repeatable)')
    parser.add_argument('--json', type=Path, help='also write the scores to this JSON file')
    args = parser.parse_args()
    unknown = [name for name in args.datasets if name not in DATASET_CONFIGS]
    if unknown:
        parser.error(f'unknown dataset: {", ".join(unknown)} (choose from {", ".join(DATASET_CONFIGS)})')
    sources = {path.stem: dict(source=path) for path in args.config}
    if args.datasets or not args.config:
        sources |= {name: dict(dataset=name) for name in (args.datasets or DATASET_CONFIGS)}
    try:
        scored, missing = {}, []
        for name, source in sources.items():
            result, path = score(load_config(**source))
            if result is None:
                missing.append(f'{name} ({path})')
                continue
            scored[name] = result
            report(name, result)
        if missing:
            print('\nNo results yet for: ' + ', '.join(missing))
        if not scored:
            parser.exit(1, 'No comparison results to rank; run flowshift-compare first\n')
        summary = overall(scored)
        print(f'\nOverall, over {len(scored)} dataset(s): E = G / (1 + bandwidth + FCT), G = (A0 - A) / (A0 - 1/K)')
        print(f'{"rank":>4}  {"obfuscator":<12} {"mean E":>7} {"mean rank":>9} {"datasets":>8}')
        for rank, row in enumerate(summary, 1):
            print(f'{rank:>4}  {row["method"]:<12} {row["mean_efficiency"]:>7.3f} {row["mean_rank"]:>9.2f} {row["datasets"]:>8}')
        if args.json:
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(dict(datasets=scored, overall=summary), indent=2) + '\n')
            print(f'\nSaved {args.json}')
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Ranking stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
