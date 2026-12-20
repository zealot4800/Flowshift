"""Export FlowShift v3 policy tables for the FPGA, and compare the endpoint planner with the simulation.

  .venv/bin/flowshift-fit --dataset vnat --link-mbps 100     the simulation's own fit of the policy banks
  python3 tools/policy.py export  --class "File Transfer" [--bank FILE | --placeholder SEED]
  python3 tools/policy.py compare --class Streaming [--bank FILE | --placeholder SEED] [--windows 300]

The bank comes from the fit, from FILE (a JSON list of flowshift.Morph entries, as policy_store
saves them), or is a random placeholder: well-formed v3 entries labeled as such in the export.

Run with the project's .venv Python (the `flowshift` package) and `env -u LD_LIBRARY_PATH`. The banks
are those `policy_store` saved for configs/vnat.yaml at 100 Mb/s, the FPGA's link rate. `export`
writes build/policy/<class>.json: for each policy of the class's bank, one table per direction
(sim/golden.py `image` turns it into the words the planner loads), its credit shares f_d and digest.
A run loads one policy of the bank (tools/host.py picks it), as the simulation draws one per flow.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

FPGA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FPGA / 'sim'))
import golden  # noqa: E402

B, NS_PER_TICK = golden.BINS, 1e9 / golden.SPEC['clock_hz']
LINK_BPS = 100e6                         # the FPGA link; the fit must use the same rate


def simulation():
    from flowshift import config, dataset
    from flowshift.obfuscators import flowshift
    return config.load_config(dataset='vnat'), dataset, flowshift


def bank_of(config, name):
    """The class's policy bank, as the simulation's fit saved it."""
    from flowshift.config import policy_parameters
    from flowshift import policy_store
    records = policy_store.load(config, policy_store.signature(config, policy_parameters(config, 'flowshift'), LINK_BPS))
    if records is None:
        raise SystemExit('no FlowShift fit for vnat at 100 Mb/s: run .venv/bin/flowshift-fit --dataset vnat --link-mbps 100')
    return next(record for record in records if record['name'] == name)['bank']


def random_bank(seed, size=4):
    """Placeholder FlowShift v3 entries: random but well-formed, until the real profiles arrive."""
    rng = np.random.default_rng(seed)
    edges = np.asarray(golden.EDGES, dtype=float)
    bank = []
    for _ in range(size):
        profile = rng.random(2 * B) * (rng.random(2 * B) < .7)
        for d in (0, 1):                                    # every direction keeps a cell
            profile[d * B + rng.integers(B)] += .5
        low = np.tile(edges[:-1], 2) + rng.random(2 * B) * np.tile(edges[1:] - 1 - edges[:-1], 2) / 2
        high = low + rng.random(2 * B) * (np.tile(edges[1:] - 1, 2) - low)
        bank.append(dict(decoy='placeholder', rate=float(rng.choice([.05, .07, .1, .15])),
                         move=rng.dirichlet(np.full(B, .5), 2 * B).tolist(),
                         share=((profile + .01) / (profile + .01).sum()).tolist(), expand=float(1 + .3 * rng.random()),
                         profile=(profile / profile.sum()).tolist(), low=low.tolist(), high=high.tolist(),
                         gap=[float(rng.choice([np.inf, rng.uniform(.2e9, 4e9)])) for _ in (0, 1)],
                         pace=float(rng.uniform(5e4, 2e6)), burst=[int(rng.choice([1, 2, 4, 8])) for _ in (0, 1)],
                         spacing=[float(rng.uniform(5e4, 5e6)) for _ in (0, 1)]))
    return bank


def bank_for(config, name, bank_file, placeholder):
    """(entries, where they came from)."""
    if placeholder is not None:
        return random_bank(placeholder), f'placeholder seed {placeholder}'
    if bank_file:
        return json.loads(Path(bank_file).read_text()), str(bank_file)
    return bank_of(config, name), 'fit'


def windows_of(dataset, config, name, split, limit):
    """Up to `limit` windows of the class whose bytes flow mainly in direction 1, as on the FPGA:
    the sender is the endpoint that accepts the connection (design.md)."""
    windows, labels, classes = dataset.load(config, split)
    chosen = [i for i in np.flatnonzero(labels == classes.index(name))
              if windows[i][windows[i][:, 1] == 1, 2].sum() > windows[i][windows[i][:, 1] == 0, 2].sum()]
    chosen = np.asarray(chosen)
    chosen = chosen[np.linspace(0, len(chosen) - 1, min(limit, len(chosen))).round().astype(int)]
    return [windows[i] for i in chosen], classes.index(name)


def shares(flowshift, entry, windows, epoch_ns):
    """f_d: share of the bytes Morph adds in each direction on these windows."""
    morph, added = flowshift.Morph(entry, epoch_ns), np.zeros(2)
    for index, window in enumerate(windows):
        out = morph.apply(window, np.random.default_rng((0, index)))[0]
        added += [out[out[:, 1] == d, 2].sum() - window[window[:, 1] == d, 2].sum() for d in (0, 1)]
    return (added / added.sum()).tolist() if added.sum() > 0 else [.5, .5]


def table(entry, d, f, epoch_ns):
    """One direction's policy table in the fixed point of spec policy_layout."""
    def q32(x):
        return int(min(max(round(x * 2 ** 32), 0), 2 ** 32 - 1))

    def q16(x):
        return int(round(x * 65536))
    own = slice(d * B, (d + 1) * B)
    rate, profile = entry['rate'], np.asarray(entry['profile'])[own]
    cumulative = np.cumsum(profile) / profile.sum() if profile.sum() > 0 else np.zeros(B)
    gap_ns = entry['gap'][d]
    gap = round(gap_ns / NS_PER_TICK) if np.isfinite(gap_ns) and gap_ns > 0 and profile.sum() > 0 else 0
    burst = max(int(entry['burst'][d]), 1)
    spacing_ns = min(entry['spacing'][d], epoch_ns / (burst + 1))       # as Morph caps it
    spacing = int(spacing_ns // NS_PER_TICK) if np.isfinite(spacing_ns) and spacing_ns > 0 else 0
    return dict(burst=burst, spacing=spacing, flags=int(rate > 0) | int(gap > 0) << 1, earn=q16(f * rate),
                allowance=q16(f * rate * entry['pace'] * epoch_ns / 1e9), gap=gap,
                move=[[q32(x) for x in row] for row in np.cumsum(entry['move'], axis=1)[own]],
                share_expand=[q16(s * entry['expand']) for s in entry['share'][own]],
                profile=[q32(x) for x in cumulative],
                profile_mask=sum(1 << c for c in range(B) if profile[c] > 0),
                low=[q16(x) for x in entry['low'][own]], high=[q16(x) for x in entry['high'][own]])


def export(name, bank_file=None, placeholder=None, limit=400):
    config, dataset, flowshift = simulation()
    entries, source = bank_for(config, name, bank_file, placeholder)
    epoch_ns = int(config['obfuscation']['flowshift']['epoch_ms'] * 1e6)
    if epoch_ns * golden.SPEC['clock_hz'] != golden.EPOCH * 10**9:
        raise SystemExit(f"the fit's epoch {epoch_ns} ns differs from spec epoch_ticks")
    windows = windows_of(dataset, config, name, 'train', limit)[0]
    bank = []
    for k, entry in enumerate(entries):
        f = shares(flowshift, entry, windows, epoch_ns) if entry['rate'] > 0 else [.5, .5]
        tables = [table(entry, d, f[d], epoch_ns) for d in (0, 1)]
        words = [w for t in tables for w in golden.image(t)]
        bank.append(dict(index=k, decoy=entry.get('decoy'), rate=entry['rate'], f=f, tables=tables,
                         digest=hashlib.sha256(np.asarray(words, dtype='>u4').tobytes()).hexdigest()))
        print(f'{name} policy {k}: decoy {entry.get("decoy")}, rate {entry["rate"]:.4f}, f = {f[0]:.3f}/{f[1]:.3f}, '
              f'gap ticks {tables[0]["gap"]}/{tables[1]["gap"]}, burst {tables[0]["burst"]}/{tables[1]["burst"]}, '
              f'spacing ticks {tables[0]["spacing"]}/{tables[1]["spacing"]}')
    path = FPGA / 'build' / 'policy' / f'{name.replace(" ", "_")}.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(dict(source_class=name, source=source, placeholder=placeholder is not None,
                                    link_mbps=LINK_BPS / 1e6, bank=bank), indent=1) + '\n')
    print(f'-> {path}')
    return bank


def endpoint(window, tables, seed):
    """The window as the two endpoint planners send it: (time_ns, direction, ip_bytes) rows. FlowShift
    sits between the application and TCP, so a planner sees only records: its own chunks and the
    peer's DATA. Transport-only frames (ACK, SYN, FIN) pass as they are, unseen by the planners."""
    rows = [r for r in window.tolist() if r[2] <= golden.O]
    for d in (0, 1):
        events = []
        for t, direction, ip in window.tolist():
            if ip > golden.O:
                events.append((int(t // NS_PER_TICK), 'chunk' if direction == d else 'peer', ip - golden.O))
        events.append((events[-1][0] + 1, 'end'))
        for out in golden.Planner(tables[d], d, seed).run(events):
            sizes = out[3] if out[0] == 'data' else [out[2]]
            rows += [[out[1] * NS_PER_TICK, d, ip] for ip in sizes]
    rows = np.asarray(rows, dtype=np.int64)
    return rows[np.argsort(rows[:, 0], kind='stable')]


def compare(name, limit, bank_file=None, placeholder=None):
    """The simulation and the endpoint golden model on the class's VNAT test windows whose data flows in
    direction 1; window i uses policy i mod the bank's size in both. Hidden: flowshift's own judge."""
    from flowshift import policy_search
    config, dataset, flowshift = simulation()
    epoch_ns = int(config['obfuscation']['flowshift']['epoch_ms'] * 1e6)
    entries = bank_for(config, name, bank_file, placeholder)[0]
    exported = export(name, bank_file, placeholder)
    windows, label = windows_of(dataset, config, name, 'test', limit)
    # The nearest-neighbour judge's examples, as policy_search.fit builds them.
    train, labels, classes = dataset.load(config, 'train')
    rng = np.random.default_rng(config['model']['split_seed'])
    statistics = np.log1p(np.asarray([dataset.features(w) for w in train]))
    centre = np.median(statistics, axis=0)
    spread = np.abs(statistics - centre).mean(axis=0)
    scale = np.where(spread == 0, np.inf, spread + 1e-6)
    kept = np.concatenate([rng.choice(np.flatnonzero(labels == c), min(int((labels == c).sum()), policy_search.EXEMPLARS),
                                      replace=False) for c in range(len(classes))])
    examples = dict(statistics=((statistics - centre) / scale)[kept], labels=labels[kept], centre=centre, scale=scale,
                    clock=dataset.cell_clock(config))
    morphs = [flowshift.Morph(entry, epoch_ns) for entry in entries]
    pick = lambda i: i % len(entries)
    variants = {'original': lambda w, i: w,
                'simulation': lambda w, i: morphs[pick(i)].apply(w, np.random.default_rng((1, i)))[0],
                'endpoint': lambda w, i: endpoint(w, exported[pick(i)]['tables'], seed=i + 1)}
    results = {}
    for variant, apply in variants.items():
        seen, original, added, distance = [], 0, 0, []
        for i, window in enumerate(windows):
            out = apply(window, i)
            seen.append(out)
            original, added = original + window[:, 2].sum(), added + out[:, 2].sum() - window[:, 2].sum()
            share = np.bincount(flowshift.cells(out[:, 1], out[:, 2]), minlength=2 * B) / len(out)
            distance.append(np.abs(share - np.asarray(entries[pick(i)]['profile'])).sum())
        results[variant] = dict(overhead=added / original, hidden=float(policy_search.hidden(seen, label, examples).mean()),
                                distance=float(np.mean(distance)))
    print(f'\n{name}: {len(entries)} policies, {len(windows)} test windows with data in direction 1')
    print(f'{"":<11} {"overhead":>9} {"hidden":>7} {"L1 to decoy cells":>18}')
    for variant, r in results.items():
        print(f'{variant:<11} {r["overhead"]:>+9.2%} {r["hidden"]:>7.1%} {r["distance"]:>18.3f}')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('export', 'compare'))
    parser.add_argument('--class', dest='name', choices=('File Transfer', 'Streaming'), required=True)
    parser.add_argument('--windows', type=int, default=300, help='test windows to compare on')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--bank', help='a JSON list of flowshift.Morph entries instead of the fit')
    source.add_argument('--placeholder', type=int, metavar='SEED', help='random well-formed entries instead of the fit')
    args = parser.parse_args()
    if args.command == 'export':
        export(args.name, args.bank, args.placeholder)
    else:
        compare(args.name, args.windows, args.bank, args.placeholder)


if __name__ == '__main__':
    main()
