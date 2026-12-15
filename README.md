# FlowShift simulator

FlowShift fits a traffic transformation policy per service, then measures how well an independent classifier recognizes each service and how much bandwidth and flow completion time (FCT) the policy adds. Policy search runs offline. During replay the simulator indexes the selected policy by the supplied class label.

## Run VNAT

Use Python 3.12 or 3.13 from the repository root. The editable install makes the bundled configurations and datasets available to the commands.

```sh
uv venv --python 3.12 .venv
uv pip install -e .
.venv/bin/flowshift-classifier --dataset vnat
.venv/bin/flowshift-fit --dataset vnat --link-mbps 100
.venv/bin/flowshift-compare flowshift --dataset vnat --link-mbps 100
.venv/bin/python scripts/efficiency.py vnat --json experiments/efficiency.json
```

If you already have a Python environment, you can also install with `python -m pip install -e .`.

The classifier command trains the independent evaluation network and the defender's surrogate. The fit command needs only the trained surrogate and the train and validation splits. The comparison command also fits on a cache miss. Omit the method argument to compare all methods. Use `--config path/to/file.yaml` for a standalone config. The bundled datasets are `vnat`, `cic-iot`, `iot-sentinel`, `df` and `awf`. Run `./run_all.sh` for the complete sequence on a Linux host with a systemd user session.

## How FlowShift builds its policies

A policy reshapes one class's flows toward a target traffic profile within a bandwidth budget (credit rate), epoch by epoch: padding, fragmenting, dummy packets, filling long silences. The fit uses training and validation flows and the defender's surrogate classifier, never the attacker's.

1. **Profiles.** For each class, and for up to 16 k-means clusters of its flows, take the distributions a classifier sees: packet sizes per (direction, size bin), inter-arrival time (IAT) quantiles and burst lengths per direction, and byte rate.
2. **Generation.** Generate 10,000 policies per class (`candidate_count`). A policy is a target profile, the least-byte linear-programming plan that reshapes the class into it, a credit rate, a gap level (the target's p90, p99 or longest IAT beyond which a silence is filled) and bursts on or off (dummies spread out, or sent in runs as long as the target's). Targets come from three generators: *exemplar* (another class or one of its clusters, about 60%), *mixture* (a blend of 2-3 exemplars, about 25%) and *anchor* (the class with its sizes flattened toward uniform, about 15%). A Sobol sequence spreads the knobs evenly. Targets the plan cannot reach within a credit rate of 10 are dropped, and credit rates are drawn up to about twice the plan's cost.
3. **Screening.** Each policy morphs 8 training flows of its class and is scored by 1 minus the surrogate's probability for the class. The first Pareto fronts (more hidden, less overhead) keep 1,000 policies, which are scored again on 32 flows and cut to 100 (`screen_flows`, `shortlist`).
4. **Validation.** The finalists morph 64 validation flows. A flow counts as hidden only if both the surrogate and a nearest-neighbour judge name another class.
5. **Choice.** Dinkelbach's method maximises hiding gained per unit of overhead (byte-weighted bandwidth plus flow-weighted FCT) over all classes. Each class then keeps a bank of up to 4 policies with distinct targets within 0.05 of its best score (`bank_size`), or stays unmorphed if no policy pays off. At test time, each flow is morphed by a policy drawn from its class's bank.

## Configuration and results

The `flowshift` section of each [dataset configuration](configs/vnat.yaml) holds the settings above. Classes in `fixed_classes` (C2 in VNAT) pass through unchanged and are never targets.

The code is in four modules under [src/obfuscators](src/obfuscators): `policy_generation.py` (profiles and candidates, steps 1-2), `policy_search.py` (screening, validation and banks, steps 3-5), `policy_store.py` (saving and loading) and `flowshift.py` (applying a saved policy to traffic).

Policies are saved per dataset and source class: `<output_dir>/obfuscators/flowshift/policies/NNN_<class>.json` holds one class's bank and its search report, and `manifest.json` records what the fit depended on. The fit is redone when the settings, the data, the link rate or the surrogate change. Each report gives, per generator, how many policies were generated, the best screening score, and how many reached the finalists and the bank. `flowshift-fit` prints that table. The independent evaluation in `comparison/test.json` reports balanced accuracy, bandwidth overhead, mean FCT overhead and per-class results as fractions.
