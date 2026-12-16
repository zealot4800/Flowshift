# FlowShift simulator

FlowShift fits a traffic transformation policy per service, then measures how well an independent classifier recognizes each service and how much bandwidth and flow completion time (FCT) the policy adds. Policy search runs offline. During replay the simulator indexes the selected policy by the supplied class label.

## Run all datasets

Use Python 3.12 or 3.13 from the repository root. The editable install lets the commands find the bundled configurations and prepared Parquet splits.

```sh
uv venv --python 3.12 .venv
uv pip install -e .
./run_all.sh
```

The batch runs IoT Sentinel, CIC-IoT, VNAT, DF, and AWF. On each dataset it trains the evaluation classifier (256 and 128 hidden units) and the defender's surrogate (64 hidden units), then compares Minos, Blanket, MiniPatch, Ditto, Securitas, and FlowShift at 100 Mbps. Both classifiers are dense neural networks. The historical `model.architecture` keys in the YAML files do not select a different model.

```sh
./run_all.sh cic-iot df             # run selected datasets
./run_all.sh --resume              # reuse completed work with the same inputs
MEMORY_MAX=0 ./run_all.sh --resume # run on a host without a systemd user session
```

By default the batch runs in a systemd scope capped at 100 GiB of RAM with swap disabled. Set `MEMORY_MAX=60G` to choose another cap. `MEMORY_MAX=0` disables the scope and its cap. With `--resume`, use the same dataset and classifier settings as the original run. The comparison saves each method as it finishes and checks the configuration, split files, and trained models before reusing a result. An interrupted method may need to fit again. The default search settings can take many hours on CPU, especially on DF and AWF.

Follow progress in `experiments/logs/<dataset>.log`. The new ranking is written to `experiments/efficiency.json` and `experiments/logs/efficiency.txt` for the datasets that finish. Each dataset's classifier reports and comparison JSON are under its configured `output_dir` in `experiments/`.

## Run VNAT

```sh
.venv/bin/flowshift-classifier --dataset vnat
.venv/bin/flowshift-fit --dataset vnat --link-mbps 100
.venv/bin/flowshift-compare flowshift --dataset vnat --link-mbps 100
.venv/bin/python scripts/efficiency.py vnat --json experiments/efficiency.json
```

If you already have a Python environment, you can also install with `python -m pip install -e .`.

The fit command uses the trained surrogate and the train and validation splits. The comparison command fits on a cache miss. Omit the method argument to compare all six methods, or give their names to run a subset. Use `--config path/to/file.yaml` for a standalone config.

## Source layout

The packet transformations and comparison entry points live in [src/obfuscators](src/obfuscators). Securitas applies a fitted strategy in [transform.py](src/obfuscators/securitas/transform.py), builds its recurrent policy in [securitas_agent.py](src/securitas_agent.py), and fits and validates that policy in [securitas_fit.py](src/securitas_fit.py). Blanket, Ditto, and MiniPatch also fit their policies from training modules in [src](src). Shared measurement and caching live in [obfuscation.py](src/obfuscation.py).

## How FlowShift builds its policies

A policy reshapes one class's flows toward a target traffic profile within a bandwidth budget (credit rate), epoch by epoch: padding, fragmenting, dummy packets, filling long silences. The fit uses training and validation flows and the defender's surrogate classifier, never the attacker's.

1. **Profiles.** For each class, and for up to 16 k-means clusters of its flows, take the distributions a classifier sees: packet sizes per (direction, size bin), inter-arrival time (IAT) quantiles and burst lengths per direction, and byte rate.
2. **Generation.** Generate 10,000 policies per class (`candidate_count`). A policy is a target profile, the least-byte linear-programming plan that reshapes the class into it, a credit rate, a gap level (the target's p90, p99 or longest IAT beyond which a silence is filled) and bursts on or off (dummies spread out, or sent in runs as long as the target's). Targets come from three generators: *exemplar* (another class or one of its clusters, about 60%), *mixture* (a blend of 2-3 exemplars, about 25%) and *anchor* (the class with its sizes flattened toward uniform, about 15%). A Sobol sequence spreads the knobs evenly. Targets the plan cannot reach within a credit rate of 10 are dropped, and credit rates are drawn up to about twice the plan's cost.
3. **Screening.** Each policy morphs 8 training flows of its class and is scored by 1 minus the surrogate's probability for the class. The first Pareto fronts (more hidden, less overhead) keep 1,000 policies, which are scored again on 32 flows and cut to 100 (`screen_flows`, `shortlist`).
4. **Validation.** The finalists morph 64 validation flows. A flow counts as hidden only if both the surrogate and a nearest-neighbour judge name another class.
5. **Choice.** Dinkelbach's method maximises hiding gained per unit of overhead (byte-weighted bandwidth plus flow-weighted FCT) over all classes. Each class then keeps a bank of up to 4 policies with distinct targets within 0.05 of its best score (`bank_size`), or stays unmorphed if no policy pays off. At test time, each flow is morphed by a policy drawn from its class's bank.

## Configuration and results

The `flowshift` section of each [dataset configuration](configs/vnat.yaml) holds the settings above. Classes in `fixed_classes` (C2 in VNAT) pass through unchanged and are never targets.

[policy_candidates.py](src/policy_candidates.py) builds profiles and candidates. [policy_search.py](src/policy_search.py) screens and selects the policies, and [policy_store.py](src/policy_store.py) saves and loads them. [flowshift.py](src/obfuscators/flowshift.py) applies a saved policy to traffic.

Policies are saved per dataset and source class: `<output_dir>/obfuscators/flowshift/policies/NNN_<class>.json` holds one class's bank and its search report, and `manifest.json` records what the fit depended on. The fit is redone when the settings, the data, the link rate or the surrogate change. Each report gives, per generator, how many policies were generated, the best screening score, and how many reached the finalists and the bank. `flowshift-fit` prints that table. The independent evaluation in `comparison/test.json` reports accuracy, balanced accuracy, bandwidth overhead, and mean FCT overhead as fractions.
