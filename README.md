# PackMorph datasets

Six datasets feed the pipeline. Each is three Parquet splits plus a config in
`configs/` that says where the splits live and how they are stored
(`data.format`):

| `--dataset` | Splits | Format | Classes |
|---|---|---|---|
| `vnat` | `dataset/ETC/vnat/` | `packets` | 5 services |
| `cic-iscx` | `dataset/ETC/cic-iscx/` | `packets` | 4 services |
| `cic-iot` | `dataset/IDC/cic_iot/` | `cic_iot` | 16 IoT devices |
| `iot-sentinel` | `dataset/IDC/iot_sentinel/` | `packets` | 20 IoT device types (setup traffic) |
| `df` | `dataset/WF/df/` | `wf` | 95 websites + unmonitored (reduced, see below) |
| `awf` | `dataset/WF/awf/` | `wf` | 100 websites (reduced, see below) |

Whatever the format, `dataset.load` returns every split as flow windows of
`(time_ns, direction, ip_bytes)` packet rows, so the classifiers and
obfuscators treat all datasets alike:

- `packets`: one flow window per row. Each row has
  `packets` (an ordered list of int64 `time_ns`, `direction`, `ip_bytes`
  structs), `label`, `capture`, `flow` and `environment`.
- `cic_iot`: one row per captured packet. Each capture's TCP/UDP packets are
  grouped into flows by protocol and port pair, ordered by timestamp, and cut
  into windows of at most `data.window_packets` packets (100). Sizes are the IP
  total length. Devices with fewer than 5 windows in any split are left out.
- `wf`: Tor traces contain cell directions. Each cell becomes a 512-byte packet (direction 0
  outgoing, 1 incoming) on a synthetic clock of one cell per
  `data.cell_interval_ms` (1 ms). Byte counts are exact; times are not
  measured, so timing carries no signal and FCT overhead is in cell slots.

Labels index the `class_names` stored as JSON in each file's schema metadata
(`packets`, `wf`) or the config's `data.categories` (`cic_iot`); they must
match the config's `data.categories`.

## Running

Python 3.12 or 3.13 is required. With [uv](https://docs.astral.sh/uv/)
(`python3 -m pip install --user uv`) on a machine with an older Python:

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e .
source .venv/bin/activate
```

Keras is held below 3.16, which needs NumPy 2 while this project uses NumPy 1.

```bash
packmorph-classifier --dataset <name>   # attacker and surrogate classifiers
packmorph-compare --dataset <name>      # every obfuscator on the test split
packmorph-compare --dataset <name> packmorph minos   # only these obfuscators
python scripts/efficiency.py [<name> ...]            # rank obfuscators by efficiency E
./run_all.sh [<name> ...]               # all of the above, every dataset by default
```

Results go to the config's `output_dir` (`experiments/<dataset>/`);
`run_all.sh` logs to `experiments/logs/`.

The classifier is the same fully-connected network on flow statistics for every
dataset (`src/classifier.py`); the `model` settings in the configs other than
`split_seed` are not read.

### Efficiency E

`scripts/efficiency.py` scores every obfuscator from the comparison results.
With A0 the attacker's class-balanced accuracy without defence, A its accuracy
on the obfuscated flows, K the number of classes, and bandwidth (BW) and FCT
overheads as fractions:

    G = (A0 - A) / (A0 - 1/K)     privacy gain: 0 = no protection, 1 = chance
    E = G / (1 + BW + FCT)        efficiency

E equals G for a free obfuscator; one that brings the attacker to chance at
+100% total overhead scores 0.5. Rankings are averaged over the datasets.

## Included Parquet splits

The repository includes train, validation, and test Parquet files for each
dataset. The DF and AWF traces are capped at 5000 cells and reduced to 400
train, 25 validation, and 25 test traces per class. Each split's `reduced`
metadata records the cap, seed, and original row count.
