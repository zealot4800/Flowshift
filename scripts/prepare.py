"""Build the labelled flow-window dataset directly from raw captures."""
import argparse
from pathlib import Path

import numpy as np

from packmorph import dataset
from packmorph.config import add_dataset_arguments, load_config

FOLDERS = {'vnat': 'VNAT', 'cic-iscx': 'ISCXVPN2016'}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_dataset_arguments(parser)
    parser.add_argument('--traces', type=Path, required=True,
                        help='raw capture root: the dataset folder itself or the directory holding VNAT/ and ISCXVPN2016/')
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        classes = list(config['data']['categories'])
        name = 'cic-iscx' if 'FT' in classes else 'vnat'
        root = args.traces.expanduser()
        root = root / FOLDERS[name] if (root / FOLDERS[name]).is_dir() else root
        for environment in config['data']['environments']:
            store = dataset.build(root, name, environment, classes)
            paths = dataset.save(config, environment, store)
            print(f'{environment}: {len(store["labels"])} windows, {len(store["packets"])} packets -> '
                  + ', '.join(path.name for path in paths) + f' in {paths[0].parent}')
            for split_index, split in enumerate(dataset.SPLITS):
                counts = np.bincount(store['labels'][store['splits'] == split_index], minlength=len(classes))
                print(f'  {split:<5} ' + ', '.join(f'{c}={n}' for c, n in zip(classes, counts)))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Preparation stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
