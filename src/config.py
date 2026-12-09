"""Dataset settings (configs/*.yaml) shared by the classifier and compare commands."""
from pathlib import Path

import yaml

CONFIG_DIR = Path(__file__).resolve().parent.parent / 'configs'
DATASET_CONFIGS = {'vnat': CONFIG_DIR / 'vnat.yaml', 'cic-iscx': CONFIG_DIR / 'iscx.yaml',
                   'cic-iot': CONFIG_DIR / 'cic-iot.yaml',
                   'iot-sentinel': CONFIG_DIR / 'iot-sentinel.yaml', 'df': CONFIG_DIR / 'df.yaml', 'awf': CONFIG_DIR / 'awf.yaml'}
FORMATS = ('packets', 'wf', 'cic_iot')  # how a dataset's splits are stored; see dataset.load


def add_dataset_arguments(parser):
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument('--config', type=Path, help='standalone YAML configuration')
    selection.add_argument('--dataset', choices=tuple(DATASET_CONFIGS),
                           help='dataset whose configs/*.yaml to use: ' + ', '.join(DATASET_CONFIGS) + ' (default: vnat)')


def load_config(source=None, *, dataset=None):
    """Read one dataset's settings; paths in the file are relative to the file."""
    path = Path(source if source is not None else DATASET_CONFIGS[dataset or 'vnat']).expanduser().resolve()
    config = yaml.safe_load(path.read_text(encoding='utf-8'))
    try:
        data = config['data']
        names = list(data['categories'])
        valid = (all(isinstance(name, str) and name for name in names) and len(set(data['categories'])) >= 2
                 and isinstance(config['model']['split_seed'], int) and isinstance(config['obfuscation'], dict)
                 and data.get('format', 'packets') in FORMATS)
    except (KeyError, TypeError):
        valid = False
    if not valid:
        raise ValueError(f'{path}: needs output_dir, data.root, data.categories, '
                         f'model.split_seed and obfuscation settings; data.format is one of {FORMATS}')
    data['root'] = str((path.parent / Path(data['root']).expanduser()).resolve())
    config['output_dir'] = str((path.parent / Path(config['output_dir']).expanduser()).resolve())
    return config


def policy_parameters(config, method):
    """An obfuscator's settings for the combined dataset."""
    return dict(config['obfuscation'][method])
