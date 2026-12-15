"""FlowShift's policy banks on disk, per dataset and source class, and the cache check.

  <output_dir>/obfuscators/flowshift/manifest.json        what the fit depended on, and the class files
  <output_dir>/obfuscators/flowshift/policies/NNN_<class>.json
                                                          one source class: its bank and its search report

Each dataset has its own output_dir. A fit is reused only while everything it depended on is the
same: the settings, the data, the link rate and the surrogate classifier. The manifest is written
last, so a fit cut short is never reused.
"""
import hashlib
import json
import re
from pathlib import Path

from .. import dataset
from ..classifier import artifact
from . import policy_search

VERSION = 'flowshift-v1'


def folder(config):
    return Path(config['output_dir']) / 'obfuscators' / 'flowshift'


def signature(config, parameters, link_bps):
    surrogate = artifact(config, 'surrogate') / 'model.keras'
    return dict(version=VERSION, parameters=parameters, link_bps=link_bps, length=dataset.WINDOW_PACKETS,
                data={key: value for key, value in config['data'].items() if key != 'root'},
                surrogate=hashlib.sha256(surrogate.read_bytes()).hexdigest() if surrogate.exists() else None)


def save(config, depends, records):
    root = folder(config)
    (root / 'policies').mkdir(parents=True, exist_ok=True)
    (root / 'manifest.json').unlink(missing_ok=True)       # nothing here is reused until it is rewritten
    for old in (root / 'policies').glob('*.json'):
        old.unlink()
    files = [f'{index:03d}_{re.sub(r"[^A-Za-z0-9.-]+", "_", record["name"])}.json' for index, record in enumerate(records)]
    for name, record in zip(files, records):
        (root / 'policies' / name).write_text(json.dumps(record, indent=1) + '\n')
    (root / 'manifest.json').write_text(json.dumps(dict(signature=depends, files=files), indent=1) + '\n')


def load(config, depends):
    """The saved records, or None if there are none or they were fitted under something else."""
    path = folder(config) / 'manifest.json'
    saved = json.loads(path.read_text()) if path.exists() else {}
    if saved.get('signature') != json.loads(json.dumps(depends)):
        return None
    return [json.loads((folder(config) / 'policies' / name).read_text()) for name in saved['files']]


def policies(config, parameters, link_bps):
    """Per class in category order: its name, bank (the policies applied to it) and search report;
    the saved ones, or fitted and saved now."""
    depends = signature(config, parameters, link_bps)
    records = load(config, depends)
    if records is None:
        records = policy_search.fit(config, parameters, link_bps)
        save(config, depends, records)
    return records
