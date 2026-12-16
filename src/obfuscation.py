"""Shared policy caching, surrogate access, and traffic measurement."""
import json
from pathlib import Path

import numpy as np

from . import dataset
from .classifier import Classifier, fingerprint
from .dataset import MTU

DEFENDER = 'surrogate'   # the classifier role available to a defender


def defender_classifier(config):
    return Classifier.load(config, DEFENDER)


def completion_seconds(packets, real, link_bps):
    """Seconds from flow start until the last real packet leaves a per-direction FIFO link."""
    finish = 0.
    for direction in (0, 1):
        mask = packets[:, 1] == direction
        if not real[mask].any():
            continue
        arrive, transmit = packets[mask, 0] / 1e9, packets[mask, 2] * 8 / link_bps
        sent = np.cumsum(transmit)
        depart = np.maximum.accumulate(arrive - (sent - transmit)) + sent
        finish = max(finish, float(depart[real[mask]][-1]))
    return finish


def measure(trace, result, link_bps, clock=None):
    """(eavesdropper's trace, bytes added, relative FCT increase) of one apply().

    With a WF cell clock (dataset.cell_clock), bytes are counted as Tor sends them, in whole
    512-byte cells (dataset.reclock): a 64-byte dummy costs a cell.
    """
    observed, source = result[:2]
    sent = dataset.reclock(observed, clock) if clock is not None else observed
    added = float(sent[:, 2].sum() - trace[:, 2].sum())
    fct = (completion_seconds(observed, source >= 0, link_bps)
           / completion_seconds(trace, np.ones(len(trace), dtype=bool), link_bps) - 1)
    seen = (result[2] if len(result) > 2 else observed).copy()
    seen[:, 2] = np.minimum(seen[:, 2], MTU)
    return seen, added, fct


def cached(config, method, signature, fit):
    """What `fit()` learned from training flows, reused until the method's settings change."""
    path = Path(config['output_dir']) / 'obfuscators' / method / 'policy.json'
    signature = dict(signature, data=config['data'], seed=config['model']['split_seed'],
                     splits=dataset.split_fingerprints(config, ('train', 'val') if method == 'securitas' else ('train',)))
    if signature.get('classifier') == DEFENDER:
        signature['surrogate'] = fingerprint(config, DEFENDER)
    artifact = json.loads(path.read_text()) if path.exists() else {}
    if artifact.get('signature') != signature:
        artifact = dict(signature=signature, fitted=fit())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(artifact) + '\n')
    return artifact['fitted']
