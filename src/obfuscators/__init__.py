"""Dataset-level obfuscators: each one rewrites packet traces, nothing else.

All obfuscators are compared on the same footing. For every number of
concurrent flows N, the comparison builds the same tunnel traces (a target
flow plus N-1 co-travelling flows, merged by time) and hands them to each
obfuscator, which defends the tunnel as a whole. Every module exposes

    candidates(config, environment, link_bps, flows) -> {label: obfuscator}

with its candidate settings for a tunnel of `flows` flows; the comparison picks
one on the validation split with the same rule for everyone and reports it on
the test split. An obfuscator has one method:

    apply(trace, rng, label) -> (observed, source)

`trace` and `observed` are rows of (time_ns, direction, ip_bytes); `source`
gives, for each observed row, the trace row it carries, or -1 for a dummy.
`label` is the target flow's class, for methods that assume the sender knows
its own service; the others ignore it. A defence that runs continuously on the
link may return a third value: what a tap records in one observation window.
"""
import json
from pathlib import Path

import numpy as np

MTU = 1500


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


def measure(trace, target, result, link_bps):
    """(eavesdropper's trace, bytes added, relative FCT increase of the target flow) of one apply()."""
    observed, source = result[:2]
    carries_target = (source >= 0) & target[np.maximum(source, 0)]
    added = float(observed[:, 2].sum() - trace[:, 2].sum())
    fct = completion_seconds(observed, carries_target, link_bps) / completion_seconds(trace, target, link_bps) - 1
    seen = (result[2] if len(result) > 2 else observed).copy()
    seen[:, 2] = np.minimum(seen[:, 2], MTU)
    return seen, added, fct


def cached(config, environment, method, signature, fit):
    """What `fit()` learned from training flows, reused until the method's settings change."""
    path = Path(config['output_dir']) / 'obfuscators' / method / f'{environment.lower().replace(" ", "-")}.json'
    artifact = json.loads(path.read_text()) if path.exists() else {}
    if artifact.get('signature') != signature:
        artifact = dict(signature=signature, fitted=fit())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(artifact) + '\n')
    return artifact['fitted']


from . import blanket, ditto, minipatch, minos, packmorph, securitas  # noqa: E402

OBFUSCATORS = {'minos': minos, 'blanket': blanket, 'minipatch': minipatch, 'ditto': ditto, 'securitas': securitas,
               'packmorph': packmorph}
