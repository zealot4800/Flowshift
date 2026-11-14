"""Minos (USENIX ATC'25) applied to packet traces.

Following the paper: when at least ACTIVATION_FLOWS flows share the encrypted
tunnel, interleaving alone protects them and Minos only adds its 8-byte
encrypted proxy header (Sections 5 and 8.3). With fewer flows the Traffic
Morphing Module is active as well: a dummy packet with probability
`insertion_probability` before each of the first `front_window` packets
(Section 8.2) and optional uniform random padding (Appendix A). Nothing is
delayed.
"""
import numpy as np

from ..config import policy_parameters

PROXY_HEADER_BYTES = 8
ACTIVATION_FLOWS = 4  # the paper's threshold below which traffic morphing is switched on


class Minos:
    def __init__(self, front_window=0, insertion_probability=0., padding_max_bytes=0, dummy_bytes=0):
        self.window, self.probability = front_window, insertion_probability
        self.padding, self.dummy = padding_max_bytes, dummy_bytes

    def apply(self, trace, rng, label=None):
        real = trace.copy()
        real[:, 2] += PROXY_HEADER_BYTES
        if self.padding:
            real[:, 2] += rng.integers(0, self.padding + 1, len(real))
        before = np.flatnonzero(rng.random(min(self.window, len(trace))) < self.probability)
        dummies = np.column_stack([trace[before, 0], rng.integers(0, 2, len(before)), np.full(len(before), self.dummy)])
        observed = np.concatenate([dummies, real])
        source = np.concatenate([np.full(len(dummies), -1), np.arange(len(trace))])
        order = np.argsort(observed[:, 0], kind='stable')  # a dummy precedes its packet
        return observed[order], source[order]


def candidates(config, environment, link_bps, flows):
    if flows >= ACTIVATION_FLOWS:
        return {'interleaving only, 8 B proxy header': Minos()}
    p = policy_parameters(config, environment, 'minos')
    label = f'window {p["front_window"]}, dummy {p["dummy_bytes"]} B, padding <= {p["padding_max_bytes"]} B'
    return {label: Minos(p['front_window'], p['insertion_probability'], p['padding_max_bytes'], p['dummy_bytes'])}
