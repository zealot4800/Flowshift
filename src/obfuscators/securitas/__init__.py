"""Build a Securitas obfuscator from a fitted or cached strategy."""

import numpy as np

from ... import dataset
from ...config import policy_parameters
from ...obfuscation import DEFENDER, cached
from .transform import Securitas

VERSION = 'securitas-v1'


def candidates(config, link_bps):
    from ...securitas_fit import PARAMETERS, fit

    settings = policy_parameters(config, 'securitas')
    unknown = set(settings) - set(PARAMETERS)
    if unknown:
        raise ValueError(f'unknown securitas settings: {", ".join(sorted(unknown))}')
    parameters = PARAMETERS | settings
    if parameters['rollouts'] < 2 or parameters['iterations'] < 1 or parameters['batch_size'] < parameters['rollouts']:
        raise ValueError('securitas needs at least 2 rollouts, 1 iteration and a batch of at least one flow')
    length = int(config['data'].get('window_packets', dataset.WINDOW_PACKETS))
    seed = config['model']['split_seed']
    signature = dict(version=VERSION, classifier=DEFENDER, parameters=parameters, length=length, seed=seed,
                     cell_clock=dataset.cell_clock(config))
    fitted = cached(config, 'securitas', signature, lambda: fit(config, parameters, length))
    strategy = np.asarray(fitted['strategy'])
    label = (f'{np.count_nonzero(strategy)} of {len(strategy)} positions active, Pr {parameters["fragment_probability"]}, '
             f'a* {fitted["selected"]["candidate"]} of step {fitted["selected"]["iteration"]}')
    return {label: Securitas(strategy, parameters['fragment_probability'], parameters['icmp_probability'], seed)}
