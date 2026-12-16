"""Traffic obfuscators and the comparison registry."""

from ..obfuscation import (
    DEFENDER as DEFENDER,
    MTU as MTU,
    cached as cached,
    completion_seconds as completion_seconds,
    defender_classifier as defender_classifier,
    measure as measure,
)
from . import blanket, ditto, flowshift, minipatch, minos, securitas

OBFUSCATORS = {'minos': minos, 'blanket': blanket, 'minipatch': minipatch, 'ditto': ditto, 'securitas': securitas,
               'flowshift': flowshift}
