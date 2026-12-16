"""Traffic classifiers over flow statistics, in two roles.

The attacker's classifier is the one every result is scored against. A defender
does not have it, so obfuscators that need a classifier are fitted on, and
settings are chosen with, the surrogate: a different network trained by the
defender on the same training flows.
"""
import hashlib
import json
import os
from pathlib import Path

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')
import numpy as np

from . import dataset


ROLES = {'attacker': dict(hidden=(256, 128), dropout=.3, seed=0),
         'surrogate': dict(hidden=(64,), dropout=0., seed=1)}


def artifact(config, role):
    return Path(config['output_dir']) / 'classifier' / role


def fingerprint(config, role):
    """Identify the fitted model and preprocessing used to score traffic."""
    digest = hashlib.sha256()
    path = artifact(config, role)
    for filename in ('model.keras', 'scaler.npz'):
        try:
            with (path / filename).open('rb') as handle:
                hashlib.file_digest(handle, lambda: digest)
        except FileNotFoundError:
            raise FileNotFoundError(f'{path} has no complete classifier; run flowshift-classifier first') from None
    return digest.hexdigest()


def matrix(windows, clock=None):
    """log1p flow statistics of what a classifier sees of each window (dataset.reclock)."""
    return np.log1p(np.asarray([dataset.features(dataset.reclock(window, clock)) for window in windows], dtype=np.float32))


def scores(labels, predicted, classes):
    """Overall accuracy and macro (class-balanced) recall."""
    recalls = [float((predicted[labels == c] == c).mean()) for c in range(len(classes)) if (labels == c).any()]
    return dict(flows=int(len(labels)), accuracy=float((predicted == labels).mean()), balanced_accuracy=float(np.mean(recalls)),
                recall=dict(zip(classes, recalls)))


class Classifier:
    def __init__(self, model, mean, scale, classes, clock=None):
        self.model, self.mean, self.scale, self.classes, self.clock = model, mean, scale, classes, clock

    def predict(self, windows):
        return self.model.predict((matrix(windows, self.clock) - self.mean) / self.scale, batch_size=1024, verbose=0).argmax(axis=1)

    def export(self):
        """Plain arrays for query-only use without TensorFlow (see `probabilities`)."""
        return dict(weights=self.model.get_weights(), mean=self.mean, scale=self.scale, clock=self.clock)

    @classmethod
    def load(cls, config, role):
        import tensorflow as tf

        path = artifact(config, role)
        if not (path / 'model.keras').exists():
            raise FileNotFoundError(f'{path} has no classifier; run flowshift-classifier first')
        with np.load(path / 'scaler.npz') as scaler:
            return cls(tf.keras.models.load_model(path / 'model.keras'), scaler['mean'], scaler['scale'],
                       tuple(config['data']['categories']), dataset.cell_clock(config))


def training_data(config):
    parts = {}
    for split in dataset.SPLITS:
        windows, labels, classes = dataset.load(config, split)
        parts[split] = matrix(windows, dataset.cell_clock(config)), labels
    return parts, classes


def train(config, role, epochs=60, *, prepared=None):
    """Class-weighted training; the epoch with the best validation balanced accuracy is kept."""
    import tensorflow as tf

    shape = ROLES[role]
    seed = config['model']['split_seed'] + shape['seed']
    parts, classes = training_data(config) if prepared is None else prepared
    x, y = parts['train']
    # A feature with one value in every training flow (cell sizes and the synthetic clock of the
    # WF traces) carries no signal: an infinite scale zeroes it, so the attacker neither learns from it
    # nor reacts when a defence moves it, instead of seeing a shift of millions of standard deviations.
    mean = x.mean(axis=0)
    scale = np.where(x.min(axis=0) == x.max(axis=0), np.inf, x.std(axis=0) + 1e-6)
    weights = 1 / np.bincount(y, minlength=len(classes))[y]
    tf.keras.utils.set_random_seed(seed)
    layers = [tf.keras.Input((x.shape[1],))]
    for units in shape['hidden']:
        layers += [tf.keras.layers.Dense(units, activation='relu'), tf.keras.layers.Dropout(shape['dropout'])]
    model = tf.keras.Sequential([*layers, tf.keras.layers.Dense(len(classes))])
    model.compile(tf.keras.optimizers.Adam(1e-3), tf.keras.losses.SparseCategoricalCrossentropy(from_logits=True))
    classifier, best = Classifier(model, mean, scale, classes, dataset.cell_clock(config)), (-1., None)
    vx, vy = parts['val']
    for _ in range(epochs):
        model.fit((x - mean) / scale, y, sample_weight=weights / weights.mean(), epochs=1, batch_size=256, verbose=0)
        predicted = model.predict((vx - mean) / scale, batch_size=1024, verbose=0).argmax(axis=1)
        score = scores(vy, predicted, classes)['balanced_accuracy']
        if score > best[0]:
            best = score, model.get_weights()
    model.set_weights(best[1])
    report = {split: scores(labels, model.predict((features - mean) / scale, batch_size=1024, verbose=0).argmax(axis=1), classes)
              for split, (features, labels) in parts.items()}
    path = artifact(config, role)
    path.mkdir(parents=True, exist_ok=True)
    model.save(path / 'model.keras')
    np.savez(path / 'scaler.npz', mean=mean, scale=scale)
    (path / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return classifier, report


def probabilities(exported, windows):
    """Class probabilities from exported classifier arrays: the black-box query interface."""
    x = (matrix(windows, exported.get('clock')) - exported['mean']) / exported['scale']
    weights = exported['weights']
    for index in range(0, len(weights), 2):
        x = x @ weights[index] + weights[index + 1]
        if index + 2 < len(weights):
            x = np.maximum(x, 0)
    x = np.exp(x - x.max(axis=1, keepdims=True))
    return x / x.sum(axis=1, keepdims=True)
