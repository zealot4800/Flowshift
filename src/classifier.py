"""Traffic classifier (the adversary): an MLP over flow-window statistics."""
import json
import os
from pathlib import Path

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')
import numpy as np

from . import dataset


def artifact(config, environment):
    return Path(config['output_dir']) / 'classifier' / environment.lower().replace(' ', '-')


def matrix(windows):
    return np.log1p(np.asarray([dataset.features(window) for window in windows], dtype=np.float32))


def scores(labels, predicted, classes):
    """Overall accuracy and macro (class-balanced) recall."""
    recalls = [float((predicted[labels == c] == c).mean()) for c in range(len(classes)) if (labels == c).any()]
    return dict(flows=int(len(labels)), accuracy=float((predicted == labels).mean()), balanced_accuracy=float(np.mean(recalls)),
                recall=dict(zip(classes, recalls)))


class Classifier:
    def __init__(self, model, mean, scale, classes):
        self.model, self.mean, self.scale, self.classes = model, mean, scale, classes

    def predict(self, windows):
        return self.model.predict((matrix(windows) - self.mean) / self.scale, batch_size=1024, verbose=0).argmax(axis=1)

    def export(self):
        """Plain arrays for query-only use without TensorFlow (see `probabilities`)."""
        return dict(weights=self.model.get_weights(), mean=self.mean, scale=self.scale)

    @classmethod
    def load(cls, config, environment):
        import tensorflow as tf

        path = artifact(config, environment)
        if not (path / 'model.keras').exists():
            raise FileNotFoundError(f'{path} has no classifier; run packmorph-classifier first')
        with np.load(path / 'scaler.npz') as scaler:
            return cls(tf.keras.models.load_model(path / 'model.keras'), scaler['mean'], scaler['scale'],
                       tuple(config['data']['categories']))


def train(config, environment, epochs=60):
    """Class-weighted training; the epoch with the best validation balanced accuracy is kept."""
    import tensorflow as tf

    seed = config['model']['split_seed']
    parts = {}
    for split in dataset.SPLITS:
        windows, labels, classes = dataset.load(config, environment, split)
        parts[split] = matrix(windows), labels
    x, y = parts['train']
    mean, scale = x.mean(axis=0), x.std(axis=0) + 1e-6
    weights = 1 / np.bincount(y, minlength=len(classes))[y]
    tf.keras.utils.set_random_seed(seed)
    model = tf.keras.Sequential([
        tf.keras.Input((x.shape[1],)),
        tf.keras.layers.Dense(256, activation='relu'), tf.keras.layers.Dropout(.3),
        tf.keras.layers.Dense(128, activation='relu'), tf.keras.layers.Dropout(.3),
        tf.keras.layers.Dense(len(classes))])
    model.compile(tf.keras.optimizers.Adam(1e-3), tf.keras.losses.SparseCategoricalCrossentropy(from_logits=True))
    classifier, best = Classifier(model, mean, scale, classes), (-1., None)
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
    path = artifact(config, environment)
    path.mkdir(parents=True, exist_ok=True)
    model.save(path / 'model.keras')
    np.savez(path / 'scaler.npz', mean=mean, scale=scale)
    (path / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return classifier, report


def probabilities(exported, windows):
    """Class probabilities from exported classifier arrays: the black-box query interface."""
    x = (matrix(windows) - exported['mean']) / exported['scale']
    weights = exported['weights']
    for index in range(0, len(weights), 2):
        x = x @ weights[index] + weights[index + 1]
        if index + 2 < len(weights):
            x = np.maximum(x, 0)
    x = np.exp(x - x.max(axis=1, keepdims=True))
    return x / x.sum(axis=1, keepdims=True)
