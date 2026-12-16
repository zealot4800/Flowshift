"""Train the attacker's classifier and the defender's surrogate on the prepared flows."""
import argparse

from flowshift import classifier
from flowshift.config import add_dataset_arguments, load_config


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_dataset_arguments(parser)
    parser.add_argument('--role', choices=tuple(classifier.ROLES), nargs='+', default=list(classifier.ROLES),
                        help='which classifiers to train (default: both)')
    parser.add_argument('--reuse-models', action='store_true',
                        help='reuse saved models and reports from the same inputs and training settings')
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        prepared = None
        for role in args.role:
            path = classifier.artifact(config, role)
            if args.reuse_models and all((path / filename).is_file()
                                         for filename in ('model.keras', 'scaler.npz', 'report.json')):
                print(f'{role}: reusing {path}', flush=True)
                continue
            if prepared is None:
                print('Extracting features from the train, validation and test splits', flush=True)
                prepared = classifier.training_data(config)
            print(f'{role}: training', flush=True)
            _, report = classifier.train(config, role, prepared=prepared)
            print(f'{role}: saved to {path}', flush=True)
            for split, result in report.items():
                print(f'  {split:<5} {result["flows"]:>6} flows  accuracy {result["accuracy"]:.2%}  '
                      f'balanced accuracy {result["balanced_accuracy"]:.2%}')
            print('  test recall: ' + ', '.join(f'{name} {value:.1%}' for name, value in report['test']['recall'].items()))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Training stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
