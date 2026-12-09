"""Train the attacker's classifier and the defender's surrogate on the prepared flows."""
import argparse

from packmorph import classifier
from packmorph.config import add_dataset_arguments, load_config


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_dataset_arguments(parser)
    parser.add_argument('--role', choices=tuple(classifier.ROLES), nargs='+', default=list(classifier.ROLES),
                        help='which classifiers to train (default: both)')
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        for role in args.role:
            _, report = classifier.train(config, role)
            print(f'{role}: saved to {classifier.artifact(config, role)}')
            for split, result in report.items():
                print(f'  {split:<5} {result["flows"]:>6} flows  accuracy {result["accuracy"]:.2%}  '
                      f'balanced accuracy {result["balanced_accuracy"]:.2%}')
            print('  test recall: ' + ', '.join(f'{name} {value:.1%}' for name, value in report['test']['recall'].items()))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Training stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
