"""Train the baseline traffic classifier on the prepared flow windows."""
import argparse

from packmorph import classifier
from packmorph.config import add_dataset_arguments, load_config


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_dataset_arguments(parser)
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        for environment in config['data']['environments']:
            _, report = classifier.train(config, environment)
            print(f'{environment}: saved to {classifier.artifact(config, environment)}')
            for split, result in report.items():
                print(f'  {split:<5} {result["flows"]:>6} flows  accuracy {result["accuracy"]:.2%}  '
                      f'balanced accuracy {result["balanced_accuracy"]:.2%}')
            print('  test recall: ' + ', '.join(f'{name} {value:.1%}' for name, value in report['test']['recall'].items()))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Training stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
