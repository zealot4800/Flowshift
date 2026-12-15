"""Fit FlowShift's policy banks on one dataset (or reuse the saved fit); needs the trained surrogate.

flowshift-compare fits on a cache miss too; give the same --link-mbps to reuse this fit.
"""
import argparse

from flowshift.config import add_dataset_arguments, load_config, policy_parameters
from flowshift.obfuscators import policy_generation, policy_store


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_dataset_arguments(parser)
    parser.add_argument('--link-mbps', type=float, default=100., help='link rate of the FCT model')
    args = parser.parse_args()
    try:
        config = load_config(args.config, dataset=args.dataset)
        records = policy_store.policies(config, policy_parameters(config, 'flowshift'), args.link_mbps * 1e6)
        morphed = [record for record in records if record['bank'][0]['rate']]
        print(f'\nFlowShift: {len(morphed)} of {len(records)} classes morphed, {sum(len(r["bank"]) for r in morphed)} policies; '
              f'saved in {policy_store.folder(config)}')
        print(f'{"class":<20} ' + ' '.join(f'{g + " (gen/fin/bank)":>26}' for g in policy_generation.GENERATORS))
        for record in records:
            print(f'{record["name"]:<20} ' + ' '.join(f'{r["generated"]:>12}/{r["finalists"]:>4}/{r["banked"]:>2}' + ' ' * 6
                                                    for r in record['report'].values()))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f'Fit stopped: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
