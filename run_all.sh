#!/usr/bin/env bash
# Train the attacker and surrogate classifiers, then compare every obfuscator,
# on every dataset; finally rank the obfuscators by efficiency E.
#
#   ./run_all.sh                    all datasets, smallest first
#   ./run_all.sh cic-iot df         only these
#   MEMORY_MAX=60G ./run_all.sh     another memory cap (default 100G)
#
# The whole run is confined to MEMORY_MAX of RAM with no swap (a systemd
# cgroup): if it needs more, it is stopped rather than slowing the machine.
# Logs: experiments/logs/<dataset>.log; a failing dataset does not stop the rest.
set -uo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

datasets=("$@")
[[ ${#datasets[@]} -eq 0 ]] && datasets=(iot-sentinel cic-iot vnat df awf)

if [[ -z "${FLOWSHIFT_CAPPED:-}" ]]; then
  export FLOWSHIFT_CAPPED=1
  exec systemd-run --user --scope --quiet -p MemoryMax="${MEMORY_MAX:-100G}" -p MemorySwapMax=0 \
    -- "$0" "${datasets[@]}"
fi

bin=.venv/bin
mkdir -p experiments/logs
failed=()
for dataset in "${datasets[@]}"; do
  log="experiments/logs/$dataset.log"
  echo "=== $dataset: started $(date '+%F %T'), log $log"
  if { "$bin/flowshift-classifier" --dataset "$dataset" && "$bin/flowshift-compare" --dataset "$dataset"; } >"$log" 2>&1; then
    echo "=== $dataset: finished $(date '+%F %T')"
  else
    echo "=== $dataset: FAILED $(date '+%F %T'); see $log"
    failed+=("$dataset")
  fi
done

"$bin/python" scripts/efficiency.py "${datasets[@]}" --json experiments/efficiency.json | tee experiments/logs/efficiency.txt
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "Failed: ${failed[*]}"
  exit 1
fi
