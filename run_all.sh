#!/usr/bin/env bash
set -uo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 1

available=(iot-sentinel cic-iot vnat df awf)
datasets=()
train_args=()
compare_args=()
for argument in "$@"; do
  case "$argument" in
    -h|--help)
      cat <<'USAGE'
Usage: ./run_all.sh [--resume] [dataset ...]

Trains both classifier roles, compares all six methods, and ranks their efficiency.
With no dataset arguments, runs iot-sentinel, cic-iot, vnat, df, and awf.
Use --resume to reuse trained models and completed comparisons with the same inputs.
Set MEMORY_MAX to a systemd memory cap (default 100G), or to 0 to run without one.
Logs and the new efficiency report are written under experiments/.
USAGE
      exit 0
      ;;
    --resume)
      train_args=(--reuse-models)
      compare_args=(--resume)
      ;;
    iot-sentinel|cic-iot|vnat|df|awf) datasets+=("$argument") ;;
    *)
      printf 'Unknown argument: %s. Use ./run_all.sh --help.\n' "$argument" >&2
      exit 2
      ;;
  esac
done
if [[ ${#datasets[@]} -eq 0 ]]; then
  datasets=("${available[@]}")
fi

bin=.venv/bin
if [[ ! -x "$bin/flowshift-classifier" || ! -x "$bin/flowshift-compare" || ! -x "$bin/python" ]]; then
  printf 'Install the project in .venv first with uv venv --python 3.12 and uv pip install -e .\n' >&2
  exit 1
fi

memory_max="${MEMORY_MAX:-100G}"
if [[ "$memory_max" != 0 && -z "${FLOWSHIFT_CAPPED:-}" ]]; then
  export FLOWSHIFT_CAPPED=1
  exec systemd-run --user --scope --quiet -p MemoryMax="$memory_max" -p MemorySwapMax=0 \
    -- "$PWD/run_all.sh" "$@"
fi

export PYTHONUNBUFFERED=1
export OPENBLAS_NUM_THREADS="${OPENBLAS_NUM_THREADS:-1}" OMP_NUM_THREADS="${OMP_NUM_THREADS:-1}"
export TF_NUM_INTRAOP_THREADS="${TF_NUM_INTRAOP_THREADS:-4}" TF_NUM_INTEROP_THREADS="${TF_NUM_INTEROP_THREADS:-2}"
mkdir -p experiments/logs || exit 1
exec 9>experiments/logs/run_all.lock
if ! flock -n 9; then
  printf 'Another run_all.sh process is using these experiment directories.\n' >&2
  exit 1
fi

failed=()
completed=()
for dataset in "${datasets[@]}"; do
  log="experiments/logs/$dataset.log"
  echo "=== $dataset: started $(date '+%F %T'), log $log"
  if {
    printf '\n=== %s: %s\n' "$dataset" "$(date '+%F %T')"
    "$bin/flowshift-classifier" --dataset "$dataset" "${train_args[@]}" &&
      "$bin/flowshift-compare" --dataset "$dataset" "${compare_args[@]}"
  } >>"$log" 2>&1; then
    completed+=("$dataset")
    echo "=== $dataset: finished $(date '+%F %T')"
  else
    echo "=== $dataset: FAILED $(date '+%F %T'); see $log"
    failed+=("$dataset")
  fi
done

status=0
if [[ ${#completed[@]} -gt 0 ]]; then
  "$bin/python" scripts/efficiency.py "${completed[@]}" --json experiments/efficiency.json \
    | tee experiments/logs/efficiency.txt || status=1
fi
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "Failed: ${failed[*]}"
  status=1
fi
exit "$status"
