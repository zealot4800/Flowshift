#!/usr/bin/env bash
# Fetch the pinned hardware dependencies into build/deps (not tracked), and patch the shell.
set -euo pipefail
cd "$(dirname "$0")/.."
FNS_COMMIT=75c32bae73f5c336b5c46c9de35ae0cb9cb7cc1c     # fpga-network-stack, design.md
SHELL_COMMIT=940907fc99fc8d73dbea0028b3a23095a660a42a   # open-nic-shell, design.md
mkdir -p build/deps
[ -d build/deps/fns ] || git clone --quiet https://github.com/fpgasystems/fpga-network-stack.git build/deps/fns
git -C build/deps/fns checkout --quiet "$FNS_COMMIT"
[ -d build/deps/open-nic-shell ] || git clone --quiet https://github.com/Xilinx/open-nic-shell.git build/deps/open-nic-shell
git -C build/deps/open-nic-shell checkout --quiet "$SHELL_COMMIT"
# fpga/opennic.patch: the HBM CATTRIP output of the box drives the board pin, and implementation
# uses the Explore strategy with post-route optimization (design.md)
if git -C build/deps/open-nic-shell apply --check ../../../fpga/opennic.patch 2>/dev/null; then
  git -C build/deps/open-nic-shell apply ../../../fpga/opennic.patch
fi
echo "fpga-network-stack at $(git -C build/deps/fns rev-parse --short HEAD)"
echo "open-nic-shell at $(git -C build/deps/open-nic-shell rev-parse --short HEAD), $(git -C build/deps/open-nic-shell diff --stat | tail -1)"
