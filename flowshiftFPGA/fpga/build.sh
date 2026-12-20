#!/usr/bin/env bash
# Build the U55C bitstream: the OpenNIC shell (fpga/deps.sh, patched) with the FlowShift box
# (plugin/). One CMAC port and one physical function: the endpoints use no cable. Takes hours.
set -euo pipefail
FPGA=$(cd "$(dirname "$0")/.." && pwd)
python3 "$FPGA/tools/gen.py"                 # the hardware package: no simulation defines
cd "$FPGA/build/deps/open-nic-shell/script"
vivado -mode batch -nojournal -source build.tcl -tclargs -board au55c -tag flowshift -overwrite 0 -rebuild 1 \
  -user_plugin "$FPGA/plugin" -num_cmac_port 1 -num_phys_func 1 -impl 1 -post_impl 1 -jobs 16
