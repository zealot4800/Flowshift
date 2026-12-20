#!/usr/bin/env bash
# Load the FlowShift bitstream onto the Alveo U55C over JTAG and bring the card back on PCIe without
# rebooting (from the earlier load-bitstream). The card is SHARED: this replaces whatever design is
# on it, so agree with its other users first.
#
#   fpga/load.sh [BITSTREAM]      default: the newest fpga/build.sh output
#
# Programming over JTAG drops the card off the bus, so: unload the driver, stop the root port from
# treating the link drop as fatal, remove the PCIe functions, program, rescan, check the box answers,
# load the driver and bring up its interface (the host preloads stream slots through it). The design
# has one PCIe function and no cable, so the Ethernet link stays down; the interface still sends.
set -euo pipefail
FPGA=$(cd "$(dirname "$0")/.." && pwd)
bit="${1:-$(ls -t "$FPGA"/build/deps/open-nic-shell/build/au55c_flowshift/open_nic_shell/open_nic_shell.runs/impl_1/*.bit 2>/dev/null | head -1 || true)}"
driver="$FPGA/build/deps/open-nic-driver/onic.ko"     # built for the running kernel (see design.md)
helper="$FPGA/fpga/pci_window"                        # re-sizes the root port's windows if a rescan cannot
bridge=0000:00:01.0                                   # the PCIe root port the card sits behind
card=0000:01:00.0
[[ -f "$bit" ]] || { echo "No bitstream: run fpga/build.sh" >&2; exit 1; }
timing="$(dirname "$bit")/open_nic_shell_timing_summary_routed.rpt"   # a bitstream that misses timing misbehaves
if ! grep -q "All user specified timing constraints are met" "$timing" 2>/dev/null; then
    echo "Refusing $bit: its routed timing does not meet all constraints ($timing)." >&2
    grep -m1 -A3 "WNS(ns)" "$timing" 2>/dev/null >&2 || true
    exit 1
fi
[[ -f "$driver" ]] || { echo "No driver: make -C $FPGA/build/deps/open-nic-driver" >&2; exit 1; }
echo "Bitstream: $bit"
sudo -v

echo "1/6 Unloading onic"
for dev in /sys/bus/pci/devices/$card/net/* /sys/bus/pci/devices/0000:01:00.1/net/*; do
    [[ -e $dev ]] && sudo ip link set "$(basename "$dev")" down
done
if [[ -e /sys/module/onic ]]; then sudo rmmod onic; fi

echo "2/6 Keeping the root port awake and masking its fatal-error reporting"
echo on | sudo tee "/sys/bus/pci/devices/$bridge/power/control" >/dev/null
sudo setpci -s "$bridge" COMMAND=0000:0100
sudo setpci -s "$bridge" CAP_EXP+8.w=0000:0004

echo "3/6 Removing the card's PCIe functions"
for function in 0000:01:00.1 $card; do
    if [[ -e /sys/bus/pci/devices/$function ]]; then echo 1 | sudo tee "/sys/bus/pci/devices/$function/remove" >/dev/null; fi
done

echo "4/6 Programming over JTAG"
tcl=$(mktemp --suffix=.tcl); trap 'rm -f "$tcl"' EXIT
cat >"$tcl" <<TCL
open_hw_manager
connect_hw_server
open_hw_target
set matched [get_hw_devices -filter {PART == xcu55c-fsvh2892-2L-e || PART == xcu280_u55c}]
if {[llength \$matched] != 1} { error "Expected one U55C on JTAG, found [llength \$matched]" }
set_property PROGRAM.FILE {$bit} \$matched
program_hw_devices \$matched
refresh_hw_device \$matched
close_hw_manager
TCL
vivado -mode batch -nojournal -nolog -notrace -source "$tcl"

echo "5/6 Rescanning PCIe"
echo 1 | sudo tee "/sys/bus/pci/devices/$bridge/rescan" >/dev/null
sleep 1
bar2=$(sed -n 3p "/sys/bus/pci/devices/$card/resource" 2>/dev/null | cut -d' ' -f1 || echo 0)
if [[ ! -e /sys/bus/pci/devices/$card ]] || (( bar2 == 0 )); then
    echo "   the root port has no room for the registers: rescanning with re-sized windows"
    make -s -C "/lib/modules/$(uname -r)/build" M="$helper" modules >/dev/null
    sudo insmod "$helper/pci_window.ko" port="$bridge"; sudo rmmod pci_window
fi
[[ -e /sys/bus/pci/devices/$card ]] || { echo "The card did not reappear at $card" >&2; exit 1; }
sudo setpci -s "$card" COMMAND=0x02
sudo python3 - "$card" <<'PY'
import mmap, struct, sys
with open(f'/sys/bus/pci/devices/{sys.argv[1]}/resource2', 'r+b') as f:
    regs = mmap.mmap(f.fileno(), 0)
    shell, box = struct.unpack_from('<I', regs, 0)[0], struct.unpack_from('<I', regs, 0x100000)[0]
    print(f'   shell build timestamp {shell:08x}; FlowShift signature {box:08x}', '(FSH1: ok)' if box == 0x46534831 else '(NOT the FlowShift box)')
    sys.exit(box != 0x46534831)
PY

echo "6/6 Loading onic and bringing its interface up (for preload)"
sudo insmod "$driver"
for _ in $(seq 50); do ls /sys/bus/pci/devices/$card/net/ >/dev/null 2>&1 && break; sleep 0.1; done
iface=$(ls /sys/bus/pci/devices/$card/net/ | head -1)
sudo ip link set "$iface" up
echo "Ready: interface $iface. Next: sudo python3 tools/host.py status"
