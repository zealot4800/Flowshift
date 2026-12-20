#!/usr/bin/env bash
# Build the network stack's HLS cores for one endpoint (design.md): the TCP engine and session table,
# IP demux, MAC/IP encoder and ARP (ICMP is left out: no experiment needs ping). FNS's own CMake sets no clock, so HLS would aim at 100 MHz;
# each core is synthesized here for 4 ns (250 MHz, a margin over the 225 MHz box clock) and exported to build/deps/fns-hls/ip_repo.
#   ./fpga/fns_ip.sh [core ...]      default: all five
set -euo pipefail
cd "$(dirname "$0")/.."
./fpga/deps.sh
B=build/deps/fns-hls
CORES=("$@")
[ ${#CORES[@]} -gt 0 ] || CORES=(toe hash_table ip_handler mac_ip_encode arp_server_subnet)
mkdir -p "$B"
(cd "$B" && env -u LD_LIBRARY_PATH cmake ../fns -DFNS_PLATFORM_PART=xcu55c-fsvh2892-2L-e -DFNS_DATA_WIDTH=64 \
  -DFNS_TCP_STACK_MSS=1460 -DFNS_TCP_STACK_MAX_SESSIONS=16 -DFNS_TCP_STACK_WINDOW_SCALING_EN=0 \
  -DFNS_TCP_STACK_NODELAY_EN=1 -DFNS_TCP_STACK_RX_DDR_BYPASS_EN=1 -DFNS_TCP_STACK_FAST_RETRANSMIT_EN=1 > cmake.log)
for core in "${CORES[@]}"; do
  dir="$B/hls/$core"
  # the generated synthesis script, with a 250 MHz clock, then the generated IP export
  sed -e '/^set_part/a create_clock -period 4.0 -name default' -e '/^exit/d' "$dir/${core}_synthesis.tcl" > "$dir/${core}_250.tcl"
  grep '^export_design' "$dir/${core}_ip.tcl" >> "$dir/${core}_250.tcl"
  echo exit >> "$dir/${core}_250.tcl"
  (cd "$dir" && vitis_hls -f "${core}_250.tcl" > "${core}_250.log" 2>&1 && echo "built $core" || echo "FAILED $core: $dir/${core}_250.log") &
done
wait
ls "$B/ip_repo"
