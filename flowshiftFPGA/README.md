# FlowShift on one Alveo U55C

Sender and receiver endpoints of FlowShift (`src/obfuscators/packmorph.py`) as FPGA offload.
[design.md](design.md) is the design; this file lists the commands. Run Python with
`env -u LD_LIBRARY_PATH` if the Vivado libraries on that path break a package (matplotlib does);
NumPy, PyArrow and xsim work either way. `tools/tls13.py`, and the TLS and end-to-end tests in
`sim/regress.py`, need `cryptography`: the system Python (`/usr/bin/python3`) has it, the project
`.venv` does not.

```sh
# 1. Fit FlowShift v3's policy banks once (the simulation's own fit, saved in experiments/VNAT/; long)
cd .. && env -u LD_LIBRARY_PATH .venv/bin/flowshift-fit --dataset vnat --link-mbps 100 && cd flowshiftFPGA
# 2. Export each class's bank as FPGA policy tables and compare the endpoint planner with the simulation
#    (the project .venv: it has the flowshift package)
env -u LD_LIBRARY_PATH ../.venv/bin/python3 tools/policy.py export  --class "File Transfer"
env -u LD_LIBRARY_PATH ../.venv/bin/python3 tools/policy.py compare --class Streaming
# 3. Regenerate rtl/flowshift/fs_pkg.sv after editing spec/protocol.yaml; fetch the pinned network stack
python3 tools/gen.py
./fpga/deps.sh                   # the pinned network stack and OpenNIC shell, with fpga/opennic.patch
#    Build the network stack's cores for 250 MHz (Vitis HLS; a few minutes)
./fpga/fns_ip.sh
#    The host's TLS 1.3 PSK handshake against OpenSSL, in both roles
python3 tools/tls13.py interop
# 4. Every simulation check (a few hours with tb_tcpip); --only runs some (tb_merge, tb_record, tb_net,
#    tb_socket, tb_session, tb_tls, tb_sha256, tb_source, tb_tcpip, tb_endpoints, tb_core, planner); --real adds the exported policies on VNAT windows to the planner's scenarios
python3 sim/regress.py --real
#    The planner alone against the golden model; --merge feeds events as pulses through the merge unit
python3 sim/test_planner.py --random 30 --real
# 5. One module out of context at 250 MHz (also fs_framer, fs_restore, fs_pack with fs_record.sv,
#    fs_shaper and fs_tap with rtl/net/fs_net.sv, fs_socket with fs_socket.sv, fs_merge with fs_merge.sv,
#    fs_tls with fs_record.sv and rtl/tls/fs_tls.sv, fs_source with fs_record.sv, fs_util.sv and
#    rtl/app/fs_app.sv; fs_tcpip also needs fs_util.sv)
vivado -mode batch -source fpga/ooc.tcl -tclargs fs_planner build/ooc/fs_planner \
  rtl/flowshift/fs_pkg.sv rtl/flowshift/fs_util.sv rtl/flowshift/fs_planner.sv
# 6. The U55C bitstream: the OpenNIC shell with plugin/ (several hours; the card is shared)
./fpga/build.sh
#    Load it (the card is SHARED: agree first). JTAG programming, PCIe rescan, signature check, onic
#    (a copy of ~/opennic/open-nic-driver built for the running kernel in build/deps/open-nic-driver)
make -C build/deps/open-nic-driver
./fpga/load.sh
# 7. On the card (root: BAR2 and the preload socket; streams need open-nic-driver loaded)
sudo /usr/bin/python3 tools/host.py status                    # signature, 225 MHz box clock, HBM, endpoints
sudo /usr/bin/python3 tools/host.py run F2 --mode IDENTITY --bytes 10000000   # a short first run
/usr/bin/python3 tools/host.py media S5                       # encode and slot a stream (build/media)
/usr/bin/python3 tools/host.py run F2 --mode IDENTITY --dry-run   # the run's register writes, no card
sudo /usr/bin/python3 tools/host.py run S5 --mode FLOW_SHIFT --seed 1
/usr/bin/python3 tools/host.py report                          # overhead and completion time (build/results)
```
