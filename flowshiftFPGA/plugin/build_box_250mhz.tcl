# FlowShift in the OpenNIC 250 MHz box, for the OpenNIC shell's build (fpga/build.sh): the three IPs around
# rtl/shell/fs_core.sv, every FlowShift source, and the FNS cores' generated RTL with their memory images.
set fs [file normalize [file dirname [info script]]/..]

create_ip -name hbm -vendor xilinx.com -library ip -module_name fs_hbm
set cfg [list CONFIG.USER_HBM_DENSITY {8GB} CONFIG.USER_HBM_STACK {1} CONFIG.USER_SWITCH_ENABLE_00 {TRUE} \
  CONFIG.USER_AXI_CLK_FREQ {225} CONFIG.USER_CLK_SEL_LIST0 {AXI_00_ACLK} CONFIG.USER_XSDB_INTF_EN {FALSE} \
  CONFIG.USER_SAXI_00 {true}]
for {set i 1} {$i < 16} {incr i} { lappend cfg [format CONFIG.USER_SAXI_%02d $i] false }
set_property -dict $cfg [get_ips fs_hbm]

create_ip -name axi_clock_converter -vendor xilinx.com -library ip -module_name fs_axil_cdc
set_property -dict {CONFIG.PROTOCOL {AXI4LITE} CONFIG.ADDR_WIDTH {32} CONFIG.DATA_WIDTH {32}} [get_ips fs_axil_cdc]

create_ip -name axi_protocol_converter -vendor xilinx.com -library ip -module_name fs_axi3
set_property -dict {CONFIG.SI_PROTOCOL {AXI4} CONFIG.MI_PROTOCOL {AXI3} CONFIG.DATA_WIDTH {256} CONFIG.ADDR_WIDTH {34}
                    CONFIG.ID_WIDTH {0} CONFIG.TRANSLATION_MODE {2}} [get_ips fs_axi3]

read_verilog -sv [lmap f {flowshift/fs_pkg.sv flowshift/fs_record.sv flowshift/fs_util.sv flowshift/fs_planner.sv
                          flowshift/fs_merge.sv flowshift/fs_session.sv net/fs_net.sv net/fs_socket.sv net/fs_stack.sv
                          tls/fs_tls.sv app/fs_app.sv fs_endpoint.sv shell/fs_core.sv shell/fs_plugin.sv} {set f $fs/rtl/$f}]
read_xdc $fs/plugin/fs_floorplan.xdc
# after the shell's own pblocks: pb_fs_hbm nests in its SLR0 pblock, and a child read first loses its cells
set_property PROCESSING_ORDER LATE [get_files fs_floorplan.xdc]
foreach core {toe hash_table ip_handler mac_ip_encode arp_server_subnet} {
  set dir $fs/build/deps/fns-hls/hls/$core/$core/xcu55c-fsvh2892-2L-e/impl/verilog
  if {![file exists $dir]} { error "missing $dir: run fpga/fns_ip.sh first" }
  read_verilog [glob $dir/*.v]
  set images [glob -nocomplain $dir/*.dat]
  if {[llength $images]} { add_files -norecurse $images }
}
