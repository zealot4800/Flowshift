# FlowShift floorplan and box clock (design.md, Physical implementation). SLR0 keeps the shell's QDMA
# and PCIe, the HBM and its register slices; SLR1 the shell's CMS and CMAC; SLR2, otherwise empty,
# both endpoints, the sender in its left half and the receiver in its right, with the root of the
# box clock between them, so no endpoint path reaches more than two clock-region rows from it.
set fs box_250mhz_inst/fs_plugin_inst
set_property USER_CLOCK_ROOT X4Y9 [get_nets -of_objects [get_pins $fs/bufg/O]]

create_pblock pb_fs_sender
add_cells_to_pblock pb_fs_sender [get_cells -hierarchical -filter "NAME == $fs/core/ep\[1\].endpoint || NAME == $fs/core/ep\[1\].link_a || NAME == $fs/core/ep\[0\].link_b || NAME == $fs/core/ar_a || NAME == $fs/core/r_c"]
resize_pblock pb_fs_sender -add {CLOCKREGION_X0Y8:CLOCKREGION_X3Y11}
create_pblock pb_fs_receiver
add_cells_to_pblock pb_fs_receiver [get_cells -hierarchical -filter "NAME == $fs/core/ep\[0\].endpoint || NAME == $fs/core/ep\[0\].link_a || NAME == $fs/core/ep\[1\].link_b"]
resize_pblock pb_fs_receiver -add {CLOCKREGION_X4Y8:CLOCKREGION_X7Y11}
# HBM port 0 sits in X1Y0: its AXI3 converter and the slices facing it stay next to it
create_pblock pb_fs_hbm
add_cells_to_pblock pb_fs_hbm [get_cells -hierarchical -filter "NAME == $fs/axi3 || NAME == $fs/core/aw_slice || NAME == $fs/core/w_slice || NAME == $fs/core/b_slice || NAME == $fs/core/ar_c || NAME == $fs/core/r_a"]
resize_pblock pb_fs_hbm -add {CLOCKREGION_X0Y0:CLOCKREGION_X2Y0}

# The shell's queue configuration (base and count) is written once by the driver, at 125 MHz, and
# read by the QDMA at 250 MHz without a synchronizer: bound its routing, not its clock relation.
set_max_delay -datapath_only 8.000 -from [get_cells -hierarchical -filter {NAME =~ *func_inst/reg_inst/reg_qconf_reg*}]
