# Out-of-context synthesis, placement and routing of one module at 250 MHz (stricter than the 225 MHz box clock) on the U55C part,
# to check that it builds and meets timing before shell integration.
#   vivado -mode batch -source fpga/ooc.tcl -tclargs <top> <out dir> <source.sv> ...
set top [lindex $argv 0]
set out [lindex $argv 1]
file mkdir $out
read_verilog -sv [lrange $argv 2 end]
set xdc [file join $out clock.xdc]
set f [open $xdc w]
puts $f "create_clock -period 4.000 -name clk \[get_ports clk\]"
close $f
read_xdc -mode out_of_context $xdc
synth_design -top $top -part xcu55c-fsvh2892-2L-e -mode out_of_context
opt_design
place_design
phys_opt_design
route_design
report_utilization -file [file join $out utilization.rpt]
report_timing_summary -max_paths 10 -file [file join $out timing.rpt]
set wns [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -nworst 1 -hold]]
puts "OOC $top WNS $wns WHS $whs"
