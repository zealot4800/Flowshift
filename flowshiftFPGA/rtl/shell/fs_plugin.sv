// The OpenNIC 250 MHz user box for FlowShift (plugin/box_250mhz/user_plugin_250mhz_inst.vh). fs_core
// runs on a 225 MHz clock of its own, made from the box's 100 MHz by an MMCM, so its clock tree can
// be rooted among the endpoints (plugin/fs_floorplan.xdc) while the shell's 250 MHz keeps serving
// only the shell. Around fs_core: the register port crosses from axil_aclk (125 MHz), host frames
// from axis_aclk through an asynchronous FIFO, the HBM status from the APB clock through
// synchronizers; the HBM port goes from AXI4 to AXI3 (16-beat bursts) into one stack of HBM (8 GB,
// the global address switch on, one AXI port at 225 MHz, reference and APB clocks from the box's
// 100 MHz). The endpoints talk over the in-fabric link, so the CMAC adapters carry nothing: no
// frame is sent, received frames are dropped. QDMA H2C carries host preload frames; C2H is unused.
module fs_plugin #(
  parameter int NUM_QDMA = 1,
  parameter int NUM_INTF = 1,
  parameter int NUM_CMAC_PORT = 1
) (
  input                          s_axil_awvalid,
  input                   [31:0] s_axil_awaddr,
  output                         s_axil_awready,
  input                          s_axil_wvalid,
  input                   [31:0] s_axil_wdata,
  output                         s_axil_wready,
  output                         s_axil_bvalid,
  output                   [1:0] s_axil_bresp,
  input                          s_axil_bready,
  input                          s_axil_arvalid,
  input                   [31:0] s_axil_araddr,
  output                         s_axil_arready,
  output                         s_axil_rvalid,
  output                  [31:0] s_axil_rdata,
  output                   [1:0] s_axil_rresp,
  input                          s_axil_rready,

  input      [NUM_INTF*NUM_QDMA-1:0] s_axis_qdma_h2c_tvalid,
  input  [512*NUM_INTF*NUM_QDMA-1:0] s_axis_qdma_h2c_tdata,
  input   [64*NUM_INTF*NUM_QDMA-1:0] s_axis_qdma_h2c_tkeep,
  input      [NUM_INTF*NUM_QDMA-1:0] s_axis_qdma_h2c_tlast,
  output     [NUM_INTF*NUM_QDMA-1:0] s_axis_qdma_h2c_tready,
  output     [NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tvalid,
  output [512*NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tdata,
  output  [64*NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tkeep,
  output     [NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tlast,
  output  [16*NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tuser_size,
  output  [16*NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tuser_src,
  output  [16*NUM_INTF*NUM_QDMA-1:0] m_axis_qdma_c2h_tuser_dst,

  output     [NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tvalid,
  output [512*NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tdata,
  output  [64*NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tkeep,
  output     [NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tlast,
  output  [16*NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tuser_size,
  output  [16*NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tuser_src,
  output  [16*NUM_CMAC_PORT-1:0] m_axis_adap_tx_250mhz_tuser_dst,
  output     [NUM_CMAC_PORT-1:0] s_axis_adap_rx_250mhz_tready,

  input                          mod_rstn,
  output                         mod_rst_done,
  input                          ref_clk_100mhz,
  output                         hbm_cattrip,
  input                          axil_aclk,
  input                          axis_aclk
);
  // ---- the box clock: 225 MHz (spec clock_hz) from the 100 MHz reference. The MMCM is held in
  // reset for 2^16 reference cycles after configuration (until the reference is steady) and with
  // every box reset; the box stays in reset until it locks ----
  wire clk, clk_mmcm, clk_fb, locked;
  logic [16:0] por = '0;
  always_ff @(posedge ref_clk_100mhz) if (!por[16]) por <= por + 17'd1;
  MMCME4_BASE #(.CLKIN1_PERIOD(10.0), .CLKFBOUT_MULT_F(9.0), .DIVCLK_DIVIDE(1), .CLKOUT0_DIVIDE_F(4.0)) mmcm (
    .CLKIN1(ref_clk_100mhz), .CLKFBIN(clk_fb), .CLKFBOUT(clk_fb), .CLKOUT0(clk_mmcm), .RST(!por[16] || !mod_rstn),
    .PWRDWN(1'b0), .LOCKED(locked), .CLKFBOUTB(), .CLKOUT0B(), .CLKOUT1(), .CLKOUT1B(), .CLKOUT2(), .CLKOUT2B(),
    .CLKOUT3(), .CLKOUT3B(), .CLKOUT4(), .CLKOUT5(), .CLKOUT6());
  BUFG bufg (.I(clk_mmcm), .O(clk));

  // ---- resets, one per clock: HBM APB (ref), the box (clk), registers (axil), host frames (axis);
  // all but the registers also wait for the MMCM, so HBM calibrates with its AXI clock running ----
  wire [3:0] rstn;
  wire       box_rstn, h2c_rstn, apb_rstn;
  generic_reset #(.NUM_INPUT_CLK(4), .RESET_DURATION(100)) reset_inst (
    .mod_rstn, .mod_rst_done, .clk({axis_aclk, axil_aclk, clk, ref_clk_100mhz}), .rstn);
  xpm_cdc_async_rst #(.DEST_SYNC_FF(4), .RST_ACTIVE_HIGH(0)) box_rst (
    .src_arst(rstn[1] && locked), .dest_clk(clk), .dest_arst(box_rstn));
  xpm_cdc_async_rst #(.DEST_SYNC_FF(10), .RST_ACTIVE_HIGH(0)) h2c_rst (
    .src_arst(rstn[3] && locked), .dest_clk(axis_aclk), .dest_arst(h2c_rstn));
  xpm_cdc_async_rst #(.DEST_SYNC_FF(4), .RST_ACTIVE_HIGH(0)) apb_rst (
    .src_arst(rstn[0] && locked), .dest_clk(ref_clk_100mhz), .dest_arst(apb_rstn));

  // ---- unused shell streams ----
  if (NUM_INTF * NUM_QDMA > 1) begin : g_other_h2c                // only the first H2C queue carries preload
    assign s_axis_qdma_h2c_tready[NUM_INTF*NUM_QDMA-1:1] = '1;
  end
  assign {m_axis_qdma_c2h_tvalid, m_axis_qdma_c2h_tdata, m_axis_qdma_c2h_tkeep, m_axis_qdma_c2h_tlast,
          m_axis_qdma_c2h_tuser_size, m_axis_qdma_c2h_tuser_src, m_axis_qdma_c2h_tuser_dst} = '0;
  assign {m_axis_adap_tx_250mhz_tvalid, m_axis_adap_tx_250mhz_tdata, m_axis_adap_tx_250mhz_tkeep,
          m_axis_adap_tx_250mhz_tlast, m_axis_adap_tx_250mhz_tuser_size, m_axis_adap_tx_250mhz_tuser_src,
          m_axis_adap_tx_250mhz_tuser_dst} = '0;
  assign s_axis_adap_rx_250mhz_tready = '1;

  // ---- registers into the box clock ----
  wire        c_awvalid, c_awready, c_wvalid, c_wready, c_bvalid, c_bready, c_arvalid, c_arready, c_rvalid, c_rready;
  wire [31:0] c_awaddr, c_wdata, c_araddr, c_rdata;
  wire [1:0]  c_bresp, c_rresp;
  fs_axil_cdc axil_cdc (
    .s_axi_aclk(axil_aclk), .s_axi_aresetn(rstn[2]),
    .s_axi_awaddr(s_axil_awaddr), .s_axi_awprot(3'b0), .s_axi_awvalid(s_axil_awvalid), .s_axi_awready(s_axil_awready),
    .s_axi_wdata(s_axil_wdata), .s_axi_wstrb(4'hF), .s_axi_wvalid(s_axil_wvalid), .s_axi_wready(s_axil_wready),
    .s_axi_bresp(s_axil_bresp), .s_axi_bvalid(s_axil_bvalid), .s_axi_bready(s_axil_bready),
    .s_axi_araddr(s_axil_araddr), .s_axi_arprot(3'b0), .s_axi_arvalid(s_axil_arvalid), .s_axi_arready(s_axil_arready),
    .s_axi_rdata(s_axil_rdata), .s_axi_rresp(s_axil_rresp), .s_axi_rvalid(s_axil_rvalid), .s_axi_rready(s_axil_rready),
    .m_axi_aclk(clk), .m_axi_aresetn(box_rstn),
    .m_axi_awaddr(c_awaddr), .m_axi_awprot(), .m_axi_awvalid(c_awvalid), .m_axi_awready(c_awready),
    .m_axi_wdata(c_wdata), .m_axi_wstrb(), .m_axi_wvalid(c_wvalid), .m_axi_wready(c_wready),
    .m_axi_bresp(c_bresp), .m_axi_bvalid(c_bvalid), .m_axi_bready(c_bready),
    .m_axi_araddr(c_araddr), .m_axi_arprot(), .m_axi_arvalid(c_arvalid), .m_axi_arready(c_arready),
    .m_axi_rdata(c_rdata), .m_axi_rresp(c_rresp), .m_axi_rvalid(c_rvalid), .m_axi_rready(c_rready));

  // ---- host frames into the box clock ----
  wire         h2c_tvalid, h2c_tready, h2c_tlast;
  wire [511:0] h2c_tdata;
  wire [63:0]  h2c_tkeep;
  xpm_fifo_axis #(.CLOCKING_MODE("independent_clock"), .FIFO_DEPTH(16), .FIFO_MEMORY_TYPE("auto"),
      .CDC_SYNC_STAGES(2), .TDATA_WIDTH(512), .TID_WIDTH(1), .TDEST_WIDTH(1), .TUSER_WIDTH(1),
      .PACKET_FIFO("false"), .ECC_MODE("no_ecc"), .RELATED_CLOCKS(0), .USE_ADV_FEATURES("0000"), .SIM_ASSERT_CHK(0)) h2c (
    .s_aclk(axis_aclk), .s_aresetn(h2c_rstn), .m_aclk(clk),
    .s_axis_tvalid(s_axis_qdma_h2c_tvalid[0]), .s_axis_tready(s_axis_qdma_h2c_tready[0]),
    .s_axis_tdata(s_axis_qdma_h2c_tdata[511:0]), .s_axis_tkeep(s_axis_qdma_h2c_tkeep[63:0]),
    .s_axis_tlast(s_axis_qdma_h2c_tlast[0]), .s_axis_tstrb(s_axis_qdma_h2c_tkeep[63:0]), .s_axis_tid(1'b0),
    .s_axis_tdest(1'b0), .s_axis_tuser(1'b0),
    .m_axis_tvalid(h2c_tvalid), .m_axis_tready(h2c_tready), .m_axis_tdata(h2c_tdata), .m_axis_tkeep(h2c_tkeep),
    .m_axis_tlast(h2c_tlast), .m_axis_tstrb(), .m_axis_tid(), .m_axis_tdest(), .m_axis_tuser(),
    .prog_full_axis(), .wr_data_count_axis(), .almost_full_axis(), .prog_empty_axis(), .rd_data_count_axis(),
    .almost_empty_axis(), .injectsbiterr_axis(1'b0), .injectdbiterr_axis(1'b0), .sbiterr_axis(), .dbiterr_axis());

  // ---- the HBM status into the box clock (it changes slowly: a word read mid-change is harmless) ----
  wire         apb_complete, cattrip;
  wire [6:0]   temp;
  wire [8:0]   hbm_s;
  xpm_cdc_array_single #(.DEST_SYNC_FF(2), .SRC_INPUT_REG(1), .WIDTH(9)) hbm_sync (
    .src_clk(ref_clk_100mhz), .src_in({temp, cattrip, apb_complete}), .dest_clk(clk), .dest_out(hbm_s));

  // ---- the core ----
  wire         awvalid, awready, wvalid, wready, wlast, bvalid, bready, arvalid, arready, rvalid, rready, rlast;
  wire [63:0]  awaddr, araddr;
  wire [7:0]   awlen, arlen;
  wire [255:0] wdata, rdata;
  wire [31:0]  wstrb;
  wire [1:0]   bresp;
  fs_core core (.clk, .rst(!box_rstn),
    .s_axil_awvalid(c_awvalid), .s_axil_awaddr(c_awaddr), .s_axil_awready(c_awready), .s_axil_wvalid(c_wvalid),
    .s_axil_wdata(c_wdata), .s_axil_wready(c_wready), .s_axil_bvalid(c_bvalid), .s_axil_bresp(c_bresp),
    .s_axil_bready(c_bready), .s_axil_arvalid(c_arvalid), .s_axil_araddr(c_araddr), .s_axil_arready(c_arready),
    .s_axil_rvalid(c_rvalid), .s_axil_rdata(c_rdata), .s_axil_rresp(c_rresp), .s_axil_rready(c_rready),
    .s_h2c_tdata(h2c_tdata), .s_h2c_tkeep(h2c_tkeep), .s_h2c_tlast(h2c_tlast), .s_h2c_tvalid(h2c_tvalid),
    .s_h2c_tready(h2c_tready),
    .m_axi_awvalid(awvalid), .m_axi_awready(awready), .m_axi_awaddr(awaddr), .m_axi_awlen(awlen),
    .m_axi_wvalid(wvalid), .m_axi_wready(wready), .m_axi_wdata(wdata), .m_axi_wstrb(wstrb), .m_axi_wlast(wlast),
    .m_axi_bvalid(bvalid), .m_axi_bready(bready), .m_axi_bresp(bresp),
    .m_axi_arvalid(arvalid), .m_axi_arready(arready), .m_axi_araddr(araddr), .m_axi_arlen(arlen),
    .m_axi_rvalid(rvalid), .m_axi_rready(rready), .m_axi_rdata(rdata), .m_axi_rlast(rlast),
    .hbm_status({1'b0, hbm_s[8:2], 6'b0, hbm_s[1], hbm_s[0]}));

  // ---- AXI4 to AXI3, then HBM ----
  wire         h_awvalid, h_awready, h_wvalid, h_wready, h_wlast, h_bvalid, h_bready, h_arvalid, h_arready;
  wire         h_rvalid, h_rready, h_rlast;
  wire [33:0]  h_awaddr, h_araddr;
  wire [3:0]   h_awlen, h_arlen;
  wire [255:0] h_wdata, h_rdata;
  wire [31:0]  h_wstrb;
  wire [1:0]   h_bresp, h_rresp;
  fs_axi3 axi3 (.aclk(clk), .aresetn(box_rstn),
    .s_axi_awaddr(awaddr[33:0]), .s_axi_awlen(awlen), .s_axi_awsize(3'd5), .s_axi_awburst(2'b01), .s_axi_awlock(1'b0),
    .s_axi_awcache(4'b0011), .s_axi_awprot(3'b0), .s_axi_awregion(4'b0), .s_axi_awqos(4'b0), .s_axi_awvalid(awvalid),
    .s_axi_awready(awready), .s_axi_wdata(wdata), .s_axi_wstrb(wstrb), .s_axi_wlast(wlast), .s_axi_wvalid(wvalid),
    .s_axi_wready(wready), .s_axi_bresp(bresp), .s_axi_bvalid(bvalid), .s_axi_bready(bready),
    .s_axi_araddr(araddr[33:0]), .s_axi_arlen(arlen), .s_axi_arsize(3'd5), .s_axi_arburst(2'b01), .s_axi_arlock(1'b0),
    .s_axi_arcache(4'b0011), .s_axi_arprot(3'b0), .s_axi_arregion(4'b0), .s_axi_arqos(4'b0), .s_axi_arvalid(arvalid),
    .s_axi_arready(arready), .s_axi_rdata(rdata), .s_axi_rresp(), .s_axi_rlast(rlast), .s_axi_rvalid(rvalid),
    .s_axi_rready(rready),
    .m_axi_awaddr(h_awaddr), .m_axi_awlen(h_awlen), .m_axi_awsize(), .m_axi_awburst(), .m_axi_awlock(), .m_axi_awcache(),
    .m_axi_awprot(), .m_axi_awqos(), .m_axi_awvalid(h_awvalid), .m_axi_awready(h_awready), .m_axi_wdata(h_wdata),
    .m_axi_wstrb(h_wstrb), .m_axi_wlast(h_wlast), .m_axi_wvalid(h_wvalid), .m_axi_wready(h_wready),
    .m_axi_bresp(h_bresp), .m_axi_bvalid(h_bvalid), .m_axi_bready(h_bready),
    .m_axi_araddr(h_araddr), .m_axi_arlen(h_arlen), .m_axi_arsize(), .m_axi_arburst(), .m_axi_arlock(), .m_axi_arcache(),
    .m_axi_arprot(), .m_axi_arqos(), .m_axi_arvalid(h_arvalid), .m_axi_arready(h_arready), .m_axi_rdata(h_rdata),
    .m_axi_rresp(h_rresp), .m_axi_rlast(h_rlast), .m_axi_rvalid(h_rvalid), .m_axi_rready(h_rready));

  fs_hbm hbm (.HBM_REF_CLK_0(ref_clk_100mhz), .AXI_00_ACLK(clk), .AXI_00_ARESET_N(box_rstn),
    .AXI_00_ARADDR(h_araddr), .AXI_00_ARBURST(2'b01), .AXI_00_ARID(6'd0), .AXI_00_ARLEN(h_arlen), .AXI_00_ARSIZE(3'd5),
    .AXI_00_ARVALID(h_arvalid), .AXI_00_AWADDR(h_awaddr), .AXI_00_AWBURST(2'b01), .AXI_00_AWID(6'd0),
    .AXI_00_AWLEN(h_awlen), .AXI_00_AWSIZE(3'd5), .AXI_00_AWVALID(h_awvalid), .AXI_00_RREADY(h_rready),
    .AXI_00_BREADY(h_bready), .AXI_00_WDATA(h_wdata), .AXI_00_WLAST(h_wlast), .AXI_00_WSTRB(h_wstrb),
    .AXI_00_WDATA_PARITY(32'd0), .AXI_00_WVALID(h_wvalid),
    .APB_0_PWDATA(32'd0), .APB_0_PADDR(22'd0), .APB_0_PCLK(ref_clk_100mhz), .APB_0_PENABLE(1'b0),
    .APB_0_PRESET_N(apb_rstn), .APB_0_PSEL(1'b0), .APB_0_PWRITE(1'b0),
    .AXI_00_ARREADY(h_arready), .AXI_00_AWREADY(h_awready), .AXI_00_RDATA_PARITY(), .AXI_00_RDATA(h_rdata),
    .AXI_00_RID(), .AXI_00_RLAST(h_rlast), .AXI_00_RRESP(h_rresp), .AXI_00_RVALID(h_rvalid), .AXI_00_WREADY(h_wready),
    .AXI_00_BID(), .AXI_00_BRESP(h_bresp), .AXI_00_BVALID(h_bvalid),
    .APB_0_PRDATA(), .APB_0_PREADY(), .APB_0_PSLVERR(), .apb_complete_0(apb_complete),
    .DRAM_0_STAT_CATTRIP(cattrip), .DRAM_0_STAT_TEMP(temp));
  assign hbm_cattrip = cattrip;
endmodule
