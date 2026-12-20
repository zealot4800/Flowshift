// The FlowShift box, pure RTL on the 225 MHz box clock (design.md, Hardware interfaces and memory): the register
// file (spec/protocol.yaml, registers), the run controller, both endpoints joined by the in-fabric
// link, and one AXI4 port to HBM: the sender's stream source reads it, host preload writes it.
// rtl/shell/fs_plugin.sv adds the clock and AXI3 converters and the HBM controller around it.

// Host preload. A QDMA H2C Ethernet frame with EtherType PRELOAD_ETHERTYPE carries, after two pad
// bytes, PRELOAD_MAGIC, an HBM byte address (8 bytes, little-endian, 32-byte aligned) and a length
// (4 bytes, a multiple of 32 up to PRELOAD_MAX); its data starts at byte 32. Each becomes one AXI4
// write burst. Other frames (the kernel's own traffic) are dropped and counted. A frame shorter
// than its length still completes its burst, with the missing bytes unwritten, and counts as an error.
module fs_preload import fs_pkg::*; (
  input  logic         clk, rst,
  input  logic [511:0] s_tdata,
  input  logic [63:0]  s_tkeep,
  input  logic         s_tlast, s_tvalid,
  output logic         s_tready,
  output logic         aw_valid,
  input  logic         aw_ready,
  output logic [63:0]  aw_addr,
  output logic [7:0]   aw_len,
  output logic [255:0] w_data,
  output logic [31:0]  w_strb,
  output logic         w_last, w_valid,
  input  logic         w_ready,
  input  logic         b_valid,
  input  logic [1:0]   b_resp,
  output logic         b_ready,
  output logic [31:0]  frames, others, errors
);
  typedef enum logic [1:0] {HEAD, AW, W, SKIP} state_t;
  state_t       st;
  logic [511:0] beat;
  logic         has, half, beat_last, short;
  logic [10:0]  left;                       // data bytes still to write
  wire  [15:0]  ethertype = {s_tdata[103:96], s_tdata[111:104]};
  wire  [31:0]  len = s_tdata[255:224];
  wire          ours = ethertype == PRELOAD_ETHERTYPE && s_tdata[159:128] == PRELOAD_MAGIC;
  wire          well_formed = len != 0 && len <= PRELOAD_MAX && len[4:0] == 0 && s_tdata[164:160] == 0;

  assign s_tready = st == HEAD || st == SKIP || (st == W && !has && !beat_last);
  assign aw_valid = st == AW;
  assign w_valid  = st == W && (has || beat_last);
  assign w_data   = half ? beat[511:256] : beat[255:0];
  assign w_strb   = has ? '1 : '0;          // past a short frame's end: nothing written
  assign w_last   = left == 11'd32;
  assign b_ready  = 1'b1;

  always_ff @(posedge clk) begin
    if (b_valid && b_resp != 2'b00) errors <= errors + 32'd1;
    case (st)
      HEAD: if (s_tvalid) begin
        if (!ours) begin others <= others + 32'd1; if (!s_tlast) st <= SKIP; end
        else if (!well_formed) begin errors <= errors + 32'd1; if (!s_tlast) st <= SKIP; end
        else begin
          beat <= s_tdata; has <= 1'b1; half <= 1'b1; beat_last <= s_tlast; short <= 1'b0;
          aw_addr <= s_tdata[223:160]; aw_len <= 8'(len[10:5] - 6'd1); left <= len[10:0]; st <= AW;
        end
      end
      AW: if (aw_ready) st <= W;
      W: begin
        if (!has && !beat_last && s_tvalid) begin beat <= s_tdata; has <= 1'b1; half <= 1'b0; beat_last <= s_tlast; end
        if (w_valid && w_ready) begin
          left <= left - 11'd32;
          if (!has) short <= 1'b1;
          else if (half) has <= 1'b0;
          else half <= 1'b1;
          if (w_last) begin
            if (short || !has) errors <= errors + 32'd1; else frames <= frames + 32'd1;
            has <= 1'b0;
            st <= beat_last ? HEAD : SKIP;
          end
        end
      end
      SKIP: if (s_tvalid && s_tlast) st <= HEAD;
      default: ;
    endcase
    if (rst) begin st <= HEAD; has <= 1'b0; frames <= '0; others <= '0; errors <= '0; end
  end
endmodule

module fs_core import fs_pkg::*; (
  input  logic         clk, rst,
  // registers: AXI4-Lite, on the box clock
  input  logic         s_axil_awvalid,
  input  logic [31:0]  s_axil_awaddr,
  output logic         s_axil_awready,
  input  logic         s_axil_wvalid,
  input  logic [31:0]  s_axil_wdata,
  output logic         s_axil_wready,
  output logic         s_axil_bvalid,
  output logic [1:0]   s_axil_bresp,
  input  logic         s_axil_bready,
  input  logic         s_axil_arvalid,
  input  logic [31:0]  s_axil_araddr,
  output logic         s_axil_arready,
  output logic         s_axil_rvalid,
  output logic [31:0]  s_axil_rdata,
  output logic [1:0]   s_axil_rresp,
  input  logic         s_axil_rready,
  // host frames (QDMA H2C) for preload
  input  logic [511:0] s_h2c_tdata,
  input  logic [63:0]  s_h2c_tkeep,
  input  logic         s_h2c_tlast, s_h2c_tvalid,
  output logic         s_h2c_tready,
  // HBM: AXI4, 256-bit, INCR bursts, ID 0
  output logic         m_axi_awvalid,
  input  logic         m_axi_awready,
  output logic [63:0]  m_axi_awaddr,
  output logic [7:0]   m_axi_awlen,
  output logic         m_axi_wvalid,
  input  logic         m_axi_wready,
  output logic [255:0] m_axi_wdata,
  output logic [31:0]  m_axi_wstrb,
  output logic         m_axi_wlast,
  input  logic         m_axi_bvalid,
  output logic         m_axi_bready,
  input  logic [1:0]   m_axi_bresp,
  output logic         m_axi_arvalid,
  input  logic         m_axi_arready,
  output logic [63:0]  m_axi_araddr,
  output logic [7:0]   m_axi_arlen,
  input  logic         m_axi_rvalid,
  output logic         m_axi_rready,
  input  logic [255:0] m_axi_rdata,
  input  logic         m_axi_rlast,
  input  logic [15:0]  hbm_status          // calibrated, CATTRIP, temperature (spec HBM_STATUS)
);
  // ---- configuration ----
  logic [31:0]  run_id, cpb;
  logic [2:0]   mode;
  logic         src_stream;
  logic [63:0]  src_total, src_seed, slot_base, slots;
  logic [10:0]  src_chunk;
  logic [511:0] desc;
  logic [63:0]  mac [2], seed [2];
  logic [31:0]  ip [2], peer_ip [2], mask [2], gateway [2];
  logic [STEPS-1:0]       step_send [2];
  logic [STEPS-1:0][10:0] step_len [2];
  logic [127:0] tx_key [2], rx_key [2];
  logic [95:0]  tx_iv [2], rx_iv [2];
  logic         pol_we [2], script_we [2], script_peer [2];
  logic [6:0]   pol_addr [2], script_addr [2];
  logic [31:0]  wdata_q;
  // ---- status from the endpoints ----
  logic         start [2], ready [2], done [2], fail [2], pass [2];
  logic [3:0]   fail_code [2], framer_err [2], decoder_err [2];
  logic [2:0]   sock_err [2], tls_err [2];
  logic [31:0]  result [2], truncated [2], dropped [2], tx_seg [2], tx_bare [2], rx_seg [2], rx_bare [2];
  logic [63:0]  peer_bytes [2], peer_records [2], own_bytes [2], own_records [2], frames [2], wire_bytes [2], credit [2], late [2];
  logic [255:0] peer_digest [2], own_digest [2];
  logic [31:0]  pl_frames, pl_others, pl_errors;

  logic [63:0]  now;
  logic [4:0]   run_rst;                    // CONTROL.RESET holds the endpoints in reset for 16 cycles
  wire          ep_rst = rst || run_rst != 0;
  typedef enum logic [1:0] {C_IDLE, C_SENDER, C_RECEIVER, C_RUN} ctl_t;
  ctl_t         ctl;
  always_ff @(posedge clk) now <= rst ? '0 : now + 64'd1;

  function automatic logic hit(input logic [9:0] w, input logic [11:0] base, input int n);
    return w >= base[11:2] && w < base[11:2] + 10'(n);
  endfunction
  function automatic int at(input logic [9:0] w, input logic [11:0] base);
    return int'(w - base[11:2]);
  endfunction

  // ---- AXI4-Lite writes: one at a time ----
  logic        aw_got, w_got;
  logic [19:0] wa;
  assign s_axil_awready = !aw_got && !s_axil_bvalid;
  assign s_axil_wready  = !w_got && !s_axil_bvalid;
  assign s_axil_bresp   = 2'b00;
  wire         do_write = aw_got && w_got && !s_axil_bvalid;
  wire  [9:0]  ww = wa[11:2];
  wire         wglobal = wa[19:12] == 8'd0;
  wire         wep = wa[19:12] == EP_RECEIVER[19:12] || wa[19:12] == EP_SENDER[19:12];
  wire         we = wa[19:12] == EP_SENDER[19:12];          // which endpoint: 1 the sender

  always_ff @(posedge clk) begin
    for (int e = 0; e < 2; e++) begin pol_we[e] <= 1'b0; script_we[e] <= 1'b0; start[e] <= 1'b0; end
    if (run_rst != 0) run_rst <= run_rst - 5'd1;
    if (s_axil_awvalid && s_axil_awready) begin aw_got <= 1'b1; wa <= s_axil_awaddr[19:0]; end
    if (s_axil_wvalid && s_axil_wready) begin w_got <= 1'b1; wdata_q <= s_axil_wdata; end
    if (s_axil_bvalid && s_axil_bready) s_axil_bvalid <= 1'b0;
    if (do_write) begin
      aw_got <= 1'b0; w_got <= 1'b0; s_axil_bvalid <= 1'b1;
      if (wglobal) begin
        if (hit(ww, R_CONTROL, 1)) begin
          if (wdata_q[0]) begin run_rst <= 5'd16; ctl <= C_IDLE; end
          if (wdata_q[1] && ctl == C_IDLE && run_rst == 0) begin start[1] <= 1'b1; ctl <= C_SENDER; end
        end
        if (hit(ww, R_RUN_ID, 1)) run_id <= wdata_q;
        if (hit(ww, R_MODE, 1)) mode <= wdata_q[2:0];
        if (hit(ww, R_CYCLES_PER_BYTE, 1)) cpb <= wdata_q;
        if (hit(ww, R_SRC_STREAM, 1)) src_stream <= wdata_q[0];
        if (hit(ww, R_SRC_TOTAL, 2)) src_total[32*at(ww, R_SRC_TOTAL) +: 32] <= wdata_q;
        if (hit(ww, R_SRC_CHUNK, 1)) src_chunk <= wdata_q[10:0];
        if (hit(ww, R_SRC_SEED, 2)) src_seed[32*at(ww, R_SRC_SEED) +: 32] <= wdata_q;
        if (hit(ww, R_SLOT_BASE, 2)) slot_base[32*at(ww, R_SLOT_BASE) +: 32] <= wdata_q;
        if (hit(ww, R_SLOTS, 2)) slots[32*at(ww, R_SLOTS) +: 32] <= wdata_q;
        if (hit(ww, R_DESC, 16)) desc[32*at(ww, R_DESC) +: 32] <= wdata_q;
      end
      if (wep) begin
        if (hit(ww, E_MAC, 2)) mac[we][32*at(ww, E_MAC) +: 32] <= wdata_q;
        if (hit(ww, E_IP, 1)) ip[we] <= wdata_q;
        if (hit(ww, E_PEER_IP, 1)) peer_ip[we] <= wdata_q;
        if (hit(ww, E_MASK, 1)) mask[we] <= wdata_q;
        if (hit(ww, E_GATEWAY, 1)) gateway[we] <= wdata_q;
        if (hit(ww, E_SEED, 2)) seed[we][32*at(ww, E_SEED) +: 32] <= wdata_q;
        if (hit(ww, E_STEP_SEND, 1)) step_send[we] <= wdata_q[STEPS-1:0];
        if (hit(ww, E_STEP_LEN, STEPS)) step_len[we][at(ww, E_STEP_LEN)] <= wdata_q[10:0];
        if (hit(ww, E_TX_KEY, 4)) tx_key[we][32*at(ww, E_TX_KEY) +: 32] <= wdata_q;
        if (hit(ww, E_TX_IV, 3)) tx_iv[we][32*at(ww, E_TX_IV) +: 32] <= wdata_q;
        if (hit(ww, E_RX_KEY, 4)) rx_key[we][32*at(ww, E_RX_KEY) +: 32] <= wdata_q;
        if (hit(ww, E_RX_IV, 3)) rx_iv[we][32*at(ww, E_RX_IV) +: 32] <= wdata_q;
        if (hit(ww, E_POLICY, POLICY_WORDS)) begin pol_we[we] <= 1'b1; pol_addr[we] <= 7'(at(ww, E_POLICY)); end
        if (hit(ww, E_SCRIPT_OWN, 128)) begin script_we[we] <= 1'b1; script_peer[we] <= 1'b0; script_addr[we] <= 7'(at(ww, E_SCRIPT_OWN)); end
        if (hit(ww, E_SCRIPT_PEER, 128)) begin script_we[we] <= 1'b1; script_peer[we] <= 1'b1; script_addr[we] <= 7'(at(ww, E_SCRIPT_PEER)); end
      end
    end
    // run control: the sender listens first; the receiver opens once it does
    case (ctl)
      C_SENDER: if (ready[1]) begin start[0] <= 1'b1; ctl <= C_RECEIVER; end
      C_RECEIVER: ctl <= C_RUN;
      default: ;
    endcase
    // keys live from their writes until the endpoint's session ends or a reset
    for (int e = 0; e < 2; e++)
      if (run_rst == 5'd16 || done[e] || fail[e]) begin tx_key[e] <= '0; rx_key[e] <= '0; tx_iv[e] <= '0; rx_iv[e] <= '0; end
    if (rst) begin
      aw_got <= 1'b0; w_got <= 1'b0; s_axil_bvalid <= 1'b0; run_rst <= 5'd16; ctl <= C_IDLE;
    end
  end

  // ---- AXI4-Lite reads: one at a time, in three steps (the address; each group's value, zero when
  // the address is not in it; their OR), so no read path spans the register file in one cycle ----
  logic [31:0] now_hi;
  logic [19:0] ra;
  logic        r1, r2;
  logic [31:0] rv_global, rv_config, rv_status;
  assign s_axil_arready = !r1 && !r2 && !s_axil_rvalid;
  assign s_axil_rresp   = 2'b00;
  always_ff @(posedge clk) begin
    r1 <= s_axil_arvalid && s_axil_arready;
    r2 <= r1;
    if (s_axil_arvalid && s_axil_arready) ra <= s_axil_araddr[19:0];
    if (s_axil_rvalid && s_axil_rready) s_axil_rvalid <= 1'b0;
    if (r1) begin : read
      logic [9:0]  rw;
      logic        e, g, ep;
      logic [31:0] vg, vc, vs, st, fl;
      rw = ra[11:2]; e = ra[19:12] == EP_SENDER[19:12]; g = ra[19:12] == 8'd0;
      ep = ra[19:12] == EP_RECEIVER[19:12] || ra[19:12] == EP_SENDER[19:12];
      vg = '0; vc = '0; vs = '0; st = '0; fl = '0;
      st[S_RUNNING] = ctl != C_IDLE; st[S_SENDER_READY] = ready[1]; st[S_DONE] = done[0] && done[1];
      st[S_FAIL] = fail[0] || fail[1]; st[S_PASS] = pass[0] && pass[1];
      fl[F_READY] = ready[e]; fl[F_DONE] = done[e]; fl[F_FAIL] = fail[e]; fl[F_PASS] = pass[e];
      fl[F_FAIL_CODE +: 4] = fail_code[e]; fl[F_SOCK_ERR +: 3] = sock_err[e]; fl[F_TLS_ERR +: 3] = tls_err[e];
      fl[F_FRAMER_ERR +: 4] = framer_err[e]; fl[F_DECODER_ERR +: 4] = decoder_err[e];
      // global registers
      if (hit(rw, R_SIGNATURE, 1)) vg |= SIGNATURE;
      if (hit(rw, R_VERSION, 1)) vg |= 32'(VERSION);
      if (hit(rw, R_STATUS, 1)) vg |= st;
      if (hit(rw, R_RUN_ID, 1)) vg |= run_id;
      if (hit(rw, R_MODE, 1)) vg |= 32'(mode);
      if (hit(rw, R_CYCLES_PER_BYTE, 1)) vg |= cpb;
      if (hit(rw, R_SRC_STREAM, 1)) vg |= 32'(src_stream);
      if (hit(rw, R_SRC_TOTAL, 2)) vg |= src_total[32*at(rw, R_SRC_TOTAL) +: 32];
      if (hit(rw, R_SRC_CHUNK, 1)) vg |= 32'(src_chunk);
      if (hit(rw, R_SRC_SEED, 2)) vg |= src_seed[32*at(rw, R_SRC_SEED) +: 32];
      if (hit(rw, R_SLOT_BASE, 2)) vg |= slot_base[32*at(rw, R_SLOT_BASE) +: 32];
      if (hit(rw, R_SLOTS, 2)) vg |= slots[32*at(rw, R_SLOTS) +: 32];
      if (hit(rw, R_NOW, 1)) begin vg |= now[31:0]; now_hi <= now[63:32]; end
      if (hit(rw, R_NOW, 2) && !hit(rw, R_NOW, 1)) vg |= now_hi;
      if (hit(rw, R_PRELOAD_FRAMES, 1)) vg |= pl_frames;
      if (hit(rw, R_PRELOAD_OTHERS, 1)) vg |= pl_others;
      if (hit(rw, R_PRELOAD_ERRORS, 1)) vg |= pl_errors;
      if (hit(rw, R_HBM_STATUS, 1)) vg |= 32'(hbm_status);
      if (hit(rw, R_DESC, 16)) vg |= desc[32*at(rw, R_DESC) +: 32];
      // an endpoint's configuration
      if (hit(rw, E_MAC, 2)) vc |= mac[e][32*at(rw, E_MAC) +: 32];
      if (hit(rw, E_IP, 1)) vc |= ip[e];
      if (hit(rw, E_PEER_IP, 1)) vc |= peer_ip[e];
      if (hit(rw, E_MASK, 1)) vc |= mask[e];
      if (hit(rw, E_GATEWAY, 1)) vc |= gateway[e];
      if (hit(rw, E_SEED, 2)) vc |= seed[e][32*at(rw, E_SEED) +: 32];
      if (hit(rw, E_STEP_SEND, 1)) vc |= 32'(step_send[e]);
      if (hit(rw, E_STEP_LEN, STEPS)) vc |= 32'(step_len[e][at(rw, E_STEP_LEN)]);
      // an endpoint's status
      if (hit(rw, E_FLAGS, 1)) vs |= fl;
      if (hit(rw, E_RESULT_STATUS, 1)) vs |= result[e];
      if (hit(rw, E_PEER_BYTES, 2)) vs |= peer_bytes[e][32*at(rw, E_PEER_BYTES) +: 32];
      if (hit(rw, E_PEER_RECORDS, 2)) vs |= peer_records[e][32*at(rw, E_PEER_RECORDS) +: 32];
      if (hit(rw, E_OWN_BYTES, 2)) vs |= own_bytes[e][32*at(rw, E_OWN_BYTES) +: 32];
      if (hit(rw, E_OWN_RECORDS, 2)) vs |= own_records[e][32*at(rw, E_OWN_RECORDS) +: 32];
      if (hit(rw, E_FRAMES, 2)) vs |= frames[e][32*at(rw, E_FRAMES) +: 32];
      if (hit(rw, E_WIRE_BYTES, 2)) vs |= wire_bytes[e][32*at(rw, E_WIRE_BYTES) +: 32];
      if (hit(rw, E_CREDIT, 2)) vs |= credit[e][32*at(rw, E_CREDIT) +: 32];
      if (hit(rw, E_LATE, 2)) vs |= late[e][32*at(rw, E_LATE) +: 32];
      if (hit(rw, E_PLANS_TRUNCATED, 1)) vs |= truncated[e];
      if (hit(rw, E_PLANS_DROPPED, 1)) vs |= dropped[e];
      if (hit(rw, E_TX_SEGMENTS, 1)) vs |= tx_seg[e];
      if (hit(rw, E_TX_TRANSPORT_ONLY, 1)) vs |= tx_bare[e];
      if (hit(rw, E_RX_SEGMENTS, 1)) vs |= rx_seg[e];
      if (hit(rw, E_RX_TRANSPORT_ONLY, 1)) vs |= rx_bare[e];
      if (hit(rw, E_PEER_DIGEST, 8)) vs |= peer_digest[e][32*at(rw, E_PEER_DIGEST) +: 32];
      if (hit(rw, E_OWN_DIGEST, 8)) vs |= own_digest[e][32*at(rw, E_OWN_DIGEST) +: 32];
      rv_global <= g ? vg : '0; rv_config <= ep ? vc : '0; rv_status <= ep ? vs : '0;
    end
    if (r2) begin s_axil_rdata <= rv_global | rv_config | rv_status; s_axil_rvalid <= 1'b1; end
    if (rst) begin r1 <= 1'b0; r2 <= 1'b0; s_axil_rvalid <= 1'b0; end
  end

  // ---- preload, its HBM writes through register slices ----
  logic         p_awv, p_awr, p_wv, p_wr, p_wl, p_bv, p_br;
  logic [63:0]  p_awa;
  logic [7:0]   p_awl;
  logic [255:0] p_wd;
  logic [31:0]  p_ws;
  logic [1:0]   p_bresp;
  fs_preload preload (.clk, .rst, .s_tdata(s_h2c_tdata), .s_tkeep(s_h2c_tkeep), .s_tlast(s_h2c_tlast),
      .s_tvalid(s_h2c_tvalid), .s_tready(s_h2c_tready), .aw_valid(p_awv), .aw_ready(p_awr), .aw_addr(p_awa),
      .aw_len(p_awl), .w_data(p_wd), .w_strb(p_ws), .w_last(p_wl), .w_valid(p_wv), .w_ready(p_wr),
      .b_valid(p_bv), .b_resp(p_bresp), .b_ready(p_br), .frames(pl_frames), .others(pl_others), .errors(pl_errors));
  fs_skid #(.W(72)) aw_slice (.clk, .rst, .s_data({p_awa, p_awl}), .s_valid(p_awv), .s_ready(p_awr),
      .m_data({m_axi_awaddr, m_axi_awlen}), .m_valid(m_axi_awvalid), .m_ready(m_axi_awready));
  fs_skid #(.W(289)) w_slice (.clk, .rst, .s_data({p_wd, p_ws, p_wl}), .s_valid(p_wv), .s_ready(p_wr),
      .m_data({m_axi_wdata, m_axi_wstrb, m_axi_wlast}), .m_valid(m_axi_wvalid), .m_ready(m_axi_wready));
  fs_skid #(.W(2)) b_slice (.clk, .rst, .s_data(m_axi_bresp), .s_valid(m_axi_bvalid), .s_ready(m_axi_bready),
      .m_data(p_bresp), .m_valid(p_bv), .m_ready(p_br));

  // ---- the endpoints: 0 receiver, 1 sender ----
  // Each endpoint gets its inputs through IN_STAGES registers and returns its status through
  // OUT_STAGES, so nothing crosses from the register block to an endpoint on its own die, or back,
  // in one cycle. Everything an endpoint sees is late by the same IN_STAGES cycles.
  localparam int IN_STAGES = 3, OUT_STAGES = 2;
  typedef struct packed {
    logic         rst, start, pol_we, script_we, script_peer, src_stream;
    logic [63:0]  now, seed, src_total, src_seed, slot_base, slots;
    logic [47:0]  mac;
    logic [31:0]  ip, peer_ip, mask, gateway, run_id, wdata;
    logic [511:0] desc;
    logic [2:0]   mode;
    logic [6:0]   pol_addr, script_addr;
    logic [15:0]  cpb;
    logic [10:0]  src_chunk;
    logic [127:0] tx_key, rx_key;
    logic [95:0]  tx_iv, rx_iv;
    logic [STEPS-1:0]       step_send;
    logic [STEPS-1:0][10:0] step_len;
  } ep_in_t;
  typedef struct packed {
    logic         ready, done, fail, pass;
    logic [3:0]   fail_code, framer_err, decoder_err;
    logic [2:0]   sock_err, tls_err;
    logic [31:0]  result, truncated, dropped, tx_seg, tx_bare, rx_seg, rx_bare;
    logic [63:0]  peer_bytes, peer_records, own_bytes, own_records, frames, wire_bytes, credit, late;
    logic [255:0] peer_digest, own_digest;
  } ep_out_t;
  // the stages start out holding reset (and no pulses), so every endpoint is in reset from the first cycle
  localparam ep_in_t IN_RESET = '{rst: 1'b1, default: '0};
  ep_in_t  ein0 [2];
  ep_in_t  ein [2][1:IN_STAGES] = '{default: IN_RESET};
  ep_out_t eout [2][OUT_STAGES + 1];

  // the link between the endpoints: two register slices each way
  logic [576:0] link [2], mid [2], far [2];
  logic         link_v [2], link_r [2], mid_v [2], mid_r [2], far_v [2], far_r [2];
  // the sender's HBM reads, through three register slices each way: one per die on the way
  logic         ar_v, ar_r, r_v, r_r, ar2_v, ar2_r, r2_v, r2_r, ar3_v, ar3_r, r3_v, r3_r;
  logic [71:0]  ar_d, ar2_d, ar3_d;
  logic [256:0] r_d, r2_d, r3_d;

  for (genvar e = 0; e < 2; e++) begin : ep
    assign ein0[e] = '{rst: ep_rst, start: start[e], pol_we: pol_we[e], script_we: script_we[e],
        script_peer: script_peer[e], src_stream: src_stream, now: now, seed: seed[e], src_total: src_total,
        src_seed: src_seed, slot_base: slot_base, slots: slots, mac: mac[e][47:0], ip: ip[e], peer_ip: peer_ip[e],
        mask: mask[e], gateway: gateway[e], run_id: run_id, wdata: wdata_q, desc: desc, mode: mode,
        pol_addr: pol_addr[e], script_addr: script_addr[e], cpb: cpb[15:0], src_chunk: src_chunk, tx_key: tx_key[e],
        rx_key: rx_key[e], tx_iv: tx_iv[e], rx_iv: rx_iv[e], step_send: step_send[e], step_len: step_len[e]};
    always_ff @(posedge clk) ein[e][1] <= ein0[e];
    for (genvar k = 2; k <= IN_STAGES; k++) begin : in_stage
      always_ff @(posedge clk) ein[e][k] <= ein[e][k - 1];
    end
    for (genvar k = 1; k <= OUT_STAGES; k++) begin : out_stage
      always_ff @(posedge clk) eout[e][k] <= eout[e][k - 1];
    end
    ep_in_t  i;
    ep_out_t o;
    assign i = ein[e][IN_STAGES];
    assign o = eout[e][OUT_STAGES];
    assign {ready[e], done[e], fail[e], pass[e], fail_code[e], framer_err[e], decoder_err[e], sock_err[e], tls_err[e],
            result[e], truncated[e], dropped[e], tx_seg[e], tx_bare[e], rx_seg[e], rx_bare[e], peer_bytes[e],
            peer_records[e], own_bytes[e], own_records[e], frames[e], wire_bytes[e], credit[e], late[e],
            peer_digest[e], own_digest[e]} = o;

    logic [511:0] ld;
    logic [63:0]  lk;
    logic         ll, e_ar_v, e_ar_r, e_r_v, e_r_r, e_r_last;
    logic [63:0]  e_ar_a;
    logic [7:0]   e_ar_l;
    logic [255:0] e_r_d;
    fs_endpoint #(.SENDER(e)) endpoint (.clk, .rst(i.rst), .now(i.now), .mac(i.mac), .ip(i.ip), .peer_ip(i.peer_ip),
        .mask(i.mask), .gateway(i.gateway), .run_id(i.run_id), .desc(i.desc), .mode(i.mode[1:0]), .windows_on(i.mode[2]),
        .seed(i.seed), .pol_we(i.pol_we), .pol_addr(i.pol_addr), .pol_wdata(i.wdata), .cycles_per_byte(i.cpb),
        .src_stream(i.src_stream), .src_total(i.src_total), .src_seed(i.src_seed), .slot_base(i.slot_base),
        .slots(i.slots), .src_chunk(i.src_chunk),
        .ar_valid(e_ar_v), .ar_ready(e_ar_r), .ar_addr(e_ar_a), .ar_len(e_ar_l),
        .r_data(e_r_d), .r_last(e_r_last), .r_valid(e_r_v), .r_ready(e_r_r),
        .tx_key(i.tx_key), .rx_key(i.rx_key), .tx_iv(i.tx_iv), .rx_iv(i.rx_iv), .step_send(i.step_send),
        .step_len(i.step_len), .script_we(i.script_we), .script_peer(i.script_peer), .script_addr(i.script_addr),
        .script_data(i.wdata), .start(i.start), .ready(eout[e][0].ready), .done(eout[e][0].done),
        .fail(eout[e][0].fail), .pass(eout[e][0].pass), .fail_code(eout[e][0].fail_code), .status(eout[e][0].result),
        .peer_bytes(eout[e][0].peer_bytes), .peer_records(eout[e][0].peer_records), .peer_digest(eout[e][0].peer_digest),
        .own_digest(eout[e][0].own_digest), .own_bytes(eout[e][0].own_bytes), .own_records(eout[e][0].own_records),
        .sock_err(eout[e][0].sock_err), .tls_err(eout[e][0].tls_err), .framer_err(eout[e][0].framer_err),
        .decoder_err(eout[e][0].decoder_err), .frames(eout[e][0].frames), .wire_bytes(eout[e][0].wire_bytes),
        .credit(eout[e][0].credit), .late(eout[e][0].late), .plans_truncated(eout[e][0].truncated),
        .plans_dropped(eout[e][0].dropped), .tx_segments(eout[e][0].tx_seg), .tx_transport_only(eout[e][0].tx_bare),
        .rx_segments(eout[e][0].rx_seg), .rx_transport_only(eout[e][0].rx_bare),
        .link_tdata(ld), .link_tkeep(lk), .link_tlast(ll), .link_tvalid(link_v[e]), .link_tready(link_r[e]),
        .peer_tdata(far[1 - e][511:0]), .peer_tkeep(far[1 - e][575:512]), .peer_tlast(far[1 - e][576]),
        .peer_tvalid(far_v[1 - e]), .peer_tready(far_r[1 - e]));
    assign link[e] = {ll, lk, ld};
    fs_skid #(.W(577)) link_a (.clk, .rst(i.rst), .s_data(link[e]), .s_valid(link_v[e]), .s_ready(link_r[e]),
        .m_data(mid[e]), .m_valid(mid_v[e]), .m_ready(mid_r[e]));
    fs_skid #(.W(577)) link_b (.clk, .rst(i.rst), .s_data(mid[e]), .s_valid(mid_v[e]), .s_ready(mid_r[e]),
        .m_data(far[e]), .m_valid(far_v[e]), .m_ready(far_r[e]));
    if (e == 1) begin : g_hbm                       // only the sender's source reads HBM
      assign {ar_d, ar_v} = {e_ar_a, e_ar_l, e_ar_v};
      assign e_ar_r = ar_r;
      assign {e_r_d, e_r_last, e_r_v} = {r3_d, r3_v};
      assign r3_r = e_r_r;
    end else begin : g_no_hbm
      assign {e_ar_r, e_r_v, e_r_last, e_r_d} = '0;
    end
  end
  fs_skid #(.W(72)) ar_a (.clk, .rst, .s_data(ar_d), .s_valid(ar_v), .s_ready(ar_r), .m_data(ar2_d), .m_valid(ar2_v), .m_ready(ar2_r));
  fs_skid #(.W(72)) ar_b (.clk, .rst, .s_data(ar2_d), .s_valid(ar2_v), .s_ready(ar2_r), .m_data(ar3_d), .m_valid(ar3_v), .m_ready(ar3_r));
  fs_skid #(.W(72)) ar_c (.clk, .rst, .s_data(ar3_d), .s_valid(ar3_v), .s_ready(ar3_r),
      .m_data({m_axi_araddr, m_axi_arlen}), .m_valid(m_axi_arvalid), .m_ready(m_axi_arready));
  fs_skid #(.W(257)) r_a (.clk, .rst, .s_data({m_axi_rdata, m_axi_rlast}), .s_valid(m_axi_rvalid), .s_ready(m_axi_rready),
      .m_data(r_d), .m_valid(r_v), .m_ready(r_r));
  fs_skid #(.W(257)) r_b (.clk, .rst, .s_data(r_d), .s_valid(r_v), .s_ready(r_r), .m_data(r2_d), .m_valid(r2_v), .m_ready(r2_r));
  fs_skid #(.W(257)) r_c (.clk, .rst, .s_data(r2_d), .s_valid(r2_v), .s_ready(r2_r), .m_data(r3_d), .m_valid(r3_v), .m_ready(r3_r));
endmodule
