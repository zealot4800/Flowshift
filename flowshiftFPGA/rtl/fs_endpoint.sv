// One FlowShift endpoint (design.md, End-to-end architecture): the same wiring for both roles.
//
//   source ──┬→ CHUNK ─┐                                                  (sender only)
//            └→ bytes ─┼───────────────────────────┐
//   decoder PEER ──────┼→ merge → planner → framer → TLS → socket → TCP/IP → shaper → link out
//   session READY/END ─┘            ↑ control      ↓                       ↑            │
//                               session ← decoder ← TLS ← socket ← TCP/IP ← link in    │
//                                          └→ packer → recovered SHA-256  (receiver only)
//   taps on the link out and in → segment counters (measurement only)
//
// FlowShift lives between the application and TCP: the planner sees only records (its own chunks
// and the peer's DATA), never the TCP engine's own segments. The taps below TCP only count.
// The sender listens on PORT and transmits in direction 1; the receiver opens the connection and
// transmits in direction 0. Configuration comes from registers and must hold for the run.
module fs_endpoint import fs_pkg::*; #(
  parameter bit SENDER = 1'b1,
  parameter logic [15:0] PORT = 16'd9443
) (
  input  logic         clk, rst,
  input  logic [63:0]  now,
  // addresses
  input  logic [47:0]  mac,
  input  logic [31:0]  ip, peer_ip, mask,
  input  logic [31:0]  gateway,             // must lie in the subnet: FNS sends to the gateway any address outside ITS subnet
  // run
  input  logic [31:0]  run_id,
  input  logic [511:0] desc,                // the run descriptor, identical at both ends
  input  logic [1:0]   mode,
  input  logic         windows_on,
  input  logic [63:0]  seed,                // planner draws
  input  logic         pol_we,              // policy table of the direction this endpoint sends
  input  logic [6:0]   pol_addr,
  input  logic [31:0]  pol_wdata,
  input  logic [15:0]  cycles_per_byte,     // the shaper: CYCLES_PER_BYTE for 100 Mb/s
  // workload (the sender's source)
  input  logic         src_stream,
  input  logic [63:0]  src_total, src_seed, slot_base, slots,
  input  logic [10:0]  src_chunk,
  output logic         ar_valid,
  input  logic         ar_ready,
  output logic [63:0]  ar_addr,
  output logic [7:0]   ar_len,
  input  logic [255:0] r_data,
  input  logic         r_last, r_valid,
  output logic         r_ready,
  // TLS keys and handshake script (write-only)
  input  logic [127:0] tx_key, rx_key,
  input  logic [95:0]  tx_iv, rx_iv,
  input  logic [STEPS-1:0]       step_send,
  input  logic [STEPS-1:0][10:0] step_len,
  input  logic         script_we, script_peer,
  input  logic [6:0]   script_addr,
  input  logic [31:0]  script_data,
  // control and outcome
  input  logic         start,               // pulse; start the receiver only once the sender is `ready`
  output logic         ready,               // listening (sender) or connected (receiver)
  output logic         done, fail, pass,
  output logic [3:0]   fail_code,           // SE_*; the module's own code is in its status below
  output logic [31:0]  status,
  output logic [63:0]  peer_bytes, peer_records,
  output logic [255:0] peer_digest, own_digest,
  output logic [63:0]  own_bytes, own_records,
  output logic [2:0]   sock_err, tls_err,
  output logic [3:0]   framer_err, decoder_err,
  output logic [63:0]  frames, wire_bytes, credit,
  output logic [63:0]  late,
  output logic [31:0]  plans_truncated, plans_dropped,
  output logic [31:0]  tx_segments, tx_transport_only, rx_segments, rx_transport_only,
  // the link: paced frames to the peer, and the peer's frames
  output logic [511:0] link_tdata,
  output logic [63:0]  link_tkeep,
  output logic         link_tlast, link_tvalid,
  input  logic         link_tready,
  input  logic [511:0] peer_tdata,
  input  logic [63:0]  peer_tkeep,
  input  logic         peer_tlast, peer_tvalid,
  output logic         peer_tready
);
  localparam bit DIR = SENDER;              // the direction this endpoint transmits

  // The endpoint's own copy of the reset, which synthesis may replicate near its loads; it starts
  // asserted, so nothing runs before the first reset arrives
  (* max_fanout = 1000 *) logic rst_q = 1'b1;
  always_ff @(posedge clk) rst_q <= rst;

  // ---- session ----
  logic        sock_start, sock_close, tls_start, tls_close, ready_pulse, s_end_pulse, pack_flush, planner_finished;
  logic        own_done, se_c_valid, se_c_ready, se_b_last, se_b_valid, se_b_ready;
  logic [6:0]  se_c_kind, dc_kind;
  logic [10:0] se_c_len, dc_len;
  logic [127:0] se_b_data, dc_data;
  logic [15:0] se_b_keep, dc_keep;
  logic        dc_last, dc_valid, dc_ready;
  logic        secure, sent_close, peer_close, s_err, t_err, f_err, d_err, overflow, src_err;
  fs_session session (.clk, .rst(rst_q), .sender(SENDER), .desc, .start, .sock_start, .sock_close, .tls_start, .tls_close,
      .tls_secure(secure), .tls_sent_close(sent_close), .tls_peer_close(peer_close), .ready_pulse,
      .end_pulse(s_end_pulse), .pack_flush, .planner_finished, .own_done, .own_bytes, .own_records, .own_digest,
      .c_valid(se_c_valid), .c_ready(se_c_ready), .c_kind(se_c_kind), .c_len(se_c_len), .b_data(se_b_data),
      .b_keep(se_b_keep), .b_last(se_b_last), .b_valid(se_b_valid), .b_ready(se_b_ready), .r_data(dc_data),
      .r_keep(dc_keep), .r_last(dc_last), .r_valid(dc_valid), .r_ready(dc_ready), .r_kind(dc_kind), .r_len(dc_len),
      .errs({src_err, overflow, d_err, f_err, t_err, s_err}), .done, .fail, .fail_code, .pass, .peer_bytes,
      .peer_records, .peer_digest, .status);

  // ---- source (sender) or recovered stream (receiver) ----
  logic        chunk_valid, src_end;
  logic [10:0] chunk_len;
  logic [127:0] sp_data, g_data, k_data;
  logic [15:0] sp_keep, g_keep, k_keep;
  logic        sp_last, sp_valid, sp_ready, g_last, g_valid, g_ready, k_last, k_valid, k_ready;
  logic [31:0] data_records;
  if (SENDER) begin : g_source
    fs_source source (.clk, .rst(rst_q), .stream(src_stream), .total(src_total), .chunk(src_chunk), .seed(src_seed),
        .slot_base, .slots, .start(ready_pulse), .now, .chunk_valid, .chunk_len, .end_pulse(src_end),
        .p_data(sp_data), .p_keep(sp_keep), .p_last(sp_last), .p_valid(sp_valid), .p_ready(sp_ready),
        .ar_valid, .ar_ready, .ar_addr, .ar_len, .r_data, .r_last, .r_valid, .r_ready,
        .done(own_done), .err(src_err), .digest(own_digest), .bytes(own_bytes), .chunks(own_records), .late);
    assign g_ready = 1'b1;                  // no DATA comes back
    assign {k_valid, k_last, k_data, k_keep} = '0;
  end else begin : g_sink
    assign {chunk_valid, chunk_len, src_end, sp_valid, sp_last, sp_data, sp_keep, src_err, late} = '0;
    assign {ar_valid, ar_addr, ar_len} = '0;
    assign r_ready = 1'b0;
    fs_pack pack (.clk, .rst(rst_q), .i_data(g_data), .i_keep(g_keep), .i_valid(g_valid), .i_ready(g_ready), .flush(pack_flush),
        .o_data(k_data), .o_keep(k_keep), .o_last(k_last), .o_valid(k_valid), .o_ready(k_ready));
    logic finish;
    always_ff @(posedge clk) finish <= k_valid && k_ready && k_last;
    fs_sha256 sink (.clk, .rst(rst_q), .clear(start), .i_data(k_data), .i_keep(k_keep), .i_valid(k_valid), .i_ready(k_ready),
        .finish, .done(own_done), .digest(own_digest), .bytes(own_bytes));
    assign own_records = 64'(data_records);
  end

  // ---- events and planner ----
  logic        peer_valid, tx_ev, rx_ev;
  logic [10:0] peer_len;
  logic [15:0] tx_ip, tx_pay, rx_ip, rx_pay;
  logic        ev_valid, ev_pop, ev_dir;
  logic [2:0]  ev_kind;
  logic [63:0] ev_tick;
  logic [10:0] ev_len;
  fs_merge merge (.clk, .rst(rst_q || start), .now, .dir(DIR), .ready_pulse, .end_pulse(SENDER ? src_end : s_end_pulse),
      .chunk_valid, .chunk_len, .peer_valid, .peer_len, .tx_valid(1'b0), .tx_ip_len(16'd0), .tx_payload(16'd0),
      .rx_valid(1'b0), .rx_ip_len(16'd0), .rx_payload(16'd0),   // no TCP-level events: see above
      .ev_valid, .ev_kind, .ev_tick, .ev_len, .ev_dir,
      .ev_pop, .overflow, .high_water());

  logic        d_valid, d_ready, d_dummy;
  logic [3:0]  d_count;
  logic [10:0] d_first, d_rest, d_len;
  fs_planner planner (.clk, .rst(rst_q || start), .dir(DIR), .mode, .windows_on, .seed, .pol_we, .pol_addr, .pol_wdata, .now,
      .ev_valid, .ev_pop, .ev_kind, .ev_tick, .ev_len, .ev_dir, .out_valid(d_valid), .out_ready(d_ready),
      .out_dummy(d_dummy), .out_gap(), .out_tick(), .out_chunk(), .out_count(d_count), .out_first(d_first),
      .out_rest(d_rest), .out_price(), .out_len(d_len), .out_paid(), .idle(), .wake(), .finished(planner_finished),
      .credit, .plans_truncated, .plans_dropped);

  // ---- records ----
  logic [127:0] pr_data, tp_data;
  logic [15:0]  pr_keep, tp_keep;
  logic         pr_last, pr_valid, pr_ready, m_valid, m_ready;
  logic [10:0]  m_plain, m_first, m_rest, tp_len;
  logic [3:0]   m_count;
  logic         tp_last, tp_valid, tp_ready;
  fs_framer framer (.clk, .rst(rst_q || start), .run_id, .d_valid, .d_ready, .d_dummy, .d_count, .d_first, .d_rest, .d_len,
      .c_valid(se_c_valid), .c_ready(se_c_ready), .c_kind(se_c_kind), .c_len(se_c_len),
      .p_data(sp_data), .p_keep(sp_keep), .p_last(sp_last), .p_valid(sp_valid), .p_ready(sp_ready),
      .b_data(se_b_data), .b_keep(se_b_keep), .b_last(se_b_last), .b_valid(se_b_valid), .b_ready(se_b_ready),
      .r_data(pr_data), .r_keep(pr_keep), .r_last(pr_last), .r_valid(pr_valid), .r_ready(pr_ready),
      .m_valid, .m_ready, .m_kind(), .m_plain, .m_count, .m_first, .m_rest, .err(f_err), .err_code(framer_err), .records());
  fs_restore decoder (.clk, .rst(rst_q || start), .run_id, .i_data(tp_data), .i_keep(tp_keep), .i_last(tp_last),
      .i_valid(tp_valid), .i_ready(tp_ready), .i_len(tp_len), .g_data, .g_keep, .g_last, .g_valid, .g_ready,
      .c_data(dc_data), .c_keep(dc_keep), .c_last(dc_last), .c_valid(dc_valid), .c_ready(dc_ready), .c_kind(dc_kind),
      .c_len(dc_len), .peer_valid, .peer_len, .err(d_err), .err_code(decoder_err), .err_seq(),
      .data_records, .dummy_records(), .genuine_bytes());

  // ---- TLS ----
  logic         plan_valid, plan_ready, s_last, s_valid, s_ready, c_valid, c_ready;
  logic [3:0]   plan_count;
  logic [10:0]  plan_first, plan_rest;
  logic [127:0] s_data, c_data;
  logic [15:0]  s_keep, c_keep;
  fs_tls tls (.clk, .rst(rst_q), .tx_key, .rx_key, .tx_iv, .rx_iv, .step_send, .step_len, .script_we, .script_peer,
      .script_addr, .script_data, .start(tls_start), .close(tls_close), .secure, .sent_close, .peer_close,
      .err(t_err), .err_code(tls_err), .tx_records(), .rx_records(), .m_valid, .m_ready, .m_plain, .m_count,
      .m_first, .m_rest, .p_data(pr_data), .p_keep(pr_keep), .p_last(pr_last), .p_valid(pr_valid), .p_ready(pr_ready),
      .s_plan_valid(plan_valid), .s_plan_ready(plan_ready), .s_count(plan_count), .s_first(plan_first),
      .s_rest(plan_rest), .s_data, .s_keep, .s_last, .s_valid, .s_ready, .c_data, .c_keep, .c_valid, .c_ready,
      .d_data(tp_data), .d_keep(tp_keep), .d_last(tp_last), .d_valid(tp_valid), .d_ready(tp_ready), .d_len(tp_len));

  // ---- socket adapter and TCP/IP ----
  logic [511:0] tx_d, atx_d, arx_d;
  logic [63:0]  tx_k, atx_k, arx_k;
  logic         tx_l, tx_v, tx_r, atx_l, atx_v, atx_r, arx_l, arx_v, arx_r;
  logic         lq_v, lq_r, lp_v, lp_r, oq_v, oq_r, op_v, op_r, cq_v, cq_r, nt_v, nt_r, rq_v, rq_r, rm_v, rm_r;
  logic         tm_v, tm_r, ts_v, ts_r, aq_v, aq_r, ap_v, ap_r, ap_hit;
  logic [15:0]  lq_d, cq_d, rm_d;
  logic [7:0]   lp_d;
  logic [47:0]  oq_d;
  logic [71:0]  op_d;
  logic [87:0]  nt_d;
  logic [31:0]  rq_d, tm_d, aq_ip;
  logic [63:0]  ts_d;
  fs_tcpip stack (.clk, .rst(rst_q), .mac, .ip, .mask, .gateway,
      .rx_tdata(peer_tdata), .rx_tkeep(peer_tkeep), .rx_tlast(peer_tlast), .rx_tvalid(peer_tvalid), .rx_tready(peer_tready),
      .tx_tdata(tx_d), .tx_tkeep(tx_k), .tx_tlast(tx_l), .tx_tvalid(tx_v), .tx_tready(tx_r),
      .listen_req_valid(lq_v), .listen_req_ready(lq_r), .listen_req_data(lq_d), .listen_rsp_valid(lp_v),
      .listen_rsp_ready(lp_r), .listen_rsp_data(lp_d), .open_req_valid(oq_v), .open_req_ready(oq_r),
      .open_req_data(oq_d), .open_rsp_valid(op_v), .open_rsp_ready(op_r), .open_rsp_data(op_d),
      .close_req_valid(cq_v), .close_req_ready(cq_r), .close_req_data(cq_d), .notif_valid(nt_v), .notif_ready(nt_r),
      .notif_data(nt_d), .rd_req_valid(rq_v), .rd_req_ready(rq_r), .rd_req_data(rq_d), .rx_meta_valid(rm_v),
      .rx_meta_ready(rm_r), .rx_meta_data(rm_d), .app_rx_tdata(arx_d), .app_rx_tkeep(arx_k), .app_rx_tlast(arx_l),
      .app_rx_tvalid(arx_v), .app_rx_tready(arx_r), .tx_meta_valid(tm_v), .tx_meta_ready(tm_r), .tx_meta_data(tm_d),
      .tx_stat_valid(ts_v), .tx_stat_ready(ts_r), .tx_stat_data(ts_d), .app_tx_tdata(atx_d), .app_tx_tkeep(atx_k),
      .app_tx_tlast(atx_l), .app_tx_tvalid(atx_v), .app_tx_tready(atx_r), .arp_req_valid(aq_v), .arp_req_ready(aq_r),
      .arp_req_ip(aq_ip), .arp_rsp_valid(ap_v), .arp_rsp_ready(ap_r), .arp_rsp_hit(ap_hit), .sessions(),
      .buffer_err());
  fs_socket socket (.clk, .rst(rst_q), .listen_mode(SENDER), .port(PORT), .peer_ip, .start(sock_start), .close(sock_close),
      .ready, .connected(), .peer_closed(), .sid(), .err(s_err), .err_code(sock_err), .tx_writes(), .tx_retries(), .rx_bytes(),
      .arp_req_valid(aq_v), .arp_req_ready(aq_r), .arp_req_ip(aq_ip), .arp_rsp_valid(ap_v), .arp_rsp_ready(ap_r),
      .arp_rsp_hit(ap_hit), .listen_req_valid(lq_v), .listen_req_ready(lq_r), .listen_req_data(lq_d),
      .listen_rsp_valid(lp_v), .listen_rsp_ready(lp_r), .listen_rsp_data(lp_d), .open_req_valid(oq_v),
      .open_req_ready(oq_r), .open_req_data(oq_d), .open_rsp_valid(op_v), .open_rsp_ready(op_r), .open_rsp_data(op_d),
      .close_req_valid(cq_v), .close_req_ready(cq_r), .close_req_data(cq_d), .notif_valid(nt_v), .notif_ready(nt_r),
      .notif_data(nt_d), .rd_req_valid(rq_v), .rd_req_ready(rq_r), .rd_req_data(rq_d), .rx_meta_valid(rm_v),
      .rx_meta_ready(rm_r), .rx_meta_data(rm_d), .rx_tdata(arx_d), .rx_tkeep(arx_k), .rx_tlast(arx_l),
      .rx_tvalid(arx_v), .rx_tready(arx_r), .tx_meta_valid(tm_v), .tx_meta_ready(tm_r), .tx_meta_data(tm_d),
      .tx_stat_valid(ts_v), .tx_stat_ready(ts_r), .tx_stat_data(ts_d), .tx_tdata(atx_d), .tx_tkeep(atx_k),
      .tx_tlast(atx_l), .tx_tvalid(atx_v), .tx_tready(atx_r),
      .s_plan_valid(plan_valid), .s_plan_ready(plan_ready), .s_count(plan_count), .s_first(plan_first), .s_rest(plan_rest),
      .s_data, .s_keep, .s_last, .s_valid, .s_ready, .r_data(c_data), .r_keep(c_keep), .r_valid(c_valid), .r_ready(c_ready));

  // ---- the link: shaper out, and a tap on each direction for the counters ----
  // a register slice, so the shaper's pacing decision never reaches into the TCP engine's output registers
  logic [511:0] sx_d;
  logic [63:0]  sx_k;
  logic         sx_l, sx_v, sx_r;
  fs_skid #(.W(577)) tx_slice (.clk, .rst(rst_q), .s_data({tx_l, tx_k, tx_d}), .s_valid(tx_v), .s_ready(tx_r),
      .m_data({sx_l, sx_k, sx_d}), .m_valid(sx_v), .m_ready(sx_r));
  fs_shaper shaper (.clk, .rst(rst_q), .cycles_per_byte, .dst(16'h1 << (CMAC_DST_BASE + 32'(SENDER))), .now,
      .s_tdata(sx_d), .s_tkeep(sx_k), .s_tlast(sx_l), .s_tvalid(sx_v), .s_tready(sx_r), .m_tdata(link_tdata),
      .m_tkeep(link_tkeep), .m_tlast(link_tlast), .m_tvalid(link_tvalid), .m_tuser_size(), .m_tuser_src(),
      .m_tuser_dst(), .m_tready(link_tready), .frames, .wire_bytes);
  localparam logic [15:0] MY_PORT = SENDER ? PORT : 16'd0, PEER_PORT = SENDER ? 16'd0 : PORT;   // 0: any
  fs_tap tx_tap (.clk, .rst(rst_q), .dir(DIR), .src_ip(ip), .dst_ip(peer_ip), .src_port(MY_PORT), .dst_port(PEER_PORT),
      .tdata(link_tdata), .tkeep(link_tkeep), .tlast(link_tlast), .tvalid(link_tvalid), .tready(link_tready),
      .ev_valid(tx_ev), .ev_dir(), .ev_ip_len(tx_ip), .ev_payload(tx_pay), .ev_seq(), .ev_flags(), .matched(), .others());
  fs_tap rx_tap (.clk, .rst(rst_q), .dir(!DIR), .src_ip(peer_ip), .dst_ip(ip), .src_port(PEER_PORT), .dst_port(MY_PORT),
      .tdata(peer_tdata), .tkeep(peer_tkeep), .tlast(peer_tlast), .tvalid(peer_tvalid), .tready(peer_tready),
      .ev_valid(rx_ev), .ev_dir(), .ev_ip_len(rx_ip), .ev_payload(rx_pay), .ev_seq(), .ev_flags(), .matched(), .others());
  always_ff @(posedge clk) begin
    if (rst_q || start) begin
      tx_segments <= '0; tx_transport_only <= '0; rx_segments <= '0; rx_transport_only <= '0;
    end else begin
      if (tx_ev) begin tx_segments <= tx_segments + 32'd1; if (tx_pay == 0) tx_transport_only <= tx_transport_only + 32'd1; end
      if (rx_ev) begin rx_segments <= rx_segments + 32'd1; if (rx_pay == 0) rx_transport_only <= rx_transport_only + 32'd1; end
    end
  end
endmodule
