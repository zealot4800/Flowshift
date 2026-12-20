// Glue around the FNS cores of one endpoint (design.md, Hardware interfaces and memory):
//   fs_merge2   two packet streams into one, switching only between packets
//   fs_txstore  the TCP engine's transmit buffer in UltraRAM, for retransmissions
// Streams are 512-bit, first byte in lane 0, as the FNS cores use them.

// Input 0 goes first when both have a packet waiting; a packet is never interrupted.
module fs_merge2 #(parameter int W = 512) (
  input  logic           clk, rst,
  input  logic [W-1:0]   s0_tdata, s1_tdata,
  input  logic [W/8-1:0] s0_tkeep, s1_tkeep,
  input  logic           s0_tlast, s1_tlast, s0_tvalid, s1_tvalid,
  output logic           s0_tready, s1_tready,
  output logic [W-1:0]   m_tdata,
  output logic [W/8-1:0] m_tkeep,
  output logic           m_tlast, m_tvalid,
  input  logic           m_tready
);
  logic busy, sel;                                    // a packet from input `sel` is under way
  wire  pick = busy ? sel : !s0_tvalid;
  assign m_tvalid  = pick ? s1_tvalid : s0_tvalid;
  assign m_tdata   = pick ? s1_tdata : s0_tdata;
  assign m_tkeep   = pick ? s1_tkeep : s0_tkeep;
  assign m_tlast   = pick ? s1_tlast : s0_tlast;
  assign s0_tready = !pick && m_tready;
  assign s1_tready = pick && m_tready;
  always_ff @(posedge clk) begin
    if (rst) busy <= 1'b0;
    else if (m_tvalid && m_tready) begin busy <= !m_tlast; sel <= pick; end
  end
endmodule

// Transmit buffer. The TCP engine writes each segment's bytes with a write command and expects one
// status per command; it reads them back only to retransmit. Commands are FNS mmCmd, first field
// lowest: {rsvd[71:68], tag[67:64], saddr[63:32], drr, eof, dsa[29:24], type, bbt[22:0]}; status is
// {okay, slverr, decerr, interr, tag[3:0]}. Addresses may be any byte. It writes a byte per cycle
// (1.8 Gb/s) and reads 8 bytes per 14 cycles (1.0 Gb/s), ten times the link rate.
module fs_txstore #(
  parameter int BYTES = 1048576                       // 16 sessions x 64 KiB (TCP_STACK_MAX_SESSIONS, WINDOW_BITS)
) (
  input  logic         clk, rst,
  input  logic         wcmd_valid,
  output logic         wcmd_ready,
  input  logic [71:0]  wcmd_data,
  input  logic [511:0] w_tdata,
  input  logic [63:0]  w_tkeep,
  input  logic         w_tlast, w_tvalid,
  output logic         w_tready,
  output logic         wsts_valid,
  input  logic         wsts_ready,
  output logic [7:0]   wsts_data,
  input  logic         rcmd_valid,
  output logic         rcmd_ready,
  input  logic [71:0]  rcmd_data,
  output logic [511:0] r_tdata,
  output logic [63:0]  r_tkeep,
  output logic         r_tlast, r_tvalid,
  input  logic         r_tready,
  output logic         err                            // a command outside the buffer
);
  localparam int WORDS = BYTES / 8, AW = $clog2(WORDS);
  (* ram_style = "ultra" *) logic [63:0] mem [WORDS];
  logic        we;
  logic [AW-1:0] wa, ra;
  logic [7:0]  wbe, wbyte;
  // The read: the UltraRAM output register and three more Vivado moves into the cascade, then one
  // kept in the fabric after the column multiplexer. Data is in rq3 five cycles after ra.
  logic [63:0] rq, rp [3];
  (* dont_touch = "true" *) logic [63:0] rq3;
  always_ff @(posedge clk) begin
    if (we) for (int b = 0; b < 8; b++) if (wbe[b]) mem[wa][8*b +: 8] <= wbyte;
    rq <= mem[ra];
    rp[0] <= rq; rp[1] <= rp[0]; rp[2] <= rp[1];
    rq3 <= rp[2];
  end

  // ---- writes ----
  typedef enum logic [1:0] {W_CMD, W_DATA, W_STS} wstate_t;
  wstate_t     ws;
  logic [31:0] waddr;
  logic [22:0] wrem;
  logic [3:0]  wtag;
  logic [511:0] wbeat;
  logic [6:0]  wn, wi;
  logic        whas;
  assign wcmd_ready = ws == W_CMD;
  assign w_tready   = ws == W_DATA && !whas && wrem != 0;
  assign wsts_valid = ws == W_STS;
  assign wsts_data  = {1'b1, 3'b000, wtag};

  // ---- reads ----
  typedef enum logic [1:0] {R_CMD, R_FETCH, R_BYTES} rstate_t;
  rstate_t     rs;
  logic [31:0] raddr;
  logic [22:0] rrem;
  logic [2:0]  rwait;
  logic [63:0] rword;
  logic [511:0] obuf;
  logic [6:0]  on;
  assign rcmd_ready = rs == R_CMD;
  wire   r_free = !r_tvalid || r_tready;

  always_ff @(posedge clk) begin
    we <= 1'b0;
    if (r_tvalid && r_tready) r_tvalid <= 1'b0;
    if (rst) begin
      ws <= W_CMD; rs <= R_CMD; whas <= 1'b0; err <= 1'b0; on <= '0; r_tvalid <= 1'b0;
    end else begin
      case (ws)
        W_CMD: if (wcmd_valid) begin
          waddr <= wcmd_data[63:32]; wrem <= wcmd_data[22:0]; wtag <= wcmd_data[67:64];
          if (64'(wcmd_data[63:32]) + 64'(wcmd_data[22:0]) > BYTES) err <= 1'b1;
          ws <= wcmd_data[22:0] == 0 ? W_STS : W_DATA;
        end
        W_DATA: begin
          if (w_tvalid && w_tready) begin
            wbeat <= w_tdata; wn <= 7'($countones(w_tkeep));   // assigned, so 64 stays 64
            wi <= '0; whas <= 1'b1;
          end
          if (whas) begin                             // one byte into the buffer
            we <= 1'b1; wa <= waddr[AW+2:3]; wbe <= 8'h01 << waddr[2:0]; wbyte <= wbeat[8*wi +: 8];
            waddr <= waddr + 1; wrem <= wrem - 1; wi <= wi + 7'd1;
            if (wi + 7'd1 == wn || wrem == 1) whas <= 1'b0;
            if (wrem == 1) ws <= W_STS;
          end
        end
        default: if (wsts_ready) ws <= W_CMD;         // W_STS
      endcase

      case (rs)
        R_CMD: if (rcmd_valid) begin
          raddr <= rcmd_data[63:32]; rrem <= rcmd_data[22:0];
          if (64'(rcmd_data[63:32]) + 64'(rcmd_data[22:0]) > BYTES) err <= 1'b1;
          if (rcmd_data[22:0] != 0) begin ra <= rcmd_data[AW+34:35]; rwait <= 3'd5; rs <= R_FETCH; end
        end
        R_FETCH: if (rwait == 0) begin rword <= rq3; rs <= R_BYTES; end else rwait <= rwait - 3'd1;
        default: begin                                // R_BYTES: bytes of rword into the output beat
          if (on != 64 && rrem != 0) begin
            obuf[8*on +: 8] <= rword[8*raddr[2:0] +: 8];
            on <= on + 7'd1; raddr <= raddr + 1; rrem <= rrem - 1;
            if (raddr[2:0] == 3'd7 && rrem != 1) begin ra <= (raddr[AW+2:3] + 1'b1); rwait <= 3'd5; rs <= R_FETCH; end
          end
          if (r_free && on != 0 && (on == 64 || rrem == 0)) begin
            r_tdata <= obuf; r_tkeep <= on == 64 ? '1 : (64'(1) << on) - 64'(1); r_tlast <= rrem == 0;
            r_tvalid <= 1'b1; on <= '0; obuf <= '0;
            if (rrem == 0) rs <= R_CMD;
          end
        end
      endcase
    end
  end
endmodule

// One endpoint's TCP/IP stack: the FNS cores ip_handler, arp_server_subnet, mac_ip_encode, toe and
// hash_table (built by fpga/fns_ip.sh), with the receive bypass FIFO, the transmit buffer and the
// merge of IP and ARP frames. ICMP, UDP, IPv6 and RoCE frames are dropped. Addresses come in as
// written (10.10.0.1 is 32'h0A0A0001); the cores take them in packet byte order.
module fs_tcpip (
  input  logic         clk, rst,
  input  logic [47:0]  mac,
  input  logic [31:0]  ip, mask, gateway,
  // Ethernet frames, without FCS
  input  logic [511:0] rx_tdata,
  input  logic [63:0]  rx_tkeep,
  input  logic         rx_tlast, rx_tvalid,
  output logic         rx_tready,
  output logic [511:0] tx_tdata,
  output logic [63:0]  tx_tkeep,
  output logic         tx_tlast, tx_tvalid,
  input  logic         tx_tready,
  // TCP engine application interface (fs_socket's engine side)
  input  logic         listen_req_valid,
  output logic         listen_req_ready,
  input  logic [15:0]  listen_req_data,
  output logic         listen_rsp_valid,
  input  logic         listen_rsp_ready,
  output logic [7:0]   listen_rsp_data,
  input  logic         open_req_valid,
  output logic         open_req_ready,
  input  logic [47:0]  open_req_data,
  output logic         open_rsp_valid,
  input  logic         open_rsp_ready,
  output logic [71:0]  open_rsp_data,
  input  logic         close_req_valid,
  output logic         close_req_ready,
  input  logic [15:0]  close_req_data,
  output logic         notif_valid,
  input  logic         notif_ready,
  output logic [87:0]  notif_data,
  input  logic         rd_req_valid,
  output logic         rd_req_ready,
  input  logic [31:0]  rd_req_data,
  output logic         rx_meta_valid,
  input  logic         rx_meta_ready,
  output logic [15:0]  rx_meta_data,
  output logic [511:0] app_rx_tdata,
  output logic [63:0]  app_rx_tkeep,
  output logic         app_rx_tlast, app_rx_tvalid,
  input  logic         app_rx_tready,
  input  logic         tx_meta_valid,
  output logic         tx_meta_ready,
  input  logic [31:0]  tx_meta_data,
  output logic         tx_stat_valid,
  input  logic         tx_stat_ready,
  output logic [63:0]  tx_stat_data,
  input  logic [511:0] app_tx_tdata,
  input  logic [63:0]  app_tx_tkeep,
  input  logic         app_tx_tlast, app_tx_tvalid,
  output logic         app_tx_tready,
  // ARP resolution of a peer (a miss sends an ARP request; ask again until it hits)
  input  logic         arp_req_valid,
  output logic         arp_req_ready,
  input  logic [31:0]  arp_req_ip,
  output logic         arp_rsp_valid,
  input  logic         arp_rsp_ready,
  output logic         arp_rsp_hit,
  // status
  output logic [15:0]  sessions,
  output logic         buffer_err
);
  function automatic logic [31:0] lanes32(input logic [31:0] v); return {v[7:0], v[15:8], v[23:16], v[31:24]}; endfunction
  function automatic logic [47:0] lanes48(input logic [47:0] v);
    return {v[7:0], v[15:8], v[23:16], v[31:24], v[39:32], v[47:40]};
  endfunction
  wire rst_n = !rst;

  // receive: frames -> ip_handler -> ARP and TCP
  logic [511:0] arp_rx_d, tcp_rx_d;
  logic [63:0]  arp_rx_k, tcp_rx_k;
  logic         arp_rx_l, arp_rx_v, arp_rx_r, tcp_rx_l, tcp_rx_v, tcp_rx_r;
  ip_handler iph (.ap_clk(clk), .ap_rst_n(rst_n), .myIpAddress(lanes32(ip)),
    .s_axis_raw_TDATA(rx_tdata), .s_axis_raw_TKEEP(rx_tkeep), .s_axis_raw_TSTRB(rx_tkeep), .s_axis_raw_TLAST(rx_tlast),
    .s_axis_raw_TVALID(rx_tvalid), .s_axis_raw_TREADY(rx_tready),
    .m_axis_arp_TDATA(arp_rx_d), .m_axis_arp_TKEEP(arp_rx_k), .m_axis_arp_TSTRB(), .m_axis_arp_TLAST(arp_rx_l),
    .m_axis_arp_TVALID(arp_rx_v), .m_axis_arp_TREADY(arp_rx_r),
    .m_axis_tcp_TDATA(tcp_rx_d), .m_axis_tcp_TKEEP(tcp_rx_k), .m_axis_tcp_TSTRB(), .m_axis_tcp_TLAST(tcp_rx_l),
    .m_axis_tcp_TVALID(tcp_rx_v), .m_axis_tcp_TREADY(tcp_rx_r),
    .m_axis_icmp_TDATA(), .m_axis_icmp_TKEEP(), .m_axis_icmp_TSTRB(), .m_axis_icmp_TLAST(), .m_axis_icmp_TVALID(),
    .m_axis_icmp_TREADY(1'b1),
    .m_axis_icmpv6_TDATA(), .m_axis_icmpv6_TKEEP(), .m_axis_icmpv6_TSTRB(), .m_axis_icmpv6_TLAST(),
    .m_axis_icmpv6_TVALID(), .m_axis_icmpv6_TREADY(1'b1),
    .m_axis_ipv6udp_TDATA(), .m_axis_ipv6udp_TKEEP(), .m_axis_ipv6udp_TSTRB(), .m_axis_ipv6udp_TLAST(),
    .m_axis_ipv6udp_TVALID(), .m_axis_ipv6udp_TREADY(1'b1),
    .m_axis_udp_TDATA(), .m_axis_udp_TKEEP(), .m_axis_udp_TSTRB(), .m_axis_udp_TLAST(), .m_axis_udp_TVALID(),
    .m_axis_udp_TREADY(1'b1),
    .m_axis_roce_TDATA(), .m_axis_roce_TKEEP(), .m_axis_roce_TSTRB(), .m_axis_roce_TLAST(), .m_axis_roce_TVALID(),
    .m_axis_roce_TREADY(1'b1));

  // ARP: answers requests, resolves the MAC/IP encoder's lookups
  logic [511:0] arp_tx_d, ip_tx_d, mie_d;
  logic [63:0]  arp_tx_k, ip_tx_k, mie_k;
  logic         arp_tx_l, arp_tx_v, arp_tx_r, ip_tx_l, ip_tx_v, ip_tx_r, mie_l, mie_v, mie_r;
  logic [31:0]  lup_req_d;
  logic [55:0]  lup_rsp_d, host_rsp;              // {hit[7:0], MAC}
  assign arp_rsp_hit = host_rsp[48];
  logic         lup_req_v, lup_req_r, lup_rsp_v, lup_rsp_r;
  arp_server_subnet arp (.ap_clk(clk), .ap_rst_n(rst_n), .myMacAddress(lanes48(mac)), .myIpAddress(lanes32(ip)),
    .s_axis_TDATA(arp_rx_d), .s_axis_TKEEP(arp_rx_k), .s_axis_TSTRB(arp_rx_k), .s_axis_TLAST(arp_rx_l),
    .s_axis_TVALID(arp_rx_v), .s_axis_TREADY(arp_rx_r),
    .m_axis_TDATA(arp_tx_d), .m_axis_TKEEP(arp_tx_k), .m_axis_TSTRB(), .m_axis_TLAST(arp_tx_l),
    .m_axis_TVALID(arp_tx_v), .m_axis_TREADY(arp_tx_r),
    .s_axis_arp_lookup_request_TDATA(lup_req_d), .s_axis_arp_lookup_request_TVALID(lup_req_v),
    .s_axis_arp_lookup_request_TREADY(lup_req_r),
    .m_axis_arp_lookup_reply_TDATA(lup_rsp_d), .m_axis_arp_lookup_reply_TVALID(lup_rsp_v),
    .m_axis_arp_lookup_reply_TREADY(lup_rsp_r),
    .s_axis_host_arp_lookup_request_TDATA(lanes32(arp_req_ip)), .s_axis_host_arp_lookup_request_TVALID(arp_req_valid),
    .s_axis_host_arp_lookup_request_TREADY(arp_req_ready),
    .m_axis_host_arp_lookup_reply_TDATA(host_rsp), .m_axis_host_arp_lookup_reply_TVALID(arp_rsp_valid),
    .m_axis_host_arp_lookup_reply_TREADY(arp_rsp_ready),
    .regRequestCount(), .regRequestCount_ap_vld(), .regReplyCount(), .regReplyCount_ap_vld());

  // transmit: TCP engine IP packets -> MAC/IP encoder -> merged with ARP frames
  mac_ip_encode mie (.ap_clk(clk), .ap_rst_n(rst_n), .myMacAddress(lanes48(mac)), .regSubNetMask(lanes32(mask)),
    .regDefaultGateway(lanes32(gateway)),
    .s_axis_ip_TDATA(ip_tx_d), .s_axis_ip_TKEEP(ip_tx_k), .s_axis_ip_TSTRB(ip_tx_k), .s_axis_ip_TLAST(ip_tx_l),
    .s_axis_ip_TVALID(ip_tx_v), .s_axis_ip_TREADY(ip_tx_r),
    .m_axis_ip_TDATA(mie_d), .m_axis_ip_TKEEP(mie_k), .m_axis_ip_TSTRB(), .m_axis_ip_TLAST(mie_l),
    .m_axis_ip_TVALID(mie_v), .m_axis_ip_TREADY(mie_r),
    .m_axis_arp_lookup_request_TDATA(lup_req_d), .m_axis_arp_lookup_request_TVALID(lup_req_v),
    .m_axis_arp_lookup_request_TREADY(lup_req_r),
    .s_axis_arp_lookup_reply_TDATA(lup_rsp_d), .s_axis_arp_lookup_reply_TVALID(lup_rsp_v),
    .s_axis_arp_lookup_reply_TREADY(lup_rsp_r));
  fs_merge2 out (.clk, .rst, .s0_tdata(arp_tx_d), .s0_tkeep(arp_tx_k), .s0_tlast(arp_tx_l), .s0_tvalid(arp_tx_v),
    .s0_tready(arp_tx_r), .s1_tdata(mie_d), .s1_tkeep(mie_k), .s1_tlast(mie_l), .s1_tvalid(mie_v), .s1_tready(mie_r),
    .m_tdata(tx_tdata), .m_tkeep(tx_tkeep), .m_tlast(tx_tlast), .m_tvalid(tx_tvalid), .m_tready(tx_tready));

  // TCP engine with its session table, receive bypass FIFO and transmit buffer
  logic [95:0]  lup_q;   logic [119:0] lup_a;  logic [143:0] upd_q;  logic [151:0] upd_a;
  logic         lup_q_v, lup_q_r, lup_a_v, lup_a_r, upd_q_v, upd_q_r, upd_a_v, upd_a_r;
  hash_table ht (.ap_clk(clk), .ap_rst_n(rst_n),
    .s_axis_lup_req_TDATA(lup_q), .s_axis_lup_req_TVALID(lup_q_v), .s_axis_lup_req_TREADY(lup_q_r),
    .s_axis_upd_req_TDATA(upd_q), .s_axis_upd_req_TVALID(upd_q_v), .s_axis_upd_req_TREADY(upd_q_r),
    .m_axis_lup_rsp_TDATA(lup_a), .m_axis_lup_rsp_TVALID(lup_a_v), .m_axis_lup_rsp_TREADY(lup_a_r),
    .m_axis_upd_rsp_TDATA(upd_a), .m_axis_upd_rsp_TVALID(upd_a_v), .m_axis_upd_rsp_TREADY(upd_a_r),
    .regInsertFailureCount());

  logic [511:0] rxw_d, rxr_d, txw_d, txr_d;
  logic [63:0]  rxw_k, rxr_k, txw_k, txr_k;
  logic         rxw_l, rxw_v, rxw_r, rxr_l, rxr_v, rxr_r, txw_l, txw_v, txw_r, txr_l, txr_v, txr_r;
  logic [71:0]  wcmd, rcmd;
  logic [7:0]   wsts;
  logic         wcmd_v, wcmd_r, rcmd_v, rcmd_r, wsts_v, wsts_r;
  logic [15:0]  rx_count, rx_count_q, rx_count_q2;
  always_ff @(posedge clk) begin rx_count_q <= rx_count; rx_count_q2 <= rx_count_q; end
  fs_fifo #(.W(512), .DEPTH(1024)) rx_buffer (.clk, .rst, .s_tdata(rxw_d), .s_tkeep(rxw_k), .s_tlast(rxw_l),
    .s_tvalid(rxw_v), .s_tready(rxw_r), .m_tdata(rxr_d), .m_tkeep(rxr_k), .m_tlast(rxr_l), .m_tvalid(rxr_v),
    .m_tready(rxr_r), .count(rx_count));
  fs_txstore tx_buffer (.clk, .rst, .wcmd_valid(wcmd_v), .wcmd_ready(wcmd_r), .wcmd_data(wcmd), .w_tdata(txw_d),
    .w_tkeep(txw_k), .w_tlast(txw_l), .w_tvalid(txw_v), .w_tready(txw_r), .wsts_valid(wsts_v), .wsts_ready(wsts_r),
    .wsts_data(wsts), .rcmd_valid(rcmd_v), .rcmd_ready(rcmd_r), .rcmd_data(rcmd), .r_tdata(txr_d), .r_tkeep(txr_k),
    .r_tlast(txr_l), .r_tvalid(txr_v), .r_tready(txr_r), .err(buffer_err));

  toe engine (.ap_clk(clk), .ap_rst_n(rst_n), .myIpAddress(lanes32(ip)), .axis_data_count(rx_count_q2),
    .axis_max_data_count(16'd1024), .regSessionCount(sessions), .regSessionCount_ap_vld(),
    .s_axis_tcp_data_TDATA(tcp_rx_d), .s_axis_tcp_data_TKEEP(tcp_rx_k), .s_axis_tcp_data_TSTRB(tcp_rx_k),
    .s_axis_tcp_data_TLAST(tcp_rx_l), .s_axis_tcp_data_TVALID(tcp_rx_v), .s_axis_tcp_data_TREADY(tcp_rx_r),
    .m_axis_tcp_data_TDATA(ip_tx_d), .m_axis_tcp_data_TKEEP(ip_tx_k), .m_axis_tcp_data_TSTRB(),
    .m_axis_tcp_data_TLAST(ip_tx_l), .m_axis_tcp_data_TVALID(ip_tx_v), .m_axis_tcp_data_TREADY(ip_tx_r),
    .m_axis_rxwrite_data_TDATA(rxw_d), .m_axis_rxwrite_data_TKEEP(rxw_k), .m_axis_rxwrite_data_TSTRB(),
    .m_axis_rxwrite_data_TLAST(rxw_l), .m_axis_rxwrite_data_TVALID(rxw_v), .m_axis_rxwrite_data_TREADY(rxw_r),
    .s_axis_rxread_data_TDATA(rxr_d), .s_axis_rxread_data_TKEEP(rxr_k), .s_axis_rxread_data_TSTRB(rxr_k),
    .s_axis_rxread_data_TLAST(rxr_l), .s_axis_rxread_data_TVALID(rxr_v), .s_axis_rxread_data_TREADY(rxr_r),
    .m_axis_txwrite_cmd_TDATA(wcmd), .m_axis_txwrite_cmd_TVALID(wcmd_v), .m_axis_txwrite_cmd_TREADY(wcmd_r),
    .m_axis_txwrite_data_TDATA(txw_d), .m_axis_txwrite_data_TKEEP(txw_k), .m_axis_txwrite_data_TSTRB(),
    .m_axis_txwrite_data_TLAST(txw_l), .m_axis_txwrite_data_TVALID(txw_v), .m_axis_txwrite_data_TREADY(txw_r),
    .s_axis_txwrite_sts_TDATA(wsts), .s_axis_txwrite_sts_TVALID(wsts_v), .s_axis_txwrite_sts_TREADY(wsts_r),
    .m_axis_txread_cmd_TDATA(rcmd), .m_axis_txread_cmd_TVALID(rcmd_v), .m_axis_txread_cmd_TREADY(rcmd_r),
    .s_axis_txread_data_TDATA(txr_d), .s_axis_txread_data_TKEEP(txr_k), .s_axis_txread_data_TSTRB(txr_k),
    .s_axis_txread_data_TLAST(txr_l), .s_axis_txread_data_TVALID(txr_v), .s_axis_txread_data_TREADY(txr_r),
    .m_axis_session_lup_req_TDATA(lup_q), .m_axis_session_lup_req_TVALID(lup_q_v), .m_axis_session_lup_req_TREADY(lup_q_r),
    .s_axis_session_lup_rsp_TDATA(lup_a), .s_axis_session_lup_rsp_TVALID(lup_a_v), .s_axis_session_lup_rsp_TREADY(lup_a_r),
    .m_axis_session_upd_req_TDATA(upd_q), .m_axis_session_upd_req_TVALID(upd_q_v), .m_axis_session_upd_req_TREADY(upd_q_r),
    .s_axis_session_upd_rsp_TDATA(upd_a), .s_axis_session_upd_rsp_TVALID(upd_a_v), .s_axis_session_upd_rsp_TREADY(upd_a_r),
    .s_axis_listen_port_req_TDATA(listen_req_data), .s_axis_listen_port_req_TVALID(listen_req_valid),
    .s_axis_listen_port_req_TREADY(listen_req_ready),
    .m_axis_listen_port_rsp_TDATA(listen_rsp_data), .m_axis_listen_port_rsp_TVALID(listen_rsp_valid),
    .m_axis_listen_port_rsp_TREADY(listen_rsp_ready),
    .s_axis_open_conn_req_TDATA(open_req_data), .s_axis_open_conn_req_TVALID(open_req_valid),
    .s_axis_open_conn_req_TREADY(open_req_ready),
    .m_axis_open_conn_rsp_TDATA(open_rsp_data), .m_axis_open_conn_rsp_TVALID(open_rsp_valid),
    .m_axis_open_conn_rsp_TREADY(open_rsp_ready),
    .s_axis_close_conn_req_TDATA(close_req_data), .s_axis_close_conn_req_TVALID(close_req_valid),
    .s_axis_close_conn_req_TREADY(close_req_ready),
    .m_axis_notification_TDATA(notif_data), .m_axis_notification_TVALID(notif_valid),
    .m_axis_notification_TREADY(notif_ready),
    .s_axis_rx_data_req_TDATA(rd_req_data), .s_axis_rx_data_req_TVALID(rd_req_valid), .s_axis_rx_data_req_TREADY(rd_req_ready),
    .m_axis_rx_data_rsp_metadata_TDATA(rx_meta_data), .m_axis_rx_data_rsp_metadata_TVALID(rx_meta_valid),
    .m_axis_rx_data_rsp_metadata_TREADY(rx_meta_ready),
    .m_axis_rx_data_rsp_TDATA(app_rx_tdata), .m_axis_rx_data_rsp_TKEEP(app_rx_tkeep), .m_axis_rx_data_rsp_TSTRB(),
    .m_axis_rx_data_rsp_TLAST(app_rx_tlast), .m_axis_rx_data_rsp_TVALID(app_rx_tvalid),
    .m_axis_rx_data_rsp_TREADY(app_rx_tready),
    .s_axis_tx_data_req_metadata_TDATA(tx_meta_data), .s_axis_tx_data_req_metadata_TVALID(tx_meta_valid),
    .s_axis_tx_data_req_metadata_TREADY(tx_meta_ready),
    .m_axis_tx_data_rsp_TDATA(tx_stat_data), .m_axis_tx_data_rsp_TVALID(tx_stat_valid),
    .m_axis_tx_data_rsp_TREADY(tx_stat_ready),
    .s_axis_tx_data_req_TDATA(app_tx_tdata), .s_axis_tx_data_req_TKEEP(app_tx_tkeep), .s_axis_tx_data_req_TSTRB(app_tx_tkeep),
    .s_axis_tx_data_req_TLAST(app_tx_tlast), .s_axis_tx_data_req_TVALID(app_tx_tvalid),
    .s_axis_tx_data_req_TREADY(app_tx_tready));
endmodule
