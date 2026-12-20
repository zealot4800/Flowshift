// Socket adapter between TLS and the FNS TCP engine (toe_ip, application interface; design.md).
// Built with TCP_NODELAY, the engine sends each accepted write as exactly one segment of that
// length, so planned segment sizes survive without further gating; each write must stay within
// the MSS, since the engine does not split it. Struct fields are packed first field lowest, as HLS
// packs them (hls/toe/toe.hpp).
//   Connection  both first resolve the peer's MAC address (the MAC/IP encoder drops packets it cannot
//               address, and ARP does not learn from requests); then the sender listens and the
//               receiver opens; `close` closes
//   Transmit    one sealed TLS record and its segment plan -> one engine write per segment
//   Receive     notifications -> read requests -> received bytes for TLS, in order
module fs_socket import fs_pkg::*; (
  input  logic         clk, rst,
  // run configuration and control
  input  logic         listen_mode,         // 1: the sender, which listens; 0: the receiver, which opens
  input  logic [15:0]  port,
  input  logic [31:0]  peer_ip,             // the address the receiver opens to
  input  logic         start,               // pulse: listen or open
  input  logic         close,               // pulse: close the connection
  output logic         ready,               // resolved, and listening or connected
  output logic         connected,
  output logic         peer_closed,         // the peer closed or reset the connection
  output logic [15:0]  sid,
  output logic         err,
  output logic [2:0]   err_code,            // 1 listen refused, 2 open refused, 3 not connected, 4 plan and record differ
  // ---- ARP resolution (fs_tcpip) ----
  output logic         arp_req_valid,
  input  logic         arp_req_ready,
  output logic [31:0]  arp_req_ip,
  input  logic         arp_rsp_valid,
  output logic         arp_rsp_ready,
  input  logic         arp_rsp_hit,
  output logic [31:0]  tx_writes, tx_retries,
  output logic [63:0]  rx_bytes,
  // ---- TCP engine application interface ----
  output logic         listen_req_valid,
  input  logic         listen_req_ready,
  output logic [15:0]  listen_req_data,     // port
  input  logic         listen_rsp_valid,
  output logic         listen_rsp_ready,
  input  logic [7:0]   listen_rsp_data,     // bit 0: success
  output logic         open_req_valid,
  input  logic         open_req_ready,
  output logic [47:0]  open_req_data,       // {port, address}
  input  logic         open_rsp_valid,
  output logic         open_rsp_ready,
  input  logic [71:0]  open_rsp_data,       // {port, address, success[7:0], session}
  output logic         close_req_valid,
  input  logic         close_req_ready,
  output logic [15:0]  close_req_data,      // session
  input  logic         notif_valid,
  output logic         notif_ready,
  input  logic [87:0]  notif_data,          // {closed[7:0], port, address, length, session}
  output logic         rd_req_valid,
  input  logic         rd_req_ready,
  output logic [31:0]  rd_req_data,         // {length, session}
  input  logic         rx_meta_valid,
  output logic         rx_meta_ready,
  input  logic [15:0]  rx_meta_data,
  input  logic [511:0] rx_tdata,
  input  logic [63:0]  rx_tkeep,
  input  logic         rx_tlast, rx_tvalid,
  output logic         rx_tready,
  output logic         tx_meta_valid,
  input  logic         tx_meta_ready,
  output logic [31:0]  tx_meta_data,        // {length, session}
  input  logic         tx_stat_valid,
  output logic         tx_stat_ready,
  input  logic [63:0]  tx_stat_data,        // {error[1:0], remaining[29:0], length, session}
  output logic [511:0] tx_tdata,
  output logic [63:0]  tx_tkeep,
  output logic         tx_tlast, tx_tvalid,
  input  logic         tx_tready,
  // ---- TLS side ----
  input  logic         s_plan_valid,        // the next record's segment plan, before its bytes
  output logic         s_plan_ready,
  input  logic [3:0]   s_count,
  input  logic [10:0]  s_first, s_rest,     // TCP payload bytes of the first and of each other segment
  input  logic [127:0] s_data,              // the record's bytes, consecutive, the first in lane 0
  input  logic [15:0]  s_keep,
  input  logic         s_last, s_valid,
  output logic         s_ready,
  output logic [127:0] r_data,              // received bytes in order; each beat's bytes start at lane 0
  output logic [15:0]  r_keep,
  output logic         r_valid,
  input  logic         r_ready
);
  localparam int MSS = MAX_IP - SEGMENT;    // 1,460
  localparam int BACKOFF = 256;             // cycles before asking again after ERROR_NOSPACE

  // ---- connection ---------------------------------------------------------------------------
  typedef enum logic [3:0] {C_IDLE, C_ARP, C_ARP_RSP, C_ARP_WAIT, C_LISTEN, C_LISTEN_RSP, C_OPEN, C_OPEN_RSP, C_UP,
                            C_CLOSE, C_DONE} cstate_t;
  cstate_t cs;
  logic [11:0] arp_wait;
  assign arp_req_valid    = cs == C_ARP;
  assign arp_req_ip       = peer_ip;
  assign arp_rsp_ready    = cs == C_ARP_RSP;
  assign ready            = cs == C_UP;
  assign listen_req_valid = cs == C_LISTEN;
  assign listen_req_data  = port;
  assign listen_rsp_ready = cs == C_LISTEN_RSP;
  assign open_req_valid   = cs == C_OPEN;
  assign open_req_data    = {port, peer_ip};
  assign open_rsp_ready   = cs == C_OPEN_RSP;
  assign close_req_valid  = cs == C_CLOSE;
  assign close_req_data   = sid;

  // ---- receive ------------------------------------------------------------------------------
  typedef enum logic [1:0] {R_IDLE, R_REQ, R_DATA} rstate_t;
  rstate_t     rs;
  logic [15:0] rd_len;
  logic [511:0] h_data;                     // the received beat being split into 128-bit beats
  logic [63:0] h_keep;
  logic        h_has, h_last;
  logic [1:0]  h_q;
  assign notif_ready   = rs == R_IDLE;
  assign rd_req_valid  = rs == R_REQ;
  assign rd_req_data   = {rd_len, sid};
  assign rx_meta_ready = 1'b1;              // the session is known; the metadata is only consumed
  assign rx_tready     = rs == R_DATA && !h_has;

  // ---- transmit -----------------------------------------------------------------------------
  typedef enum logic [2:0] {T_IDLE, T_META, T_STAT, T_WAIT, T_DATA, T_NEXT} tstate_t;
  tstate_t     ts;
  logic [3:0]  count, piece;
  logic [10:0] first, rest, len, rem;       // rem: bytes of the current segment still to copy
  logic [8:0]  wait_n;
  logic [127:0] in_beat;                    // the record beat being copied, byte by byte
  logic [4:0]  in_n, in_i;
  logic        in_has, in_last, rec_end;    // rec_end: the record's last byte was copied
  logic [511:0] asm_data;                   // the segment beat being assembled
  logic [6:0]  asm_n;
  assign s_plan_ready  = ts == T_IDLE && cs == C_UP && connected;
  assign s_ready       = ts == T_DATA && !in_has && rem != 0;   // never a byte of the next record
  assign tx_meta_valid = ts == T_META;
  assign tx_meta_data  = {5'b0, len, sid};
  assign tx_stat_ready = ts == T_STAT;
  wire   tx_free       = !tx_tvalid || tx_tready;
  wire   r_free        = !r_valid || r_ready;

  always_ff @(posedge clk) begin
    if (tx_tvalid && tx_tready) tx_tvalid <= 1'b0;
    if (r_valid && r_ready) r_valid <= 1'b0;
    if (rst) begin
      cs <= C_IDLE; rs <= R_IDLE; ts <= T_IDLE; connected <= 1'b0; peer_closed <= 1'b0; sid <= '0;
      err <= 1'b0; err_code <= '0; tx_writes <= '0; tx_retries <= '0; rx_bytes <= '0;
      h_has <= 1'b0; in_has <= 1'b0; asm_n <= '0; tx_tvalid <= 1'b0; r_valid <= 1'b0;
    end else begin
      // ---- connection ----
      case (cs)
        C_IDLE:       if (start) cs <= C_ARP;
        C_ARP:        if (arp_req_ready) cs <= C_ARP_RSP;
        C_ARP_RSP:    if (arp_rsp_valid) begin
          if (arp_rsp_hit) cs <= listen_mode ? C_LISTEN : C_OPEN;
          else begin arp_wait <= '1; cs <= C_ARP_WAIT; end   // ask again in 4,096 cycles
        end
        C_ARP_WAIT:   if (arp_wait == 0) cs <= C_ARP; else arp_wait <= arp_wait - 12'd1;
        C_LISTEN:     if (listen_req_ready) cs <= C_LISTEN_RSP;
        C_LISTEN_RSP: if (listen_rsp_valid) begin
          if (listen_rsp_data[0]) cs <= C_UP;   // connected once the first notification names the session
          else begin err <= 1'b1; err_code <= 3'd1; cs <= C_DONE; end
        end
        C_OPEN:       if (open_req_ready) cs <= C_OPEN_RSP;
        C_OPEN_RSP:   if (open_rsp_valid) begin
          if (open_rsp_data[23:16] != 0) begin sid <= open_rsp_data[15:0]; connected <= 1'b1; cs <= C_UP; end
          else begin err <= 1'b1; err_code <= 3'd2; cs <= C_DONE; end
        end
        C_UP:         if (close && connected) cs <= C_CLOSE;
        C_CLOSE:      if (close_req_ready) begin connected <= 1'b0; cs <= C_DONE; end
        default: ;
      endcase

      // ---- receive: notification -> read request -> beats ----
      case (rs)
        R_IDLE: if (notif_valid) begin
          if (!connected && listen_mode && cs == C_UP) begin sid <= notif_data[15:0]; connected <= 1'b1; end
          if (notif_data[87:80] != 0) peer_closed <= 1'b1;
          if (notif_data[31:16] != 0) begin rd_len <= notif_data[31:16]; rs <= R_REQ; end
        end
        R_REQ: if (rd_req_ready) rs <= R_DATA;
        default: begin                          // R_DATA
          if (rx_tvalid && rx_tready) begin
            h_data <= rx_tdata; h_keep <= rx_tkeep; h_last <= rx_tlast; h_has <= 1'b1; h_q <= '0;
          end
          if (h_has && r_free) begin
            if (h_keep[16*h_q +: 16] != 0) begin
              r_data <= h_data[128*h_q +: 128]; r_keep <= h_keep[16*h_q +: 16]; r_valid <= 1'b1;
              rx_bytes <= rx_bytes + {59'b0, 5'($countones(h_keep[16*h_q +: 16]))};   // 5 bits: xsim fills wider casts
            end
            if (h_q == 2'd3 || h_keep[16*(h_q + 1) +: 16] == 0) begin
              h_has <= 1'b0;
              if (h_last) rs <= R_IDLE;
            end
            h_q <= h_q + 2'd1;
          end
        end
      endcase

      // ---- transmit: per segment, metadata, status, then bytes ----
      case (ts)
        T_IDLE: if (s_plan_valid && s_plan_ready) begin
          count <= s_count; first <= s_first; rest <= s_rest; piece <= '0; len <= s_first; rec_end <= 1'b0;
          if (s_first > MSS || s_rest > MSS || s_count == 0) begin err <= 1'b1; err_code <= 3'd4; end
          else ts <= T_META;
        end
        T_META: if (tx_meta_ready) ts <= T_STAT;
        T_STAT: if (tx_stat_valid) begin
          case (tx_stat_data[63:62])
            2'd0: begin ts <= T_DATA; rem <= len; tx_writes <= tx_writes + 1; end
            2'd2: begin ts <= T_WAIT; wait_n <= 9'(BACKOFF); tx_retries <= tx_retries + 1; end
            default: begin err <= 1'b1; err_code <= 3'd3; ts <= T_IDLE; end
          endcase
        end
        T_WAIT: if (wait_n == 0) ts <= T_META; else wait_n <= wait_n - 9'd1;
        T_DATA: begin
          if (s_valid && s_ready) begin
            in_beat <= s_data; in_n <= 5'($countones(s_keep)); in_i <= '0; in_has <= s_keep != 0; in_last <= s_last;
          end
          if (in_has && rem != 0 && asm_n != 64) begin          // copy one byte
            asm_data[8*asm_n +: 8] <= in_beat[8*in_i +: 8];
            asm_n <= asm_n + 7'd1; rem <= rem - 11'd1; in_i <= in_i + 5'd1;
            if (in_i + 5'd1 == in_n) begin in_has <= 1'b0; if (in_last) rec_end <= 1'b1; end
          end
          if (tx_free && asm_n != 0 && (asm_n == 64 || rem == 0)) begin   // a segment beat is complete
            tx_tdata <= asm_data; tx_tkeep <= asm_n == 64 ? '1 : (64'(1) << asm_n) - 64'(1);
            tx_tlast <= rem == 0; tx_tvalid <= 1'b1; asm_n <= '0; asm_data <= '0;
            if (rem == 0) ts <= T_NEXT;
          end
        end
        default: begin                          // T_NEXT: the segment is written
          piece <= piece + 4'd1;
          if (piece + 4'd1 == count) begin
            if (!rec_end || in_has) begin err <= 1'b1; err_code <= 3'd4; end
            ts <= T_IDLE;
          end else begin len <= rest; ts <= T_META; end
        end
      endcase
    end
  end
endmodule
