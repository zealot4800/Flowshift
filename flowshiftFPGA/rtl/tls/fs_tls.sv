// TLS 1.3 record layer of one endpoint (RFC 8446 section 5) with TLS_AES_128_GCM_SHA256.
//
// The host runs the PSK handshake (tools/tls13.py) and loads this endpoint's flights, the flights it
// expects from the peer and the application traffic keys. After `start` the block sends its flights
// and accepts the peer's only if every byte matches, which checks the PSK binder and both Finished
// MACs. Then it seals each framer record as one application_data record and opens the peer's,
// releasing a record's plaintext only after its tag verifies. Each direction moves a byte per clock
// and waits for AES and GHASH once per 16-byte block: about 0.9 Gb/s at 225 MHz, nine times the link.

package fs_aes_pkg;
  localparam logic [7:0] SBOX [256] = '{
    8'h63, 8'h7c, 8'h77, 8'h7b, 8'hf2, 8'h6b, 8'h6f, 8'hc5, 8'h30, 8'h01, 8'h67, 8'h2b, 8'hfe, 8'hd7, 8'hab, 8'h76,
    8'hca, 8'h82, 8'hc9, 8'h7d, 8'hfa, 8'h59, 8'h47, 8'hf0, 8'had, 8'hd4, 8'ha2, 8'haf, 8'h9c, 8'ha4, 8'h72, 8'hc0,
    8'hb7, 8'hfd, 8'h93, 8'h26, 8'h36, 8'h3f, 8'hf7, 8'hcc, 8'h34, 8'ha5, 8'he5, 8'hf1, 8'h71, 8'hd8, 8'h31, 8'h15,
    8'h04, 8'hc7, 8'h23, 8'hc3, 8'h18, 8'h96, 8'h05, 8'h9a, 8'h07, 8'h12, 8'h80, 8'he2, 8'heb, 8'h27, 8'hb2, 8'h75,
    8'h09, 8'h83, 8'h2c, 8'h1a, 8'h1b, 8'h6e, 8'h5a, 8'ha0, 8'h52, 8'h3b, 8'hd6, 8'hb3, 8'h29, 8'he3, 8'h2f, 8'h84,
    8'h53, 8'hd1, 8'h00, 8'hed, 8'h20, 8'hfc, 8'hb1, 8'h5b, 8'h6a, 8'hcb, 8'hbe, 8'h39, 8'h4a, 8'h4c, 8'h58, 8'hcf,
    8'hd0, 8'hef, 8'haa, 8'hfb, 8'h43, 8'h4d, 8'h33, 8'h85, 8'h45, 8'hf9, 8'h02, 8'h7f, 8'h50, 8'h3c, 8'h9f, 8'ha8,
    8'h51, 8'ha3, 8'h40, 8'h8f, 8'h92, 8'h9d, 8'h38, 8'hf5, 8'hbc, 8'hb6, 8'hda, 8'h21, 8'h10, 8'hff, 8'hf3, 8'hd2,
    8'hcd, 8'h0c, 8'h13, 8'hec, 8'h5f, 8'h97, 8'h44, 8'h17, 8'hc4, 8'ha7, 8'h7e, 8'h3d, 8'h64, 8'h5d, 8'h19, 8'h73,
    8'h60, 8'h81, 8'h4f, 8'hdc, 8'h22, 8'h2a, 8'h90, 8'h88, 8'h46, 8'hee, 8'hb8, 8'h14, 8'hde, 8'h5e, 8'h0b, 8'hdb,
    8'he0, 8'h32, 8'h3a, 8'h0a, 8'h49, 8'h06, 8'h24, 8'h5c, 8'hc2, 8'hd3, 8'hac, 8'h62, 8'h91, 8'h95, 8'he4, 8'h79,
    8'he7, 8'hc8, 8'h37, 8'h6d, 8'h8d, 8'hd5, 8'h4e, 8'ha9, 8'h6c, 8'h56, 8'hf4, 8'hea, 8'h65, 8'h7a, 8'hae, 8'h08,
    8'hba, 8'h78, 8'h25, 8'h2e, 8'h1c, 8'ha6, 8'hb4, 8'hc6, 8'he8, 8'hdd, 8'h74, 8'h1f, 8'h4b, 8'hbd, 8'h8b, 8'h8a,
    8'h70, 8'h3e, 8'hb5, 8'h66, 8'h48, 8'h03, 8'hf6, 8'h0e, 8'h61, 8'h35, 8'h57, 8'hb9, 8'h86, 8'hc1, 8'h1d, 8'h9e,
    8'he1, 8'hf8, 8'h98, 8'h11, 8'h69, 8'hd9, 8'h8e, 8'h94, 8'h9b, 8'h1e, 8'h87, 8'he9, 8'hce, 8'h55, 8'h28, 8'hdf,
    8'h8c, 8'ha1, 8'h89, 8'h0d, 8'hbf, 8'he6, 8'h42, 8'h68, 8'h41, 8'h99, 8'h2d, 8'h0f, 8'hb0, 8'h54, 8'hbb, 8'h16};

  function automatic logic [7:0] xtime(input logic [7:0] x);
    return {x[6:0], 1'b0} ^ (x[7] ? 8'h1b : 8'h00);
  endfunction
endpackage

// AES-128 encryption of one block, a round per clock: busy for 10 clocks after `start`. Blocks are
// big-endian (the first byte in [127:120]). Round keys are expanded on the fly.
module fs_aes import fs_aes_pkg::*; (
  input  logic         clk, rst,
  input  logic         start,               // ignored while busy
  input  logic [127:0] key, in,
  output logic         busy,
  output logic [127:0] out                  // the result while idle after a start
);
  logic [127:0] k, nk, sr, mc;
  logic [31:0]  t;
  logic [7:0]   rc, a0, a1, a2, a3, x;
  logic [3:0]   r;

  always_comb begin
    t = {SBOX[k[23:16]] ^ rc, SBOX[k[15:8]], SBOX[k[7:0]], SBOX[k[31:24]]};   // SubWord(RotWord(w3)) ^ rcon
    nk[127:96] = k[127:96] ^ t;
    nk[95:64]  = k[95:64] ^ nk[127:96];
    nk[63:32]  = k[63:32] ^ nk[95:64];
    nk[31:0]   = k[31:0] ^ nk[63:32];
    for (int i = 0; i < 16; i++)                                             // SubBytes and ShiftRows
      sr[8*(15 - i) +: 8] = SBOX[out[8*(15 - (i + 4*(i % 4)) % 16) +: 8]];
    for (int c = 0; c < 4; c++) begin                                       // MixColumns
      a0 = sr[8*(15 - 4*c) +: 8]; a1 = sr[8*(14 - 4*c) +: 8]; a2 = sr[8*(13 - 4*c) +: 8]; a3 = sr[8*(12 - 4*c) +: 8];
      x = a0 ^ a1 ^ a2 ^ a3;
      mc[8*(12 - 4*c) +: 32] = {a0 ^ x ^ xtime(a0 ^ a1), a1 ^ x ^ xtime(a1 ^ a2),
                                a2 ^ x ^ xtime(a2 ^ a3), a3 ^ x ^ xtime(a3 ^ a0)};
    end
  end

  always_ff @(posedge clk) begin
    if (rst) busy <= 1'b0;
    else if (!busy) begin
      if (start) begin out <= in ^ key; k <= key; rc <= 8'h01; r <= 4'd1; busy <= 1'b1; end
    end else begin
      out <= (r == 4'd10 ? sr : mc) ^ nk;
      k <= nk; rc <= xtime(rc); r <= r + 4'd1;
      if (r == 4'd10) busy <= 1'b0;
    end
  end
endmodule

// y <- (y ^ x) * h in GF(2^128) with GCM's bit order (the first bit is the x^0 coefficient), eight
// bits per clock by Horner's rule from the last byte: busy for 16 clocks after `start`.
module fs_ghash (
  input  logic         clk, rst,
  input  logic [127:0] h,
  input  logic         start,               // ignored while busy
  input  logic         first,               // with start: y begins at zero
  input  logic [127:0] x,
  output logic         busy,
  output logic [127:0] y
);
  localparam logic [127:0] R = {8'he1, 120'b0};
  logic [127:0] a, z, zx, term;
  logic [127:0] hk [8];                     // h * x^k
  logic [3:0]   n;

  always_comb begin
    hk[0] = h;
    for (int k = 1; k < 8; k++) hk[k] = (hk[k - 1] >> 1) ^ (hk[k - 1][0] ? R : '0);
    zx = z >> 8;                            // z * x^8
    for (int m = 0; m < 8; m++) if (z[7 - m]) zx = zx ^ (R >> m);
    term = '0;                              // (last byte of a) * h
    for (int k = 0; k < 8; k++) if (a[7 - k]) term = term ^ hk[k];
  end

  always_ff @(posedge clk) begin
    if (rst) busy <= 1'b0;
    else if (!busy) begin
      if (start) begin a <= (first ? '0 : y) ^ x; z <= '0; n <= '0; busy <= 1'b1; end
    end else begin
      z <= zx ^ term; a <= a >> 8; n <= n + 4'd1;
      if (n == 4'd15) begin y <= zx ^ term; busy <= 1'b0; end
    end
  end
endmodule

module fs_tls import fs_pkg::*, fs_record_pkg::*; (
  input  logic         clk, rst,
  // per run, from write-only host registers; held for the run
  input  logic [127:0] tx_key, rx_key,
  input  logic [95:0]  tx_iv, rx_iv,
  input  logic [STEPS-1:0]       step_send, // step i sends this endpoint's next flight (1) or expects the peer's (0)
  input  logic [STEPS-1:0][10:0] step_len,  // bytes of step i; a zero ends the handshake there
  input  logic         script_we,
  input  logic         script_peer,         // 0: this endpoint's flights; 1: the peer's
  input  logic [$clog2(SCRIPT_BYTES/4)-1:0] script_addr,   // 32-bit word; its first byte in [7:0]
  input  logic [31:0]  script_data,
  input  logic         start,               // pulse: derive the hash keys, run the handshake, then carry records
  input  logic         close,               // pulse: send close_notify after the current record
  output logic         secure,              // the handshake is done; records flow
  output logic         sent_close,          // close_notify sent
  output logic         peer_close,          // the peer's close_notify verified
  output logic         err,
  output logic [2:0]   err_code,            // TLS_ERR_*; the first error stops both directions
  output logic [31:0]  tx_records, rx_records,
  // records from the framer: metadata, then the plaintext record
  input  logic         m_valid,
  output logic         m_ready,
  input  logic [10:0]  m_plain,             // record bytes
  input  logic [3:0]   m_count,             // TCP segments of the TLS record
  input  logic [10:0]  m_first, m_rest,     // TCP payload bytes of the first and of each other segment
  input  logic [127:0] p_data,
  input  logic [15:0]  p_keep,
  input  logic         p_last, p_valid,
  output logic         p_ready,
  // to the socket adapter: each record's (or flight's) segment plan, then its bytes, consecutive
  output logic         s_plan_valid,
  input  logic         s_plan_ready,
  output logic [3:0]   s_count,
  output logic [10:0]  s_first, s_rest,
  output logic [127:0] s_data,
  output logic [15:0]  s_keep,
  output logic         s_last, s_valid,
  input  logic         s_ready,
  // received bytes from the socket adapter, each beat's from lane 0
  input  logic [127:0] c_data,
  input  logic [15:0]  c_keep,
  input  logic         c_valid,
  output logic         c_ready,
  // authenticated plaintext records to the decoder
  output logic [127:0] d_data,
  output logic [15:0]  d_keep,
  output logic         d_last, d_valid,
  input  logic         d_ready,
  output logic [10:0]  d_len               // record bytes, with each beat
);
  localparam int SW = $clog2(SCRIPT_BYTES);
  localparam int MAX_LEN = MAX_INNER + 16;  // largest TLS record length field

  // ---- handshake script ----
  logic [31:0] own [SCRIPT_BYTES/4], peer [SCRIPT_BYTES/4];
  always_ff @(posedge clk) if (script_we && !script_peer) own[script_addr] <= script_data;
  always_ff @(posedge clk) if (script_we && script_peer) peer[script_addr] <= script_data;

  logic          run, h_tx, h_rx;           // started; hash keys ready
  logic [1:0]    step;
  logic [SW-1:0] tptr, rptr;                // next byte of this endpoint's flights and of the peer's
  wire  [7:0]    own_byte  = own[tptr[SW-1:2]][8*tptr[1:0] +: 8];
  wire  [7:0]    peer_byte = peer[rptr[SW-1:2]][8*rptr[1:0] +: 8];
  wire           step_on   = run && step < STEPS && step_len[step] != 0;
  wire           send_now  = step_on && step_send[step];
  wire           expect_now = step_on && !step_send[step];
  assign secure = run && h_tx && h_rx && !step_on;

  // ---- AES and GHASH, one of each per direction ----
  logic         ta_start, tg_start, tg_first, ra_start, rg_start, rg_first;
  logic [127:0] ta_in, tg_x, ra_in, rg_x, htx, hrx;
  logic         ta_busy, tg_busy, ra_busy, rg_busy;
  logic [127:0] ta_out, tg_y, ra_out, rg_y;
  fs_aes   t_aes (.clk, .rst, .start(ta_start), .key(tx_key), .in(ta_in), .busy(ta_busy), .out(ta_out));
  fs_ghash t_gh  (.clk, .rst, .h(htx), .start(tg_start), .first(tg_first), .x(tg_x), .busy(tg_busy), .y(tg_y));
  fs_aes   r_aes (.clk, .rst, .start(ra_start), .key(rx_key), .in(ra_in), .busy(ra_busy), .out(ra_out));
  fs_ghash r_gh  (.clk, .rst, .h(hrx), .start(rg_start), .first(rg_first), .x(rg_x), .busy(rg_busy), .y(rg_y));
  wire ta_idle = !ta_start && !ta_busy, tg_idle = !tg_start && !tg_busy;   // a start shows as busy a clock later
  wire ra_idle = !ra_start && !ra_busy, rg_idle = !rg_start && !rg_busy;

  // ---- transmit ----
  typedef enum logic [3:0] {T_OFF, T_HW, T_IDLE, T_PLAN, T_RAW, T_HDR, T_KS, T_KSW, T_DATA, T_GH, T_LEN, T_LENW, T_TAG} tstate_t;
  localparam logic [1:0] J_RAW = 2'd0, J_REC = 2'd1, J_ALERT = 2'd2;
  tstate_t      ts;
  logic [1:0]   tjob;
  logic [10:0]  tlen, tn;                   // content bytes (a flight's bytes); inner bytes sealed
  logic [4:0]   tcnt;                       // header or tag bytes sent
  logic [3:0]   tbi;                        // byte within the block
  logic [31:0]  tctr;
  logic [63:0]  tseq;
  logic [127:0] tks, tblk, tej0, ttag;
  logic         close_req;
  wire  [95:0]  tnonce = tx_iv ^ {32'b0, tseq};
  wire  [39:0]  thdr   = {8'd23, 16'h0303, 5'b0, tlen + 11'd17};
  logic [127:0] pb;                         // the framer beat being sealed
  logic [4:0]   pb_n, pb_i;
  logic         pb_end;
  logic [127:0] acc;                        // bytes for the socket
  logic [4:0]   acc_n;
  logic         acc_last, flush;

  assign m_ready      = ts == T_IDLE && secure && !close_req && !sent_close && !err;
  assign p_ready      = ts == T_DATA && tjob == J_REC && pb_i == pb_n && !pb_end && !err;
  assign s_plan_valid = ts == T_PLAN;

  // ---- receive ----
  typedef enum logic [4:0] {R_OFF, R_HW, R_IDLE, R_CMP, R_HDR, R_J0, R_J0W, R_KS, R_KSW, R_BODY, R_GH, R_TAG,
                            R_LEN, R_LENW, R_OUT_RD, R_OUT, R_CLOSED} rstate_t;
  rstate_t      rs;
  logic [10:0]  rn, rin, ridx;              // bytes of the step or field; inner bytes of the record; next inner byte
  logic [3:0]   rbi;
  logic [31:0]  rctr;
  logic [63:0]  rseq;
  logic [39:0]  rhdr;
  logic [127:0] rks, rblk, rej0, rtag;
  logic [7:0]   rp0, rp1, rtype;            // the first two inner bytes and the last: the content type
  logic [6:0]   rk;                         // beat being released
  wire  [95:0]  rnonce = rx_iv ^ {32'b0, rseq};
  logic [127:0] cb;                         // the received beat being read
  logic [4:0]   cb_n, cb_i;
  wire          has   = cb_i < cb_n;
  wire  [7:0]   cbyte = cb[8*cb_i[3:0] +: 8];
  assign c_ready = run && !err && cb_i == cb_n;

  // plaintext of the record being opened, written a byte at a time, read a beat at a time
  logic [127:0] pbuf [128];
  logic [127:0] pbuf_q;
  logic         pw;
  logic [10:0]  pw_at;
  logic [7:0]   pw_byte;
  always_ff @(posedge clk) begin
    for (int i = 0; i < 16; i++) if (pw && pw_at[3:0] == i) pbuf[pw_at[10:4]][8*i +: 8] <= pw_byte;
    pbuf_q <= pbuf[rk];
  end
  wire last_beat = rk == 7'((d_len - 11'd1) >> 4);
  assign d_valid = rs == R_OUT;
  assign d_data  = pbuf_q;
  assign d_last  = last_beat;
  assign d_keep  = last_beat ? keep_of(d_len - {rk, 4'b0}) : 16'hFFFF;

  task automatic fail(input logic [2:0] code);
    if (!err) begin err <= 1'b1; err_code <= code; end
  endtask

  task automatic put(input logic [7:0] b, input logic last);   // one byte towards the socket, when !flush
    acc[8*acc_n[3:0] +: 8] <= b;
    acc_n <= acc_n + 5'd1;
    acc_last <= last;
    if (acc_n == 5'd15 || last) flush <= 1'b1;
  endtask

  always_ff @(posedge clk) begin : engine
    logic [7:0] pt, ct, p;
    ta_start <= 1'b0; tg_start <= 1'b0; ra_start <= 1'b0; rg_start <= 1'b0; pw <= 1'b0;
    if (s_valid && s_ready) s_valid <= 1'b0;
    if (flush && (!s_valid || s_ready)) begin
      s_data <= acc; s_keep <= keep_of({6'b0, acc_n}); s_last <= acc_last; s_valid <= 1'b1;
      flush <= 1'b0; acc_n <= '0;
    end
    if (p_valid && p_ready) begin pb <= p_data; pb_n <= 5'($countones(p_keep)); pb_i <= '0; pb_end <= p_last; end
    if (c_valid && c_ready) begin cb <= c_data; cb_n <= 5'($countones(c_keep)); cb_i <= '0; end
    if (close && run) close_req <= 1'b1;

    if (err) ts <= T_OFF;
    else case (ts)
      T_HW: if (ta_idle) begin htx <= ta_out; h_tx <= 1'b1; ts <= T_IDLE; end
      T_IDLE:
        if (send_now) begin
          tjob <= J_RAW; tlen <= step_len[step]; s_count <= 4'd1; s_first <= step_len[step]; s_rest <= '0; ts <= T_PLAN;
        end else if (secure && close_req && !sent_close) begin
          tjob <= J_ALERT; tlen <= 11'd2; s_count <= 4'd1; s_first <= 11'(2 + TLS_BYTES); s_rest <= '0; ts <= T_PLAN;
        end else if (m_valid && m_ready) begin
          tjob <= J_REC; tlen <= m_plain; s_count <= m_count; s_first <= m_first; s_rest <= m_rest; ts <= T_PLAN;
          pb_n <= '0; pb_i <= '0; pb_end <= 1'b0;
        end
      T_PLAN: if (s_plan_ready) begin
        tn <= '0; tcnt <= '0;
        if (tjob == J_RAW) ts <= T_RAW;
        else begin ta_in <= {tnonce, 32'd1}; ta_start <= 1'b1; ts <= T_HDR; end   // E(K, J0) masks the tag
      end
      T_RAW: if (!flush) begin
        put(own_byte, tn == tlen - 11'd1);
        tptr <= tptr + 1'b1; tn <= tn + 11'd1;
        if (tn == tlen - 11'd1) begin step <= step + 2'd1; ts <= T_IDLE; end
      end
      T_HDR:
        if (tcnt != 5'd5) begin
          if (!flush) begin put(thdr[8*(4 - tcnt[2:0]) +: 8], 1'b0); tcnt <= tcnt + 5'd1; end
        end else if (ta_idle) begin
          tej0 <= ta_out; tg_x <= {thdr, 88'b0}; tg_first <= 1'b1; tg_start <= 1'b1; tctr <= 32'd2; ts <= T_KS;
        end
      T_KS: begin ta_in <= {tnonce, tctr}; ta_start <= 1'b1; ts <= T_KSW; end
      T_KSW: if (ta_idle) begin tks <= ta_out; tbi <= '0; tblk <= '0; ts <= T_DATA; end
      T_DATA:
        if (tjob == J_REC && tn != tlen && pb_i == pb_n && pb_end) fail(TLS_ERR_RECORD);   // the record ended early
        else if (!flush && (tn == tlen || tjob != J_REC || pb_i != pb_n)) begin
          // inner plaintext: the content, then its type
          pt = tn == tlen ? (tjob == J_ALERT ? 8'd21 : 8'd23) : tjob == J_ALERT ? (tn == 0 ? 8'h01 : 8'h00) : pb[8*pb_i[3:0] +: 8];
          ct = pt ^ tks[8*(15 - tbi) +: 8];
          put(ct, 1'b0);
          tblk[8*(15 - tbi) +: 8] <= ct;
          if (tjob == J_REC && tn != tlen) begin
            pb_i <= pb_i + 5'd1;
            if (tn == tlen - 11'd1 && !(pb_i + 5'd1 == pb_n && pb_end)) fail(TLS_ERR_RECORD);   // longer than declared
          end
          tn <= tn + 11'd1; tbi <= tbi + 4'd1;
          if (tbi == 4'd15 || tn == tlen) ts <= T_GH;
        end
      T_GH: if (tg_idle) begin
        tg_x <= tblk; tg_first <= 1'b0; tg_start <= 1'b1; tctr <= tctr + 32'd1;
        ts <= tn == tlen + 11'd1 ? T_LEN : T_KS;
      end
      T_LEN: if (tg_idle) begin tg_x <= {64'd40, 50'b0, tlen + 11'd1, 3'b0}; tg_start <= 1'b1; ts <= T_LENW; end
      T_LENW: if (tg_idle) begin ttag <= tg_y ^ tej0; tcnt <= '0; ts <= T_TAG; end
      T_TAG: if (!flush) begin
        put(ttag[8*(15 - tcnt[3:0]) +: 8], tcnt == 5'd15);
        tcnt <= tcnt + 5'd1;
        if (tcnt == 5'd15) begin
          tseq <= tseq + 64'd1;
          if (tjob == J_ALERT) sent_close <= 1'b1; else tx_records <= tx_records + 32'd1;
          ts <= T_IDLE;
        end
      end
      default: ;
    endcase

    if (err) rs <= R_OFF;
    else case (rs)
      R_HW: if (ra_idle) begin hrx <= ra_out; h_rx <= 1'b1; rs <= R_IDLE; end
      R_IDLE:
        if (expect_now) begin rn <= '0; rs <= R_CMP; end
        else if (secure) begin rn <= '0; rs <= R_HDR; end
      R_CMP: if (has) begin
        cb_i <= cb_i + 5'd1;
        if (cbyte != peer_byte) fail(TLS_ERR_HANDSHAKE);
        rptr <= rptr + 1'b1; rn <= rn + 11'd1;
        if (rn == step_len[step] - 11'd1) begin step <= step + 2'd1; rs <= R_IDLE; end
      end
      R_HDR: if (has) begin
        cb_i <= cb_i + 5'd1; rhdr <= {rhdr[31:0], cbyte}; rn <= rn + 11'd1;
        if (rn == 11'd4) rs <= R_J0;
      end
      R_J0:
        if (rhdr[39:16] != 24'h170303 || rhdr[15:0] < 16'd17 || rhdr[15:0] > 16'(MAX_LEN)) fail(TLS_ERR_HEADER);
        else begin rin <= 11'(rhdr[15:0] - 16'd16); ra_in <= {rnonce, 32'd1}; ra_start <= 1'b1; rs <= R_J0W; end
      R_J0W: if (ra_idle && rg_idle) begin
        rej0 <= ra_out; rg_x <= {rhdr, 88'b0}; rg_first <= 1'b1; rg_start <= 1'b1; rctr <= 32'd2; ridx <= '0; rs <= R_KS;
      end
      R_KS: begin ra_in <= {rnonce, rctr}; ra_start <= 1'b1; rs <= R_KSW; end
      R_KSW: if (ra_idle) begin rks <= ra_out; rbi <= '0; rblk <= '0; rs <= R_BODY; end
      R_BODY: if (has) begin
        cb_i <= cb_i + 5'd1;
        p = cbyte ^ rks[8*(15 - rbi) +: 8];
        pw <= 1'b1; pw_at <= ridx; pw_byte <= p;
        rblk[8*(15 - rbi) +: 8] <= cbyte;
        if (ridx == 11'd0) rp0 <= p;
        if (ridx == 11'd1) rp1 <= p;
        rtype <= p;
        ridx <= ridx + 11'd1; rbi <= rbi + 4'd1;
        if (rbi == 4'd15 || ridx == rin - 11'd1) rs <= R_GH;
      end
      R_GH: if (rg_idle) begin
        rg_x <= rblk; rg_first <= 1'b0; rg_start <= 1'b1; rctr <= rctr + 32'd1; rn <= '0;
        rs <= ridx == rin ? R_TAG : R_KS;
      end
      R_TAG: if (has) begin
        cb_i <= cb_i + 5'd1; rtag <= {rtag[119:0], cbyte}; rn <= rn + 11'd1;
        if (rn == 11'd15) rs <= R_LEN;
      end
      R_LEN: if (rg_idle) begin rg_x <= {64'd40, 50'b0, rin, 3'b0}; rg_start <= 1'b1; rs <= R_LENW; end
      R_LENW: if (rg_idle) begin
        rn <= '0;
        if ((rg_y ^ rej0) != rtag) fail(TLS_ERR_TAG);
        else begin
          rseq <= rseq + 64'd1;
          if (rtype == 8'd23 && rin != 11'd1) begin
            rx_records <= rx_records + 32'd1; d_len <= rin - 11'd1; rk <= '0; rs <= R_OUT_RD;
          end else if (rtype == 8'd23) rs <= R_HDR;                    // empty application data
          else if (rtype == 8'd21 && rin == 11'd3 && rp0 == 8'd1 && rp1 == 8'd0) begin
            peer_close <= 1'b1; rs <= R_CLOSED;
          end else fail(TLS_ERR_CONTENT);                            // other alerts, handshake messages, padding
        end
      end
      R_OUT_RD: rs <= R_OUT;                                         // pbuf_q follows rk
      R_OUT: if (d_ready) begin
        if (last_beat) begin rn <= '0; rs <= R_HDR; end
        else begin rk <= rk + 7'd1; rs <= R_OUT_RD; end
      end
      R_CLOSED: if (has) fail(TLS_ERR_AFTER_CLOSE);
      default: ;
    endcase

    if (rst || start) begin
      run <= start; h_tx <= 1'b0; h_rx <= 1'b0; step <= '0; tptr <= '0; rptr <= '0;
      tseq <= '0; rseq <= '0; tx_records <= '0; rx_records <= '0;
      err <= 1'b0; err_code <= '0; close_req <= 1'b0; sent_close <= 1'b0; peer_close <= 1'b0;
      s_valid <= 1'b0; flush <= 1'b0; acc_n <= '0; cb_n <= '0; cb_i <= '0; pb_n <= '0; pb_i <= '0; pb_end <= 1'b0;
      ta_in <= '0; ra_in <= '0; ta_start <= start; ra_start <= start;   // hash keys E(K, 0)
      ts <= start ? T_HW : T_OFF; rs <= start ? R_HW : R_OFF;
    end
  end
endmodule
