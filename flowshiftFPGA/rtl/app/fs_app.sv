// Application endpoints of the workload (design.md, Workload sources):
//   fs_sha256   SHA-256 of a byte stream; the source and the recovered-data checks
//   fs_source   generated file or 4K stream slots from HBM, cut into chunks for the framer
// Streams are 128-bit, the first byte in lane 0, with contiguous keep masks.

// SHA-256 (FIPS 180-4) of the bytes given between `clear` and `finish`, a byte per clock and a
// round per clock: 64-byte blocks in about 130 clocks, 0.9 Gb/s at 225 MHz, nine times the link rate.
module fs_sha256 (
  input  logic         clk, rst,
  input  logic         clear,               // pulse: begin a new message
  input  logic [127:0] i_data,
  input  logic [15:0]  i_keep,              // lanes 0 .. k-1; any beat may be partial
  input  logic         i_valid,
  output logic         i_ready,
  input  logic         finish,              // pulse, after the message's last beat was accepted
  output logic         done,                // the digest is final, until the next clear
  output logic [255:0] digest,              // big-endian: the first digest byte in [255:248]
  output logic [63:0]  bytes                // message bytes taken
);
  localparam logic [31:0] K [64] = '{
    32'h428a2f98, 32'h71374491, 32'hb5c0fbcf, 32'he9b5dba5, 32'h3956c25b, 32'h59f111f1, 32'h923f82a4, 32'hab1c5ed5,
    32'hd807aa98, 32'h12835b01, 32'h243185be, 32'h550c7dc3, 32'h72be5d74, 32'h80deb1fe, 32'h9bdc06a7, 32'hc19bf174,
    32'he49b69c1, 32'hefbe4786, 32'h0fc19dc6, 32'h240ca1cc, 32'h2de92c6f, 32'h4a7484aa, 32'h5cb0a9dc, 32'h76f988da,
    32'h983e5152, 32'ha831c66d, 32'hb00327c8, 32'hbf597fc7, 32'hc6e00bf3, 32'hd5a79147, 32'h06ca6351, 32'h14292967,
    32'h27b70a85, 32'h2e1b2138, 32'h4d2c6dfc, 32'h53380d13, 32'h650a7354, 32'h766a0abb, 32'h81c2c92e, 32'h92722c85,
    32'ha2bfe8a1, 32'ha81a664b, 32'hc24b8b70, 32'hc76c51a3, 32'hd192e819, 32'hd6990624, 32'hf40e3585, 32'h106aa070,
    32'h19a4c116, 32'h1e376c08, 32'h2748774c, 32'h34b0bcb5, 32'h391c0cb3, 32'h4ed8aa4a, 32'h5b9cca4f, 32'h682e6ff3,
    32'h748f82ee, 32'h78a5636f, 32'h84c87814, 32'h8cc70208, 32'h90befffa, 32'ha4506ceb, 32'hbef9a3f7, 32'hc67178f2};
  localparam logic [255:0] IV = 256'h6a09e667_bb67ae85_3c6ef372_a54ff53a_510e527f_9b05688c_1f83d9ab_5be0cd19;
  typedef enum logic [2:0] {S_IN, S_PAD, S_COMP, S_ADD, S_DONE} state_t;
  state_t       st;
  logic [127:0] bb;                         // the beat being absorbed
  logic [4:0]   bn, bi;
  logic [511:0] blk;                        // the block being filled, big-endian
  logic [5:0]   nb;                         // its bytes
  logic         fin, sent80, in_len, last_block;
  logic [2:0]   li;                         // length bytes sent
  logic [31:0]  w [16];                     // message schedule window: w[0] is W[t]
  logic [31:0]  a, b, c, d, e, f, g, h;
  logic [31:0]  hkw;                       // h + K[t] + W[t], summed a round early
  logic [5:0]   t;
  logic [7:0]   nbyte;
  logic         take;

  function automatic logic [31:0] ror(input logic [31:0] x, input int n);
    return (x >> n) | (x << (32 - n));
  endfunction

  assign i_ready = st == S_IN && bi == bn && !fin;
  wire [63:0] lenbits = {bytes[60:0], 3'b0};
  always_comb begin                         // the next byte into the block, if any
    take = 1'b0; nbyte = '0;
    if (st == S_IN && bi != bn) begin take = 1'b1; nbyte = bb[8*bi[3:0] +: 8]; end
    else if (st == S_PAD) begin
      take = 1'b1;
      nbyte = !sent80 ? 8'h80 : (in_len || nb == 6'd56) ? lenbits[8*(7 - li) +: 8] : 8'h00;
    end
  end

  always_ff @(posedge clk) begin
    if (rst || clear) begin
      st <= S_IN; bn <= '0; bi <= '0; nb <= '0; fin <= 1'b0; sent80 <= 1'b0; in_len <= 1'b0; li <= '0;
      last_block <= 1'b0; done <= 1'b0; bytes <= '0; digest <= IV;
    end else begin
      if (i_valid && i_ready) begin bb <= i_data; bn <= 5'($countones(i_keep)); bi <= '0; end
      if (finish) fin <= 1'b1;
      if (st == S_IN && bi == bn && fin && !(i_valid && i_ready)) st <= S_PAD;
      if (take) begin
        blk <= {blk[503:0], nbyte};
        nb <= nb + 6'd1;
        if (st == S_IN) begin bi <= bi + 5'd1; bytes <= bytes + 64'd1; end
        else if (!sent80) sent80 <= 1'b1;
        else if (in_len || nb == 6'd56) begin in_len <= 1'b1; li <= li + 3'd1; end
        if (nb == 6'd63) begin
          for (int i = 0; i < 16; i++) w[i] <= i == 15 ? {blk[23:0], nbyte} : blk[472 - 32*i +: 32];
          {a, b, c, d, e, f, g, h} <= digest;
          hkw <= digest[31:0] + K[0] + blk[503:472];
          t <= '0;
          last_block <= st == S_PAD && in_len && li == 3'd7;
          st <= S_COMP;
        end
      end
      if (st == S_COMP) begin
        logic [31:0] t1, t2;
        t1 = hkw + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g));
        t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        {a, b, c, d, e, f, g, h} <= {t1 + t2, a, b, c, d + t1, e, f, g};
        hkw <= g + K[6'(t + 6'd1)] + w[1];        // the next round's h is g, its W is w[1]
        for (int i = 0; i < 15; i++) w[i] <= w[i + 1];
        w[15] <= (ror(w[14], 17) ^ ror(w[14], 19) ^ (w[14] >> 10)) + w[9]
               + (ror(w[1], 7) ^ ror(w[1], 18) ^ (w[1] >> 3)) + w[0];
        t <= t + 6'd1;
        if (t == 6'd63) st <= S_ADD;
      end
      if (st == S_ADD) begin
        digest <= {digest[255:224] + a, digest[223:192] + b, digest[191:160] + c, digest[159:128] + d,
                   digest[127:96] + e, digest[95:64] + f, digest[63:32] + g, digest[31:0] + h};
        st <= last_block ? S_DONE : sent80 ? S_PAD : S_IN;
        if (last_block) done <= 1'b1;
      end
    end
  end
endmodule

// The sender's workload, one chunk at a time:
//   file    `total` bytes in chunks of `chunk` (the last may be shorter). Byte k of chunk c is byte
//           k % 8, little-endian, of SplitMix64(seed, c << 8 | k / 8): nonconstant and keyed by offset.
//   stream  `slots` chunks preloaded in HBM, chunk i in the 2 KiB slot at slot_base + 2048 i: a 32-byte
//           header (release tick, 64-bit, and length, 16-bit, little-endian) and then the chunk's bytes.
// A chunk's bytes go into the ring for the framer and through the source SHA-256 together. Once the
// whole chunk is in the ring and its release tick (counted from `start`) has come, the CHUNK event
// fires; a chunk that was complete only after its tick counts as late. END follows the last chunk.
// One chunk is read ahead at most, so the ring holds released chunks the framer has not taken.
module fs_source import fs_pkg::*, fs_record_pkg::*; #(
  parameter int RING = 2048                 // 128-bit beats: 32 KiB
) (
  input  logic         clk, rst,
  input  logic         stream,              // 0: generated file; 1: stream slots
  input  logic [63:0]  total,               // file: bytes
  input  logic [10:0]  chunk,               // file: bytes per chunk, 1 to ROOM
  input  logic [63:0]  seed,                // file: pattern key
  input  logic [63:0]  slot_base,           // stream
  input  logic [63:0]  slots,               // stream: chunks
  input  logic         start,               // pulse at READY: the run's clock starts
  input  logic [63:0]  now,
  // events for the merge unit
  output logic         chunk_valid,         // pulse
  output logic [10:0]  chunk_len,
  output logic         end_pulse,
  // chunks for the framer, one packet each
  output logic [127:0] p_data,
  output logic [15:0]  p_keep,
  output logic         p_last, p_valid,
  input  logic         p_ready,
  // AXI4 reads of stream slots (256-bit, INCR bursts of 64 beats)
  output logic         ar_valid,
  input  logic         ar_ready,
  output logic [63:0]  ar_addr,
  output logic [7:0]   ar_len,
  input  logic [255:0] r_data,
  input  logic         r_last, r_valid,
  output logic         r_ready,
  // status
  output logic         done,                // END sent and the digest final
  output logic         err,                 // a stream slot declared 0 or more than ROOM bytes: the source stops
  output logic [255:0] digest,
  output logic [63:0]  bytes, chunks, late
);
  if (RING < ROOM / 16 + 1) $error("fs_source: the ring must hold a whole chunk");   // its event needs it all
  typedef enum logic [3:0] {IDLE, NEXT, GEN, AR, HDR, DATA, DRAIN, COMMIT, FIN, WAIT} state_t;
  state_t       st;
  logic [63:0]  idx, left, rel, t0;
  logic [10:0]  len;
  logic [6:0]   j;                          // beat of the chunk
  logic         last_seen;                  // the slot's final R beat arrived
  // the beat offered to the ring and the hash
  logic [127:0] b_data;
  logic [15:0]  b_keep;
  logic         b_last, b_valid;
  logic         ring_ready, sha_ready;
  wire          b_take = b_valid && ring_ready && sha_ready;
  wire  [10:0]  b_bytes = len - {j, 4'b0};

  fs_fifo #(.W(128), .DEPTH(RING)) ring (.clk, .rst(rst || start), .s_tdata(b_data), .s_tkeep(b_keep),
      .s_tlast(b_last), .s_tvalid(b_valid && sha_ready), .s_tready(ring_ready), .m_tdata(p_data), .m_tkeep(p_keep),
      .m_tlast(p_last), .m_tvalid(p_valid), .m_tready(p_ready), .count());
  logic sha_finish;
  fs_sha256 sha (.clk, .rst, .clear(start), .i_data(b_data), .i_keep(b_keep), .i_valid(b_valid && ring_ready),
                 .i_ready(sha_ready), .finish(sha_finish), .done(done), .digest, .bytes());

  // file pattern: two SplitMix64 words per beat
  logic        mix_req, mix_ack, half;
  logic [63:0] mix_ctr, mix_z, w0;
  logic [1:0]  asked, got;
  fs_mix64 mix (.clk, .req(mix_req), .seed, .ctr(mix_ctr), .ack(mix_ack), .z(mix_z));
  // stream: the R beat being split into two ring beats
  logic [255:0] rb;
  logic         rb_v;

  assign ar_valid = st == AR;
  assign ar_addr  = slot_base + {idx[52:0], 11'b0};
  assign ar_len   = 8'd63;
  assign r_ready  = st == HDR || (st == DATA && !rb_v) || st == DRAIN;

  always_ff @(posedge clk) begin
    chunk_valid <= 1'b0; end_pulse <= 1'b0; mix_req <= 1'b0; sha_finish <= 1'b0;
    if (b_take) begin
      b_valid <= 1'b0; j <= j + 7'd1;
    end
    case (st)
      NEXT:
        if (stream ? idx == slots : left == 0) st <= FIN;
        else if (stream) st <= AR;
        else begin
          len <= left < 64'(chunk) ? 11'(left) : chunk; j <= '0; asked <= '0; got <= '0; st <= GEN;
        end
      GEN: begin                            // ask for the beat's two words, then offer it
        if (!b_valid && asked != 2'd2) begin
          mix_req <= 1'b1; mix_ctr <= {idx[55:0], j, asked[0]}; asked <= asked + 2'd1;
        end
        if (mix_ack) begin
          got <= got + 2'd1;
          if (got == 2'd0) w0 <= mix_z;
          else begin
            b_data <= {mix_z, w0}; b_keep <= keep_of(b_bytes); b_last <= b_bytes <= 11'd16; b_valid <= 1'b1;
          end
        end
        if (b_take) begin
          asked <= '0; got <= '0;
          if (b_last) begin rel <= '0; st <= COMMIT; end
        end
      end
      AR: if (ar_ready) st <= HDR;
      HDR: if (r_valid) begin
        rel <= r_data[63:0]; len <= r_data[74:64]; j <= '0; rb_v <= 1'b0; half <= 1'b0; last_seen <= r_last;
        if (r_data[79:64] == 16'd0 || r_data[79:64] > 16'(ROOM) || r_last) begin err <= 1'b1; st <= IDLE; end
        else st <= DATA;
      end
      DATA: begin
        if (!rb_v && r_valid) begin rb <= r_data; rb_v <= 1'b1; last_seen <= r_last; end
        if (rb_v && !b_valid) begin
          b_data <= half ? rb[255:128] : rb[127:0]; b_keep <= keep_of(b_bytes); b_last <= b_bytes <= 11'd16; b_valid <= 1'b1;
        end
        if (b_take) begin
          half <= !half;
          if (half || b_last) rb_v <= 1'b0;
          if (b_last) st <= last_seen ? COMMIT : DRAIN;
        end
      end
      DRAIN: if (r_valid && r_last) st <= COMMIT;
      COMMIT: if (!stream || now - t0 >= rel) begin
        chunk_valid <= 1'b1; chunk_len <= len; chunks <= chunks + 64'd1; bytes <= bytes + 64'(len);
        idx <= idx + 64'd1; left <= left - 64'(len); st <= NEXT;
      end
      FIN: begin sha_finish <= 1'b1; end_pulse <= 1'b1; st <= WAIT; end
      default: ;
    endcase
    // a chunk that became ready after its release tick
    if (st == DATA && b_take && b_last && now - t0 > rel) late <= late + 64'd1;
    if (rst || start) begin
      st <= start ? NEXT : IDLE; idx <= '0; left <= total; t0 <= now; b_valid <= 1'b0; rb_v <= 1'b0;
      bytes <= '0; chunks <= '0; late <= '0; err <= 1'b0;
    end
  end
endmodule
