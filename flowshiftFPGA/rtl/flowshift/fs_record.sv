// FlowShift record engines (design.md, Protected records and receiver):
//   fs_framer   planner descriptors and control records -> plaintext records and their TCP segment plan
//   fs_restore  authenticated plaintext records -> genuine bytes, control records and peer events
//   fs_pack     chunk-aligned packets -> one contiguous byte stream, for SHA-256 and the sink
// All streams are 128-bit, first byte in lane 0. A record's header is exactly one beat, so its body
// starts on a beat boundary; packets of genuine bytes and control bodies also start at lane 0.

package fs_record_pkg;
  import fs_pkg::*;

  function automatic logic [15:0] keep_of(input logic [10:0] n);   // the first min(n, 16) lanes
    return n >= 16 ? 16'hFFFF : 16'((17'd1 << n) - 17'd1);
  endfunction

  function automatic logic [127:0] mask(input logic [127:0] data, input logic [15:0] keep);
    for (int i = 0; i < 16; i++) if (!keep[i]) data[8*i +: 8] = 8'h00;
    return data;
  endfunction

  // Header field at byte `offset`, `width` bytes, big-endian.
  function automatic logic [127:0] put(input logic [127:0] beat, input int offset, width, input logic [31:0] value);
    for (int i = 0; i < width; i++) beat[8*(offset + i) +: 8] = value[8*(width - 1 - i) +: 8];
    return beat;
  endfunction

  function automatic logic [31:0] get(input logic [127:0] beat, input int offset, width);
    logic [31:0] value = '0;
    for (int i = 0; i < width; i++) value[8*(width - 1 - i) +: 8] = beat[8*(offset + i) +: 8];
    return value;
  endfunction
endpackage

// ---------------------------------------------------------------------------------------------
// Framer. Control records go first when both are waiting (the session controller sends HELLO
// before DATA and END after it). DATA bodies are the chunk followed by zero padding; DUMMY bodies
// are zeros. Each record starts with one metadata word: its plaintext length and segment plan.
module fs_framer import fs_pkg::*, fs_record_pkg::*; (
  input  logic         clk, rst,
  input  logic [31:0]  run_id,
  // planner descriptors (fs_planner out_*)
  input  logic         d_valid,
  output logic         d_ready,
  input  logic         d_dummy,
  input  logic [3:0]   d_count,             // TCP segments of a DATA record
  input  logic [10:0]  d_first, d_rest,     // IP bytes of the first and of each other segment; a dummy's IP bytes
  input  logic [10:0]  d_len,               // genuine bytes of a DATA record
  // control records from the session controller; the body follows on b_*
  input  logic         c_valid,
  output logic         c_ready,
  input  logic [6:0]   c_kind,
  input  logic [10:0]  c_len,
  // genuine chunks (one packet per chunk) and control bodies (one packet per non-empty body)
  input  logic [127:0] p_data, b_data,
  input  logic [15:0]  p_keep, b_keep,
  input  logic         p_last, b_last, p_valid, b_valid,
  output logic         p_ready, b_ready,
  // plaintext records for TLS
  output logic [127:0] r_data,
  output logic [15:0]  r_keep,
  output logic         r_last, r_valid,
  input  logic         r_ready,
  output logic         m_valid,             // record metadata, accepted before the record's first beat
  input  logic         m_ready,
  output logic [6:0]   m_kind,
  output logic [10:0]  m_plain,             // header and body bytes
  output logic [3:0]   m_count,             // TCP segments of the TLS record
  output logic [10:0]  m_first, m_rest,     // TCP payload bytes of the first and of each other segment
  // status
  output logic         err,
  output logic [3:0]   err_code,
  output logic [31:0]  records
);
  typedef enum logic [2:0] {IDLE, SIZE, SETUP, META, HDR, BODY, HALT} state_t;
  state_t      st;
  logic        ctl, dummy;
  logic [14:0] tcp;                           // TCP payload bytes of the whole TLS record
  logic [6:0]  kind;
  logic [3:0]  count;
  logic [10:0] first, rest, len, body, rem, src_rem;
  logic [31:0] seq;

  wire  out_free   = !r_valid || r_ready;
  wire  need_src   = src_rem != 0;
  wire  src_valid  = ctl ? b_valid : p_valid;
  wire  [127:0] src_data = ctl ? b_data : p_data;
  wire  [15:0]  src_keep = ctl ? b_keep : p_keep;
  wire  src_last   = ctl ? b_last : p_last;
  wire  take       = st == BODY && out_free && (!need_src || src_valid);
  assign c_ready   = st == IDLE;                     // control records go first
  assign d_ready   = st == IDLE && !c_valid;
  assign p_ready   = take && need_src && !ctl;
  assign b_ready   = take && need_src && ctl;
  assign m_valid   = st == META;

  always_ff @(posedge clk) begin
    if (r_valid && r_ready) r_valid <= 1'b0;
    if (rst) begin
      st <= IDLE; r_valid <= 1'b0; seq <= '0; records <= '0; err <= 1'b0; err_code <= '0;
    end else case (st)
      IDLE: if (c_valid) begin
        ctl <= 1'b1; dummy <= 1'b0; kind <= c_kind; body <= c_len; len <= c_len; count <= 4'd1;
        st <= SIZE;
      end else if (d_valid) begin
        ctl <= 1'b0; dummy <= d_dummy; kind <= d_dummy ? KIND_DUMMY : KIND_DATA; count <= d_dummy ? 4'd1 : d_count;
        first <= d_first; rest <= d_rest; len <= d_dummy ? 11'd0 : d_len;
        st <= SIZE;
      end
      SIZE: begin
        tcp <= ctl ? 15'(len) + HEADER_BYTES + TLS_BYTES : 15'(first) - SEGMENT + 15'(count - 4'd1) * (15'(rest) - SEGMENT);
        st <= SETUP;
      end
      SETUP: begin
        m_kind <= kind; m_count <= count;
        m_plain <= 11'(tcp - TLS_BYTES);
        m_first <= ctl ? 11'(tcp) : first - SEGMENT;
        m_rest <= ctl || count == 1 ? 11'd0 : rest - SEGMENT;
        if (!ctl) body <= 11'(tcp - TLS_BYTES - HEADER_BYTES);
        src_rem <= dummy ? 11'd0 : len;
        if (seq == '1) begin err <= 1'b1; err_code <= ERR_WRAP; st <= HALT; end
        else if (ctl ? len > ROOM : tcp < TLS_BYTES + HEADER_BYTES + len || tcp - TLS_BYTES - HEADER_BYTES > ROOM)
          begin err <= 1'b1; err_code <= ERR_FIELDS; st <= HALT; end
        else st <= META;
      end
      META: if (m_ready) st <= HDR;
      HDR: if (out_free) begin
        r_data <= put(put(put(put(put(put(put(128'b0, H_VERSION, HW_VERSION, VERSION), H_KIND, HW_KIND, 32'(kind)),
                      H_STREAM_ID, HW_STREAM_ID, ctl ? 32'd0 : 32'(DATA_STREAM)), H_RUN_ID, HW_RUN_ID, run_id),
                      H_SEQUENCE, HW_SEQUENCE, seq), H_VALID_LEN, HW_VALID_LEN, ctl || dummy ? 32'd0 : 32'(len)),
                      H_BODY_LEN, HW_BODY_LEN, 32'(body));
        r_keep <= 16'hFFFF; r_last <= body == 0; r_valid <= 1'b1;
        seq <= seq + 1; records <= records + 1;
        rem <= body;
        st <= body == 0 ? IDLE : BODY;
      end
      BODY: if (take) begin : body_beat
        logic bad;                            // the source packet is not exactly `len` bytes
        bad = need_src && (src_last != (src_rem <= 16) || src_keep != keep_of(src_rem));
        r_data <= need_src ? mask(src_data, keep_of(src_rem)) : 128'b0;
        r_keep <= keep_of(rem); r_last <= rem <= 16; r_valid <= 1'b1;
        rem <= rem <= 16 ? 11'd0 : rem - 11'd16;
        if (need_src) src_rem <= src_rem <= 16 ? 11'd0 : src_rem - 11'd16;
        if (bad) begin err <= 1'b1; err_code <= ERR_PAYLOAD; st <= HALT; end
        else if (rem <= 16) st <= IDLE;
      end
      default: ;                              // HALT: the first error stops the framer until reset
    endcase
  end
endmodule

// ---------------------------------------------------------------------------------------------
// Decoder. Records arrive authenticated (TLS releases a record only after its tag verifies), with
// their plaintext length. It registers the header beat, checks every field the next cycle, and only
// then takes body beats. It forwards the
// valid prefix of DATA, drops padding and DUMMY bodies, and passes control records on. The first
// error stops it until reset (design.md, FAIL).
module fs_restore import fs_pkg::*, fs_record_pkg::*; (
  input  logic         clk, rst,
  input  logic [31:0]  run_id,
  input  logic [127:0] i_data,
  input  logic [15:0]  i_keep,
  input  logic         i_last, i_valid,
  output logic         i_ready,
  input  logic [10:0]  i_len,               // header and body bytes of the record, with each of its beats
  // genuine bytes: the valid prefix of each DATA record, one packet per chunk
  output logic [127:0] g_data,
  output logic [15:0]  g_keep,
  output logic         g_last, g_valid,
  input  logic         g_ready,
  // control records: one packet per record (an empty body is one beat with no bytes)
  output logic [127:0] c_data,
  output logic [15:0]  c_keep,
  output logic         c_last, c_valid,
  input  logic         c_ready,
  output logic [6:0]   c_kind,
  output logic [10:0]  c_len,
  // a peer DATA record arrived: its genuine bytes, for the local planner
  output logic         peer_valid,
  output logic [10:0]  peer_len,
  // status
  output logic         err,
  output logic [3:0]   err_code,
  output logic [31:0]  err_seq,
  output logic [31:0]  data_records, dummy_records,
  output logic [63:0]  genuine_bytes
);
  typedef enum logic [2:0] {HDR, CHECK, BODY, EMPTY, HALT} state_t;
  state_t       st;
  logic [6:0]   kind;
  logic [10:0]  rem, vrem;
  logic [31:0]  seq;
  logic [127:0] hdr;                          // the header beat, checked the cycle after it arrives
  logic [10:0]  hdr_len;
  logic         hdr_keep_ok, hdr_last;

  // Header checks, on the registered header beat.
  wire [6:0]  h_kind   = 7'(get(hdr, H_KIND, HW_KIND));
  wire [10:0] h_valid  = 11'(get(hdr, H_VALID_LEN, HW_VALID_LEN));
  wire [15:0] h_body   = 16'(get(hdr, H_BODY_LEN, HW_BODY_LEN));
  wire [15:0] h_stream = 16'(get(hdr, H_STREAM_ID, HW_STREAM_ID));
  wire        h_data   = h_kind == KIND_DATA;
  wire        h_ctl    = h_kind != KIND_DATA && h_kind != KIND_DUMMY;
  logic [3:0] h_err;
  always_comb begin
    h_err = '0;
    if (get(hdr, H_VERSION, HW_VERSION) != VERSION) h_err = ERR_VERSION;
    else if (h_kind < KIND_HELLO || h_kind > KIND_RESULT) h_err = ERR_KIND;
    else if (get(hdr, H_RUN_ID, HW_RUN_ID) != run_id) h_err = ERR_RUN;
    else if (h_stream != (h_ctl ? 16'd0 : 16'(DATA_STREAM))) h_err = ERR_STREAM;
    else if (get(hdr, H_SEQUENCE, HW_SEQUENCE) != seq) h_err = ERR_SEQUENCE;
    else if (seq == '1) h_err = ERR_WRAP;
    else if (17'(h_body) + HEADER_BYTES != 17'(hdr_len) || !hdr_keep_ok || hdr_last != (h_body == 0))
      h_err = ERR_LENGTH;
    else if (h_body > ROOM || (h_data ? h_valid == 0 || 16'(h_valid) > h_body : h_valid != 0)) h_err = ERR_FIELDS;
  end

  wire g_free = !g_valid || g_ready;
  wire c_free = !c_valid || c_ready;
  wire fwd_g  = kind == KIND_DATA && vrem != 0;
  wire fwd_c  = kind != KIND_DATA && kind != KIND_DUMMY;
  assign i_ready = st == HDR || (st == BODY && (fwd_g ? g_free : fwd_c ? c_free : 1'b1));

  always_ff @(posedge clk) begin
    peer_valid <= 1'b0;
    if (g_valid && g_ready) g_valid <= 1'b0;
    if (c_valid && c_ready) c_valid <= 1'b0;
    if (rst) begin
      st <= HDR; seq <= '0; err <= 1'b0; err_code <= '0; err_seq <= '0; g_valid <= 1'b0; c_valid <= 1'b0;
      data_records <= '0; dummy_records <= '0; genuine_bytes <= '0;
    end else case (st)
      HDR: if (i_valid) begin
        hdr <= i_data; hdr_len <= i_len; hdr_keep_ok <= i_keep == 16'hFFFF; hdr_last <= i_last;
        st <= CHECK;
      end
      // A control header waits until the previous control record has left: it sets c_kind and c_len.
      CHECK: if (h_err != 0) begin
        err <= 1'b1; err_code <= h_err; err_seq <= seq; st <= HALT;
      end else if (!h_ctl || c_free) begin
        kind <= h_kind; rem <= 11'(h_body); vrem <= h_data ? h_valid : 11'd0; seq <= seq + 1;
        if (h_ctl) begin c_kind <= h_kind; c_len <= 11'(h_body); end
        if (h_data) begin
          peer_valid <= 1'b1; peer_len <= h_valid;
          data_records <= data_records + 1; genuine_bytes <= genuine_bytes + 64'(h_valid);
        end
        if (h_kind == KIND_DUMMY) dummy_records <= dummy_records + 1;
        st <= h_body != 0 ? BODY : h_ctl ? EMPTY : HDR;
      end
      BODY: if (i_valid && i_ready) begin
        if (i_keep != keep_of(rem) || i_last != (rem <= 16)) begin
          err <= 1'b1; err_code <= ERR_LENGTH; err_seq <= seq - 1; st <= HALT;
        end else begin
          if (fwd_g) begin
            g_data <= mask(i_data, keep_of(vrem)); g_keep <= keep_of(vrem); g_last <= vrem <= 16; g_valid <= 1'b1;
            vrem <= vrem <= 16 ? 11'd0 : vrem - 11'd16;
          end
          if (fwd_c) begin
            c_data <= i_data; c_keep <= i_keep; c_last <= i_last; c_valid <= 1'b1;
          end
          rem <= rem <= 16 ? 11'd0 : rem - 11'd16;
          if (rem <= 16) st <= HDR;
        end
      end
      EMPTY: if (c_free) begin                  // a control record without a body
        c_data <= '0; c_keep <= '0; c_last <= 1'b1; c_valid <= 1'b1; st <= HDR;
      end
      default: ;                                // HALT
    endcase
  end
endmodule

// ---------------------------------------------------------------------------------------------
// Packer: packets whose bytes start at lane 0 -> full beats of consecutive bytes. `flush` (a
// pulse) ends the stream: the bytes still held leave in one last beat, with `o_last`.
module fs_pack (
  input  logic         clk, rst,
  input  logic [127:0] i_data,
  input  logic [15:0]  i_keep,              // lanes 0 .. k-1
  input  logic         i_valid,
  output logic         i_ready,
  input  logic         flush,
  output logic [127:0] o_data,
  output logic [15:0]  o_keep,
  output logic         o_last, o_valid,
  input  logic         o_ready
);
  logic [127:0] res;                          // bytes held, lanes 0 .. held-1, the rest zero
  logic [4:0]   held;
  logic         flushing;
  wire  out_free = !o_valid || o_ready;
  assign i_ready = out_free && !flushing;

  always_ff @(posedge clk) begin
    if (o_valid && o_ready) o_valid <= 1'b0;
    if (rst) begin
      res <= '0; held <= '0; flushing <= 1'b0; o_valid <= 1'b0;
    end else begin
      if (flush) flushing <= 1'b1;
      if (i_valid && i_ready) begin : append
        logic [255:0] both;
        logic [4:0]   k;
        k = 5'($countones(i_keep));
        both = {128'b0, res} | ({128'b0, fs_record_pkg::mask(i_data, i_keep)} << (8 * held));
        if (held + k >= 16) begin
          o_data <= both[127:0]; o_keep <= 16'hFFFF; o_last <= 1'b0; o_valid <= 1'b1;
          res <= both[255:128]; held <= held + k - 5'd16;
        end else begin
          res <= both[127:0]; held <= held + k;
        end
      end else if (flushing && out_free) begin
        o_data <= res; o_keep <= fs_record_pkg::keep_of(11'(held)); o_last <= 1'b1; o_valid <= 1'b1;
        res <= '0; held <= '0; flushing <= 1'b0;
      end
    end
  end
endmodule
