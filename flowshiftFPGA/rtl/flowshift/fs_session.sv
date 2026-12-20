// Session controller of one endpoint (design.md, Session and restoration). The sender listens,
// serves the workload and reports; the receiver opens, restores and returns RESULT.
//
//   sender                                   receiver
//   listen; TLS                              open; TLS
//   HELLO (the run descriptor)   ───────→    compare it with its own descriptor
//   READY: window opens, source starts ←──   READY: its window opens
//   source END → planner; when the planner has sent its last plan:
//   END (bytes, DATA records, digest) ───→   END → planner, flush the packer; when its planner is
//                                            finished and the recovered digest is final:
//   compare with its own totals  ←────────   RESULT (its totals, and which matched END's)
//   close_notify, then TCP close             close_notify, then TCP close
//
// Control records leave through the framer (kind, length, then the body as one packet) and arrive
// from the decoder (one packet per record). Bodies are big-endian (spec/protocol.yaml, session).
// The first error of any module, or an unexpected control record, stops the session in FAIL.
module fs_session import fs_pkg::*; (
  input  logic         clk, rst,
  input  logic         sender,              // 1: listens and serves the workload; 0: opens and restores
  input  logic [511:0] desc,                // the run descriptor; byte i in [8i +: 8]
  input  logic         start,               // pulse: run the session
  // socket adapter and TLS
  output logic         sock_start, sock_close,
  output logic         tls_start, tls_close,
  input  logic         tls_secure, tls_sent_close, tls_peer_close,
  // planner events
  output logic         ready_pulse,         // the window opens (and the sender's source starts)
  output logic         end_pulse,           // receiver: the sender's data ended
  output logic         pack_flush,          // receiver: release the packer's last bytes
  input  logic         planner_finished,
  // this endpoint's totals: the source's at the sender, the recovered stream's at the receiver
  input  logic         own_done,            // the digest is final
  input  logic [63:0]  own_bytes, own_records,
  input  logic [255:0] own_digest,
  // control records to the framer
  output logic         c_valid,
  input  logic         c_ready,
  output logic [6:0]   c_kind,
  output logic [10:0]  c_len,
  output logic [127:0] b_data,
  output logic [15:0]  b_keep,
  output logic         b_last, b_valid,
  input  logic         b_ready,
  // control records from the decoder
  input  logic [127:0] r_data,
  input  logic [15:0]  r_keep,
  input  logic         r_last, r_valid,
  output logic         r_ready,
  input  logic [6:0]   r_kind,
  input  logic [10:0]  r_len,
  // the first error of each module: socket, TLS, framer, decoder, merge, source
  input  logic [5:0]   errs,
  // outcome
  output logic         done,                // the session closed
  output logic         fail,
  output logic [3:0]   fail_code,           // SE_*
  output logic         pass,                // done, and every total matched
  output logic [63:0]  peer_bytes, peer_records,
  output logic [255:0] peer_digest,
  output logic [31:0]  status               // RESULT status (the receiver's, sent or received)
);
  typedef enum logic [3:0] {IDLE, SECURE, SEND, BODY, RECV, RUN, CLOSE, DONE, FAILED} state_t;
  state_t       st, after;                  // after: the state that follows a send or receive
  logic [511:0] tx, rx;                     // bodies, byte i in [8i +: 8]
  logic [6:0]   rx_kind;
  logic [10:0]  rx_n;                       // bytes received of the record
  logic [1:0]   beat, beats;                // body beats sent; beats to send minus one
  logic         got_end, final_sent, closing;

  function automatic logic [511:0] put_be(input logic [511:0] body, input int at, width, input logic [255:0] v);
    for (int i = 0; i < width; i++) body[8*(at + i) +: 8] = v[8*(width - 1 - i) +: 8];
    return body;
  endfunction
  function automatic logic [255:0] get_be(input logic [511:0] body, input int at, width);
    logic [255:0] v = '0;
    for (int i = 0; i < width; i++) v[8*(width - 1 - i) +: 8] = body[8*(at + i) +: 8];
    return v;
  endfunction

  assign c_valid = st == SEND;
  assign b_valid = st == BODY;
  assign b_data  = tx[128*beat +: 128];
  assign b_keep  = fs_record_pkg::keep_of(c_len - {beat, 4'b0});
  assign b_last  = beat == beats;
  assign r_ready = st == RECV;

  // the receiver's verdict on END: which totals matched
  wire [31:0] verdict = {29'b0, own_digest == peer_digest, own_records == peer_records, own_bytes == peer_bytes};

  task automatic send(input logic [6:0] kind, input logic [10:0] len, input state_t next);
    c_kind <= kind; c_len <= len; beat <= '0; beats <= 2'((len - 11'd1) >> 4); after <= next; st <= SEND;
  endtask
  task automatic stop(input logic [3:0] code);
    fail <= 1'b1; fail_code <= code; st <= FAILED;
  endtask

  always_ff @(posedge clk) begin
    sock_start <= 1'b0; sock_close <= 1'b0; tls_start <= 1'b0; tls_close <= 1'b0;
    ready_pulse <= 1'b0; end_pulse <= 1'b0; pack_flush <= 1'b0;
    case (st)
      SECURE: if (tls_secure) begin
        if (sender) begin tx <= desc; send(KIND_HELLO, 11'(HELLO_BYTES), RUN); end
        else st <= RUN;
      end
      SEND: if (c_ready) st <= c_len == 0 ? after : BODY;
      BODY: if (b_ready) begin
        beat <= beat + 2'd1;
        if (b_last) st <= after;
      end
      RECV: if (r_valid) begin                 // one control record: collect its body
        for (int i = 0; i < 16; i++) if (r_keep[i] && 32'(rx_n) + i < 64) rx[8*(32'(rx_n) + i) +: 8] <= r_data[8*i +: 8];
        rx_n <= rx_n + 11'($countones(r_keep));
        rx_kind <= r_kind;
        if (r_last) st <= RUN;               // checked in RUN, with the whole body
      end
      RUN:                                   // a record arrived, or wait for one or for our own totals
        if (rx_kind == '0) begin
          if (r_valid) begin rx <= '0; rx_n <= '0; st <= RECV; end
          else if (!final_sent && own_done && planner_finished && (sender || got_end)) begin
            final_sent <= 1'b1;
            if (sender) begin
              tx <= put_be(put_be(put_be('0, END_BYTES, 8, own_bytes), END_DATA_RECORDS, 8, own_records), END_DIGEST, 32, own_digest);
              send(KIND_END, 11'(END_LEN), RUN);
            end else begin
              status <= verdict;
              tx <= put_be(put_be(put_be(put_be('0, RESULT_BYTES, 8, own_bytes), RESULT_DATA_RECORDS, 8, own_records),
                                  RESULT_DIGEST, 32, own_digest), RESULT_STATUS, 4, verdict);
              send(KIND_RESULT, 11'(RESULT_LEN), CLOSE);
            end
          end
        end else begin
          rx_kind <= '0;
          case ({sender, rx_kind})
            {1'b0, KIND_HELLO}:              // the receiver checks the descriptor, then READY opens its window
              if (rx_n != 11'(HELLO_BYTES) || rx != desc) stop(SE_DESCRIPTOR);
              else begin send(KIND_READY, '0, RUN); ready_pulse <= 1'b1; end
            {1'b1, KIND_READY}:
              if (rx_n != 0) stop(SE_PROTOCOL);
              else begin ready_pulse <= 1'b1; st <= RUN; end
            {1'b0, KIND_END}:
              if (rx_n != 11'(END_LEN) || got_end) stop(SE_PROTOCOL);
              else begin
                peer_bytes <= 64'(get_be(rx, END_BYTES, 8)); peer_records <= 64'(get_be(rx, END_DATA_RECORDS, 8));
                peer_digest <= get_be(rx, END_DIGEST, 32);
                got_end <= 1'b1; end_pulse <= 1'b1; pack_flush <= 1'b1; st <= RUN;
              end
            {1'b1, KIND_RESULT}:
              if (rx_n != 11'(RESULT_LEN)) stop(SE_PROTOCOL);
              else begin
                peer_bytes <= 64'(get_be(rx, RESULT_BYTES, 8)); peer_records <= 64'(get_be(rx, RESULT_DATA_RECORDS, 8));
                peer_digest <= get_be(rx, RESULT_DIGEST, 32); status <= 32'(get_be(rx, RESULT_STATUS, 4));
                st <= CLOSE;
              end
            default: stop(SE_PROTOCOL);
          endcase
        end
      CLOSE: begin                           // close_notify both ways, then TCP
        if (!closing) begin tls_close <= 1'b1; closing <= 1'b1; end
        if (tls_sent_close && tls_peer_close) begin
          sock_close <= 1'b1; st <= DONE; done <= 1'b1;
          pass <= sender ? status[2:0] == 3'b111 && peer_bytes == own_bytes && peer_records == own_records
                           && peer_digest == own_digest
                         : status[2:0] == 3'b111;
        end
      end
      default: ;
    endcase
    if (st != IDLE && st != FAILED && st != DONE && errs != 0) begin
      for (int i = 5; i >= 0; i--) if (errs[i]) fail_code <= 4'(i + 1);
      fail <= 1'b1; st <= FAILED;
    end
    if (rst || start) begin
      st <= start ? SECURE : IDLE; sock_start <= start; tls_start <= start;
      rx_kind <= '0; got_end <= 1'b0; final_sent <= 1'b0; closing <= 1'b0; done <= 1'b0; fail <= 1'b0; fail_code <= '0; pass <= 1'b0; status <= '0;
      peer_bytes <= '0; peer_records <= '0; peer_digest <= '0;
    end
  end
endmodule
