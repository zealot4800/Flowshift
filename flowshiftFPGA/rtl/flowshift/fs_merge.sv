// Event merge unit (design.md, Planner hardware): turns the planner's event pulses into one FIFO
// in tick order. Each cycle with any pulse writes one bundle: the tick and which events fired. The
// planner takes a bundle's events one at a time in a fixed order, so events stay in tick order
// without comparing ticks, and END follows a CHUNK of the same cycle:
//   READY, CHUNK, PEER, FRAME of this endpoint, FRAME of the peer, END
// Tap segments with payload are not events: DATA reaches the planner as CHUNK and PEER.
module fs_merge import fs_pkg::*; #(
  parameter int DEPTH = 256                   // bundles; the planner falls behind by at most a plan
) (
  input  logic         clk, rst,
  input  logic [63:0]  now,
  input  logic         dir,                   // the direction this endpoint transmits
  // event pulses; none of them can wait
  input  logic         ready_pulse,           // session: window 0 opens
  input  logic         end_pulse,             // session: genuine data ended
  input  logic         chunk_valid,           // source: a chunk of chunk_len bytes is stored
  input  logic [10:0]  chunk_len,
  input  logic         peer_valid,            // decoder: a peer DATA record of peer_len genuine bytes
  input  logic [10:0]  peer_len,
  input  logic         tx_valid,              // tap on the stream this endpoint sends
  input  logic [15:0]  tx_ip_len, tx_payload,
  input  logic         rx_valid,              // tap on the stream it receives
  input  logic [15:0]  rx_ip_len, rx_payload,
  // to the planner
  output logic         ev_valid,
  output logic [2:0]   ev_kind,
  output logic [63:0]  ev_tick,
  output logic [10:0]  ev_len,
  output logic         ev_dir,
  input  logic         ev_pop,                // pulse: the planner took the event shown
  // status
  output logic         overflow,              // a bundle was lost: the run is invalid
  output logic [$clog2(DEPTH):0] high_water
);
  localparam int AW = $clog2(DEPTH);
  typedef struct packed {
    logic [63:0] tick;
    logic [5:0]  fired;                       // bit k: event k of the order above
    logic [10:0] chunk_len, peer_len, tx_len, rx_len;
  } bundle_t;

  logic [$bits(bundle_t)-1:0] mem [DEPTH];   // flat and outside the reset, so it maps to LUT RAM
  logic [AW:0] wr, rd;
  logic [5:0]  taken;                         // events of the head bundle already taken
  wire  [AW:0] used = wr - rd;
  wire  [5:0]  fired = {end_pulse, rx_valid && rx_payload == 0, tx_valid && tx_payload == 0, peer_valid,
                        chunk_valid, ready_pulse};
  bundle_t     head;
  assign head = bundle_t'(mem[rd[AW-1:0]]);
  logic        closed;                      // END was queued: later events are dropped, so END is last
  wire         push = fired != 0 && used != DEPTH && !closed;

  always_ff @(posedge clk) if (push) mem[wr[AW-1:0]] <= {now, fired, chunk_len, peer_len, 11'(tx_ip_len), 11'(rx_ip_len)};
  wire  [5:0]  left = ev_valid ? head.fired & ~taken : '0;   // an empty FIFO shows zeros, not a stale word
  wire  [5:0]  next = left & -left;           // the first event not yet taken

  assign ev_valid = wr != rd;
  assign ev_tick = ev_valid ? head.tick : '0;
  always_comb begin
    ev_kind = EV_END; ev_len = '0; ev_dir = 1'b0;
    case (1'b1)
      next[0]: ev_kind = EV_READY;
      next[1]: begin ev_kind = EV_CHUNK; ev_len = head.chunk_len; end
      next[2]: begin ev_kind = EV_PEER; ev_len = head.peer_len; end
      next[3]: begin ev_kind = EV_FRAME; ev_len = head.tx_len; ev_dir = dir; end
      next[4]: begin ev_kind = EV_FRAME; ev_len = head.rx_len; ev_dir = !dir; end
      default: ;
    endcase
  end

  always_ff @(posedge clk) begin
    if (rst) begin
      wr <= '0; rd <= '0; taken <= '0; overflow <= 1'b0; high_water <= '0; closed <= 1'b0;
    end else begin
      if (push && fired[5]) closed <= 1'b1;
      if (fired != 0 && !closed) begin
        if (used == DEPTH) overflow <= 1'b1;
        else wr <= wr + 1;
      end
      if (ev_pop && ev_valid) begin
        if ((left & ~next) == 0) begin rd <= rd + 1; taken <= '0; end
        else taken <= taken | next;
      end
      if (used > high_water) high_water <= used;
    end
  end
endmodule
