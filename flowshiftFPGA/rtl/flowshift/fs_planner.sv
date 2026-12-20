// FlowShift planner for the direction one endpoint transmits: packmorph's sizing, gap and volume
// rules and the credit ledger (design.md, Policy execution). It handles one item at a time in
// tick order and emits one descriptor stream, DATA and dummies, in that order.
// sim/golden.py is the bit-exact reference; each state below names the step it mirrors.
module fs_planner import fs_pkg::*; (
  input  logic        clk, rst,
  // run configuration, stable from ARM to the end of the run
  input  logic        dir,                  // direction this endpoint transmits
  input  logic [1:0]  mode,
  input  logic        windows_on,
  input  logic [63:0] seed,
  input  logic        pol_we,
  input  logic [6:0]  pol_addr,
  input  logic [31:0] pol_wdata,
  input  logic [63:0] now,                  // tick counter
  // input events, in tick order
  input  logic        ev_valid,
  output logic        ev_pop,               // pulse: the head event was taken (FIFO pop)
  input  logic [2:0]  ev_kind,
  input  logic [63:0] ev_tick,
  input  logic [10:0] ev_len,               // CHUNK, PEER: genuine bytes; FRAME: IP bytes
  input  logic        ev_dir,               // FRAME direction
  // descriptors, in emission order
  output logic        out_valid,
  input  logic        out_ready,
  output logic        out_dummy,            // 0 DATA, 1 dummy
  output logic        out_gap,              // dummy of the gap rule, else of the volume rule
  output logic [63:0] out_tick,
  output logic [31:0] out_chunk,
  output logic [3:0]  out_count,            // TCP segments of the chunk's DATA record
  output logic [10:0] out_first, out_rest,  // IP bytes of the first segment and of each other one
  output logic [10:0] out_price,
  output logic [10:0] out_len,              // DATA: genuine bytes of the chunk
  output logic        out_paid,
  // status
  output logic        idle,                 // nothing to do before `now` reaches `wake`
  output logic        finished,             // END was taken and its last plan is sent: nothing more will come
  output logic [63:0] wake,
  output logic [63:0] credit,               // 1/65,536 bytes
  output logic [31:0] plans_truncated, plans_dropped
);
  localparam int MS = 3, MUL_WAIT = MS + 2;

  // ---- policy table -------------------------------------------------------------------
  logic [31:0] pol [POLICY_WORDS];
  always_ff @(posedge clk) if (pol_we && pol_addr < POLICY_WORDS) pol[pol_addr] <= pol_wdata;

  wire        active    = pol[W_FLAGS][0];
  wire        size_on   = active && mode[0];
  wire        dummy_on  = active && mode[1];
  wire [63:0] gap       = (dummy_on && pol[W_FLAGS][1]) ? {pol[W_GAP+1], pol[W_GAP]} : 64'd0;
  wire [63:0] allowance = {pol[W_ALLOWANCE+1], pol[W_ALLOWANCE]};
  wire [31:0] earn      = pol[W_EARN];
  wire [31:0] burst     = pol[W_BURST] == 0 ? 32'd1 : pol[W_BURST];
  wire [31:0] spacing   = pol[W_SPACING];
  wire [6:0]  pmask     = pol[W_PROFILE_MASK][6:0];

  function automatic logic [31:0] low(input logic [2:0] c);   return pol[W_LOW + c];  endfunction
  function automatic logic [31:0] high(input logic [2:0] c);  return pol[W_HIGH + c]; endfunction

  function automatic logic [2:0] size_bin(input logic [10:0] ip);
    size_bin = 3'd0;
    for (int k = 1; k < BINS; k++) if (ip >= EDGE[k]) size_bin = 3'(k);
  endfunction

  // Goal bin: number of cumulative move thresholds of the source bin below u, at most BINS - 1.
  function automatic logic [2:0] goal_of(input logic [31:0] u, input logic [2:0] src);
    int g = 0;
    for (int k = 0; k < BINS; k++) if (u > pol[W_MOVE + BINS * src + k]) g++;
    return (g > BINS - 1) ? 3'(BINS - 1) : 3'(g);
  endfunction

  // Dummy cell: first cumulative profile threshold above u, else the last cell in use.
  function automatic logic [2:0] fill_cell(input logic [31:0] u);
    fill_cell = 3'd0;
    for (int k = BINS - 1; k >= 0; k--) if (pmask[k]) begin fill_cell = 3'(k); break; end
    for (int k = BINS - 1; k >= 0; k--) if (u < pol[W_PROFILE + k]) fill_cell = 3'(k);
  endfunction

  // Round to nearest of low + product / 2^32, in Q16.16, at least one record's overhead.
  function automatic logic [10:0] lerp(input logic [31:0] lo, input logic [63:0] product, input bit floor78);
    logic [33:0] q16 = {2'b0, lo} + {2'b0, product[63:32]} + 34'h8000;
    logic [17:0] v = q16[33:16];
    if (floor78 && v < OVERHEAD) v = OVERHEAD;
    return v[10:0];
  endfunction

  // ---- arithmetic units -----------------------------------------------------------------
  logic [31:0] ma, mb;
  logic [63:0] mp;
  fs_mul32 #(.S(MS)) mul (.clk, .a(ma), .b(mb), .p(mp));

  logic        mreq, mack;
  logic [63:0] mctr, mz, rnd;
  fs_mix64 mix (.clk, .req(mreq), .seed, .ctr(mctr), .ack(mack), .z(mz));

  logic        dstart, ddone;
  logic [63:0] dnum, dden, dq, dr;
  fs_div64 div (.clk, .rst, .start(dstart), .num(dnum), .den(dden), .done(ddone), .q(dq), .r(dr));

  // ---- plan banks -----------------------------------------------------------------------
  // Three banks: a closed window's last plan, this epoch's plan and the plan of a window closing now.
  localparam int NB = 3;
  logic        b_we [NB], b_load [NB], b_pop [NB], b_busy [NB], b_head_v [NB];
  logic [63:0] b_tick [NB];
  logic [10:0] b_size [NB];
  logic [31:0] b_plan [NB];
  logic [9:0]  b_waddr;
  logic [23:0] b_woff;
  logic [10:0] b_wsize, b_count;
  logic [63:0] b_begin;
  logic [31:0] b_lplan;
  for (genvar b = 0; b < NB; b++) begin : g_bank
    fs_bank bank (.clk, .rst, .we(b_we[b]), .waddr(b_waddr), .woff(b_woff), .wsize(b_wsize),
                  .load(b_load[b]), .lbegin(b_begin), .lplan(b_lplan), .lcount(b_count), .pop(b_pop[b]),
                  .busy(b_busy[b]), .head_v(b_head_v[b]), .head_tick(b_tick[b]), .head_size(b_size[b]),
                  .plan(b_plan[b]));
  end
  logic banks_settled;
  always_comb begin
    banks_settled = 1'b1;
    for (int b = 0; b < NB; b++) if (b_busy[b]) banks_settled = 1'b0;
  end

  // ---- state --------------------------------------------------------------------------
  typedef enum logic [5:0] {IDLE, WAITS, EV, REOPEN, KIND, EARNED, SZ0, SZ1, SZ1B, SZ2, SZ2B, SZ3, SZ4, SZ5,
                            SZ5B, SZ6, PAY, EMIT, COUNT, CLOSED, BND0, BND1, BND2, BND3, BND4, DUE, FL0, FL1, FL1B,
                            FL2, FL3, PL0, PL1, PL2, PL2B, PL3, PL3W, PL4, PL5, PL6, PL6A, PL6B, PL7, PL8, PL9,
                            PL9B, PL10, PL11, PLEND} state_t;
  typedef enum logic [1:0] {W_MUL, W_MIX, W_DIV} wait_t;
  typedef enum logic [2:0] {S_NONE, S_BND, S_DUE, S_EV, S_FILL} sel_t;
  state_t st, after, ret;
  wait_t  wk;
  logic [3:0] wcnt;

  logic        open_w, fill_v, blocked;
  logic [63:0] wend, boundary, last, fill;    // wend: tick at which the window's time limit is reached
  logic [31:0] n, chunks, fills, plans;
  logic [31:0] emitted [BINS];

  logic [2:0]  kind;                        // item in progress
  logic [63:0] t, bx;
  logic [10:0] target, size;
  logic [10:0] len, s, first, rest, price, fewest, most, fcount, ideal;
  logic        fdir, paid;
  logic [1:0]  db;                          // bank of the due dummy
  logic [2:0]  cbin, goal;
  logic [3:0]  cnt;
  logic signed [15:0] top, bottom, dd;

  logic [1:0]  pb;                          // plan in progress: its bank
  logic        trunc;
  logic [63:0] pbegin;
  logic [31:0] pnum;
  logic [3:0]  pc;
  logic [10:0] pn, pi, pj, psize;
  logic [2:0]  pcell, tmp_i, tmp_j;
  logic signed [65:0] short;
  logic [49:0] pcnt;
  logic [20:0] total;
  logic [2:0]  cellmem [PLAN_MAX];
  logic [31:0] rk;                          // place of the next paid dummy in its run
  logic [32:0] racc;                        // rk x spacing
  logic [23:0] rstart;                      // the run's offset in the epoch
  wire  [33:0] run_sum = {10'b0, rk == 0 ? mp[55:32] : rstart} + {1'b0, racc};
  wire  [23:0] run_off = run_sum > 34'(EPOCH_TICKS - 1) ? 24'(EPOCH_TICKS - 1) : run_sum[23:0];

  // ---- next item: the earliest of boundary, due dummies, event and gap fill ----------------
  // A registered tournament, four stages deep. The planner takes the winner only after its
  // inputs have been stable for SETTLED cycles; any change of state, bank, output or head event
  // restarts the count.
  localparam int SETTLED = 6;
  typedef struct packed {
    logic        v;
    logic [63:0] tick;
    logic [1:0]  pri;                       // ties: boundary, due dummy, event, gap fill
    logic [31:0] plan;
    sel_t        sel;
    logic [1:0]  bank;
  } cand_t;
  function automatic cand_t first_of(input cand_t a, b);
    if (!b.v) return a;
    if (!a.v) return b;
    return {a.tick, a.pri, a.plan} <= {b.tick, b.pri, b.plan} ? a : b;
  endfunction
  cand_t       w1, w2, w3, w4, w5, win;
  logic        fill_ok;
  logic [63:0] wake_r;
  logic [2:0]  settle;
  logic        head_v_q;
  logic [63:0] head_tick_q;
  always_ff @(posedge clk) begin
    fill_ok <= open_w && fill_v && fill < boundary;
    w1 <= first_of('{open_w, boundary, 2'd0, 32'd0, S_BND, 2'd0}, '{b_head_v[0], b_tick[0], 2'd1, b_plan[0], S_DUE, 2'd0});
    w2 <= first_of('{b_head_v[1], b_tick[1], 2'd1, b_plan[1], S_DUE, 2'd1}, '{b_head_v[2], b_tick[2], 2'd1, b_plan[2], S_DUE, 2'd2});
    w3 <= first_of('{ev_valid, ev_tick, 2'd2, 32'd0, S_EV, 2'd0}, '{fill_ok, fill, 2'd3, 32'd0, S_FILL, 2'd0});
    w4 <= first_of(w1, w2);
    w5 <= w3;
    win <= first_of(w4, w5);
    wake_r <= win.v ? win.tick + 64'(ORDER_SLACK) : '1;
  end
  wire eligible = win.v && now >= wake_r;
  wire ready_to_pick = st == IDLE && settle == 3'(SETTLED);
  assign idle = ready_to_pick && !eligible;
  logic ended;
  always_ff @(posedge clk)                  // registered: it travels to the session controller
    finished <= !rst && ended && ready_to_pick && !open_w && !b_head_v[0] && !b_head_v[1] && !b_head_v[2];
  assign wake = wake_r;

  // ---- helpers (non-blocking updates of the state above) --------------------------------
  task automatic do_mul(input logic [31:0] a, b, input state_t next);
    ma <= a; mb <= b; wk <= W_MUL; wcnt <= 4'(MUL_WAIT); after <= next; st <= WAITS;
  endtask
  task automatic do_mix(input logic [2:0] purpose, input logic [55:0] index, input state_t next);
    mctr <= {4'b0, dir, purpose, index}; mreq <= 1'b1; wk <= W_MIX; after <= next; st <= WAITS;
  endtask
  task automatic do_div(input logic [63:0] num, den, input state_t next);
    dnum <= num; dden <= den; dstart <= 1'b1; wk <= W_DIV; after <= next; st <= WAITS;
  endtask
  task automatic do_plan(input logic [63:0] begin_tick, input state_t back);
    pbegin <= begin_tick; ret <= back; st <= PL0;
  endtask
  task automatic open_window(input logic [63:0] at);
    open_w <= 1'b1; wend <= at + WINDOW_TICKS; boundary <= at + EPOCH_TICKS; credit <= allowance; n <= '0;
    for (int c = 0; c < BINS; c++) emitted[c] <= '0;
    blocked <= 1'b0; last <= at; fill <= at + gap; fill_v <= gap != 0;
  endtask
  task automatic own_send(input logic [63:0] at);   // golden Planner.sent; items come in tick order,
    if (open_w) begin                                // so `at` is never below `last`
      last <= at;
      if (gap != 0 && !blocked) begin fill <= at + gap; fill_v <= 1'b1; end
    end
  endtask
  task automatic emit(input logic dummy, gap_rule, input logic [63:0] at, input logic [10:0] first_ip);
    out_valid <= 1'b1; out_dummy <= dummy; out_gap <= gap_rule; out_tick <= at; out_first <= first_ip;
  endtask

  always_ff @(posedge clk) begin
    mreq <= 1'b0;
    dstart <= 1'b0;
    ev_pop <= 1'b0;
    for (int b = 0; b < NB; b++) begin b_we[b] <= 1'b0; b_load[b] <= 1'b0; b_pop[b] <= 1'b0; end
    if (out_valid && out_ready) out_valid <= 1'b0;
    head_v_q <= ev_valid;
    head_tick_q <= ev_tick;
    settle <= (st != IDLE || !banks_settled || out_valid || ev_valid != head_v_q || (ev_valid && ev_tick != head_tick_q)) ?
              3'd0 : (settle == 3'(SETTLED) ? settle : settle + 3'd1);

    if (rst) begin
      st <= IDLE; open_w <= 1'b0; fill_v <= 1'b0; out_valid <= 1'b0; credit <= '0; ended <= 1'b0;
      chunks <= '0; fills <= '0; plans <= '0; n <= '0; plans_truncated <= '0; plans_dropped <= '0;
      settle <= '0;
    end else case (st)
      IDLE: if (ready_to_pick && eligible) begin
`ifdef FS_TRACE
        $display("TRACE pick %0d tick %0d now %0d", win.sel, win.tick, now);
`endif
        settle <= '0;
        case (win.sel)
          S_BND:  begin t <= boundary; st <= BND0; end
          S_DUE:  begin db <= win.bank; st <= DUE; end
          S_EV:   begin
            kind <= ev_kind; t <= ev_tick; len <= ev_len; fdir <= ev_dir; ev_pop <= 1'b1; st <= EV;
          end
          S_FILL: begin t <= fill; st <= FL0; end
          default: ;
        endcase
      end

      WAITS: case (wk)
        W_MUL: if (wcnt == 0) st <= after; else wcnt <= wcnt - 4'd1;
        W_MIX: if (mack) begin rnd <= mz; st <= after; end
        default: if (ddone) st <= after;
      endcase

      // ---- events (golden Planner.event) ----
      EV: case (kind)
        EV_READY: begin if (!open_w) open_window(t); st <= IDLE; end
        EV_END: begin
          ended <= 1'b1;
          if (open_w && n != 0 && dummy_on) do_plan(boundary, CLOSED); else st <= CLOSED;
        end
        default:                                  // a real packet: golden Planner.real
          if (!open_w) begin open_window(t); st <= KIND; end
          else if (windows_on && t >= wend) begin
            if (n != 0 && dummy_on) do_plan(boundary, REOPEN); else st <= REOPEN;
          end else st <= KIND;
      endcase
      REOPEN: begin open_window(t); st <= KIND; end
      CLOSED: begin open_w <= 1'b0; st <= IDLE; end
      KIND: begin
        n <= n + 1;
        case (kind)
          EV_CHUNK: st <= SZ0;
          EV_PEER:  do_mul(earn, 32'(len) + OVERHEAD, EARNED);
          default: begin                          // FRAME
            do_mul(earn, 32'(len), EARNED);
            if (fdir == dir) begin
              emitted[size_bin(len)] <= emitted[size_bin(len)] + 1;
              own_send(t);
            end
          end
        endcase
      end
      EARNED: begin
        credit <= credit + mp;
        st <= kind == EV_CHUNK ? EMIT : COUNT;
      end
      COUNT:                                      // golden Planner.counted
        if (windows_on && n >= WINDOW_PACKETS) begin
          if (dummy_on) do_plan(boundary, CLOSED); else st <= CLOSED;
        end else st <= IDLE;

      // ---- sizing rule (golden Planner.sizing) ----
      SZ0: begin
        s <= len + OVERHEAD; cbin <= size_bin(len + OVERHEAD);
        cnt <= 4'd1; first <= len + OVERHEAD; rest <= '0; price <= '0;
        if (size_on) do_mix(P_SIZE, 56'(chunks), SZ1); else st <= PAY;
      end
      SZ1: begin goal <= goal_of(rnd[63:32], cbin); st <= SZ1B; end
      SZ1B: do_mul(rnd[31:0], high(goal) - low(goal), SZ2);
      SZ2: begin target <= lerp(low(goal), mp, 1'b0); st <= SZ2B; end
      SZ2B: begin : target_step
        logic [10:0] padded;
        if (goal > cbin) begin
          padded = target < MAX_IP ? target : 11'(MAX_IP);
          if (padded < s) padded = s;
          first <= padded; price <= padded - s; st <= PAY;
        end else if (goal < cbin) begin         // split the record over TCP segments
          top <= 16'(EDGE[goal + 1] - 1 - PIECE_SLACK - SEGMENT);
          bottom <= (EDGE[goal] - SEGMENT > 8) ? 16'(EDGE[goal] - SEGMENT) : 16'sd8;
          dd <= ($signed({5'b0, target}) - SEGMENT > 8) ? $signed({5'b0, target}) - 16'(SEGMENT) : 16'sd8;
          do_div(64'(s) - SEGMENT, (EDGE[goal + 1] - 1 - PIECE_SLACK - SEGMENT > 1) ?
                 64'(EDGE[goal + 1] - 1 - PIECE_SLACK - SEGMENT) : 64'd1, SZ3);
        end else st <= PAY;
      end
      SZ3: begin fewest <= 11'(dq + (dr != 0)); do_div(64'(s) - SEGMENT, 64'(bottom), SZ4); end
      SZ4: begin most <= dq > MAX_FRAGMENTS ? 11'(MAX_FRAGMENTS) : 11'(dq); do_div(64'(s) - SEGMENT, 64'(dd), SZ5); end
      // the rounded quotient, then the count from it: one step each, for timing
      SZ5: begin ideal <= 11'(dq) + 11'((2 * dr > 64'(dd)) || (2 * dr == 64'(dd) && dq[0])); st <= SZ5B; end
      SZ5B: begin : count_step
        logic [10:0] upper, c;
        upper = most > fewest ? most : fewest;
        c = ideal > fewest ? ideal : fewest;
        if (c > upper) c = upper;
        if (top >= bottom && fewest <= most && c >= 2) begin
          fcount <= c; do_div(64'(s) - SEGMENT, 64'(c), SZ6);
        end else st <= PAY;
      end
      SZ6: begin
        cnt <= 4'(fcount); first <= 11'(dq + dr) + SEGMENT; rest <= 11'(dq) + SEGMENT;
        price <= 11'(SEGMENT * (fcount - 1)); st <= PAY;
      end
      PAY: begin
        if (price != 0 && {37'b0, price, 16'b0} <= credit) begin
          credit <= credit - {37'b0, price, 16'b0}; paid <= 1'b1;
        end else begin
          paid <= 1'b0; cnt <= 4'd1; first <= s;
        end
        do_mul(earn, 32'(s), EARNED);
      end
      EMIT: begin
        for (int c = 0; c < BINS; c++)
          emitted[c] <= emitted[c] + 32'(size_bin(first) == c)
                        + ((cnt > 1 && size_bin(rest) == c) ? 32'(cnt) - 1 : 32'd0);
        emit(1'b0, 1'b0, t, first);
        out_chunk <= chunks; out_count <= cnt; out_rest <= cnt > 1 ? rest : '0;
        out_price <= price; out_paid <= paid; out_len <= len;
        chunks <= chunks + 1;
        own_send(t);
        st <= COUNT;
      end

      // ---- epoch boundary (golden run, 'boundary') ----
      BND0: if (n != 0 && dummy_on) do_plan(t, BND1); else st <= BND1;
      BND1: begin
        credit <= credit + allowance; boundary <= t + EPOCH_TICKS; blocked <= 1'b0;
        if (gap != 0) begin bx <= t - last + gap - 1; do_div(t - last + gap - 1, gap, BND2); end
        else st <= IDLE;
      end
      BND2: begin bx <= bx - dr; st <= BND3; end                 // whole gaps since the last send
      BND3: begin if (bx < gap) bx <= gap; st <= BND4; end       // at least one
      BND4: begin fill <= last + bx; fill_v <= 1'b1; st <= IDLE; end

      // ---- a volume dummy is due ----
      DUE: begin
        emit(1'b1, 1'b0, b_tick[db], b_size[db]);
        out_chunk <= '0; out_count <= '0; out_rest <= '0; out_price <= '0; out_paid <= 1'b1; out_len <= '0;
        b_pop[db] <= 1'b1;
        own_send(b_tick[db]);
        st <= IDLE;
      end

      // ---- gap rule (golden Planner.gap_fill) ----
      FL0: begin fills <= fills + 1; do_mix(P_GAP, 56'(fills + 1), FL1); end
      FL1: begin pcell <= fill_cell(rnd[63:32]); st <= FL1B; end
      FL1B: do_mul(rnd[31:0], high(pcell) - low(pcell), FL2);
      FL2: begin size <= lerp(low(pcell), mp, 1'b1); st <= FL3; end
      FL3: begin
        fill <= t + gap;
        if ({37'b0, size, 16'b0} <= credit) begin
          credit <= credit - {37'b0, size, 16'b0};
          emitted[pcell] <= emitted[pcell] + 1;
          emit(1'b1, 1'b1, t, size);
          out_chunk <= '0; out_count <= '0; out_rest <= '0; out_price <= '0; out_paid <= 1'b1; out_len <= '0;
          last <= t;
        end else begin
          blocked <= 1'b1; fill_v <= 1'b0;
        end
        st <= IDLE;
      end

      // ---- volume rule (golden Planner.plan) ----
      PL0: if (banks_settled) begin
        plans <= plans + 1; pnum <= plans + 1; pc <= '0; pn <= '0; trunc <= 1'b0;
        if (!b_head_v[0]) begin pb <= 2'd0; st <= PL1; end
        else if (!b_head_v[1]) begin pb <= 2'd1; st <= PL1; end
        else if (!b_head_v[2]) begin pb <= 2'd2; st <= PL1; end
        else begin
`ifdef FS_TRACE
          $display("TRACE drop plan %0d begin %0d", plans + 1, pbegin);
`endif
          plans_dropped <= plans_dropped + 1; st <= ret;
        end
      end
      PL1: if (pc == BINS) begin
        pi <= pn - 1;
        st <= pn > 1 ? PL4 : PL7;
      end else do_mul(pol[W_SHARE_EXPAND + pc], n, PL2);
      PL2: begin short <= $signed({2'b0, mp}) - $signed({18'b0, emitted[pc[2:0]], 16'b0}); st <= PL2B; end
      PL2B: if (pmask[pc[2:0]] && short > 0) do_mix(P_VCOUNT, {8'b0, pnum, 12'b0, pc}, PL3);
            else begin pc <= pc + 1; st <= PL1; end
      PL3: begin
        pcnt <= short[65:16] + 50'(rnd[63:48] < short[15:0]);
        st <= PL3W;
      end
      PL3W: if (pcnt != 0 && pn < PLAN_MAX) begin
        cellmem[pn[9:0]] <= pc[2:0]; pn <= pn + 1; pcnt <= pcnt - 1;
      end else begin
        if (pcnt != 0) trunc <= 1'b1;
        pc <= pc + 1; st <= PL1;
      end
      PL4: if (pi == 0) st <= PL7;                // Fisher-Yates, i = N - 1 down to 1
           else do_mix(P_VSHUF, {8'b0, pnum, 5'b0, pi}, PL5);
      PL5: do_mul(rnd[63:32], 32'(pi) + 1, PL6);
      PL6: begin
        pj <= 11'(mp[63:32]);
        tmp_i <= cellmem[pi[9:0]]; tmp_j <= cellmem[mp[41:32]];
        st <= PL6A;
      end
      PL6A: begin cellmem[pi[9:0]] <= tmp_j; st <= PL6B; end
      PL6B: begin cellmem[pj[9:0]] <= tmp_i; pi <= pi - 1; st <= PL4; end
      PL7: begin pi <= '0; total <= '0; rk <= '0; racc <= '0; st <= PL8; end
      PL8: if (pi == pn) st <= PLEND;
           else do_mix(P_VITEM, {8'b0, pnum, 5'b0, pi}, PL9);
      PL9: begin pcell <= cellmem[pi[9:0]]; st <= PL9B; end
      PL9B: do_mul(rnd[63:32], high(pcell) - low(pcell), PL10);
      PL10: begin psize <= lerp(low(pcell), mp, 1'b1); do_mul(rnd[31:0], 32'(EPOCH_TICKS - 1), PL11); end
      PL11: if ({27'b0, total + 21'(psize), 16'b0} > credit) st <= PLEND;
      else begin
        total <= total + 21'(psize);
        emitted[pcell] <= emitted[pcell] + 1;
        b_we[pb] <= 1'b1; b_waddr <= pi[9:0]; b_woff <= run_off; b_wsize <= psize;
        // flowshift.Morph._schedule: runs of `burst` dummies, `spacing` apart, from a random start
        if (rk == 0) rstart <= mp[55:32];
        if (rk + 32'd1 >= burst) begin rk <= '0; racc <= '0; end
        else begin rk <= rk + 32'd1; racc <= racc + 33'(spacing); end
        pi <= pi + 1; st <= PL8;
      end
      PLEND: begin
`ifdef FS_TRACE
        $display("TRACE plan %0d begin %0d n %0d cells %0d paid %0d credit %0d bank %0d", pnum, pbegin, n, pn, pi,
                 credit, pb);
`endif
        credit <= credit - {27'b0, total, 16'b0};
        if (trunc) plans_truncated <= plans_truncated + 1;
        if (pi != 0) begin
          b_load[pb] <= 1'b1; b_begin <= pbegin; b_lplan <= pnum; b_count <= pi;
        end
        st <= ret;
      end
      default: st <= IDLE;
    endcase
  end
endmodule

// One volume plan's paid dummies, emitted in (tick, index) order: the head is the earliest
// unsent item, found by a scan after every load and pop (at most PLAN_MAX + 2 cycles).
module fs_bank import fs_pkg::*; (
  input  logic        clk, rst,
  input  logic        we,                   // write item `waddr` while the bank is empty
  input  logic [9:0]  waddr,
  input  logic [23:0] woff,                 // ticks after the plan's begin
  input  logic [10:0] wsize,
  input  logic        load,                 // plan complete: begin, plan number and item count
  input  logic [63:0] lbegin,
  input  logic [31:0] lplan,
  input  logic [10:0] lcount,
  input  logic        pop,                  // the head was emitted
  output logic        busy,
  output logic        head_v,
  output logic [63:0] head_tick,
  output logic [10:0] head_size,
  output logic [31:0] plan
);
  logic [34:0] mem [PLAN_MAX];
  logic [PLAN_MAX-1:0] sent;
  logic [63:0] begin_t;
  logic [10:0] count, idx;
  logic [9:0]  head_a, rd_a, best_a;
  logic [34:0] rd_d;
  logic        rd_v, best_v;
  logic [23:0] best_off;
  logic [10:0] best_size;

  always_ff @(posedge clk) begin
    if (we) mem[waddr] <= {woff, wsize};
    rd_d <= mem[idx[9:0]];
  end

  always_ff @(posedge clk) begin
    if (rst) begin
      busy <= 1'b0; head_v <= 1'b0; rd_v <= 1'b0; count <= '0;
    end else if (load || pop) begin
      if (load) begin
        sent <= '0; begin_t <= lbegin; plan <= lplan; count <= lcount;
      end else sent[head_a] <= 1'b1;
      busy <= 1'b1; head_v <= 1'b0; idx <= '0; best_v <= 1'b0; rd_v <= 1'b0;
    end else if (busy) begin
      rd_v <= idx < count;
      rd_a <= idx[9:0];
      if (idx < count) idx <= idx + 1;
      if (rd_v && !sent[rd_a] && (!best_v || rd_d[34:11] < best_off)) begin
        best_v <= 1'b1; best_off <= rd_d[34:11]; best_a <= rd_a; best_size <= rd_d[10:0];
      end
      if (idx == count && !rd_v) begin
        busy <= 1'b0; head_v <= best_v;
        head_tick <= begin_t + 64'(best_off); head_size <= best_size; head_a <= best_a;
      end
    end
  end
endmodule
