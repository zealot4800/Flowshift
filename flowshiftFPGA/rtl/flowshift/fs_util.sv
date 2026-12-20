// Shared building blocks: SplitMix64 draws, a 32x32 multiplier and a 64-bit divider for the planner
// (pipelined or sequential; sim/golden.py is the reference), and a stream FIFO.

// z = SplitMix64 output at counter `ctr` (purpose << 56 | index) for `seed`. Latency MIX_LAT cycles.
module fs_mix64 #(parameter int S = 4) (       // S register stages after each 64-bit multiply
  input  logic        clk,
  input  logic        req,
  input  logic [63:0] seed,
  input  logic [63:0] ctr,
  output logic        ack,
  output logic [63:0] z
);
  localparam logic [63:0] G = 64'h9E3779B97F4A7C15, C1 = 64'hBF58476D1CE4E5B9, C2 = 64'h94D049BB133111EB;
  localparam int LAT = 3 * S + 4;
  logic [63:0] c, pa [S], pb [S], pc [S], ya, yb;
  logic [LAT-1:0] v;
  always_ff @(posedge clk) begin
    c     <= ctr;
    pa[0] <= c * G;
    ya    <= (seed + pa[S-1]) ^ ((seed + pa[S-1]) >> 30);
    pb[0] <= ya * C1;
    yb    <= pb[S-1] ^ (pb[S-1] >> 27);
    pc[0] <= yb * C2;
    z     <= pc[S-1] ^ (pc[S-1] >> 31);
    for (int k = 1; k < S; k++) begin
      pa[k] <= pa[k-1];
      pb[k] <= pb[k-1];
      pc[k] <= pc[k-1];
    end
    v <= {v[LAT-2:0], req};
  end
  assign ack = v[LAT-1];
endmodule

// p = a * b, valid MUL_LAT cycles after a and b settle (they must stay constant meanwhile).
module fs_mul32 #(parameter int S = 3) (
  input  logic        clk,
  input  logic [31:0] a, b,
  output logic [63:0] p
);
  logic [31:0] ar, br;
  logic [63:0] pr [S];
  always_ff @(posedge clk) begin
    ar <= a;
    br <= b;
    pr[0] <= ar * br;
    for (int k = 1; k < S; k++) pr[k] <= pr[k-1];
  end
  assign p = pr[S-1];
endmodule

// Restoring division: q = num / den, r = num % den, `done` 65 cycles after `start`. den must not be 0.
module fs_div64 (
  input  logic        clk, rst, start,
  input  logic [63:0] num, den,
  output logic        done,
  output logic [63:0] q, r
);
  logic [6:0]  i;
  logic        busy;
  logic [64:0] shifted;
  assign shifted = {r, q[63]};
  always_ff @(posedge clk) begin
    done <= 1'b0;
    if (rst) busy <= 1'b0;
    else if (start) begin
      busy <= 1'b1;
      i <= 7'd64;
      q <= num;
      r <= 64'd0;
    end else if (busy) begin
      if (shifted >= {1'b0, den}) begin
        r <= 64'(shifted - {1'b0, den});
        q <= {q[62:0], 1'b1};
      end else begin
        r <= shifted[63:0];
        q <= {q[62:0], 1'b0};
      end
      i <= i - 7'd1;
      if (i == 7'd1) begin
        busy <= 1'b0;
        done <= 1'b1;
      end
    end
  end
endmodule

// AXI4-Stream FIFO with a fill count and a registered output. The memory is written outside the
// reset, so it maps to block or LUT RAM.
module fs_fifo #(
  parameter int W = 512,
  parameter int DEPTH = 1024
) (
  input  logic             clk, rst,
  input  logic [W-1:0]     s_tdata,
  input  logic [W/8-1:0]   s_tkeep,
  input  logic             s_tlast, s_tvalid,
  output logic             s_tready,
  output logic [W-1:0]     m_tdata,
  output logic [W/8-1:0]   m_tkeep,
  output logic             m_tlast, m_tvalid,
  input  logic             m_tready,
  output logic [15:0]      count                      // beats held
);
  localparam int AW = $clog2(DEPTH);
  logic [W+W/8:0] mem [DEPTH];
  logic [AW:0]    wp, rp;                             // rp: the next entry for the output register
  wire  [AW:0]    stored = wp - rp;
  wire            push = s_tvalid && s_tready;
  wire            load = (!m_tvalid || m_tready) && stored != 0;
  assign s_tready = stored != DEPTH;
  assign count = 16'(stored) + 16'(m_tvalid);
  always_ff @(posedge clk) if (push) mem[wp[AW-1:0]] <= {s_tlast, s_tkeep, s_tdata};
  always_ff @(posedge clk) if (load) {m_tlast, m_tkeep, m_tdata} <= mem[rp[AW-1:0]];
  always_ff @(posedge clk) begin
    if (rst) begin
      wp <= '0; rp <= '0; m_tvalid <= 1'b0;
    end else begin
      if (push) wp <= wp + 1;
      if (load) rp <= rp + 1;
      if (!m_tvalid || m_tready) m_tvalid <= stored != 0;
    end
  end
endmodule

// A register slice for any valid/ready channel: every output, `s_ready` included, comes straight
// from a register, at full throughput (a second entry holds the word that arrives while the
// output stalls). Use it to cut long routes, such as crossings between the chip's dies.
module fs_skid #(
  parameter int W = 8
) (
  input  logic         clk, rst,
  input  logic [W-1:0] s_data,
  input  logic         s_valid,
  output logic         s_ready,
  output logic [W-1:0] m_data,
  output logic         m_valid,
  input  logic         m_ready
);
  logic [W-1:0] spare;
  logic         spare_v;
  assign s_ready = !spare_v;
  always_ff @(posedge clk) begin
    if (rst) begin
      m_valid <= 1'b0; spare_v <= 1'b0;
    end else if (!m_valid || m_ready) begin
      if (spare_v) begin m_data <= spare; m_valid <= 1'b1; spare_v <= 1'b0; end
      else begin m_valid <= s_valid; if (s_valid) m_data <= s_data; end
    end else if (s_valid && !spare_v) begin
      spare <= s_data; spare_v <= 1'b1;
    end
  end
endmodule
