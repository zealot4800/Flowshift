// Network side of an endpoint (design.md, Hardware interfaces and memory):
//   fs_shaper  paces the TCP/IP stack's frames as a 100 Mb/s link would send them, and adds the
//              tuser fields the OpenNIC packet adapter needs
//   fs_tap     reports the run's TCP segments on a stream, without touching the stream
// Frames: 512-bit AXI4-Stream, first byte in lane 0, Ethernet without FCS, IPv4 with a 20-byte header.

package fs_net_pkg;
  function automatic logic [7:0] byte_at(input logic [511:0] beat, input int i);
    return beat[8*i +: 8];
  endfunction
  function automatic logic [15:0] be16(input logic [511:0] beat, input int i);   // big-endian
    return {beat[8*i +: 8], beat[8*(i + 1) +: 8]};
  endfunction
  function automatic logic [31:0] be32(input logic [511:0] beat, input int i);
    return {be16(beat, i), be16(beat, i + 2)};
  endfunction
endpackage

// ---------------------------------------------------------------------------------------------
// Shaper: a virtual-clock link. A frame may start only when the link would be free: at the
// earliest `now ≥ free_at`, after which the link is busy for its wire bytes, max(frame, 60) + 24,
// times `cycles_per_byte`. Frames are never dropped; the stack waits. The wire bytes come from the
// first beat (IPv4 total length, or ARP); any other frame is charged as a maximum frame.
module fs_shaper import fs_pkg::*, fs_net_pkg::*; (
  input  logic         clk, rst,
  input  logic [15:0]  cycles_per_byte,       // CYCLES_PER_BYTE for 100 Mb/s; 0 leaves frames unpaced
  input  logic [15:0]  dst,                   // tuser_dst of this endpoint's CMAC: 1 << (CMAC_DST_BASE + i)
  input  logic [63:0]  now,
  // frames from the TCP/IP stack
  input  logic [511:0] s_tdata,
  input  logic [63:0]  s_tkeep,
  input  logic         s_tlast, s_tvalid,
  output logic         s_tready,
  // frames to the packet adapter
  output logic [511:0] m_tdata,
  output logic [63:0]  m_tkeep,
  output logic         m_tlast, m_tvalid,
  output logic [15:0]  m_tuser_size, m_tuser_src, m_tuser_dst,
  input  logic         m_tready,
  // status
  output logic [63:0]  frames, wire_bytes
);
  typedef enum logic [1:0] {HEAD, PRICE, GO, REST} state_t;
  state_t      st;
  logic [10:0] cost;                          // wire bytes of the frame waiting at the input
  logic [26:0] busy;                          // cycles the link takes to send it
  logic [63:0] free_at;
  logic [15:0] size;                          // frame bytes so far

  function automatic logic [10:0] wire_cost(input logic [511:0] beat);
    logic [15:0] etype, len;
    etype = be16(beat, 12);
    len = etype == 16'h0800 ? 16'd14 + be16(beat, 16) : etype == 16'h0806 ? 16'd42 : 16'(MAX_FRAME);
    if (len < MIN_FRAME) len = MIN_FRAME;
    if (len > MAX_FRAME) len = MAX_FRAME;
    return 11'(len + WIRE_EXTRA);
  endfunction

  wire out_free = !m_tvalid || m_tready;
  // `now >= free_at`, a cycle early and through a register: `now` advances by one each cycle, and
  // right after a frame starts the link is busy for at least MIN_FRAME + WIRE_EXTRA byte times
  logic link_free;
  assign s_tready = out_free && ((st == GO && link_free) || st == REST);

  always_ff @(posedge clk) begin
    if (m_tvalid && m_tready) m_tvalid <= 1'b0;
    if (rst) begin
      st <= HEAD; m_tvalid <= 1'b0; free_at <= '0; frames <= '0; wire_bytes <= '0; link_free <= 1'b1;
    end else begin
      link_free <= cycles_per_byte == 0 || (!(st == GO && s_tvalid && s_tready) && now + 64'd1 >= free_at);
      if (s_tvalid && s_tready) begin
        m_tdata <= s_tdata; m_tkeep <= s_tkeep; m_tlast <= s_tlast; m_tvalid <= 1'b1;
        m_tuser_size <= (st == GO ? 16'd0 : size) + {9'b0, 7'($countones(s_tkeep))};
        m_tuser_src <= '0; m_tuser_dst <= dst;
        size <= (st == GO ? 16'd0 : size) + {9'b0, 7'($countones(s_tkeep))};
      end
      case (st)
        HEAD: if (s_tvalid) begin cost <= wire_cost(s_tdata); st <= PRICE; end
        PRICE: begin busy <= 27'(cost) * 27'(cycles_per_byte); st <= GO; end
        GO: if (s_tvalid && s_tready) begin
          free_at <= now + 64'(busy);
          frames <= frames + 1; wire_bytes <= wire_bytes + 64'(cost);
          st <= s_tlast ? HEAD : REST;
        end
        default: if (s_tvalid && s_tready && s_tlast) st <= HEAD;   // REST
      endcase
    end
  end
endmodule

// ---------------------------------------------------------------------------------------------
// Tap: watches a stream and, for each TCP segment of the run's connection in the configured
// direction, reports its IP length, payload bytes, sequence number and flags the cycle after the
// segment's first beat passes. Other frames are only counted.
module fs_tap import fs_net_pkg::*; (
  input  logic         clk, rst,
  input  logic         dir,                   // reported with every event
  input  logic [31:0]  src_ip, dst_ip,        // the connection as this stream carries it
  input  logic [15:0]  src_port, dst_port,   // 0: any (the receiver's port is chosen when it connects)
  input  logic [511:0] tdata,                 // the watched stream
  input  logic [63:0]  tkeep,
  input  logic         tlast, tvalid, tready,
  output logic         ev_valid,
  output logic         ev_dir,
  output logic [15:0]  ev_ip_len,
  output logic [15:0]  ev_payload,            // 0: a transport-only segment (ACK, SYN, FIN, RST)
  output logic [31:0]  ev_seq,
  output logic [7:0]   ev_flags,              // FIN 01, SYN 02, RST 04, PSH 08, ACK 10
  output logic [31:0]  matched, others
);
  logic first;                                // the next beat starts a frame
  wire  [15:0] ip_len = be16(tdata, 16);
  wire  [5:0]  tcp_hdr = {tdata[8*46 + 4 +: 4], 2'b00};     // TCP data offset, in bytes
  wire  ours = be16(tdata, 12) == 16'h0800 && byte_at(tdata, 14) == 8'h45 && byte_at(tdata, 23) == 8'd6 &&
               be32(tdata, 26) == src_ip && be32(tdata, 30) == dst_ip && (src_port == 0 || be16(tdata, 34) == src_port) &&
               (dst_port == 0 || be16(tdata, 36) == dst_port) && tkeep[53] && tcp_hdr >= 20 && ip_len >= 16'd20 + tcp_hdr;

  always_ff @(posedge clk) begin
    ev_valid <= 1'b0;
    if (rst) begin
      first <= 1'b1; matched <= '0; others <= '0;
    end else if (tvalid && tready) begin
      first <= tlast;
      if (first) begin
        if (ours) begin
          ev_valid <= 1'b1; ev_dir <= dir; ev_ip_len <= ip_len; ev_payload <= ip_len - 16'd20 - 16'(tcp_hdr);
          ev_seq <= be32(tdata, 38); ev_flags <= byte_at(tdata, 47);
          matched <= matched + 1;
        end else others <= others + 1;
      end
    end
  end
endmodule
