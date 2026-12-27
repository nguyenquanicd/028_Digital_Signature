// ppa_model.sv - simulation model of the multiplier array m_vlsit_dsig_ppa for the long engine runs with PARA_PIPE 1 (run_ec.py with
// EC_FASTMUL=1). Same name, ports and latency; the product comes from one multiplication and is split into two rows with a changing
// mask, so o_s + o_c is the exact product as in the array. The real array is tested by tb_mmul with -DTB_PIPE=1, by tb_isa and by the
// engine runs without EC_FASTMUL.
`timescale 1ns/1ps
module m_vlsit_dsig_ppa #(
  parameter logic [31:0] PARA_XW = 64,
  parameter logic [31:0] PARA_PW = 642
) (
  input  wire                i_clk_core,
  input  wire                i_rst_n_core,
  input  wire                i_clr,
  input  wire  [PARA_XW-1:0] i_x,
  input  wire  [575:0]       i_y,
  output logic [PARA_PW-1:0] o_s,
  output logic [PARA_PW-1:0] o_c
);
  localparam int N = (PARA_XW == 128) ? 3 : 2;
  logic [PARA_PW-1:0] p [N-1:0];
  logic [31:0] msk;
  wire [PARA_PW-1:0] w_m = PARA_PW'({24{msk}});
  always_ff @(posedge i_clk_core, negedge i_rst_n_core)
    if (!i_rst_n_core) begin
      for (int i = 0; i < N; i++) p[i] <= '0;
      msk <= 32'h9E3779B9;
    end else if (i_clr) for (int i = 0; i < N; i++) p[i] <= '0;
    else begin
      p[0] <= PARA_PW'(i_x) * PARA_PW'(i_y);
      for (int i = 1; i < N; i++) p[i] <= p[i-1];
      msk <= {msk[30:0], msk[31] ^ msk[21] ^ msk[1] ^ msk[0]};
    end
  assign o_s = p[N-1] & w_m;
  assign o_c = p[N-1] & ~w_m;
endmodule
