/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-27
 * Description  : Wide adder in two steps for the engines with PARA_PIPE 1 (DEC-083). Step 1 adds
 *                segments of 32 bits, each without and with a carry-in, into registers; step 2
 *                selects the segments with a parallel-prefix carry network. The sum i_a + i_b +
 *                i_ci of cycle n is on o_s in cycle n + 1 (combinational from the registers). It
 *                is a sum modulo 2^PARA_W. The registers can hold secret values and are cleared
 *                by i_clr.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_csadd #(
  // Parameter Description: width of the operands and of the sum.
  // Parameter values: 1 to 992; default is 580.
  // Parameter unit: bit
  parameter logic [31:0] PARA_W = 580,
  // Segments of 32 bits, prefix entries (one more for the carry-in) and prefix levels
  localparam logic [31:0] LPARA_SEG = (PARA_W + 32'd31) / 32'd32,
  localparam logic [31:0] LPARA_LV = 32'd5
) (
  // Clock, reset and clearing
  input  wire               i_clk_core,
  input  wire               i_rst_n_core,
  input  wire               i_clr,

  // Operands and sum
  input  wire  [PARA_W-1:0] i_a,
  input  wire  [PARA_W-1:0] i_b,
  input  wire               i_ci,
  output logic [PARA_W-1:0] o_s
);

  // Internal signal declarations
  logic [32*LPARA_SEG-1:0] w_a;
  logic [32*LPARA_SEG-1:0] w_b;
  logic [32:0]             w_s0 [LPARA_SEG-1:0];
  logic [33:0]             w_s1 [LPARA_SEG-1:0];
  logic [32:0]             reg_s0 [LPARA_SEG-1:0];
  logic [32:0]             reg_s1 [LPARA_SEG-1:0];
  logic                    reg_ci;
  logic [LPARA_SEG:0]      w_g [LPARA_LV:0];
  logic [LPARA_SEG:0]      w_t [LPARA_LV:0];
  logic [32*LPARA_SEG-1:0] w_sum;

  // Operands extended to whole segments
  assign w_a = {{(32 * LPARA_SEG - PARA_W){1'b0}}, i_a};
  assign w_b = {{(32 * LPARA_SEG - PARA_W){1'b0}}, i_b};

  // Step 1: both sums of each segment
  for (genvar gi = 0; gi < LPARA_SEG; gi++) begin : gen_seg
    // Bit 32 of w_s0 is the carry-out; w_s1 has the carry-in as an extra bit 0
    assign w_s0[gi] = {1'b0, w_a[32 * gi +: 32]} + {1'b0, w_b[32 * gi +: 32]};
    assign w_s1[gi] = {1'b0, w_a[32 * gi +: 32], 1'b1} + {1'b0, w_b[32 * gi +: 32], 1'b1};
  end

  // Registers between the two steps
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_seg
    if (!i_rst_n_core) begin
      for (int i = 0; i < LPARA_SEG; i++) begin
        reg_s0[i] <= 33'd0;
        reg_s1[i] <= 33'd0;
      end
      reg_ci <= 1'b0;
    end
    else if (i_clr) begin
      for (int i = 0; i < LPARA_SEG; i++) begin
        reg_s0[i] <= 33'd0;
        reg_s1[i] <= 33'd0;
      end
      reg_ci <= 1'b0;
    end
    else begin
      for (int i = 0; i < LPARA_SEG; i++) begin
        reg_s0[i] <= w_s0[i];
        reg_s1[i] <= w_s1[i][33:1];
      end
      reg_ci <= i_ci;
    end
  end

  // Step 2: entry 0 of the prefix network is the carry-in, entry k + 1 is segment k. w_g is the
  // carry of a group for carry-in 0, w_t for carry-in 1.
  assign w_g[0][0] = reg_ci;
  assign w_t[0][0] = reg_ci;
  for (genvar gi = 0; gi < LPARA_SEG; gi++) begin : gen_leaf
    // Carry-outs of the segment
    assign w_g[0][gi + 1] = reg_s0[gi][32];
    assign w_t[0][gi + 1] = reg_s1[gi][32];
  end
  for (genvar gl = 0; gl < LPARA_LV; gl++) begin : gen_lv
    for (genvar gi = 0; gi <= LPARA_SEG; gi++) begin : gen_pt
      if (((gi >> gl) & 1) == 1) begin : gen_join
        // Join with the group that ends below this one
        assign w_g[gl + 1][gi] = w_g[gl][gi] | (w_t[gl][gi] & w_g[gl][((gi >> gl) << gl) - 1]);
        assign w_t[gl + 1][gi] = w_g[gl][gi] | (w_t[gl][gi] & w_t[gl][((gi >> gl) << gl) - 1]);
      end else begin : gen_keep
        // Group already joined
        assign w_g[gl + 1][gi] = w_g[gl][gi];
        assign w_t[gl + 1][gi] = w_t[gl][gi];
      end
    end
  end

  // Each segment takes the sum that belongs to its carry-in
  for (genvar gi = 0; gi < LPARA_SEG; gi++) begin : gen_sel
    // Carry-in of segment gi is entry gi of the network
    assign w_sum[32 * gi +: 32] = w_g[LPARA_LV][gi] ? reg_s1[gi][31:0] : reg_s0[gi][31:0];
  end
  assign o_s = w_sum[PARA_W-1:0];

endmodule
