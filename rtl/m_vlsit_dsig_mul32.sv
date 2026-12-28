/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-27
 * Description  : 32 x 32-bit unsigned multiplier with three register stages for the engines with
 *                PARA_PIPE 1 (DEC-083). Stage 1 reduces the 32 partial products to 5 rows and
 *                stage 2 to 2 rows with 3:2 counters (carry-save adders); stage 3 adds the two
 *                rows (with PARA_SPLIT 1 the sums of its segments are registered and the carries
 *                are resolved at the output, after a few gates). The product of the operands of
 *                cycle n is valid in cycle n + 3 while i_en stays 1. The registers can hold
 *                secret values and are cleared by i_clr. The time does not depend on the
 *                operands.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_mul32 #(
  // Parameter Description: number of low product bits that are built.
  // Parameter values: 32 to 64; default is 64.
  // Parameter unit: bit
  parameter logic [31:0] PARA_PW = 64,
  // Parameter Description: 1 splits the last addition with m_vlsit_dsig_csadd, for products wider
  // than 44 bits.
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_SPLIT = 0,
  // Number of counter layers: 32, 22, 15, 10, 7, 5 | 4, 3, 2 rows
  localparam logic [31:0] LPARA_LAY = 32'd8,
  localparam logic [31:0] LPARA_CUT = 32'd5
) (
  // Clock, reset, clearing and enable
  input  wire                i_clk_core,
  input  wire                i_rst_n_core,
  input  wire                i_clr,
  input  wire                i_en,

  // Operands and product
  input  wire  [31:0]        i_a,
  input  wire  [31:0]        i_b,
  output logic [PARA_PW-1:0] o_p
);

  // Internal signal declarations
  logic [PARA_PW-1:0] w_row [LPARA_LAY:0][31:0];
  logic [PARA_PW-1:0] w_cut [4:0];
  logic [PARA_PW-1:0] reg_row [4:0];
  logic [PARA_PW-1:0] reg_s;
  logic [PARA_PW-1:0] reg_c;

  // Function: rows left after n layers of 3:2 counters on 32 rows; each counter removes one row
  function automatic logic [31:0] f_rows(input logic [31:0] n);
    logic [31:0] w_n;
    begin
      w_n = 32'd32;
      for (int i = 0; i < 8; i++)
        if (i < n)
          w_n = w_n - (w_n / 32'd3);
      f_rows = w_n;
    end
  endfunction

  // Function: 3:2 counters of layer n
  function automatic logic [31:0] f_cnt(input logic [31:0] n);
    begin
      f_cnt = f_rows(n) / 32'd3;
    end
  endfunction

  // Partial products
  for (genvar gi = 0; gi < 32; gi++) begin : gen_pp
    assign w_row[0][gi] = i_b[gi] ? PARA_PW'({32'd0, i_a} << gi) : '0;
  end

  // Counter layers; the layer after the cut starts from the registered rows
  for (genvar gl = 0; gl < LPARA_LAY; gl++) begin : gen_lay
    // Rows at the input of this layer; the unused ones are 0
    logic [PARA_PW-1:0] w_in [31:0];
    for (genvar gi = 0; gi < 32; gi++) begin : gen_in
      if (gi >= f_rows(gl)) begin : gen_zero
        assign w_in[gi] = '0;
      end else if (gl == LPARA_CUT) begin : gen_reg
        assign w_in[gi] = reg_row[gi];
      end else begin : gen_row
        assign w_in[gi] = w_row[gl][gi];
      end
    end
    for (genvar gi = 0; gi < 32; gi++) begin : gen_out
      if (gi < f_cnt(gl)) begin : gen_csa
        // One 3:2 counter: the sum row and the carry row, one bit to the left
        logic [PARA_PW-1:0] w_maj;
        assign w_maj = (w_in[3 * gi] & w_in[3 * gi + 1]) | (w_in[3 * gi] & w_in[3 * gi + 2]) |
                       (w_in[3 * gi + 1] & w_in[3 * gi + 2]);
        assign w_row[gl + 1][gi]             = w_in[3 * gi] ^ w_in[3 * gi + 1] ^ w_in[3 * gi + 2];
        assign w_row[gl + 1][gi + f_cnt(gl)] = {w_maj[PARA_PW-2:0], 1'b0};
      end
      if ((gi >= 2 * f_cnt(gl)) && (gi < f_rows(gl + 1))) begin : gen_pass
        // Rows that no counter takes
        assign w_row[gl + 1][gi] = w_in[gi + f_cnt(gl)];
      end
      if (gi >= f_rows(gl + 1)) begin : gen_none
        // Unused rows
        assign w_row[gl + 1][gi] = '0;
      end
    end
  end

  // Rows at the cut, registered by stage 1
  for (genvar gi = 0; gi < 5; gi++) begin : gen_cut
    assign w_cut[gi] = w_row[LPARA_CUT][gi];
  end

  // Register stages 1 and 2: rows at the cut, last two rows
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_mul
    if (!i_rst_n_core) begin
      for (int i = 0; i < 5; i++)
        reg_row[i] <= '0;
      reg_s <= '0;
      reg_c <= '0;
    end
    else if (i_clr) begin
      for (int i = 0; i < 5; i++)
        reg_row[i] <= '0;
      reg_s <= '0;
      reg_c <= '0;
    end
    else if (i_en) begin
      for (int i = 0; i < 5; i++)
        reg_row[i] <= w_cut[i];
      reg_s <= w_row[LPARA_LAY][0];
      reg_c <= w_row[LPARA_LAY][1];
    end
  end

  // Register stage 3: the product, or the sums of its segments
  generate
    if (PARA_SPLIT == 32'd0) begin : g_sum
      logic [PARA_PW-1:0] reg_p;

      // Sum of the last two rows in one step
      always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_sum
        if (!i_rst_n_core)
          reg_p <= '0;
        else if (i_clr)
          reg_p <= '0;
        else if (i_en)
          reg_p <= reg_s + reg_c;
      end

      // The registered product is the output
      assign o_p = reg_p;
    end else begin : g_split
      m_vlsit_dsig_csadd #(.PARA_W(PARA_PW)) u_sum (
        .i_clk_core   (i_clk_core),
        .i_rst_n_core (i_rst_n_core),
        .i_clr        (i_clr),
        .i_a          (reg_s),
        .i_b          (reg_c),
        .i_ci         (1'b0),
        .o_s          (o_p)
      );
    end
  endgenerate

endmodule
