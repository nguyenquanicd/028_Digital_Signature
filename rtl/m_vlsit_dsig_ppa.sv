/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-27
 * Description  : Multiplier array of m_vlsit_dsig_mmulp: product of a digit i_x and the word i_y
 *                in carry-save form, o_s + o_c = i_x i_y. The PARA_XW partial products are
 *                reduced with 3:2 counters; a register follows every fifth layer and the last
 *                layer, so the latency is 2 cycles (PARA_XW 32 or 64) or 3 cycles (128). All
 *                rows are positive and the product fits in PARA_PW bits, so no carry leaves the
 *                top: o_s + o_c is the exact product, not only modulo 2^PARA_PW. The registers
 *                are cleared by i_clr.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_ppa #(
  // Parameter Description: width of the digit i_x (number of partial products).
  // Parameter values: 32, 64 or 128; default is 64.
  // Parameter unit: bit
  parameter logic [31:0] PARA_XW = 64,
  // Parameter Description: width of the rows and of the result.
  // Parameter values: 576 + PARA_XW or more; default is 642.
  // Parameter unit: bit
  parameter logic [31:0] PARA_PW = 642,
  // Counter layers from PARA_XW rows to 2 rows, and layers between two registers
  localparam logic [31:0] LPARA_LAY = (PARA_XW == 32'd128) ? 32'd11 : ((PARA_XW == 32'd64) ? 32'd10 : 32'd8),
  localparam logic [31:0] LPARA_CUT = 32'd5
) (
  // Clock, reset and clearing
  input  wire                i_clk_core,
  input  wire                i_rst_n_core,
  input  wire                i_clr,

  // Operands and product in carry-save form
  input  wire  [PARA_XW-1:0] i_x,
  input  wire  [575:0]       i_y,
  output logic [PARA_PW-1:0] o_s,
  output logic [PARA_PW-1:0] o_c
);

  // Function: rows left after n layers of 3:2 counters; each counter removes one row
  function automatic logic [31:0] f_rows(input logic [31:0] n);
    logic [31:0] w_n;
    begin
      w_n = PARA_XW;
      for (int i = 0; i < 11; i++)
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

  // Internal signal declarations
  logic [PARA_PW-1:0] w_row [LPARA_LAY:0][PARA_XW-1:0];

  // Partial products
  for (genvar gi = 0; gi < PARA_XW; gi++) begin : gen_pp
    assign w_row[0][gi] = i_x[gi] ? PARA_PW'({{(PARA_PW - 576){1'b0}}, i_y} << gi) : '0;
  end

  // Counter layers
  for (genvar gl = 0; gl < LPARA_LAY; gl++) begin : gen_lay
    for (genvar gi = 0; gi < PARA_XW; gi++) begin : gen_out
      if (gi < f_rows(gl + 1)) begin : gen_use
        // Row gi after this layer
        logic [PARA_PW-1:0] w_out;
        if (gi < f_cnt(gl)) begin : gen_sum
          // Sum row of counter gi
          assign w_out = w_row[gl][3 * gi] ^ w_row[gl][3 * gi + 1] ^ w_row[gl][3 * gi + 2];
        end else if (gi < 2 * f_cnt(gl)) begin : gen_carry
          // Carry row of counter gi - f_cnt, one bit to the left
          logic [PARA_PW-1:0] w_a;
          logic [PARA_PW-1:0] w_b;
          logic [PARA_PW-1:0] w_c;
          logic [PARA_PW-1:0] w_maj;
          assign w_a   = w_row[gl][3 * (gi - f_cnt(gl))];
          assign w_b   = w_row[gl][3 * (gi - f_cnt(gl)) + 1];
          assign w_c   = w_row[gl][3 * (gi - f_cnt(gl)) + 2];
          assign w_maj = (w_a & w_b) | (w_a & w_c) | (w_b & w_c);
          assign w_out = {w_maj[PARA_PW-2:0], 1'b0};
        end else begin : gen_pass
          // Row that no counter takes
          assign w_out = w_row[gl][gi + f_cnt(gl)];
        end
        if (((gl + 1) == LPARA_CUT) || ((gl + 1) == 2 * LPARA_CUT) || ((gl + 1) == LPARA_LAY)) begin : gen_reg
          // Register after every fifth layer and after the last one
          logic [PARA_PW-1:0] reg_row;
          always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_row
            if (!i_rst_n_core)
              reg_row <= '0;
            else if (i_clr)
              reg_row <= '0;
            else
              reg_row <= w_out;
          end
          assign w_row[gl + 1][gi] = reg_row;
        end else begin : gen_wire
          // No register after this layer
          assign w_row[gl + 1][gi] = w_out;
        end
      end else begin : gen_none
        // Unused row
        assign w_row[gl + 1][gi] = '0;
      end
    end
  end

  assign o_s = w_row[LPARA_LAY][0];
  assign o_c = w_row[LPARA_LAY][1];

endmodule
