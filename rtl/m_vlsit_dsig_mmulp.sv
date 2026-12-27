/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-27
 * Description  : Digit-serial Montgomery multiplier for PARA_PIPE 1 (DEC-083), the multi-cycle
 *                form of m_vlsit_dsig_mmul with the same function r = a b 2^(-w nd) mod m and
 *                the same ports. The running sum t stays in carry-save form (reg_ts + reg_tc +
 *                reg_tk), and one array m_vlsit_dsig_ppa computes the three products of a digit
 *                one after the other: a_i b, then q = (t mod 2^w) m' mod 2^w, then q m. A digit
 *                takes P = 2 N + 6 cycles with N = 2 (w 32 or 64) or 3 (w 128) cycles of the
 *                array: 10 or 12. The end takes N + 5 cycles: carry-propagate addition of t,
 *                subtraction of m and selection. The cycle count nd P + N + 5 does not depend on
 *                the operand values (REQ-SEC-002). i_start is a one-cycle pulse; o_done is a
 *                one-cycle pulse with o_r valid from the same cycle until the next start.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_mmulp #(
  // Parameter Description: digit width of the multiplier.
  // Parameter values: 32, 64 or 128; default is 64.
  // Parameter unit: bit
  parameter logic [31:0] PARA_MUL_W = 64,
  // Cycles of the array, last phase of a digit, width of the running sum before the shift
  localparam logic [31:0] LPARA_N = (PARA_MUL_W == 32'd128) ? 32'd3 : 32'd2,
  localparam logic [31:0] LPARA_PLAST = 32'd2 * LPARA_N + 32'd5,
  localparam logic [31:0] LPARA_SW = PARA_MUL_W + 32'd578
) (
  // Clock, reset and clearing
  input  wire          i_clk_core,
  input  wire          i_rst_n_core,
  input  wire          i_clr,

  // Operation
  input  wire          i_start,
  input  wire  [575:0] i_a,
  input  wire  [575:0] i_b,
  input  wire  [575:0] i_m,
  input  wire  [127:0] i_mp,
  input  wire  [4:0]   i_nd,
  output logic         o_done,
  output logic [575:0] o_r
);

  // Internal signal declarations
  logic [575:0]            reg_a;
  logic [575:0]            reg_b;
  logic [575:0]            reg_m;
  logic [PARA_MUL_W-1:0]   reg_mp;
  logic [4:0]              reg_cnt;
  logic                    reg_run;
  logic                    reg_first;
  logic                    reg_end;
  logic                    reg_fin;
  logic [3:0]              reg_ph;

  // Operands of the array and its product
  logic [PARA_MUL_W-1:0]   reg_x;
  logic [575:0]            reg_y;
  logic [LPARA_SW-1:0]     w_ps;
  logic [LPARA_SW-1:0]     w_pc;

  // Running sum: reg_ts + reg_tc + reg_tk
  logic [LPARA_SW-1:0]     reg_ts;
  logic [LPARA_SW-1:0]     reg_tc;
  logic                    reg_tk;
  logic [LPARA_SW-1:0]     w_c1s;
  logic [LPARA_SW-1:0]     w_c1c;
  logic [LPARA_SW-1:0]     w_c2s;
  logic [LPARA_SW-1:0]     w_c2c;
  logic                    reg_acc_ab;
  logic                    reg_acc_qm;

  // Low digits and the final addition and subtraction
  logic [PARA_MUL_W-1:0]   w_tlow;
  logic [PARA_MUL_W-1:0]   w_plow;
  logic [577:0]            w_u;
  logic [577:0]            reg_u;
  logic [578:0]            w_sub;
  logic [575:0]            reg_r;

  // Product array: i_x i_y in carry-save form after LPARA_N cycles
  m_vlsit_dsig_ppa #(
    .PARA_XW      (PARA_MUL_W),
    .PARA_PW      (LPARA_SW)
  ) u_ppa (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_x          (reg_x),
    .i_y          (reg_y),
    .o_s          (w_ps),
    .o_c          (w_pc)
  );

  // t + product: two layers of 3:2 counters. The free bit 0 of the first carry row takes reg_tk.
  assign w_c1s = reg_ts ^ reg_tc ^ w_ps;
  assign w_c1c = {(reg_ts[LPARA_SW-2:0] & reg_tc[LPARA_SW-2:0]) | (reg_ts[LPARA_SW-2:0] & w_ps[LPARA_SW-2:0]) |
                  (reg_tc[LPARA_SW-2:0] & w_ps[LPARA_SW-2:0]), reg_tk};
  assign w_c2s = w_c1s ^ w_c1c ^ w_pc;
  assign w_c2c = {(w_c1s[LPARA_SW-2:0] & w_c1c[LPARA_SW-2:0]) | (w_c1s[LPARA_SW-2:0] & w_pc[LPARA_SW-2:0]) |
                  (w_c1c[LPARA_SW-2:0] & w_pc[LPARA_SW-2:0]), 1'b0};

  // Low digit of t and of the product (t mod 2^w) m'
  m_vlsit_dsig_csadd #(.PARA_W(PARA_MUL_W)) u_tlow (
    .i_clk_core (i_clk_core), .i_rst_n_core (i_rst_n_core), .i_clr (i_clr),
    .i_a (reg_ts[PARA_MUL_W-1:0]), .i_b (reg_tc[PARA_MUL_W-1:0]), .i_ci (1'b0), .o_s (w_tlow)
  );
  m_vlsit_dsig_csadd #(.PARA_W(PARA_MUL_W)) u_plow (
    .i_clk_core (i_clk_core), .i_rst_n_core (i_rst_n_core), .i_clr (i_clr),
    .i_a (w_ps[PARA_MUL_W-1:0]), .i_b (w_pc[PARA_MUL_W-1:0]), .i_ci (1'b0), .o_s (w_plow)
  );

  // Final value u = t and the correction u - m (t < 2 m)
  m_vlsit_dsig_csadd #(.PARA_W(32'd578)) u_fadd (
    .i_clk_core (i_clk_core), .i_rst_n_core (i_rst_n_core), .i_clr (i_clr),
    .i_a (reg_ts[577:0]), .i_b (reg_tc[577:0]), .i_ci (reg_tk), .o_s (w_u)
  );
  m_vlsit_dsig_csadd #(.PARA_W(32'd579)) u_fsub (
    .i_clk_core (i_clk_core), .i_rst_n_core (i_rst_n_core), .i_clr (i_clr),
    .i_a ({1'b0, reg_u}), .i_b ({3'b111, ~reg_m}), .i_ci (1'b1), .o_s (w_sub)
  );

  assign o_r    = reg_r;
  assign o_done = reg_fin;

  // Phases of a digit: 0 the array takes a_i b; N - 1 adds q m of the digit before and shifts;
  // N adds a_i b; N + 1, N + 2 low digit of t; N + 3 the array takes the product with m';
  // 2 N + 3, 2 N + 4 low digit of that product, q; 2 N + 5 the array takes q m. After the last
  // digit the phases run on (reg_end) for the last addition and the final correction.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_mmulp
    if (!i_rst_n_core) begin
      reg_a      <= 576'd0;
      reg_b      <= 576'd0;
      reg_m      <= 576'd0;
      reg_mp     <= '0;
      reg_cnt    <= 5'd0;
      reg_run    <= 1'b0;
      reg_first  <= 1'b0;
      reg_end    <= 1'b0;
      reg_fin    <= 1'b0;
      reg_ph     <= 4'd0;
      reg_x      <= '0;
      reg_y      <= 576'd0;
      reg_ts     <= '0;
      reg_tc     <= '0;
      reg_tk     <= 1'b0;
      reg_acc_ab <= 1'b0;
      reg_acc_qm <= 1'b0;
      reg_u      <= 578'd0;
      reg_r      <= 576'd0;
    end
    else if (i_clr) begin
      reg_a      <= 576'd0;
      reg_b      <= 576'd0;
      reg_m      <= 576'd0;
      reg_mp     <= '0;
      reg_cnt    <= 5'd0;
      reg_run    <= 1'b0;
      reg_first  <= 1'b0;
      reg_end    <= 1'b0;
      reg_fin    <= 1'b0;
      reg_ph     <= 4'd0;
      reg_x      <= '0;
      reg_y      <= 576'd0;
      reg_ts     <= '0;
      reg_tc     <= '0;
      reg_tk     <= 1'b0;
      reg_acc_ab <= 1'b0;
      reg_acc_qm <= 1'b0;
      reg_u      <= 578'd0;
      reg_r      <= 576'd0;
    end
    else begin
      reg_fin <= 1'b0;
      reg_u   <= w_u;
      if (i_start) begin
        reg_a      <= i_a >> PARA_MUL_W;
        reg_b      <= i_b;
        reg_m      <= i_m;
        reg_mp     <= i_mp[PARA_MUL_W-1:0];
        reg_cnt    <= i_nd;
        reg_run    <= 1'b1;
        reg_first  <= 1'b1;
        reg_end    <= 1'b0;
        reg_ph     <= 4'd0;
        reg_x      <= i_a[PARA_MUL_W-1:0];
        reg_y      <= i_b;
        reg_ts     <= '0;
        reg_tc     <= '0;
        reg_tk     <= 1'b0;
        reg_acc_ab <= 1'b0;
        reg_acc_qm <= 1'b0;
      end else if (reg_run) begin
        reg_ph     <= (reg_ph == LPARA_PLAST[3:0]) ? 4'd0 : (reg_ph + 4'd1);
        // The two additions to t, decoded one cycle ahead
        reg_acc_qm <= (reg_ph == LPARA_N[3:0] - 4'd2) & ~reg_first;
        reg_acc_ab <= (reg_ph == LPARA_N[3:0] - 4'd1) & ~reg_end;
        if (reg_acc_qm) begin
          // The low digit of the sum is 0 modulo 2^w: it gives a carry unless both rows are 0 there
          reg_ts <= w_c2s >> PARA_MUL_W;
          reg_tc <= w_c2c >> PARA_MUL_W;
          reg_tk <= |w_c2s[PARA_MUL_W-1:0];
        end else if (reg_acc_ab) begin
          reg_ts <= w_c2s;
          reg_tc <= w_c2c;
          reg_tk <= 1'b0;
        end
        // Operands of the array for the next product
        case (reg_ph)
          LPARA_N[3:0] + 4'd2: begin
            reg_x <= w_tlow;
            reg_y <= {{(576 - PARA_MUL_W){1'b0}}, reg_mp};
          end
          LPARA_PLAST[3:0] - 4'd1: begin
            reg_x <= w_plow;
            reg_y <= reg_m;
          end
          LPARA_PLAST[3:0]: begin
            reg_x     <= reg_a[PARA_MUL_W-1:0];
            reg_y     <= reg_b;
            reg_a     <= reg_a >> PARA_MUL_W;
            reg_cnt   <= reg_cnt - 5'd1;
            reg_first <= 1'b0;
            reg_end   <= (reg_cnt == 5'd1);
          end
          default: reg_cnt <= reg_cnt;
        endcase
        // t is final in phase N, u in N + 2, u - m in N + 3
        if (reg_end & (reg_ph == LPARA_N[3:0] + 4'd3)) begin
          reg_r   <= w_sub[578] ? reg_u[575:0] : w_sub[575:0];
          reg_run <= 1'b0;
          reg_end <= 1'b0;
          reg_fin <= 1'b1;
        end
      end
    end
  end

endmodule
