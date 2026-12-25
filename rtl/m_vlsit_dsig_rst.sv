/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Sonnet 5.5 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-26
 * Description  : Reset block of the digital signature IP (section 7.3, DEC-027, DEC-069). One library
 *                reset synchronizer per clock domain: the reset is asserted at once and released
 *                with the clock of the domain. The release reaches the blocks some cycles after the
 *                release of the pin, and a bus master may start an access in these cycles. Two guard
 *                flags keep such an access from being lost: o_core_rdy is 0 until the first core clock
 *                edge after the release, so the top gives no AXI4 address ready before; o_apb_seen is
 *                the APB select of the previous cycle, so the top shows the access phase to the CSR only
 *                after a cycle that the CSR has seen as setup phase. A normal APB transfer is not
 *                changed. Requirements: REQ-RESET-001, REQ-RESET-002.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_rst (
  // Clocks and resets of the pins
  input  wire  i_clk_core,
  input  wire  i_rst_n_core,
  input  wire  i_clk_apb,
  input  wire  i_rst_n_apb,

  // APB select
  input  wire  i_apb_psel,

  // Resets of the clock domains
  output logic o_rst_n_core,
  output logic o_rst_n_apb,

  // Guard flags of the bus ports
  output logic o_core_rdy,
  output logic o_apb_seen
);

  logic reg_core_rdy;
  logic reg_apb_seen;

  // Reset synchronizers of the library, one per clock domain.
  m_vlsit_rst_sync u_sync_core (
    .i_clk_dst   (i_clk_core),
    .i_rst_n_src (i_rst_n_core),
    .o_rst_n_dst (o_rst_n_core)
  );

  m_vlsit_rst_sync u_sync_apb (
    .i_clk_dst   (i_clk_apb),
    .i_rst_n_src (i_rst_n_apb),
    .o_rst_n_dst (o_rst_n_apb)
  );

  // Core domain is out of reset.
  always_ff @(posedge i_clk_core, negedge o_rst_n_core) begin : p_ff_core_rdy
    if (!o_rst_n_core)
      reg_core_rdy <= 1'b0;
    else
      reg_core_rdy <= 1'b1;
  end

  // APB select of the previous cycle.
  always_ff @(posedge i_clk_apb, negedge o_rst_n_apb) begin : p_ff_apb_seen
    if (!o_rst_n_apb)
      reg_apb_seen <= 1'b0;
    else
      reg_apb_seen <= i_apb_psel;
  end

  assign o_core_rdy = reg_core_rdy;
  assign o_apb_seen = reg_apb_seen;

endmodule
