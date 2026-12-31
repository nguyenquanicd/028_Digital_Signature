// tb_top_cfg.sv - TEST-045: small configuration of the complete top (REQ-PARAM-001, section 8): no AXI4 port, buffer of 64 Kbyte, key registers
// only, deterministic ECDSA nonce (PARA_ECDSA_NONCE 1), no verify-after-sign. One combined test.
// Purpose: values and addresses over their full range, which the other top tests keep small. Risk: high, an address or length bit that is
//   lost lets an operation use another area of the buffer.
// Requirements: REQ-IF-001, REQ-IF-005, REQ-ERR-001, REQ-FUNC-001, REQ-FUNC-003, REQ-SEC-006, DEC-033, DEC-060.
// Flow and stimulus: (1) random values in every read-write register; (2) random window writes and reads over 64 Kbyte; (3) random
//   operations with a region outside the buffer; (4) Ed25519 and P-256 with data at high offsets; (5) counter saturation.
// Checks: register read-back, window data, bufovf only, failure counter, no start after a failing check, valid and invalid signature,
//   deterministic signature equal to RFC 6979 A.2.5, no entropy request, both counters stop at 0xFFFFFFFF.
// Oracle: writable bits of the register table, a byte array for the buffer, the region rule of ERR-006, RFC 8032 and RFC 6979 vectors
//   (tb_top_rev_vec.svh). The counters are preset with force (2^32 operations cannot be simulated); the counting itself is not forced.
// Target defects: lost address bit, register bit without storage, counter that wraps. Replay: run_unit.py top_cfg +SEED=<n>.
`timescale 1ns/1ps
`ifndef TB_PIPE
  `define TB_PIPE 0
`endif
module tb_top_cfg;
  `include "tb_top_rev_vec.svh"
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0;
  reg psel = 0, penable = 0, pwrite = 0; reg [15:0] paddr = 0; reg [31:0] pwdata = 0; wire pready, pslverr; wire [31:0] prdata;
  wire key_req, ent_req, irq, alarm; integer n_ent = 0, n_start = 0;
  m_vlsit_dsig_top #(
    .PARA_EN_ED25519(1), .PARA_EN_ECDSA_P256(1), .PARA_OP_KGEN(32'h21), .PARA_OP_SIGN(32'h21), .PARA_OP_VRFY(32'h21), .PARA_BUF_BYTES(65536),
    .PARA_EN_AXI(0), .PARA_AXI_AW(17), .PARA_EN_DMA(0), .PARA_EN_WIN(1), .PARA_EN_KEYIF(0), .PARA_EN_KEYREG(1), .PARA_KEY_SRC(1), .PARA_ECDSA_NONCE(1),
    .PARA_EN_VAS(0), .PARA_EN_LOG(1), .PARA_EN_LOCK(0), .PARA_CSR_ASYNC(0), .PARA_PIPE(`TB_PIPE)
  ) dut (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clk_apb(clk), .i_rst_n_apb(rst_n),
    .i_apb_psel(psel), .i_apb_penable(penable), .i_apb_pwrite(pwrite), .i_apb_paddr(paddr), .i_apb_pwdata(pwdata), .i_apb_pstrb(4'hF), .i_apb_pprot(3'd0),
    .o_apb_pready(pready), .o_apb_pslverr(pslverr), .o_apb_prdata(prdata), .i_protect_en(1'b0), .i_slverr_en(1'b0),
    .i_axi_awvalid(1'b0), .o_axi_awready(), .i_axi_awid(4'd0), .i_axi_awaddr(17'd0), .i_axi_awlen(8'd0), .i_axi_awsize(3'd3), .i_axi_awburst(2'b01), .i_axi_awprot(3'd0),
    .i_axi_wvalid(1'b0), .o_axi_wready(), .i_axi_wdata(64'd0), .i_axi_wstrb(8'd0), .i_axi_wlast(1'b0), .o_axi_bvalid(), .i_axi_bready(1'b1), .o_axi_bid(), .o_axi_bresp(),
    .i_axi_arvalid(1'b0), .o_axi_arready(), .i_axi_arid(4'd0), .i_axi_araddr(17'd0), .i_axi_arlen(8'd0), .i_axi_arsize(3'd3), .i_axi_arburst(2'b01), .i_axi_arprot(3'd0),
    .o_axi_rvalid(), .i_axi_rready(1'b1), .o_axi_rid(), .o_axi_rdata(), .o_axi_rresp(), .o_axi_rlast(),
    .o_dma_in_req(), .i_dma_in_ack(1'b0), .o_dma_out_req(), .i_dma_out_ack(1'b0),
    .o_key_req(key_req), .o_key_idx(), .i_key_valid(1'b0), .i_key_data(32'd0), .o_ent_req(ent_req), .i_ent_valid(ent_req), .i_ent_data(32'hFFFF_FFFF), .o_irq(irq), .o_alarm(alarm));
  always @(posedge clk) begin if (ent_req) n_ent = n_ent + 1; if (|dut.u_ctl.o_eng_start) n_start = n_start + 1; end

  integer nfail = 0, ncheck = 0, seed, i, j, cyc, s0; reg [31:0] r, sts, err, c0, v; reg [31:0] mem [0:16383]; reg known [0:16383]; reg [31:0] rv [0:10]; reg [511:0] res;
  task check(input ok, input [8*80-1:0] what); begin ncheck = ncheck + 1; if (!ok) begin nfail = nfail + 1; if (nfail < 20) $display("FAIL: %0s (time %0t)", what, $time); end end endtask
  task apb_w(input [15:0] a, input [31:0] d); begin
    @(posedge clk); #1 psel = 1; penable = 0; pwrite = 1; paddr = a; pwdata = d; @(posedge clk); #1 penable = 1;
    @(posedge clk); while (!pready) @(posedge clk); #1 psel = 0; penable = 0; pwrite = 0; end endtask
  task apb_r(input [15:0] a, output [31:0] d); begin
    @(posedge clk); #1 psel = 1; penable = 0; pwrite = 0; paddr = a; @(posedge clk); #1 penable = 1;
    @(posedge clk); while (!pready) @(posedge clk); d = prdata; #1 psel = 0; penable = 0; end endtask
  function [15:0] ra(input integer n); case (n) 0: ra = 16'h044; 1: ra = 16'h050; 2: ra = 16'h054; 3: ra = 16'h058; 4: ra = 16'h05C; 5: ra = 16'h060; 6: ra = 16'h064; 7: ra = 16'h068; 8: ra = 16'h06C; 9: ra = 16'h0AC; default: ra = 16'h080; endcase endfunction
  // writable bits of the register table of the specification
  function [31:0] rm(input integer n); case (n) 0: rm = 32'h7FFF; 1: rm = 32'h3731_330F; 2: rm = 32'h3FFF_1F0F; 3, 9: rm = 32'hFFFF_FFFF; 4: rm = 32'hFF; 10: rm = 32'h7; default: rm = 32'h1_FFFF; endcase endfunction
  task win_put(input integer a, input integer nw, input [543:0] d); integer w; begin
    apb_w(16'h090, a); for (w = 0; w < nw; w = w + 1) begin apb_w(16'h094, d[32*w +: 32]); mem[a/4 + w] = d[32*w +: 32]; known[a/4 + w] = 1; end end endtask
  task key(input [543:0] k); integer w; begin for (w = 0; w < 17; w = w + 1) apb_w(16'h100 + 4*w, k[32*w +: 32]); end endtask
  task go(input [31:0] op, input [31:0] lm, input [16:0] om, input [16:0] os, input [16:0] op_, input [16:0] ores); begin
    apb_w(16'h050, op); apb_w(16'h058, lm); apb_w(16'h05C, 0); apb_w(16'h060, om); apb_w(16'h064, os); apb_w(16'h068, op_); apb_w(16'h06C, ores); apb_w(16'h070, 1);
    cyc = 0; sts = 1; while (sts[0] && cyc < (`TB_PIPE == 1 ? 7200000 : 900000)) begin repeat (20) @(posedge clk); cyc = cyc + 20; apb_r(16'h074, sts); end apb_r(16'h078, err); check(!sts[0], "operation ends"); end endtask
  task clr; begin apb_w(16'h070, 4); repeat (60) @(posedge clk); end endtask

  initial begin
    if (!$value$plusargs("SEED=%d", seed)) seed = 1; void'($urandom(seed));
    for (i = 0; i < 16384; i = i + 1) known[i] = 0;
    repeat (6) @(posedge clk); #1 rst_n = 1; repeat (4) @(posedge clk);
    // 1. random register values
    for (i = 0; i < 40; i = i + 1) begin
      for (j = 0; j < 11; j = j + 1) begin rv[j] = (i % 8 == 0) ? 32'hFFFF_FFFF : (i % 8 == 1) ? 0 : $urandom; apb_w(ra(j), rv[j]); end
      for (j = 0; j < 11; j = j + 1) begin apb_r(ra(j), r); check(r == (rv[j] & rm(j)), "register reads back the written bits, reserved bits 0"); end
      key({17{$urandom}} ^ {$urandom, 512'd0}); apb_r(16'h100 + 4 * ($urandom % 17), r); check(r == 0, "key registers read 0");
    end
    // 2. random window accesses over the whole buffer
    for (i = 0; i < 600; i = i + 1) begin
      j = $urandom % 16382; win_put(4*j, 1 + i % 2, {$urandom, $urandom});
      j = (i % 3 == 0) ? j : $urandom % 16384; if (known[j]) begin apb_w(16'h090, 4*j); apb_r(16'h098, r); check(r == mem[j], "window data"); end
    end
    for (i = 0; i < 16384; i = i + 1) if (known[i]) begin apb_w(16'h090, 4*i); apb_r(16'h098, r); check(r == mem[i], "window data at the end: no write went to another address"); end
    // 3. random operations with a region outside the buffer: bufovf, one failure counted, nothing started
    apb_w(16'h040, 1); apb_w(16'h044, 32'h21); apb_w(16'h080, 7); apb_w(16'h0AC, 32'h0001_0001); clr; apb_r(16'h0A0, c0); s0 = n_start;
    for (i = 0; i < 300; i = i + 1) begin
      v = $urandom;
      case (i % 4)
        0: go(32'h205, v | (32'h2_0000 << ($urandom % 15)), $urandom, $urandom, $urandom, $urandom);
        1: go(32'h200, 32, 65536 - ($urandom % 32), 0, 128, $urandom);
        2: go(32'h205, 32, $urandom % 60000, 65536 - ($urandom % 64), $urandom, $urandom);
        default: go(32'h200, 32, $urandom % 60000, $urandom % 60000, 65536 - ($urandom % 32), $urandom);
      endcase
      check(err == 32'h20 && !sts[8], "region outside the buffer: only bufovf, no result");
      check(irq, "interrupt of the error"); apb_r(16'h0A0, r); check(r == c0 + i + 1, "failure counter"); clr;
    end
    check(n_start == s0, "no engine start after a failing check"); apb_r(16'h09C, r); check(r == 0, "operation counter unchanged by failing checks");
    // 4. real operations at high offsets
    win_put(65536 - 64, 16, V_EM); win_put(43688, 16, V_ES); win_put(21844, 8, V_A);
    go(32'h1000_0200, 64, 65536 - 64, 43688, 21844, 0); check(sts[9] && err == 0, "Ed25519 signature at high offsets verifies"); clr;
    win_put(43688, 16, V_ES ^ 512'h100); go(32'h1000_0200, 64, 65536 - 64, 43688, 21844, 0); check(!sts[9] && sts[8] && err == 0, "changed signature is rejected"); clr;
    win_put(32768, 2, V_M); key(V_D); go(32'h105, 6, 32768, 0, 0, 65536 - 64); check(sts[8] && err == 0, "P-256 signature with the result at the end of the buffer");
    apb_w(16'h090, 65536 - 64); for (i = 0; i < 16; i = i + 1) begin apb_r(16'h098, r); res[32*i +: 32] = r; end
    check(res == V_GOOD, "deterministic signature equals RFC 6979 A.2.5"); check(n_ent == 0, "no entropy request with PARA_ECDSA_NONCE 1"); check(!key_req, "no key port request"); clr;
    // 5. saturation of the counters
    force dut.u_ctl.reg_cnt_ops = 32'hFFFF_FFFE; force dut.u_ctl.reg_cnt_fail = 32'hFFFF_FFFE; @(posedge clk); #1 release dut.u_ctl.reg_cnt_ops; release dut.u_ctl.reg_cnt_fail;
    for (i = 0; i < 3; i = i + 1) begin
      go(32'h1000_0200, 64, 65536 - 64, 43688, 21844, 0); apb_r(16'h09C, r); check(r == 32'hFFFF_FFFF, "operation counter stops at its maximum");
      apb_r(16'h0A0, r); check(r == 32'hFFFF_FFFF, "failure counter stops at its maximum (invalid verification)"); clr;
    end
    go(32'h205, 32'hFFFF_FFFF, 0, 0, 0, 0); apb_r(16'h0A0, r); check(r == 32'hFFFF_FFFF, "failure counter stops at its maximum (error)");
    check(!alarm, "no alarm");
    @(posedge clk); #3 rst_n = 0; repeat (3) @(posedge clk); #1 rst_n = 1; repeat (4) @(posedge clk);
    apb_r(16'h09C, r); check(r == 0, "reset clears the operation counter"); apb_r(16'h0A0, r); check(r == 0, "reset clears the failure counter");
    $display("tb_top_cfg: %0d checks, %0d failed", ncheck, nfail); if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL"); $finish;
  end
endmodule
