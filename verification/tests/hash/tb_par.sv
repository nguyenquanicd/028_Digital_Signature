// ---------------------------------------------------------------------------------------------------------------------
// Testcase       : TEST-049 parity option of the hash cores of 019 (PARA_PAR 1)
// Purpose        : the parity check of the state registers finds every single flipped bit and never changes a result
// Risk priority  : low: this IP builds the cores with PARA_PAR 0
// Requirements   : 019 specification REQ-SEC-002, DEC-035: one parity bit per 32 bits, checked while the core runs and while the result is offered
// Configuration  : core256, core512, keccak with PARA_UNR 1, each with PARA_PAR 0 and 1 on the same inputs
// Flow           : random block and state -> start -> optional flip of one working state, chaining state or schedule bit in a random cycle -> done; no software flow
// Stimulus       : 90 random blocks for each core; two of three with one flipped bit at a random place and cycle
// Expected       : flip: parity error in that cycle; no flip: no error and the result of the core without parity
// Checks         : 1 no error in a clean run; 2 same result as PARA_PAR 0; 3 same done cycle; 4 error in the cycle of the flip;
//                  5 a bit flipped while the result is offered is found; 6 no error after the clear, also with a flipped bit;
//                  7 no error output from the build without parity; 8 the self-test input raises the error, only with parity
// Oracle         : the core with PARA_PAR 0, which the known-answer vectors of tb_hseq and tb_hash_ext prove
// Target defect  : a parity bit that does not cover its 32 bits (the test flips the bits itself)
// Replay         : python env/misc/run_codecov.py --builds hash_par
// ---------------------------------------------------------------------------------------------------------------------
`timescale 1ns/1ps
module tb_par;
  reg clk = 0; always #5 clk = ~clk; reg rst_n = 0, clr = 0, tst = 0; reg [2:0] st = 0;
  reg [1343:0] blk = 0; reg [1599:0] sta = 0;
  wire [2:0] d0, d1, p0, p1; wire [1599:0] r0 [0:2], r1 [0:2];
  `define CORE(m, k, BW, SW, P, d, r, p, n) m #(.PARA_UNR(1), .PARA_PAR(P)) n (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_start(st[k]), .i_clr(clr), .o_done(d[k]), .i_block(blk[BW-1:0]), .i_state(sta[SW-1:0]), .o_result(r[k][SW-1:0]), .i_tst(tst), .o_par_err(p[k]));
  `CORE(m_vlsit_sha_core256, 0, 512, 256, 0, d0, r0, p0, a0)  `CORE(m_vlsit_sha_core256, 0, 512, 256, 1, d1, r1, p1, a1)
  `CORE(m_vlsit_sha_core512, 1, 1024, 512, 0, d0, r0, p0, b0) `CORE(m_vlsit_sha_core512, 1, 1024, 512, 1, d1, r1, p1, b1)
  `CORE(m_vlsit_sha_keccak, 2, 1344, 1600, 0, d0, r0, p0, c0) `CORE(m_vlsit_sha_keccak, 2, 1344, 1600, 1, d1, r1, p1, c1)
  assign r0[0][1599:256] = 0, r1[0][1599:256] = 0, r0[1][1599:512] = 0, r1[1][1599:512] = 0;
  integer nchk = 0, nfail = 0, i, k, b, c, t, seen, seed;
  task chk(input logic ok, input string s); begin nchk = nchk + 1; if (ok !== 1'b1) begin nfail = nfail + 1; if (nfail < 12) $display("FAIL core %0d run %0d: %s", k, i, s); end end endtask
  task flip; begin
    case (k)
      0: case ($urandom % 3) 0: begin b = $urandom % 256; a1.reg_v[b] = ~a1.reg_v[b]; end 1: begin b = $urandom % 256; a1.reg_s0[b] = ~a1.reg_s0[b]; end
           default: begin b = $urandom % 512; a1.reg_w[b] = ~a1.reg_w[b]; end endcase
      1: case ($urandom % 3) 0: begin b = $urandom % 512; b1.reg_v[b] = ~b1.reg_v[b]; end 1: begin b = $urandom % 512; b1.reg_s0[b] = ~b1.reg_s0[b]; end
           default: begin b = $urandom % 1024; b1.reg_w[b] = ~b1.reg_w[b]; end endcase
      default: begin b = $urandom % 1600; c1.reg_st[b] = ~c1.reg_st[b]; end
    endcase end endtask
  initial begin
    if (!$value$plusargs("SEED=%d", seed)) seed = 1; void'($urandom(seed));
    repeat (3) @(posedge clk); #1 rst_n = 1; repeat (2) @(posedge clk); #1;
    for (i = 0; i < 90; i = i + 1) for (k = 0; k < 3; k = k + 1) begin
      for (b = 0; b < 42; b = b + 1) blk[32*b +: 32] = $urandom; for (b = 0; b < 50; b = b + 1) sta[32*b +: 32] = $urandom;
      st[k] = 1; @(posedge clk); #1 st = 0; c = (i % 3 == 0) ? -1 : $urandom % (k == 0 ? 64 : k == 1 ? 80 : 24); seen = 0;
      for (t = 0; !d0[k] && t < 200; t = t + 1) begin
        if (t == c) begin flip; #1 chk(p1[k], "flipped bit found in its cycle"); seen = 1; end
        else if (!seen) chk(!p1[k], "no parity error without a fault");
        chk(!p0[k], "no parity output without the option"); @(posedge clk); #1; end
      chk(d1[k] && t < 200, "both builds end in the same cycle"); if (!seen) chk(r0[k] === r1[k], "same result as without parity");
      if (!seen) chk(!p1[k], "no error with the offered result"); tst = 1; #1 chk(p1[k] && !p0[k], "self-test input raises the error"); tst = 0; #1;
      // only without an earlier flip: the chaining state keeps a flipped bit, and one parity bit cannot see two flips in one word
      if (!seen) begin flip; #1 chk(p1[k], "bit flipped in the offered result found"); end chk(!p0[k], "no parity output without the option");
      clr = 1; @(posedge clk); #1 clr = 0; chk(r1[2][1599:0] === 0 || k != 2, "state zero after the clear"); flip; #1 chk(!p1[k], "no error after the clear"); @(posedge clk); #1;
    end
    $display("tb_par: %0d checks, %0d failed", nchk, nfail); if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL"); $finish;
  end
endmodule
