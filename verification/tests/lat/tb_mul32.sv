// tb_mul32.sv - test of the pipelined multiplier m_vlsit_dsig_mul32 (PARA_PIPE 1, DEC-083) against the product of
// the simulator: corner operands and random operands, a new pair in every cycle, for the full product and for the
// 46-bit build of the lattice engine and the split last addition of the hash-based engine; then a hold with i_en 0 and the clear in every stage. Prints RESULT.
`timescale 1ns/1ps
module tb_mul32;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0, clr = 0, en = 0;
  reg [31:0] a = 0, b = 0;
  wire [45:0] p46; wire [63:0] p64, p64s;
  m_vlsit_dsig_mul32 #(.PARA_PW(46)) u46 (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_en(en), .i_a(a), .i_b(b), .o_p(p46));
  m_vlsit_dsig_mul32 #(.PARA_PW(64)) u64 (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_en(en), .i_a(a), .i_b(b), .o_p(p64));
  m_vlsit_dsig_mul32 #(.PARA_PW(64), .PARA_SPLIT(1)) u64s (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_en(en), .i_a(a), .i_b(b), .o_p(p64s));

  // reference: the product, three registers later; the last stage of the split addition has no hold
  reg [63:0] m1 = 0, m2 = 0, m3 = 0, m3s = 0;
  integer n = 0, fails = 0;
  always @(posedge clk) begin
    if (!rst_n || clr) begin m1 <= 0; m2 <= 0; m3 <= 0; m3s <= 0; end
    else if (en) begin m1 <= {32'd0, a} * {32'd0, b}; m2 <= m1; m3 <= m2; end
    if (rst_n && !clr) m3s <= m2;
  end
  always @(negedge clk) if (rst_n) begin
    n = n + 1;
    if (p64 !== m3 || p46 !== m3[45:0] || p64s !== m3s) begin
      fails = fails + 1;
      if (fails < 5) $display("FAIL cycle %0d p64=%h p46=%h expected %h", n, p64, p46, m3);
    end
  end

  function [31:0] corner(input integer k);
    case (k)
      0: corner = 32'd0;          1: corner = 32'd1;          2: corner = 32'hFFFF_FFFF;  3: corner = 32'h8000_0000;
      4: corner = 32'h7FFF_FFFF;  5: corner = 32'd8380416;    6: corner = 32'h5555_5555;  7: corner = 32'hAAAA_AAAA;
      default: corner = 32'd1 << (k - 8);
    endcase
  endfunction

  integer i, j;
  initial begin
    repeat (3) @(negedge clk);
    rst_n = 1; en = 1;
    for (i = 0; i < 40; i = i + 1)
      for (j = 0; j < 40; j = j + 1) begin a = corner(i); b = corner(j); @(negedge clk); end
    for (i = 0; i < 200000; i = i + 1) begin
      a = $urandom; b = $urandom;
      en = (i < 100000) || ($urandom_range(0, 3) != 0);       // second half: random holds
      clr = (i >= 150000) && ($urandom_range(0, 15) == 0);    // last quarter: random clears
      @(negedge clk);
    end
    $display("tb_mul32: %0d checks, %0d failed", n, fails);
    if (fails == 0 && n > 200000) $display("RESULT: PASS"); else $display("RESULT: FAIL");
    $finish;
  end
endmodule
