// tb_top_if.sv - TEST-046: interfaces of the complete top (all algorithms, 64 KB buffer, AXI4, window, locks, log) with random traffic.
// Purpose     : AXI4, APB4 and window on the same buffer, rejected accesses, interrupt logic, locks and parameter-set fields in the
//               integrated design (the block benches check the blocks alone).
// Risk        : wrong connection or width between the CSR, the control block, the buffer and the bus blocks. Priority high.
// Requirements: REQ-IF-001, REQ-IF-003, REQ-IF-004, REQ-IF-005, REQ-REG-002, REQ-SEC-006, sections 6.4, 10.5, 11.4, 12, DEC-024, DEC-034.
// Configuration: every algorithm and set, PARA_BUF_BYTES 65536, PARA_AXI_AW 17, PARA_EN_LOCK, LOG, WIN, DMA 1, i_slverr_en 1; 0 in the last part.
// Flow        : reset; random bursts against a byte model; window against the same model; rejected APB accesses; operations with a
//               region outside the buffer for every algorithm and set; interrupt injection; log lock; algorithm lock; reset;
//               writes with random byte strobes with i_slverr_en 0.
// Checks      : (1) AXI data, ID, response and last flag, illegal burst SLVERR and no change; (2) window reads the AXI data and AXI the
//               window data; (3) PSLVERR and no change for strobe, alignment, non-secure; (4) bufovf for every algorithm, failure counter;
//               (5) injection raises the raw event on the rising edge only, o_irq follows the mask; (6) counters frozen after the log lock;
//               (7) after the algorithm lock dsig_alg_act keeps its value, lockv error and alarm, operation refused; (8) reset removes both;
//               (9) an operation aborted at a random time leaves no result and changes no byte outside the result area; a known signature then verifies;
//               (10) i_slverr_en 0: a write with any strobe value is a whole-word write without PSLVERR (rw, key and window registers).
// Oracle      : byte model and rules of the sections above. Target fault: run_mutants.py M41, M42.
// Replay      : python env/misc/run_codecov.py --builds top_if      Plusarg: +SEED=<n>
`timescale 1ns/1ps
`ifndef TB_PIPE
  `define TB_PIPE 0
`endif
module tb_top_if;
  `include "tb_top_rev_vec.svh"
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0, prot = 0, slv = 1;
  reg psel = 0, penable = 0, pwrite = 0; reg [15:0] paddr = 0; reg [31:0] pwdata = 0; reg [3:0] pstrb = 15; reg [2:0] pprot = 0; wire pready, pslverr; wire [31:0] prdata;
  reg awvalid = 0, wvalid = 0, wlast = 0, bready = 0, arvalid = 0, rready = 0; wire awready, wready, bvalid, arready, rvalid, rlast;
  reg [3:0] awid = 0, arid = 0; reg [16:0] awaddr = 0, araddr = 0; reg [7:0] awlen = 0, arlen = 0; reg [2:0] awsize = 3, arsize = 3; reg [1:0] awburst = 1, arburst = 1; reg [2:0] awprot = 0, arprot = 0, prt = 0;
  reg [63:0] wdata = 0; reg [7:0] wstrb = 0; wire [3:0] bid, rid; wire [1:0] bresp, rresp; wire [63:0] rdata; wire irq, alarm, ent_req, key_req;
  reg [31:0] rnd_k = 0, rnd_e = 0; always @(posedge clk) begin rnd_k <= $urandom; rnd_e <= $urandom; end
  localparam [31:0] ALL = 32'h7FFF, EC = 32'h1FF;
  m_vlsit_dsig_top #(
    .PARA_EN_ED25519(1), .PARA_EN_ED25519CTX(1), .PARA_EN_ED25519PH(1), .PARA_EN_ED448(1), .PARA_EN_ED448PH(1), .PARA_EN_ECDSA_P256(1), .PARA_EN_ECDSA_P384(1),
    .PARA_EN_ECDSA_P521(1), .PARA_EN_ECDSA_K256(1), .PARA_EN_MLDSA44(1), .PARA_EN_MLDSA65(1), .PARA_EN_MLDSA87(1), .PARA_EN_SLHDSA(1), .PARA_SLHDSA_SETS(32'hFFF),
    .PARA_EN_LMS(1), .PARA_LMS_SETS(32'hFFFFF), .PARA_LMOTS_SETS(32'hFFFF), .PARA_EN_XMSS(1), .PARA_XMSS_SETS_LO(32'hFFFF_FFFF), .PARA_XMSS_SETS_HI(32'hFFF),
    .PARA_OP_KGEN(EC | 32'hE00), .PARA_OP_SIGN(EC | 32'hE00), .PARA_OP_VRFY(ALL), .PARA_OP_KEX(32'h1E9), .PARA_BUF_BYTES(65536), .PARA_EN_AXI(1), .PARA_AXI_AW(17), .PARA_EN_DMA(1), .PARA_EN_WIN(1),
    .PARA_EN_KEYIF(1), .PARA_EN_KEYREG(1), .PARA_EN_LOG(1), .PARA_EN_LOCK(1), .PARA_CSR_ASYNC(0), .PARA_PIPE(`TB_PIPE)
  ) dut (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clk_apb(clk), .i_rst_n_apb(rst_n),
    .i_apb_psel(psel), .i_apb_penable(penable), .i_apb_pwrite(pwrite), .i_apb_paddr(paddr), .i_apb_pwdata(pwdata), .i_apb_pstrb(pstrb), .i_apb_pprot(pprot),
    .o_apb_pready(pready), .o_apb_pslverr(pslverr), .o_apb_prdata(prdata), .i_protect_en(prot), .i_slverr_en(slv),
    .i_axi_awvalid(awvalid), .o_axi_awready(awready), .i_axi_awid(awid), .i_axi_awaddr(awaddr), .i_axi_awlen(awlen), .i_axi_awsize(awsize), .i_axi_awburst(awburst), .i_axi_awprot(awprot),
    .i_axi_wvalid(wvalid), .o_axi_wready(wready), .i_axi_wdata(wdata), .i_axi_wstrb(wstrb), .i_axi_wlast(wlast), .o_axi_bvalid(bvalid), .i_axi_bready(bready), .o_axi_bid(bid), .o_axi_bresp(bresp),
    .i_axi_arvalid(arvalid), .o_axi_arready(arready), .i_axi_arid(arid), .i_axi_araddr(araddr), .i_axi_arlen(arlen), .i_axi_arsize(arsize), .i_axi_arburst(arburst), .i_axi_arprot(arprot),
    .o_axi_rvalid(rvalid), .i_axi_rready(rready), .o_axi_rid(rid), .o_axi_rdata(rdata), .o_axi_rresp(rresp), .o_axi_rlast(rlast),
    .o_dma_in_req(), .i_dma_in_ack(1'b0), .o_dma_out_req(), .i_dma_out_ack(1'b0),
    .o_key_req(key_req), .o_key_idx(), .i_key_valid(key_req), .i_key_data(rnd_k), .o_ent_req(ent_req), .i_ent_valid(ent_req), .i_ent_data(rnd_e), .o_irq(irq), .o_alarm(alarm));

  integer nchk = 0, nfail = 0, seed, i, j, k, t, a, n, sz, bu, idv, ln, bad; reg e; reg [31:0] r, v, c0; reg [7:0] mem [0:65535]; reg kn [0:65535]; reg [3:0] old, nw, raw;
  task chk(input ok, input [8*80-1:0] what); begin nchk = nchk + 1; if (ok !== 1'b1) begin nfail = nfail + 1; if (nfail < 15) $display("FAIL: %0s, r %h (time %0t)", what, r, $time); end end endtask
  task apb(input wr, input [15:0] ad, input [31:0] d); begin
    @(posedge clk); #1 psel = 1; penable = 0; pwrite = wr; paddr = ad; pwdata = d; @(posedge clk); #1 penable = 1; #1;
    while (!pready) begin @(posedge clk); #2; end r = prdata; e = pslverr; @(posedge clk); #1 psel = 0; penable = 0; end endtask
  task w(input [15:0] ad, input [31:0] d); begin pstrb = 15; pprot = 0; apb(1, ad, d); chk(!e, "legal write: no PSLVERR"); end endtask
  task rdr(input [15:0] ad); begin pprot = 0; apb(0, ad, 0); chk(!e, "legal read: no PSLVERR"); end endtask
  // burst of ln beats at byte a; bad: not INCR, past the end of the buffer or non-secure with the protection check on (the end counts from the start aligned to the transfer size, DEC-074)
  task pick; begin a = $urandom % 65536; if ($urandom % 6 == 0) a = 65536 - ($urandom % 600); sz = $urandom % 4; ln = 1 + $urandom % 20; if ($urandom % 25 == 0) ln = 256; idv = $urandom % 16;
    bu = ($urandom % 10 == 0) ? 2 * ($urandom % 2) : 1; bad = (bu != 1) || (((a >> sz) << sz) + (ln << sz) > 65536); prt = $urandom; if (prot && $urandom % 3 != 0) prt[1] = 0; if (prot && prt[1]) bad = 1; end endtask
  task axiw; integer b, p; begin
    pick; @(posedge clk); #1 awvalid = 1; awid = idv; awaddr = a; awlen = ln - 1; awsize = sz; awburst = bu; awprot = prt; #1 while (!awready) begin @(posedge clk); #2; end @(posedge clk); #1 awvalid = 0; awid = $urandom; awaddr = $urandom; awprot = $urandom;
    for (b = 0; b < ln; b = b + 1) begin
      p = b ? ((a >> sz) << sz) + (b << sz) : a; wdata = {$urandom, $urandom}; wstrb = 0;
      for (t = p; t < ((p >> sz) + 1) << sz; t = t + 1) if ($urandom % 5 != 0) begin wstrb[t % 8] = 1; if (!bad) begin mem[t] = wdata[8*(t%8) +: 8]; kn[t] = 1; end end
      wvalid = 1; wlast = (b == ln - 1); #1 while (!wready) begin @(posedge clk); #2; end @(posedge clk); #1 wvalid = 0; if ($urandom % 4 == 0) @(posedge clk); #1;
    end
    repeat ($urandom % 3) @(posedge clk); #1 bready = 1; #1 while (!bvalid) begin @(posedge clk); #2; end chk(bid === idv[3:0], "write: ID"); chk(bresp === (bad ? 2'd2 : 2'd0), "write: response"); @(posedge clk); #1 bready = 0; end endtask
  task axir; integer b, p; begin
    pick; @(posedge clk); #1 arvalid = 1; arid = idv; araddr = a; arlen = ln - 1; arsize = sz; arburst = bu; arprot = prt; #1 while (!arready) begin @(posedge clk); #2; end @(posedge clk); #1 arvalid = 0; arid = $urandom; araddr = $urandom; arprot = $urandom;
    for (b = 0; b < ln; b = b + 1) begin
      p = b ? ((a >> sz) << sz) + (b << sz) : a; if ($urandom % 4 == 0) @(posedge clk); #1 rready = 1; #1 while (!rvalid) begin @(posedge clk); #2; end
      chk(rid === idv[3:0] && rlast === (b == ln - 1) && rresp === (bad ? 2'd2 : 2'd0), "read: ID, last, response");
      if (!bad) for (t = p; t < ((p >> sz) + 1) << sz; t = t + 1) if (kn[t]) chk(rdata[8*(t%8) +: 8] === mem[t], "read: data");
      @(posedge clk); #1 rready = 0;
    end end endtask
  // waits until dsig_sts.busy is 0 (section 10.1); the clear also wipes the word RAM of the lattice engine, 32768 words
  task idle; begin repeat (8) @(posedge clk); r = 1; for (k = 0; k < 12000 && r[0]; k = k + 1) rdr(16'h074); chk(!r[0], "busy ends"); end endtask
  task put(input integer ad, input [31:0] d); integer b; begin w(16'h090, ad); w(16'h094, d); for (b = 0; b < 4; b = b + 1) begin mem[ad+b] = d[8*b +: 8]; kn[ad+b] = 1; end end endtask
  // reads the whole buffer; the bytes of the area ex to ex + el - 1 (result area) are not compared and taken over into the model
  task full_check(input integer ex, input integer el); integer b, q, p, badb; begin badb = 0;
    for (q = 0; q < 65536; q = q + 2048) begin
      @(posedge clk); #1 arvalid = 1; arid = 0; araddr = q; arlen = 255; arsize = 3; arburst = 1; arprot = $urandom; #1 while (!arready) begin @(posedge clk); #2; end @(posedge clk); #1 arvalid = 0; rready = 1;
      for (b = 0; b < 256; b = b + 1) begin #1 while (!rvalid) begin @(posedge clk); #2; end
        for (p = q + 8*b; p < q + 8*b + 8; p = p + 1) begin if (kn[p] && !(p >= ex && p < ex + el) && rdata[8*(p%8) +: 8] !== mem[p]) badb = badb + 1; mem[p] = rdata[8*(p%8) +: 8]; kn[p] = 1; end
        @(posedge clk); #1; end rready = 0; end
    chk(badb == 0, "no byte outside the result area changed"); end endtask
  // the state of the control block in the cycle in which the abort arrives: an operation that ended before that keeps its result
  reg ab_run = 0; integer nab = 0, nend = 0;
  always @(posedge clk) if (dut.u_ctl.i_cmd_abort) begin nab = nab + 1; ab_run = (dut.u_ctl.reg_fsm_ctl_current_state >= 1 && dut.u_ctl.reg_fsm_ctl_current_state <= 5); end
  task flg; begin w(16'h078, 32'hFFF); w(16'h07C, 7); w(16'h08C, 7); end endtask
  task clr; begin w(16'h070, 4); idle; flg; end endtask

  initial begin
    if (!$value$plusargs("SEED=%d", seed)) seed = 1; void'($urandom(seed)); for (i = 0; i < 65536; i = i + 1) kn[i] = 0;
    repeat (6) @(posedge clk); #1 rst_n = 1; repeat (4) @(posedge clk);
    // 1. AXI4 and window on one buffer
    for (i = 0; i < 1200; i = i + 1) begin
      prot = (i >= 600);   // second half: protection check on, a non-secure burst is refused, any other AxPROT value is not (REQ-IF-006)
      axiw; axir;
      if (i % 4 == 0) begin
        a = 4 * ($urandom % 16384); v = $urandom; w(16'h090, a); w(16'h094, v); for (j = 0; j < 4; j = j + 1) begin mem[a+j] = v[8*j +: 8]; kn[a+j] = 1; end
        if (i % 8 == 0) a = 4 * ($urandom % 16384); w(16'h090, a); rdr(16'h098); for (j = 0; j < 4; j = j + 1) if (kn[a+j]) chk(r[8*j +: 8] === mem[a+j], "window reads the buffer");
      end
    end
    prot = 0; rdr(16'h078); chk(r === 32'h40, "refused bursts set only the bus error flag (ERR-007)");
    // 2. rejected APB accesses
    w(16'h058, 32'h1234_5678);
    for (i = 0; i < 60; i = i + 1) begin
      prot = i % 2; pstrb = 15; pprot = prot ? (3'd5 & $urandom) : $urandom;
      case (i % 3) 0: begin pstrb = $urandom % 15; apb(1, 16'h058, $urandom); end 1: apb(i % 4, 16'h058 + 1 + $urandom % 3, $urandom); default: begin prot = 1; pprot = 3'd2 | $urandom; apb(1, 16'h058, $urandom); end endcase
      chk(e, "rejected access: PSLVERR"); rdr(16'h058); chk(r === 32'h1234_5678, "rejected access: no change");
      pstrb = 15; pprot = 0; apb(0, 16'h0200 + 4 * ($urandom % 16000), 0); chk(!e && r === 0, "no register: OKAY, read 0");
    end
    prot = 0;
    // 3. every algorithm with random set fields and a message outside the buffer
    w(16'h040, 1); w(16'h044, ALL); clr; rdr(16'h0A0); c0 = r;
    for (i = 0; i < 90; i = i + 1) begin
      j = i % 15; w(16'h054, {2'd0, 6'($urandom % 44), 4'(1 + $urandom % 8), 4'($urandom), 3'd0, 5'($urandom % 20), 4'd0, 4'($urandom % 12)} | 32'd0);
      w(16'h058, 32'h2_0000 | ($urandom >> ($urandom % 16))); w(16'h05C, (j == 1) ? 1 + $urandom % 255 : 0); w(16'h060, $urandom); w(16'h064, $urandom); w(16'h068, $urandom); w(16'h06C, $urandom);
      w(16'h050, 32'h0000_0200 | j | (j == 2 || j == 4 ? 32'h1000 : 0)); w(16'h070, 1); idle;
      rdr(16'h078); chk(r === 32'h20 || r === 32'h04, "message outside the buffer: one length or region flag"); rdr(16'h074); chk(r[0] === 0 && r[8] === 0, "not busy, no result");
      rdr(16'h0A0); chk(r === c0 + i + 1, "failure counter"); flg;
    end
    // 3a. reserved hash code 6 or 7 (ERR-002): refused for ECDSA in both forms and for every prehash form; pure forms without a hash choice
    //     do not use the field (section 12, "hash pairing code"): the operation is not refused for it
    for (i = 0; i < 60; i = i + 1) begin
      j = i % 15; bu = (j >= 5 && j <= 8) ? $urandom % 2 : (j == 2 || j == 4) ? 1 : (j == 1 || j > 12) ? 0 : i / 15 % 2; if (j == 12) bu = 1;
      w(16'h054, 32'h0100_0000); w(16'h058, 64); w(16'h05C, (j == 1) ? 5 : 0); w(16'h060, 0); w(16'h064, 1024); w(16'h068, 512); w(16'h06C, 0);
      w(16'h050, 32'h0600_0200 | (32'($urandom % 2) << 24) | (bu << 12) | j); w(16'h070, 1);
      if (bu == 1 || (j >= 5 && j <= 8)) begin idle; rdr(16'h078); chk(r === 32'h2, "reserved hash code: unsupported operation"); rdr(16'h074); chk(!r[8] && !r[9], "reserved hash code: no result"); end
      else begin repeat (20) @(posedge clk); rdr(16'h078); chk(!r[1], "hash field not used: not refused"); w(16'h070, 2); idle; end
      flg;
    end
    // 3b. every algorithm with random key, entropy, set, offsets and lengths inside the buffer, aborted at a random time: the operation
    //     ends without a result, no byte outside the result area changes, and a known signature still verifies afterwards
    n = 0; w(16'h044, ALL); full_check(65536, 0);
    for (i = 0; i < 120; i = i + 1) begin
      j = i % 15; bu = (j < 12) ? $urandom % 3 : 2; if ((32'h1E9 >> j) & (i % 2)) bu = 3; a = $urandom % 58000;
      w(16'h054, {2'd0, 6'($urandom % 44), 4'(1 + $urandom % 8), 4'($urandom), 3'd0, 5'($urandom % 20), 4'd0, 4'($urandom % 12)} | 32'd0);
      ln = (j >= 5 && j <= 8) ? 32 + 16 * ($urandom % 3) : ($urandom % 65000) >> ($urandom % 8); w(16'h058, ln); w(16'h05C, (j == 0 || (j >= 5 && j < 9) || j > 12) ? 0 : $urandom % 200);
      w(16'h060, $urandom % (65300 - ln)); w(16'h064, $urandom % 58000); w(16'h068, $urandom % 62000); w(16'h06C, a);
      w(16'h050, (bu << 8) | j | (32'h1000 * ($urandom % 2)) | ((32'd0 + $urandom % 6) << 24)); w(16'h070, 1);
      repeat (($urandom % 4 == 0) ? $urandom % 9000 : $urandom % 900) @(posedge clk); rdr(16'h074); sz = r[0]; if (r[0]) n = n + 1; else rdr(16'h078);
      if (sz) begin nab = 0; w(16'h070, 2); idle; rdr(16'h074); chk((!r[8] && !r[9]) || !ab_run, "aborted operation: no result, no valid signature"); chk(nab == 1, "one abort seen"); if (!ab_run) begin nend = nend + 1; n = n - 1; end end
      if (i % 4 == 0 || bu == 3) clr; else flg; if (sz || bu == 3) full_check(a, 5000);   // a refused agreement ends early and erases its result area
      if (i % 24 == 23) begin
        a = 8 * ($urandom % 7000); for (t = 0; t < 64; t = t + 4) begin put(a + t, V_EM[8*t +: 32]); put(a + 64 + t, V_ES[8*t +: 32]); if (t < 32) put(a + 128 + t, V_A[8*t +: 32]); end
        w(16'h054, 0); w(16'h058, 64); w(16'h05C, 0); w(16'h060, a); w(16'h064, a + 64); w(16'h068, a + 128); w(16'h050, 32'h1000_0200); w(16'h070, 1);
        r = 1; for (t = 0; t < 60000 && r[0]; t = t + 1) begin repeat (20) @(posedge clk); rdr(16'h074); end chk(r[9] === 1 && r[0] === 0, "known signature verifies after the aborted operations"); clr;
      end
    end
    chk(n > 40, "at least 40 operations were stopped while running"); chk(nend < 6, "few operations end just before the abort"); $display("  %0d of 120 operations stopped while running, %0d ended just before the abort", n, nend);
    // 4. interrupt injection: raw event on the rising edge, line follows raw and mask
    old = 0; raw = 0; w(16'h084, 0); w(16'h07C, 7);
    for (i = 0; i < 80; i = i + 1) begin
      nw = $urandom % 8; v = $urandom % 8; w(16'h080, v); w(16'h084, nw); raw = raw | (nw & ~old); old = nw; repeat (3) @(posedge clk); #1;
      rdr(16'h07C); chk(r === {28'd0, raw}, "raw event exactly on a rising edge of the injection bit"); rdr(16'h088); chk(r === ({28'd0, raw} & v), "masked status"); chk(irq === |(raw & v[2:0]), "o_irq follows the masked status");
      if (i % 3 == 0) begin v = $urandom % 8; w(16'h07C, v); raw = raw & ~v[3:0]; rdr(16'h07C); chk(r === {28'd0, raw}, "written 1 clears"); end
    end
    w(16'h084, 0); w(16'h080, 7); clr;
    // 5. log lock: the counters are frozen
    rdr(16'h0A0); c0 = r; w(16'h0A4, 1); repeat (4) @(posedge clk); rdr(16'h0A4); chk(r === 32'h100, "log locked, request reads 0");
    w(16'h050, 32'h0000_0200); w(16'h058, 32'h8000_0000); w(16'h070, 1); idle; rdr(16'h078); chk(r === 32'h20, "bufovf while the log is locked"); rdr(16'h0A0); chk(r === c0, "failure counter frozen"); clr;
    // 6. algorithm lock
    for (i = 0; i < 6; i = i + 1) begin
      v = $urandom & ALL; w(16'h044, v); repeat (3) @(posedge clk); rdr(16'h048); chk(r === v, "effective enable follows before the lock"); w(16'h04C, 1); repeat (4) @(posedge clk); rdr(16'h04C); chk(r === 32'h100, "locked, request reads 0");
      rdr(16'h078); chk(r === 0, "no lock violation yet"); w(16'h044, v ^ (32'd1 << (i * 2))); repeat (4) @(posedge clk);
      rdr(16'h048); chk(r === v, "held value kept after the lock"); rdr(16'h078); chk(r === 32'h400, "lock violation flag"); rdr(16'h08C); chk(r === 32'h2, "lock violation alarm"); chk(alarm, "o_alarm"); chk(irq, "security interrupt");
      j = i * 2; if (!v[j]) begin w(16'h078, 32'hFFF); w(16'h050, 32'h200 | j | (j == 2 || j == 4 ? 32'h1000 : 0)); w(16'h070, 1); idle; rdr(16'h078); chk(r === 32'h1, "algorithm not in the held value: disabled"); end
      @(posedge clk); #3 rst_n = 0; repeat (3) @(posedge clk); #1 chk(!irq && !alarm, "reset: no interrupt, no alarm"); rst_n = 1; repeat (4) @(posedge clk);
      rdr(16'h04C); chk(r === 0, "reset removes the lock"); rdr(16'h0A4); chk(r === 0, "reset removes the log lock"); w(16'h040, 1); w(16'h080, 7);
    end
    // 7. i_slverr_en 0 (constant after reset): every strobe value writes the whole word (section 11.4, DEC-024, finding PB-17)
    @(posedge clk); #3 rst_n = 0; slv = 0; repeat (3) @(posedge clk); #1 rst_n = 1; repeat (4) @(posedge clk); w(16'h040, 1);
    for (i = 0; i < 128; i = i + 1) begin
      j = i / 16; v = $urandom; pprot = 0; pstrb = i % 16;
      case (j)
        0: begin apb(1, 16'h058, v); c0 = v; a = 16'h058; end
        1: begin apb(1, 16'h060, v); c0 = v & 32'h1FFFF; a = 16'h060; end
        2: begin apb(1, 16'h06C, v); c0 = v & 32'h1FFFF; a = 16'h06C; end
        3: begin apb(1, 16'h044, v); c0 = v & ALL; a = 16'h044; end
        4: begin apb(1, 16'h080, v); c0 = v & 32'h7; a = 16'h080; end
        5: begin apb(1, 16'h054, v); c0 = v & 32'h3FFF1F0F; a = 16'h054; end
        6: begin apb(1, 16'h100 + 4 * (i % 16), v); a = 0; end
        default: begin n = 4 * ($urandom % 16384); w(16'h090, n); pstrb = i % 16; apb(1, 16'h094, v); chk(!e, "no PSLVERR when i_slverr_en is 0"); w(16'h090, n); c0 = v; a = 16'h098; end
      endcase
      chk(!e, "no PSLVERR when i_slverr_en is 0");
      if (a != 0) begin rdr(a); chk(r === c0, "strobe low with i_slverr_en 0: whole-word write"); end
      else begin repeat (4) @(posedge clk); #1 r = dut.w_key_reg[32 * (i % 16) +: 32]; chk(r === v, "strobe low with i_slverr_en 0: whole key word"); end
    end
    $display("tb_top_if: %0d checks, %0d failed", nchk, nfail); if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL"); $finish;
  end
endmodule
