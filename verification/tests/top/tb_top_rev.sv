// tb_top_rev.sv - regression of the defects PB-01 to PB-06 (and PB-10) of the review of 2026-12-23 on the complete top
// module: DEC-058 to DEC-063. The expected values are in tb_top_rev_vec.svh (RFC 6979, RFC 8032, RFC 7748 and an independent
// Python model). Every test fails on the RTL before the fix. Plusargs: +T=<1 to 5, 7 to 18>; T=2 needs the build define CFG_RNG
// (+K0 +K1 range of abort points, +LONG), test 6 the build define CFG_LAT. Test 9 runs the software
// sequences of section 11.2; it is also run with CFG_ACSR (separate APB clock, PARA_CSR_ASYNC 1) and with CFG_RNG.
`timescale 1ns/1ps
`ifdef NOVAS
  `define VASP 0
`else
  `define VASP 1
`endif
`ifdef CFG_NOWIN
  `define WINP 0
`else
  `define WINP 1
`endif
`ifndef TB_PIPE
  `define TB_PIPE 0
`endif
module tb_top_rev;
  `include "tb_top_rev_vec.svh"
  reg clk = 0; always #5 clk = ~clk;
`ifdef CFG_ACSR
`ifdef CFG_A600
  reg aclk = 0; always #6.667 aclk = ~aclk;   // the ratio of 800 MHz and 600 MHz (DEC-085)
`else
  reg aclk = 0; always #17 aclk = ~aclk;
`endif
  `define PCK aclk
  `define ACSR 1
`else
  `define PCK clk
  `define ACSR 0
`endif
  reg rst_n = 0, prot = 0; reg [2:0] axp = 0;   // protection check and AxPROT of the next access
  reg psel = 0, penable = 0, pwrite = 0; reg [15:0] paddr = 0; reg [31:0] pwdata = 0;
  wire pready, pslverr; wire [31:0] prdata;
  reg awvalid = 0; wire awready; reg [15:0] awaddr = 0; reg [7:0] awlen = 0;
  reg wvalid = 0; wire wready; reg [63:0] wdata = 0; reg wlast = 0; wire bvalid; wire [1:0] bresp; wire [3:0] bid, rid;
  reg arvalid = 0; wire arready; reg [15:0] araddr = 0; reg [7:0] arlen = 0; wire rvalid, rlast; wire [63:0] rdata; wire [1:0] rresp;
  wire key_req, ent_req, irq, alarm, dma_in_req, dma_out_req; wire [4:0] key_idx;
  reg [543:0] key_vec = 0; reg [31:0] lfsr = 32'h1234ABCD;
  always @(posedge clk) lfsr <= {lfsr[30:0], lfsr[31]^lfsr[21]^lfsr[1]^lfsr[0]};
`ifdef CFG_LAT
  localparam int BUF = 8192; localparam logic [31:0] AM = 32'h200;
`elsif CFG_ED
  localparam int BUF = 1024; localparam logic [31:0] AM = 32'h001;
`else
  localparam int BUF = 1024; localparam logic [31:0] AM = 32'h021;
`endif
`ifdef CFG_RNG
  localparam int RSRC = 1;
`else
  localparam int RSRC = 0;
`endif
  m_vlsit_dsig_top #(
`ifdef CFG_LAT
    .PARA_EN_ED25519(0), .PARA_EN_ECDSA_P256(0), .PARA_EN_MLDSA44(1), .PARA_EN_MLDSA65(0), .PARA_ECDSA_NONCE(0), .PARA_EN_VAS(0), .PARA_OP_KEX(0),
`elsif CFG_ED
    .PARA_EN_ED25519(1), .PARA_EN_ECDSA_P256(0), .PARA_EN_MLDSA44(0), .PARA_EN_MLDSA65(0), .PARA_ECDSA_NONCE(0), .PARA_EN_VAS(0), .PARA_OP_KEX(1),
`else
    .PARA_EN_ED25519(1), .PARA_EN_ECDSA_P256(1), .PARA_EN_MLDSA44(0), .PARA_EN_MLDSA65(0), .PARA_ECDSA_NONCE(2), .PARA_EN_VAS(`VASP), .PARA_OP_KEX(32'h021),
`endif
    .PARA_OP_KGEN(AM), .PARA_OP_SIGN(AM), .PARA_OP_VRFY(AM), .PARA_EN_PURE(1), .PARA_EN_PREHASH(1), .PARA_BUF_BYTES(BUF),
    .PARA_EN_AXI(1), .PARA_EN_DMA(1), .PARA_EN_WIN(`WINP), .PARA_EN_KEYIF(1), .PARA_EN_KEYREG(1), .PARA_KEY_SRC(2), .PARA_CSR_ASYNC(`ACSR), .PARA_RNG_SRC(RSRC), .PARA_PIPE(`TB_PIPE)
  ) dut (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clk_apb(`PCK), .i_rst_n_apb(rst_n),
    .i_apb_psel(psel), .i_apb_penable(penable), .i_apb_pwrite(pwrite), .i_apb_paddr(paddr), .i_apb_pwdata(pwdata), .i_apb_pstrb(4'hF), .i_apb_pprot(3'd0),
    .o_apb_pready(pready), .o_apb_pslverr(pslverr), .o_apb_prdata(prdata), .i_protect_en(prot), .i_slverr_en(1'b0),
    .i_axi_awvalid(awvalid), .o_axi_awready(awready), .i_axi_awid(4'd0), .i_axi_awaddr(awaddr), .i_axi_awlen(awlen), .i_axi_awsize(3'd3), .i_axi_awburst(2'b01), .i_axi_awprot(axp),
    .i_axi_wvalid(wvalid), .o_axi_wready(wready), .i_axi_wdata(wdata), .i_axi_wstrb(8'hFF), .i_axi_wlast(wlast),
    .o_axi_bvalid(bvalid), .i_axi_bready(1'b1), .o_axi_bid(bid), .o_axi_bresp(bresp),
    .i_axi_arvalid(arvalid), .o_axi_arready(arready), .i_axi_arid(4'd0), .i_axi_araddr(araddr), .i_axi_arlen(arlen), .i_axi_arsize(3'd3), .i_axi_arburst(2'b01), .i_axi_arprot(axp),
    .o_axi_rvalid(rvalid), .i_axi_rready(1'b1), .o_axi_rid(rid), .o_axi_rdata(rdata), .o_axi_rresp(rresp), .o_axi_rlast(rlast),
    .o_dma_in_req(dma_in_req), .i_dma_in_ack(1'b0), .o_dma_out_req(dma_out_req), .i_dma_out_ack(1'b0),
    .o_key_req(key_req), .o_key_idx(key_idx), .i_key_valid(key_req), .i_key_data(key_vec[32*key_idx +: 32]),
    .o_ent_req(ent_req), .i_ent_valid(ent_req), .i_ent_data(lfsr), .o_irq(irq), .o_alarm(alarm));

  integer nctl = 0, nbug = 0, T, cyc, k, slverr; reg [31:0] sts, err, r; reg [1023:0] x; reg [511:0] g;
  // control check: must hold, otherwise the test itself is not valid
  task ctl(input ok, input [8*80-1:0] s); begin $display("  CONTROL %0s: %0s", ok ? "ok  " : "FAIL", s); if (!ok) nctl = nctl + 1; end endtask
  // requirement check: fails when the reviewed defect is present
  task req(input ok, input [8*80-1:0] s); begin $display("  REQUIRE %0s: %0s", ok ? "ok  " : "FAIL", s); if (!ok) nbug = nbug + 1; end endtask
  task apb_w(input [15:0] a, input [31:0] d); begin
    @(posedge `PCK); #1 psel = 1; penable = 0; pwrite = 1; paddr = a; pwdata = d; @(posedge `PCK); #1 penable = 1;
    @(posedge `PCK); while (!pready) @(posedge `PCK); #1 psel = 0; penable = 0; pwrite = 0; end endtask
  task apb_r(input [15:0] a, output [31:0] d); begin
    @(posedge `PCK); #1 psel = 1; penable = 0; pwrite = 0; paddr = a; @(posedge `PCK); #1 penable = 1;
    @(posedge `PCK); while (!pready) @(posedge `PCK); d = prdata; #1 psel = 0; penable = 0; end endtask
  task wr(input integer a, input integer nw, input [1023:0] d); integer b; begin
    @(posedge clk); #1 awvalid = 1; awaddr = a; awlen = nw-1; @(posedge clk); while (!awready) @(posedge clk); #1 awvalid = 0;
    for (b = 0; b < nw; b = b+1) begin wvalid = 1; wlast = (b == nw-1); wdata = d[64*b +: 64]; @(posedge clk); while (!wready) @(posedge clk); #1; end
    wvalid = 0; wlast = 0; while (!bvalid) @(posedge clk); if (bresp != 0) ctl(0, "AXI write response"); @(posedge clk); end endtask
  task rdx(input integer a, input integer nw, output [1023:0] d); integer b; begin
    d = 0; slverr = 0; @(posedge clk); #1 arvalid = 1; araddr = a; arlen = nw-1; @(posedge clk); while (!arready) @(posedge clk); #1 arvalid = 0;
    for (b = 0; b < nw; b = b+1) begin @(posedge clk); while (!rvalid) @(posedge clk); d[64*b +: 64] = rdata; if (rresp != 0) slverr = slverr+1; end @(posedge clk); end endtask
  task reset; begin rst_n = 0; repeat (6) @(posedge `PCK); #1 rst_n = 1; repeat (4) @(posedge `PCK);
    apb_w(16'h040, 1); apb_w(16'h044, AM); apb_w(16'h0AC, 32'h0001_0001); apb_w(16'h080, 7); end endtask
  task start(input [31:0] op, input integer lm, input integer om, input integer os, input integer op_, input integer ores); begin
    apb_w(16'h050, op); apb_w(16'h058, lm); apb_w(16'h05C, 0); apb_w(16'h060, om); apb_w(16'h064, os); apb_w(16'h068, op_); apb_w(16'h06C, ores); apb_w(16'h070, 1); end endtask
  // the limit is for PARA_PIPE 0; with 1 an operation takes up to 7.5 times the cycles
  task fin(input integer mx); begin cyc = 0; sts = 1; while (sts[0] && cyc < (`TB_PIPE == 1 ? 8 * mx : mx)) begin repeat (50) @(posedge clk); cyc = cyc+50; apb_r(16'h074, sts); end
    apb_r(16'h078, err); $display("    status %08x err %08x busy=%0b resvld=%0b sigok=%0b", sts, err, sts[0], sts[8], sts[9]); end endtask
  task clr; begin apb_w(16'h070, 4); fin(100000); end endtask

`ifndef CFG_LAT
  localparam [31:0] ED_S = 32'h100, ED_V = 32'h1000_0200, X_OP = 32'h300, P_S = 32'h0010_0105, P_V = 32'h205;   // nonce bit 20 = deterministic
  integer nw_seen; reg flt = 0;
  // PB-01 fault: one 64-bit write of the signature is replaced, as a glitch on the write data would do
  always @(negedge clk) if (flt && dut.w_ec_wr_en && nw_seen < 6) begin nw_seen = nw_seen + 1;
    if (nw_seen == 6) force dut.w_ec_wr_data = 64'h0123_4567_89AB_CDEF; end
    else if (flt && nw_seen >= 6) begin release dut.w_ec_wr_data; flt = 0; end

  task t1; begin
    $display("PB-01 faulty signature after verify-after-sign"); reset; key_vec = V_SD; wr(0, 8, V_EM);
    start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && err == 0 && x[511:0] == V_ES, "fault-free signature equals the reference"); clr;
    wr(768, 8, 0); nw_seen = 0; flt = 1; start(ED_S, 64, 0, 256, 512, 768); fin(900000); g = 0;
    ctl(!flt && err[9] && alarm && !sts[8], "fault detected: vasmis, alarm, resvld 0");
    rdx(768, 8, x); $display("    AXI read  %0128x", x[511:0]); $display("    reference %0128x", V_ES);
    ctl(slverr == 0, "buffer is readable"); req(x[511:0] == 0, "faulty signature is not readable through AXI"); g = x[511:0];
    apb_w(16'h090, 768); apb_r(16'h098, r); req(r == 0, "faulty signature is not readable through the window"); $display("    window word %08x", r);
    clr; rdx(768, 8, x); req(x[511:0] == 0, "faulty signature is gone after dsig_cmd.clr");
    for (k = 0; k < 2; k = k+1) begin
      reset; key_vec = V_SD; wr(0, 8, V_EM); wr(752, 11, {11{64'hA5A5_A5A5_A5A5_A5A5}}); start(ED_S, 64, 0, 256, 512, 771);
      if (k == 0) begin while (!dut.w_ec_wr_en) @(posedge clk); repeat (4) @(posedge clk); end
      else begin while (dut.u_ctl.reg_fsm_ctl_current_state != 5) @(posedge clk); repeat (2000) @(posedge clk); end
      ctl(dut.u_ctl.reg_fsm_ctl_current_state == (k == 0 ? 4 : 5), k == 0 ? "abort while the signature is written" : "abort during the self-check");
      apb_w(16'h070, 2); fin(100000); rdx(752, 11, x);
      req(x[19*8 +: 512] == 0, "no byte of the unverified signature remains after the abort");
      ctl(x[0 +: 152] == {19{8'hA5}} && x[83*8 +: 40] == {5{8'hA5}}, "bytes next to the result area are not changed"); end end endtask

  task t3; begin
    $display("PB-03 ECDSA P-256 prehash"); reset; key_vec = V_D;
    wr(0, 1, V_M); wr(512, 8, V_Q); wr(256, 8, V_GOOD);
    start(P_S, 6, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && x[511:0] == V_GOOD, "pure form: signature equals RFC 6979 A.2.5"); clr;
    start(P_V, 6, 0, 256, 512, 768); fin(900000); ctl(sts[9] && err == 0, "pure form: RFC 6979 signature verifies"); clr;
    wr(0, 4, V_H);
    start(P_V | 32'h1000, 32, 0, 256, 512, 768); fin(900000); req(sts[9], "prehash form: RFC 6979 signature verifies with H(m) supplied"); clr;
    key_vec = V_D; start(P_S | 32'h1000, 32, 0, 256, 512, 768); fin(900000); rdx(768, 8, x);
    req(x[511:0] == V_GOOD, "prehash form: signature equals RFC 6979 A.2.5"); $display("    result equals the model signature over H(H(m)): %0b", x[511:0] == V_HH); clr;
    wr(3, 4, 0); wr(0, 5, {V_H, 40'd0}); start(P_V | 32'h1000, 32, 5, 256, 512, 768); fin(900000); req(sts[9], "prehash form: digest at an unaligned offset"); clr;
    wr(0, 4, V_H ^ 256'h1); start(P_V | 32'h1000, 32, 0, 256, 512, 768); fin(900000); ctl(!sts[9] && err == 0, "prehash form: a wrong digest is rejected"); clr;
    start(P_V | 32'h1000, 31, 0, 256, 512, 768); fin(900000); ctl(err == 4, "prehash form: a wrong digest length is badlen"); end endtask

  task t4; begin
    $display("PB-04 regions past the buffer end"); reset; key_vec = V_SD; wr(0, 8, V_EM);
    start(ED_S, 64, 0, 256, 512, 960); fin(900000); rdx(960, 8, x); ctl(sts[8] && x[511:0] == V_ES, "result region that ends at the limit works"); clr;
    key_vec = V_SD; start(ED_S, 64, 0, 256, 512, 992); fin(900000);
    req(err[5], "result region 32 bytes past the end gives bufovf"); rdx(0, 8, x);
    req(x[511:0] == V_EM, "message at offset 0 is not overwritten"); $display("    bytes 0..31 now equal S of the signature: %0b", x[255:0] == V_ES[511:256]); clr;
    wr(0, 8, V_EM); wr(256, 8, V_ES); wr(512, 4, V_A);
    start(ED_V, 64, 0, 256, 512, 768); fin(900000); ctl(sts[9], "reference signature verifies at offset 256"); clr;
    start(ED_V, 64, 0, 1024+256, 512, 768); fin(900000); req(err[5] && !sts[9], "signature offset 1280 (outside the buffer) gives bufovf"); clr;
    start(ED_V, 64, 0, 256, 993, 768); fin(900000); req(err == 32, "public key one byte past the end gives bufovf"); clr;
    start(ED_V, 64, 0, 961, 512, 768); fin(900000); req(err == 32, "signature one byte past the end gives bufovf"); clr;
    start(ED_V, 64, 0, 256, 512, 1100); fin(900000); ctl(sts[9] && err == 0, "result offset is ignored by a verification"); clr;
    wr(960, 8, V_ES); start(ED_V, 64, 0, 960, 512, 0); fin(900000); ctl(sts[9], "signature that ends at the limit verifies"); end endtask

  task t5; begin
    $display("PB-05 two key agreements, one clear"); reset; wr(512, 4, X_U); wr(768, 16, 0);
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && x[255:0] == X_S, "secret equals RFC 7748 5.2");
    clr; rdx(768, 4, x); ctl(x[255:0] == 0, "single agreement: clear wipes the secret");
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); ctl(sts[8], "first agreement done");
    key_vec = X_K ^ 256'h100; start(X_OP, 0, 0, 256, 512, 832); fin(900000); req(err == 32'h800, "second agreement before a clear is refused with busycmd"); ctl(sts[8], "the result flag of the first agreement stays until the clear");
    rdx(768, 4, x); ctl(x[255:0] == X_S, "the first secret is still readable");
    clr; ctl(!sts[0], "clear finished"); rdx(832, 4, x); ctl(x[255:0] == 0, "second area is zero");
    rdx(768, 4, x); req(x[255:0] == 0, "first secret wiped"); $display("    area 768 still equals the RFC 7748 secret: %0b", x[255:0] == X_S);
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 832); fin(900000); rdx(832, 4, x); ctl(sts[8] && x[255:0] == X_S, "an agreement after the clear works"); clr;
    wr(512, 4, 0); key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); ctl(err == 16, "all-zero peer value is badpt"); clr;
    wr(512, 4, X_U); key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && x[255:0] == X_S, "agreement after a rejected peer value and a clear works"); clr;
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); while (!dut.w_ec_wr_en) @(posedge clk); apb_w(16'h070, 2); fin(100000); clr; rdx(768, 4, x); ctl(x[255:0] == 0, "aborted agreement is wiped by the clear"); end endtask

  // PB-16 (REQ-SEC-008, DEC-055, section 10.1 "the wipe run ends in ENUM_ST_CLEAR without a result"): agreement, then a signing
  // operation, then one clear. k = 0: the signature has its own result area, k = 1: it replaces the secret in the same area.
  task t7; begin
    $display("PB-16 clear after a key agreement and a signature");
    for (k = 0; k < 2; k = k+1) begin
      reset; wr(512, 4, X_U); key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && x[255:0] == X_S, "secret equals RFC 7748 5.2");
      wr(0, 8, V_EM); key_vec = V_SD; start(ED_S, 64, 0, 256, 512, k == 0 ? 832 : 768); fin(900000); rdx(k == 0 ? 832 : 768, 8, x); ctl(sts[8] && err == 0 && x[511:0] == V_ES, "signature after the agreement equals RFC 8032");
      clr; ctl(!sts[0], "clear finished"); req(err == 0, "the clear sets no error flag"); req(!alarm, "the clear raises no alarm"); req(!sts[8], "the result flag is 0 after the clear");
      rdx(768, 4, x); req(x[255:0] == 0, "the shared secret area reads zero after the clear");
      if (k == 0) begin rdx(832, 8, x); req(x[511:0] == V_ES, "the signature in its own area is not changed by the clear"); end
      key_vec = V_SD; start(ED_S, 64, 0, 256, 512, 832); fin(900000); rdx(832, 8, x); ctl(sts[8] && x[511:0] == V_ES, "the next signature works"); end end endtask

`ifdef CFG_RNG
  `define DS dut.u_rng.g_drbg.u_drbg.reg_fsm_drbg_current_state
`else
  `define DS 4'd0
`endif
  integer hung, c0, kf, kl, lng; reg [3:0] ds;
  task go_rng; begin key_vec = V_D; wr(0, 1, V_M); start(32'h105, 6, 0, 256, 512, 768); while (dut.u_ctl.reg_fsm_ctl_current_state != 3) @(posedge clk); end endtask
  task probe; begin key_vec = V_SD; start(ED_S, 64, 0, 256, 512, 768); cyc = 0;
    while (!dut.w_hq_grant[0] && cyc < 20000) begin @(posedge clk); cyc = cyc+1; end hung = (cyc >= 20000); end endtask
  task t2; begin
    $display("PB-02 abort while the Hash_DRBG runs"); c0 = 3263;
    if (!$value$plusargs("K0=%d", kf)) kf = 0; if (!$value$plusargs("K1=%d", kl)) kl = 11; lng = $test$plusargs("LONG");
`ifdef CFG_RNG
    if (lng) begin
      reset; go_rng; while (!ent_req) @(posedge clk); apb_w(16'h070, 2); fin(100000); ds = `DS;
      probe; ctl(ds == 0 && !hung, "abort in the entropy request, no hash running: next operation gets the hash engine"); fin(900000); ctl(sts[8], "and completes"); end
`endif
    for (k = kf; k <= kl; k = k+1) begin
      reset; go_rng; repeat (5 + (c0 - 40) * k / 11) @(posedge clk); ds = `DS; apb_w(16'h070, 2); fin(100000); ctl(!sts[0], "abort itself ends");
      probe; $display("    abort point %0d, cycle %0d: DRBG state %0d, hash grant to the next operation: %0s", k, 5 + (c0 - 40) * k / 11, ds, hung ? "none in 20000 cycles" : "yes");
      req(!hung, "next operation can use the hash engine after the abort");
      apb_w(16'h070, 2); fin(100000); go_rng; fin(2000000);
      req(sts[8] && err == 0, "PB-10: a signature with a random nonce works after the abort (no false health failure)");
      if (lng) begin fin(1200000); req(!sts[0], "next Ed25519 signature ends within 1.2 million cycles");
        apb_w(16'h070, 2); fin(1000); probe; req(!hung, "a second abort recovers the IP");
        reset; key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && x[511:0] == V_ES, "after a reset the same signature works"); end
    end end endtask
  // Reset in every state of the control block (REQ-RESET-001, REQ-SEC-005, section 10.1). Risk: high, a reset that leaves a key or a
  // request behind. Configuration: this bench. Flow: P-256 signing with a random nonce (a wrong digest length for the error state),
  // asynchronous reset 2 ns after the state is entered, then a signature that must equal the reference. Oracle: the reset values of
  // the specification and the reference signature. Target defect: a state or secret register without a reset. Replay: +T=8.
  task t8; begin
    $display("Reset in every control state");
    for (k = 1; k <= 8; k = k+1) begin
      reset; key_vec = V_D; wr(0, 1, V_M); wr(512, 8, V_Q); start(k == 8 ? (32'h105 | 32'h1000) : 32'h105, 6, 0, 256, 512, 768); cyc = 0;
      while (dut.u_ctl.reg_fsm_ctl_current_state != k && cyc < 900000) begin @(posedge clk); #1; cyc = cyc+1; end
      ctl(cyc < 900000, "state reached"); #2 rst_n = 0; #2; $display("    state %0d after %0d cycles", k, cyc);
      req(dut.u_ctl.reg_fsm_ctl_current_state == 0 && !dut.w_sts_busy, "idle and not busy in reset"); req(!irq && !alarm, "no interrupt and no alarm in reset");
      req(!key_req && !ent_req && !dma_out_req, "no request in reset"); req(dut.w_key_store == 0 && dut.w_pool == 0, "key store and random pool are zero in reset");
      reset; apb_r(16'h074, sts); apb_r(16'h078, err); req(!sts[0] && !sts[8] && err == 0, "no result and no error flag after the reset");
      key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); req(sts[8] && err == 0 && x[511:0] == V_ES, "the next signature equals the reference");
    end end endtask
  // Software sequences (section 11.2). Risk: high, a driver written from the specification that hangs or leaves a secret. Configuration:
  // this bench, also with CFG_ACSR and CFG_RNG. Flow: IN06 without a wait for ready, S14 and S15 with the first status read directly
  // after the start, KX04 and KX05, S19 then S18, the DMA request lines after a verification. Oracle: section 11.2, RFC 7748, RFC 8032.
  // A read of busy 0 must mean "ended", never "not started yet": the monitor ran shows that busy was high after the command.
  // Target defect: a stale busy, a clear that is lost, a wait without an end. Replay: +T=9.
  reg ran = 0; always @(posedge clk) if (dut.w_sts_busy) ran <= 1;   // busy was high since ran was set to 0
  task t9; begin
    $display("Software sequences of section 11.2"); reset; repeat (4) @(posedge clk);
    req(dma_in_req && !dma_out_req, "DMA: input request at idle without a result, no output request");
`ifdef CFG_RNG
    apb_w(16'h0A8, 1); repeat (20000) @(posedge clk); apb_r(16'h0A8, r); $display("    20000 cycles after a reseed command: dsig_rng %08x", r);
    key_vec = V_D; wr(0, 1, V_M); start(32'h105, 6, 0, 256, 512, 768); fin(2000000);
    req(sts[8] && err == 0, "IN06: the first operation with random bytes works without a wait for ready");
    apb_r(16'h0A8, r); $display("    after the operation: dsig_rng %08x", r); req(r[8], "IN06: ready is 1 after the first operation with random bytes"); clr;
`endif
    wr(512, 4, X_U); key_vec = X_K; ran = 0; start(X_OP, 0, 0, 256, 512, 768); apb_r(16'h074, sts); req(sts[0] && ran, "S15: the first status read after the start shows busy");
    apb_w(16'h070, 4); fin(900000); rdx(768, 4, x); $display("    clear written while busy: secret still in the buffer afterwards: %0b", x[255:0] == X_S);
    @(posedge clk); #1 ran = 0; apb_w(16'h070, 4); apb_r(16'h074, sts); $display("    first status read after the clear: busy %0b", sts[0]);
    req(sts[0] || ran, "KX05: busy 0 in the first status read means that the clear has run"); if (!sts[0]) begin rdx(768, 4, x); req(x[255:0] == 0, "KX05: the secret is wiped when that read shows busy 0"); end
    fin(100000); rdx(768, 4, x); req(!sts[0] && x[255:0] == 0, "KX05: a clear written at busy 0 wipes the secret");
    for (k = 0; k < 2; k = k+1) begin   // k = 0: abort in the middle, k = 1: abort while the secret is written (it can arrive after the end)
      key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); if (k == 0) repeat (2000) @(posedge clk); else while (!dut.w_ec_wr_en) @(posedge clk);
      apb_w(16'h070, 2); fin(100000); req(!sts[0], "S19: busy falls after an abort"); if (k == 0) req(!sts[8] && err == 0, "S19: an abort of a running operation gives no result");
      apb_w(16'h070, 4); fin(100000); rdx(768, 4, x); req(!sts[8] && x[255:0] == 0, "S19 then S18: the clear after busy 0 leaves no secret"); end
    wr(0, 8, V_EM); wr(256, 8, V_ES); wr(512, 4, V_A); start(ED_V, 64, 0, 256, 512, 768); fin(900000); repeat (4) @(posedge clk);
    req(sts[9] && err == 0, "V03: the reference signature verifies");
    req(!dma_in_req, "DMA: no input request while a result is valid"); req(dma_out_req, "DMA: the output request also rises after a verification");
    clr; repeat (4) @(posedge clk); req(dma_in_req && !dma_out_req, "DMA: the clear restores the input request and removes the output request"); end endtask
  // PB-07 (REQ-SEC-008, S18, KX05). Risk: high, a shared secret that software believes to be wiped. Flow: a clear written while an
  // operation runs, the same followed by an abort in the same register, and a sweep of the clear over the end of an
  // agreement, alone and followed by a start. Oracle: the secret reads zero when busy falls, no result, no done event. The monitor
  // checks the first cycle with busy 0 after the clear command: the wipe must be over (no gap in busy). Replay: +T=10.
  reg mon = 0, early = 0, cut = 0; integer ncut = 0; integer ndone = 0, nout = 0, nwait = 0, nstart = 0, nacc = 0, len;
  always @(posedge clk) begin   // cut: an abort in the wipe run
    if (dut.w_cmd_abort && dut.u_ctl.reg_scrub && dut.u_ctl.reg_kex_pend && !dut.u_ctl.i_eng_done) begin cut <= 1; ncut <= ncut + 1; end
    if (dut.w_cmd_clr) mon <= 1; else if (mon && !dut.w_sts_busy) begin mon <= 0; if (dut.u_ctl.reg_kex_pend) early <= 1; end
    if (dut.w_irq_raw_set[0]) ndone <= ndone + 1; if (dma_out_req) nout <= nout + 1;
    if (dut.w_sts_busy && dut.u_ctl.reg_fsm_ctl_current_state == 0) begin nwait <= nwait + 1; if (dut.w_cmd_start) nstart <= nstart + 1; end
    if (dut.u_ctl.w_start_ok) begin nacc <= nacc + 1; if (dut.u_ctl.reg_kex_pend || dut.w_sts_busy) early <= 1; end end   // a start is only taken after the wipe
  task gone(input [8*80-1:0] s); begin fin(900000); rdx(768, 4, x); apb_r(16'h07C, r);
    req(!sts[0] && !sts[8] && x[255:0] == 0 && !early, s); end endtask
  task t10; begin
    $display("PB-07 clear command written while busy"); reset; wr(512, 4, X_U); early = 0;
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); repeat (2000) @(posedge clk); ndone = 0; nout = 0; apb_w(16'h070, 4); gone("clear in the middle of an agreement: secret wiped when busy falls");
    req(ndone == 0 && r[0] == 0 && !irq, "the cleared operation gives no done event"); req(nout == 0, "and no DMA output request"); clr; early = 0;
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); repeat (2000) @(posedge clk); apb_w(16'h070, 4); apb_w(16'h070, 2);
    gone("clear, then an abort in the middle of an agreement: the clear is not lost"); req(!cut, "that abort ended the agreement, not the wipe"); clr; early = 0; cut = 0;
    // Close to the end the agreement can end between the two commands. The abort then comes in the wipe, which it does not stop (DEC-086).
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); cyc = 0; while (!dut.w_ec_wr_en && cyc < (`TB_PIPE == 1 ? 2400000 : 300000)) begin @(posedge clk); cyc = cyc+1; end ctl(dut.w_ec_wr_en, "secret is being written"); apb_w(16'h070, 4); apb_w(16'h070, 2); gone("clear, then an abort in the same register: the clear is not lost");
    $display("    the abort came %0s", cut ? "in the wipe" : "in the agreement");
    clr; early = 0; ncut = 0;
    for (k = 0; k < 12; k = k+1) begin   // a finished agreement, the clear, then an abort at growing distances through the wipe
      key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); apb_w(16'h070, 4); repeat (k) @(posedge clk); apb_w(16'h070, 2);
      gone("an abort in the wipe of the shared secret does not stop it"); req(err == 0 && !dut.u_ctl.reg_kex_pend, "no error, nothing left to wipe"); early = 0; end
    $display("    aborts in the wipe: %0d", ncut); ctl(ncut >= (`ACSR ? 1 : 3), "aborts came in the wipe"); clr; early = 0; cut = 0;
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); len = 0; while (dut.w_sts_busy) begin @(posedge clk); #1; len = len+1; end clr; early = 0; nwait = 0; nstart = 0;
    for (k = 0; k < 48; k = k+1) begin   // the command reaches the control block from before to after the last cycle of the agreement
      key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); repeat (len - (`ACSR ? 48 : 16) + (k % 24) * (`ACSR ? 2 : 1)) @(posedge clk); apb_w(16'h070, 4); nacc = 0; if (k >= 24) apb_w(16'h070, 1); repeat (8) @(posedge clk);
      if (nacc == 0) gone(k < 24 ? "clear at the end of an agreement" : "the same, then a start before the clear has ended: refused");
      else begin fin(900000); rdx(768, 4, x); req(!early && sts[8] && err == 0 && x[255:0] == X_S, "the same, then a start after the wipe has ended: a complete new agreement"); end clr; early = 0; end
    $display("    agreement %0d cycles, waiting clears taken %0d, starts in that cycle %0d", len, nwait, nstart); ctl(nwait >= 8 && nwait < 48, "the sweep has clears before and after the end");
    if (!`ACSR) ctl(nstart > 0, "a start came in the cycle that takes the waiting clear");
    key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && err == 0 && x[255:0] == X_S, "the next agreement works"); clr; end endtask
  // PB-08 (ERR-007). Risk: medium, a refused transfer that interrupt-driven software does not see. Flow: a read burst and a write
  // burst while an operation runs. Oracle: section 12 and the reference signature. Replay: +T=11.
  task t11; begin
    $display("PB-08 error interrupt of a refused AXI burst"); reset; key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768);
    for (k = 0; k < 2; k = k+1) begin
      if (k == 0) begin rdx(0, 2, x); ctl(slverr == 2, "read burst while busy: SLVERR"); end
      else begin @(posedge clk); #1 awvalid = 1; awaddr = 0; awlen = 0; @(posedge clk); while (!awready) @(posedge clk); #1 awvalid = 0; wvalid = 1; wlast = 1; wdata = 64'h55;
        @(posedge clk); while (!wready) @(posedge clk); #1 wvalid = 0; wlast = 0; while (!bvalid) @(posedge clk); ctl(bresp == 2, "write burst while busy: SLVERR"); end
      repeat (4) @(posedge clk); apb_r(16'h078, err); ctl(err == 64, "buserr is the only error flag"); apb_r(16'h07C, r); req(r == 2, "ERR-007: dsig_irq_raw.err is set, no other event"); req(irq, "o_irq is 1");
      apb_w(16'h078, 64); apb_w(16'h07C, 2); apb_r(16'h078, err); apb_r(16'h07C, r); ctl(err == 0 && r == 0 && !irq, "write 1 clears the flag and the event"); end
    fin(900000); rdx(768, 8, x); ctl(sts[8] && err == 0 && x[511:0] == V_ES, "the running signature is not disturbed"); end endtask

  // F-01 (section 7.3, DEC-027): the resets are asserted at once and released with a rising edge of their own clock, whatever the
  // phase of the pin; a bus access that starts right after the release of the pin is completed.
  realtime tc = 0, ta = 0; integer nrel = 0, nbadc = 0, nbada = 0, nhang; reg ok_a, ok_r;
  always @(posedge clk) tc = $realtime;
  always @(posedge `PCK) ta = $realtime;
  always @(posedge dut.u_ctl.i_rst_n_core) begin nrel = nrel+1; if ($realtime != tc) nbadc = nbadc+1; end
  always @(posedge dut.u_csr.i_rst_n_apb) if ($realtime != ta) nbada = nbada+1;
  task t12; begin
    $display("F-01 reset release at every phase of the clock"); nhang = 0; ok_a = 1; ok_r = 1; reset; nrel = 0; nbadc = 0; nbada = 0;
    for (k = 0; k < 32; k = k+1) begin
      @(posedge clk); #(1 + k % 4 + 5 * (k % 2)) rst_n = 0; #0.1 if (dut.u_ctl.i_rst_n_core || dut.u_csr.i_rst_n_apb) ok_a = 0;
      repeat (3 + k % 3) @(posedge `PCK); #(1.3 + k % 4 + 5 * ((k / 4) % 2)) rst_n = 1;
      fork
        begin : axi_side
          awaddr = 64; awlen = 0; awvalid = 1; cyc = 0; @(posedge clk); while (!awready && cyc < 200) begin @(posedge clk); cyc = cyc+1; end #1 awvalid = 0;
          wvalid = 1; wlast = 1; wdata = 64'h1122_3344_0000_0000 + k; @(posedge clk); while (!wready && cyc < 200) begin @(posedge clk); cyc = cyc+1; end #1 wvalid = 0; wlast = 0;
          while (!bvalid && cyc < 200) begin @(posedge clk); cyc = cyc+1; end if (cyc >= 200) nhang = nhang+1; else @(posedge clk);
        end
        begin : apb_side integer n;
          psel = 1; penable = 0; pwrite = 1; paddr = 16'h058; pwdata = 100 + k; n = 0; @(posedge `PCK); #1 penable = 1;
          @(posedge `PCK); while (!pready && n < 200) begin @(posedge `PCK); n = n+1; end if (n >= 200) nhang = nhang+1; #1 psel = 0; penable = 0; pwrite = 0;
        end
      join
      apb_r(16'h058, r); if (nhang == 0) rdx(64, 1, x); if (r != 100 + k || x[63:0] != 64'h1122_3344_0000_0000 + k) ok_r = 0;
      if (nhang != 0) k = 32;
    end
    ctl(ok_a, "the reset is asserted without a clock edge"); ctl(nrel >= 32 || nhang != 0, "every release seen");
    $display("    releases %0d, away from the clock edge: core %0d, APB %0d", nrel, nbadc, nbada);
    req(nbadc == 0, "core reset is released with the core clock"); req(nbada == 0, "APB reset is released with the APB clock");
    req(nhang == 0, "AXI and APB accesses right after the release are answered"); req(ok_r, "and their data is written");
    reset; key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && err == 0 && x[511:0] == V_ES, "a signature after the resets equals RFC 8032"); end endtask

  // F-02 (REQ-IF-005): a build with PARA_EN_WIN 0 has no path from the CSR window to the buffer
  task t13; begin
    $display("F-02 data window with PARA_EN_WIN 0"); reset; apb_r(16'h024, r); ctl(r[4] == `WINP, "capability bit of the window"); ctl(`WINP == 0, "build without the window");
    wr(0, 1, 64'h0123_4567_89AB_CDEF); apb_w(16'h090, 0); apb_w(16'h094, 32'hDEAD_BEEF); repeat (4) @(posedge clk);
    rdx(0, 1, x); req(x[63:0] == 64'h0123_4567_89AB_CDEF, "a window write does not change the buffer"); wr(0, 1, 64'h0123_4567_89AB_CDEF);
    apb_r(16'h090, r); req(r == 0, "the window address is not advanced by a write"); apb_w(16'h090, 0); apb_r(16'h098, r); req(r == 0, "a window read gives 0");
    apb_r(16'h098, r); req(r == 0, "a second window read gives 0"); apb_r(16'h090, r); req(r == 0, "the window address is not advanced by a read");
    apb_w(16'h090, 32'h1FFFF); apb_r(16'h090, r); req(r == 0, "the window address ignores a write"); apb_w(16'h090, BUF); apb_w(16'h094, 1); apb_r(16'h098, r); apb_r(16'h078, err); req(err == 0, "no buffer overflow flag from the window"); clr;
    key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768); apb_w(16'h094, 1); apb_r(16'h078, err); req(err == 0, "no busy flag from the window");
    fin(900000); rdx(768, 8, x); ctl(sts[8] && x[511:0] == V_ES, "signature through the AXI port equals RFC 8032"); end endtask
  // PB-13 (REQ-IF-005). Risk: medium, a message word that is silently not stored. Flow: window writes swept over a running AXI4 write
  // burst, then window reads swept over a running AXI4 read burst. Oracle: every accepted write is in the buffer, the window address
  // moves by 4 for each, a window read gives the addressed word. Replay: +T=14.
  integer hits; reg hot = 0; reg [1023:0] bw, sh;
  always @(posedge clk) if (hot && dut.u_buf.reg_win_wr_pend && wvalid && dut.u_axi.reg_fsm_axiw_current_state == 1) hits <= hits + 1;
  task t14; begin
    $display("PB-13 window access that meets an AXI access"); reset; hits = 0; sh = 0; wr(512, 16, 0); ok_a = 1; ok_r = 1;
    for (k = 0; k < 24; k = k+1) begin
      for (cyc = 0; cyc < 16; cyc = cyc+1) bw[64*cyc +: 64] = {8'd1 + k[7:0], 24'hA0A0A0, 24'd0, cyc[7:0]};
      apb_w(16'h090, 512 + 4 * k); hot = 1;
      fork wr(0, 16, bw); begin repeat (k % 12) @(posedge clk); apb_w(16'h094, 32'hC0DE_0000 + k); end join
      hot = 0; sh[32*k +: 32] = 32'hC0DE_0000 + k; apb_r(16'h090, r); if (r != 516 + 4 * k) ok_a = 0; rdx(0, 16, x); if (x != bw) ok_r = 0;
    end
    rdx(512, 16, x); $display("    window writes that met an AXI beat: %0d of 24", hits); ctl(hits >= 3, "the sweep has window writes in the cycle of an AXI beat");
    req(x == sh, "every window write is in the buffer"); req(ok_r, "every AXI beat is in the buffer"); req(ok_a, "the window address moves by 4 for each write"); ok_a = 1;
    for (k = 0; k < 48; k = k+1) begin
      fork rdx(0, 16, x); begin repeat (k % 16) @(posedge clk); apb_w(16'h090, 512 + 4 * (k % 24)); apb_r(16'h098, r); apb_r(16'h098, sts); end join
      if (r != sh[32*(k % 24) +: 32] || sts != sh[32*(k % 24) + 32 +: 32] || x != bw) ok_a = 0; end
    req(ok_a, "window reads during an AXI read burst give the addressed words"); apb_r(16'h078, err); req(err == 0, "no error flag"); end endtask

  // PB-12 (section 9, TBD-015 closed): Ed25519 has no prehash form. Risk: medium, a signature of another scheme than the caller asked
  // for. Flow: signing and verification with form 1, key generation and key agreement with form 1. Oracle: opuns, no result, buffer
  // unchanged; the operations without a message ignore the form. Replay: +T=15.
  task t15; begin
    $display("PB-12 prehash form of Ed25519"); reset; key_vec = V_SD; wr(0, 8, V_EM); wr(256, 8, V_ES); wr(512, 4, V_A); wr(768, 8, 0);
    start(ED_S | 32'h1000, 64, 0, 256, 512, 768); fin(900000); req(err == 2 && !sts[8], "signing in the prehash form gives opuns"); rdx(768, 8, x); req(x[511:0] == 0, "and writes no signature"); clr;
    start(ED_V | 32'h1000, 64, 0, 256, 512, 768); fin(900000); req(err == 2 && !sts[8] && !sts[9], "verification in the prehash form gives opuns"); clr;
    key_vec = V_SD; start(32'h1000, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && err == 0 && x[255:0] == V_A, "key generation has no message and works with either form"); clr;
    wr(512, 4, X_U); key_vec = X_K; start(X_OP | 32'h1000, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && err == 0 && x[255:0] == X_S, "key agreement works with either form"); clr;
    key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && x[511:0] == V_ES, "the pure form equals RFC 8032"); end endtask

  // REQ-SEC-008: a clear and a start in one write of dsig_cmd at busy 0. Risk: high, a shared secret that software believes to be wiped.
  // Oracle: the clear runs, the start is refused with busycmd as a start during a clear. Replay: +T=16.
  task t16; begin
    $display("Start and clear in one write"); reset; wr(512, 4, X_U); key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && x[255:0] == X_S, "secret equals RFC 7748 5.2");
    wr(0, 8, V_EM); wr(256, 8, V_ES); wr(512, 4, V_A); apb_w(16'h050, ED_V); apb_w(16'h058, 64); nacc = 0; apb_w(16'h070, 5); fin(900000); rdx(768, 4, x);
    req(x[255:0] == 0, "the secret is wiped"); req(!sts[8] && !sts[9], "no result"); req(err == 32'h800, "the start is refused with busycmd"); req(nacc == 0, "and is not taken later"); clr; req(err == 0, "the next clear removes the flag");
    apb_w(16'h070, 5); fin(900000); req(err == 32'h800 && !sts[8], "the same rule without a pending secret"); clr;
    apb_w(16'h070, 1); fin(900000); ctl(sts[9] && err == 0, "the start alone runs"); clr; end endtask

  // F-07 (section 8): a build with Ed25519 only has the SHA-512 core and no other. Oracle: RFC 8032. Replay: +T=17 with CFG_ED.
  task t17; begin
    $display("F-07 hash cores of an Ed25519 build"); reset; key_vec = V_SD; wr(0, 8, V_EM); start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && err == 0 && x[511:0] == V_ES, "signature equals RFC 8032"); clr;
    wr(256, 8, V_ES); wr(512, 4, V_A); start(ED_V, 64, 0, 256, 512, 768); fin(900000); ctl(sts[9] && err == 0, "reference signature verifies"); clr;
    key_vec = V_SD; start(0, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && x[255:0] == V_A, "public key equals RFC 8032");
    req(dut.g_hseq.u_hseq.PARA_EN_S256 == 0 && dut.g_hseq.u_hseq.PARA_EN_S512 == 1 && dut.g_hseq.u_hseq.PARA_EN_KECCAK == 0, "only the SHA-512 core is built"); end endtask

  // F-53 (REQ-IF-006): the shared secret of a key agreement on the AXI4 port with the protection check on. Risk: high, a
  // non-secure manager reads the secret. Oracle: RFC 7748; SLVERR and zero data, no byte written. Replay: +T=18.
  task t18; begin
    $display("F-53 non-secure access to the buffer"); prot = 1; reset; wr(512, 4, X_U); key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); rdx(768, 4, x); ctl(sts[8] && slverr == 0 && x[255:0] == X_S, "a secure read gives the secret of RFC 7748 5.2");
    axp = 2; rdx(768, 4, x); req(slverr == 4 && x == 0, "a non-secure read gives SLVERR and zero data"); apb_r(16'h078, err); req(err == 32'h40, "and sets buserr"); apb_w(16'h078, 32'hFFF);
    axp = 7; rdx(768, 4, x); req(slverr == 4 && x == 0, "also privileged, instruction"); axp = 5; rdx(768, 4, x); ctl(slverr == 0 && x[255:0] == X_S, "a secure read with the other two bits set is allowed"); apb_w(16'h078, 32'hFFF);
    axp = 2; @(posedge clk); #1 awvalid = 1; awaddr = 768; awlen = 0; @(posedge clk); while (!awready) @(posedge clk); #1 awvalid = 0; wvalid = 1; wlast = 1; wdata = 64'h55; @(posedge clk); while (!wready) @(posedge clk); #1 wvalid = 0; wlast = 0;
    while (!bvalid) @(posedge clk); req(bresp == 2, "a non-secure write gives SLVERR"); @(posedge clk); axp = 0; rdx(768, 4, x); req(x[255:0] == X_S, "and changes no byte"); apb_w(16'h078, 32'hFFF);
    clr; ctl(err == 0, "clear"); prot = 0; reset; wr(512, 4, X_U); key_vec = X_K; start(X_OP, 0, 0, 256, 512, 768); fin(900000); axp = 2; rdx(768, 4, x); ctl(slverr == 0 && x[255:0] == X_S, "check off: AxPROT has no effect"); axp = 0; clr; end endtask

  // Plan step 4: an abort or a clear command at every distance from the start command. Risk: high, with PARA_PIPE 1 ENUM_ST_CHECK lasts 10
  // cycles and a command bit is consumed when it is seen, so an abort in the check could get lost. Flow: signing, then the command 0 to 23
  // cycles after the end of the start write; then a complete operation. The clears are sent to a key agreement, which is shorter and leaves a
  // secret if a clear is lost. Oracle: abort: busy falls soon, no result, no error; clear: the operation ends without a result and the
  // secret reads zero; RFC 8032 for the operation after it. Replay: +T=19.
  integer nchk, dl, gap, gmn; always @(posedge clk) begin   // gmn: fewest core cycles from a start command to the next command
    if (dut.u_ctl.reg_fsm_ctl_current_state == 1 && (dut.w_cmd_abort || dut.w_cmd_clr)) nchk = nchk + 1;
    if (dut.w_cmd_start) gap = 0; else gap = gap + 1; if ((dut.w_cmd_abort || dut.w_cmd_clr) && gap < gmn) gmn = gap; end
  task t19; begin
    $display("Abort and clear at every distance from the start"); reset; wr(0, 8, V_EM); wr(512, 4, X_U); nchk = 0; gap = 0; gmn = 1000000;
    for (k = 0; k < 2; k = k+1) for (dl = 0; dl < 24; dl = dl+1) begin
      key_vec = k == 0 ? V_SD : X_K; start(k == 0 ? ED_S : X_OP, k == 0 ? 64 : 0, 0, 256, 512, 768); repeat (dl) @(posedge clk); apb_w(16'h070, k == 0 ? 2 : 4);
      if (k == 0) begin repeat (300) @(posedge clk); apb_r(16'h074, sts); apb_r(16'h078, err); req(sts == 0 && err == 0, "abort: idle, no result, no error"); end
      else begin fin(900000); rdx(768, 4, x); req(sts == 0 && err == 0 && slverr == 0 && x[255:0] == 0, "clear: no result, the secret is wiped"); end
    end
    $display("    commands in ENUM_ST_CHECK: %0d, fewest cycles from a start to the next command: %0d", nchk, gmn);
    // with the asynchronous APB port the next write waits for the acknowledge of the start, so it cannot come within the check
    if (`TB_PIPE == 1 && !`ACSR) ctl(nchk >= 4, "commands seen in ENUM_ST_CHECK"); if (`TB_PIPE == 1 && `ACSR) ctl(gmn > 10 && gmn < 40, "the next command comes right after ENUM_ST_CHECK");
    key_vec = V_SD; start(ED_S, 64, 0, 256, 512, 768); fin(900000); rdx(768, 8, x); ctl(sts[8] && err == 0 && x[511:0] == V_ES, "the next signature equals RFC 8032"); clr; end endtask
`else
  integer lat_b, w;
  task t6; begin
    $display("PB-06 done before the buffer is readable (ML-DSA-44 key generation, then signing)"); 
    for (w = 0; w < 2; w = w+1) begin
      reset; apb_w(16'h070, 4); fin(100000); key_vec = V_SD; wr(0, 8, V_EM);
      start(w == 0 ? 32'h009 : 32'h109, w == 0 ? 0 : 64, 0, 0, 0, 4096);
      while (!irq) @(posedge clk); apb_r(16'h088, r); apb_r(16'h074, sts); $display("    %0s: at the interrupt irq_sts %0h status %08x dma_out_req %0b", w == 0 ? "keygen" : "sign", r, sts, dma_out_req);
      ctl(r[0] && !r[1] && sts[8], "done interrupt with resvld 1 and no error"); req(!dma_out_req || !sts[0], "no DMA output request while busy");
      rdx(4096, 16, x); req(slverr == 0, "AXI read on the done interrupt answers OKAY"); $display("    SLVERR beats %0d of 16", slverr);
      apb_w(16'h090, 4096); apb_r(16'h098, r); $display("    window word during the clear %08x", r); g = 0; g[31:0] = r;
      lat_b = 0; while (dut.w_sts_busy) begin @(posedge clk); lat_b = lat_b+1; end $display("    busy fell %0d cycles after these reads", lat_b);
      rdx(4096, 16, x); ctl(slverr == 0 && x != 0, "same read works after busy falls"); req(g[31:0] == x[31:0], "window read on the done interrupt gives the result word");
    end end endtask
`endif
  initial begin
    if (!$value$plusargs("T=%d", T)) T = 0;
`ifdef CFG_LAT
    t6;
`else
    case (T) 1: t1; 2: t2; 3: t3; 4: t4; 5: t5; 7: t7; 8: t8; 9: t9; 10: t10; 11: t11; 12: t12; 13: t13; 14: t14; 15: t15; 16: t16; 17: t17; 18: t18; 19: t19; default: ; endcase
`endif
    if (nctl != 0) $display("RESULT: FAIL (%0d control checks failed)", nctl); else if (nbug != 0) $display("RESULT: FAIL (%0d requirement checks failed)", nbug); else $display("RESULT: PASS");
    $finish; end
endmodule
