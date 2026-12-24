// tb_helpers.sv - randomized test of the four small blocks that the engines share: m_vlsit_dsig_brd, m_vlsit_dsig_bwr,
// m_vlsit_dsig_harb (4 requesters) and m_vlsit_sha_pad.
// Purpose     : full value range of addresses, lengths, data and message sizes; the engines use only a part of it.
// Requirements: REQ-FUNC-011 (one hash engine shared by priority), REQ-IF-004 (buffer bytes), REQ-SEC-005 (clear at any time).
// Priority    : medium. Configuration: PARA_WA 17, PARA_NREQ 4, PARA_MAXB 168.
// Checks      : 1 reader bytes equal the memory for every offset and length 1 to 72, 2 writer changes exactly the addressed bytes,
//               3 number of accesses is the number of words touched, 4 idle and no access after a clear or a reset in any cycle,
//               5 grant is one-hot, kept while requested, else the lowest number wins, 6 only the owner reaches the sequencer and
//               sees its answers, 7 padded block equal to FIPS 180-4 5.1 and FIPS 202 B.2 for each mode and tail length.
// Oracle      : byte memories and the padding rules written out here from the standards, not from the RTL.
// Target defect: a wrong byte lane or word count, two owners, a length field in the wrong block. Software flow: N/A (block test).
// Replay      : run_unit.py helpers [+SEED=n].
`timescale 1ns/1ps
module tb_helpers;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0, clr = 0;
  integer seed = 5, ncheck = 0, nfail = 0;
  task automatic check(input integer cond, input [8*64-1:0] what);
    begin ncheck = ncheck + 1; if (!cond) begin nfail = nfail + 1; if (nfail < 12) $display("FAIL: %0s (time %0t)", what, $time); end end
  endtask
  function automatic [31:0] rnd(input integer m); rnd = $unsigned($random(seed)) % m; endfunction

  // Buffer reader and writer on byte memories of 1 MB
  reg rgo = 0, wgo = 0; reg [19:0] raddr = 0, waddr = 0; reg [7:0] rlen = 1, wlen = 1; reg [575:0] wd = 0;
  wire [575:0] rd; wire rdone, wdone, ren, wen; wire [16:0] ra, wa; wire [63:0] wdat; wire [7:0] wstb; reg [63:0] rdat = 0; reg rval = 0;
  m_vlsit_dsig_brd #(.PARA_WA(17)) u_brd (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_go(rgo), .i_addr(raddr), .i_len(rlen), .o_data(rd),
    .o_done(rdone), .o_rd_en(ren), .o_rd_addr(ra), .i_rd_data(rdat), .i_rd_valid(rval));
  m_vlsit_dsig_bwr #(.PARA_WA(17)) u_bwr (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_go(wgo), .i_addr(waddr), .i_len(wlen), .i_data(wd),
    .o_done(wdone), .o_wr_en(wen), .o_wr_addr(wa), .o_wr_data(wdat), .o_wr_strb(wstb));
  function automatic [7:0] f_mem(input [19:0] i); f_mem = (i * 167) ^ (i >> 7) ^ ((i >> 13) * 29); endfunction
  reg [7:0] wmem [0:1048575]; reg [7:0] wexp [0:1048575];
  integer lat = 0, q, nrd = 0, nwr = 0; reg [16:0] rq;
  always @(posedge clk) begin
    rval <= 1'b0;
    if (!rst_n || clr) lat = 0;
    else begin
      if (ren) begin rq = ra; lat = 1 + rnd(3); nrd = nrd + 1; end
      if (lat != 0) begin lat = lat - 1; if (lat == 0) begin rval <= 1'b1; for (q = 0; q < 8; q = q + 1) rdat[8*q +: 8] <= f_mem({rq, 3'd0} + q); end end
    end
    if (wen) begin nwr = nwr + 1; for (q = 0; q < 8; q = q + 1) if (wstb[q]) wmem[{wa, 3'd0} + q] = wdat[8*q +: 8]; end
  end

  // Arbiter
  reg [3:0] req = 0, js = 0, iv = 0, il = 0, orr = 0; reg [15:0] jm = 0, nb = 0; reg [63:0] jo = 0; reg [255:0] idt = 0;
  reg s_ir = 0, s_ov = 0, s_ol = 0; reg [63:0] s_od = 0; reg [3:0] s_onb = 0;
  wire [3:0] gr, ir, ov, ol; wire [255:0] od; wire [15:0] onb; wire o_js, o_iv, o_il, o_or; wire [3:0] o_jm, o_nb; wire [15:0] o_jo; wire [63:0] o_id;
  m_vlsit_dsig_harb #(.PARA_NREQ(4)) u_harb (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_req(req), .i_job_start(js), .i_job_mode(jm), .i_job_outlen(jo),
    .i_in_valid(iv), .i_in_data(idt), .i_in_nb(nb), .i_in_last(il), .i_out_ready(orr), .o_grant(gr), .o_in_ready(ir), .o_out_valid(ov), .o_out_data(od),
    .o_out_nb(onb), .o_out_last(ol), .o_job_start(o_js), .o_job_mode(o_jm), .o_job_outlen(o_jo), .o_in_valid(o_iv), .o_in_data(o_id), .o_in_nb(o_nb),
    .o_in_last(o_il), .i_in_ready(s_ir), .i_out_valid(s_ov), .i_out_data(s_od), .i_out_nb(s_onb), .i_out_last(s_ol), .o_out_ready(o_or));

  // Padding
  reg [3:0] palg = 1; reg [1343:0] pblk = 0; reg [7:0] pn = 0; reg p2 = 0; reg [63:0] ptot = 0; wire [1343:0] pout; wire ptwo;
  m_vlsit_sha_pad #(.PARA_MAXB(168)) u_pad (.i_alg(palg), .i_blk(pblk), .i_n(pn), .i_second(p2), .i_tot(ptot), .o_blk(pout), .o_two(ptwo));

  integer i, j, k, n, nw, bad, own, bsz, lsz, two; reg [7:0] eb [0:335]; reg [127:0] bits;
  initial begin : main
    if (!$value$plusargs("SEED=%d", seed)) seed = 5;
    for (i = 0; i < 1048576; i = i + 1) begin wmem[i] = 0; wexp[i] = 0; end
    repeat (4) @(posedge clk); #1 rst_n = 1; repeat (2) @(posedge clk); #1;
    // reader and writer: all 8 offsets x 72 lengths, random addresses over the full 20 bits
    for (i = 0; i < 1500; i = i + 1) begin
      rlen = (i < 576) ? 1 + i / 8 : 1 + rnd(72); wlen = rlen;
      raddr = {$random(seed)} & 20'hFFFFF; if (i < 576) raddr[2:0] = i % 8;
      if (raddr > 20'hFFF00) raddr = 20'hFFF00;
      waddr = raddr; for (j = 0; j < 18; j = j + 1) wd[32*j +: 32] = $random(seed);
      nrd = 0; nwr = 0; nw = (raddr % 8 + rlen + 7) / 8;
      @(posedge clk); #1 rgo = 1; wgo = 1; @(posedge clk); #1 rgo = 0; wgo = 0;
      if (i % 5 == 4) begin                                 // stop it
        repeat (rnd(4 * nw)) @(posedge clk); #1;
        if (i % 2) begin rst_n = 0; #2; end else clr = 1;
        @(posedge clk); #1 clr = 0; rst_n = 1;
        check(!ren && !wen && !rdone && !wdone, "stopped: no access and no done");
        repeat (3) begin @(posedge clk); #1 if (ren | wen | rdone | wdone) nfail = nfail + 1; end
        for (j = 0; j < rlen; j = j + 1) wexp[waddr + j] = wmem[waddr + j];
      end else begin
        for (j = 0; j < wlen; j = j + 1) wexp[waddr + j] = wd[8*j +: 8];
        k = 0; while (!rdone && k < 200) begin @(posedge clk); #1 k = k + 1; end
        check(rdone, "reader ends");
        bad = 0; for (j = 0; j < rlen; j = j + 1) if (rd[8*j +: 8] != f_mem(raddr + j)) bad = 1;
        check(!bad, "reader bytes"); check(nrd == nw && nwr == nw, "number of accesses");
      end
      bad = 0; for (j = (waddr < 16 ? 0 : waddr - 16); j < waddr + 96; j = j + 1) if (wmem[j] != wexp[j]) bad = 1;
      check(!bad, "writer changes exactly the addressed bytes");
    end
    // arbiter: the owner is kept while it requests
    own = -1;
    for (i = 0; i < 6000; i = i + 1) begin
      @(posedge clk);
      if (own < 0 || !req[own]) begin own = -1; for (j = 3; j >= 0; j = j - 1) if (req[j]) own = j; end
      #1;
      check(gr == (own < 0 ? 4'd0 : 4'd1 << own), "grant");
      if (rnd(6) == 0) req = req ^ (4'd1 << rnd(4));
      js = $random(seed); iv = $random(seed); il = $random(seed); orr = $random(seed); jm = $random(seed); nb = $random(seed); jo = {$random(seed), $random(seed)};
      for (j = 0; j < 8; j = j + 1) idt[32*j +: 32] = $random(seed);
      s_ir = rnd(2); s_ov = rnd(2); s_ol = rnd(2); s_od = {$random(seed), $random(seed)}; s_onb = $random(seed);
      #1; n = (own >= 0 && req[own]) ? own : -1;
      if (n < 0) check(!o_js && !o_iv && !o_il && !o_or && ir == 0 && ov == 0 && ol == 0 && od == 0, "no owner: nothing passes");
      else begin
        check(o_js == js[n] && o_iv == iv[n] && o_il == il[n] && o_or == orr[n] && o_jm == jm[4*n +: 4] && o_nb == nb[4*n +: 4] && o_jo == jo[16*n +: 16] && o_id == idt[64*n +: 64], "owner to sequencer");
        check(ir == ({3'd0, s_ir} << n) && ov == ({3'd0, s_ov} << n) && ol == ({3'd0, s_ol} << n) && od == ({192'd0, s_od} << (64 * n)) && onb == ({12'd0, s_onb} << (4 * n)), "answers to the owner only");
      end
    end
    // padding: every mode and tail length, random message length with that tail
    for (k = 1; k < 14; k = k + 1) if (k != 6 && k != 7) for (n = 0; n < 168; n = n + 1) begin
      case (k) 1: begin bsz = 64; lsz = 8; end 2, 3, 4, 5: begin bsz = 128; lsz = 16; end 8: bsz = 144; 9, 13: bsz = 136; 10: bsz = 104; 11: bsz = 72; default: bsz = 168; endcase
      if (n < bsz) begin
        for (j = 0; j < 42; j = j + 1) pblk[32*j +: 32] = $random(seed);
        ptot = {$random(seed), $random(seed)}; if (k == 1) ptot = ptot >> 3;      // FIPS 180-4: below 2^64 bits for SHA-256
        palg = k; pn = n; bits = {64'd0, ptot} * 8;
        for (j = 0; j < 336; j = j + 1) eb[j] = (j < n) ? pblk[8*j +: 8] : 8'd0;
        two = 0;
        if (k < 8) begin
          two = (n + 1 + lsz > bsz); eb[n] = 8'h80;
          for (j = 0; j < lsz; j = j + 1) eb[bsz * (1 + two) - 1 - j] = bits[8*j +: 8];
        end else begin eb[n] = (k > 11) ? 8'h1F : 8'h06; eb[bsz - 1] = eb[bsz - 1] | 8'h80; end
        for (i = 0; i <= two; i = i + 1) begin
          p2 = i; #1; bad = 0;
          for (j = 0; j < 168; j = j + 1) if (pout[8*j +: 8] != ((j < bsz) ? eb[bsz * i + j] : 8'd0)) bad = 1;
          check(!bad, "padded block"); if (i == 0) check(ptwo == two, "second block needed");
        end
        p2 = 0;
      end
    end
    $display("tb_helpers: %0d checks, %0d failed", ncheck, nfail);
    if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL");
    $finish;
  end
endmodule
