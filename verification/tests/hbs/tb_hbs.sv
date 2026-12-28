// tb_hbs.sv - RTL test of m_vlsit_dsig_hbs with the real hash arbiter, sequencer and cores and a behavioral buffer
// of 64 KB. The vectors are made by gen_hbs_vec.py (SLH-DSA signatures from OpenSSL, LMS/HSS and XMSS from the
// reference signers, corrupted inputs). Plusargs: +DIR=<vector directory> +NVEC=<count> +FIRST=<first index>
// +MAXCYC=<cycles per operation>.
`timescale 1ns/1ps
// TB_HPIPE: the hash blocks of PARA_PIPE 1 (DEC-083)
`ifdef TB_HPIPE
  `define HSEQ m_vlsit_dsig_hseqp
  `define HBS m_vlsit_dsig_hbsp
`else
  `define HSEQ m_vlsit_dsig_hseq
  `define HBS m_vlsit_dsig_hbs
`endif
module tb_hbs;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0;
  reg clr = 0, start = 0;
  reg [3:0] alg = 0, slh = 0, lmots = 0, hsslvl = 0; reg [4:0] lmstype = 0; reg [5:0] xmss = 0; reg [1:0] form = 0; reg [2:0] hsh = 0;
  reg [31:0] len_msg = 0; reg [7:0] len_ctx = 0; reg [16:0] off_msg = 0, off_sig = 0, off_pk = 0;
  wire busy, done, err, sigok, cleared; wire [11:0] err_flags;
  wire rd_en; wire [12:0] rd_addr; reg [63:0] rd_data = 0; reg rd_valid = 0;
  wire hs_req, hs_start, hs_in_valid, hs_in_last, hs_out_ready; wire [3:0] hs_mode, hs_in_nb; wire [15:0] hs_outlen; wire [63:0] hs_in_data;
  wire [0:0] g, ir, ov, ol; wire [63:0] od; wire [3:0] onb;
  wire s_job_start, s_in_valid, s_in_last, s_out_ready, s_in_ready, s_out_valid, s_out_last; wire [3:0] s_mode, s_in_nb, s_out_nb; wire [15:0] s_outlen; wire [63:0] s_in_data, s_out_data;

  `HBS #(.PARA_WA(13)) dut (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(start), .i_run_alg(alg), .i_run_form(form), .i_run_hash(hsh), .i_run_slh(slh),
    .i_run_lmstype(lmstype), .i_run_lmots(lmots), .i_run_hsslvl(hsslvl), .i_run_xmss(xmss), .i_run_len_msg(len_msg), .i_run_len_ctx(len_ctx),
    .i_run_off_msg(off_msg), .i_run_off_sig(off_sig), .i_run_off_pk(off_pk),
    .o_busy(busy), .o_done(done), .o_err(err), .o_err_flags(err_flags), .o_sigok(sigok), .o_cleared(cleared),
    .o_rd_en(rd_en), .o_rd_addr(rd_addr), .i_rd_data(rd_data), .i_rd_valid(rd_valid),
    .o_hs_req(hs_req), .i_hs_grant(g[0]), .o_hs_start(hs_start), .o_hs_mode(hs_mode), .o_hs_outlen(hs_outlen),
    .o_hs_in_valid(hs_in_valid), .o_hs_in_data(hs_in_data), .o_hs_in_nb(hs_in_nb), .o_hs_in_last(hs_in_last),
    .i_hs_in_ready(ir[0]), .i_hs_out_valid(ov[0]), .i_hs_out_data(od), .i_hs_out_nb(onb), .i_hs_out_last(ol[0]), .o_hs_out_ready(hs_out_ready));
  m_vlsit_dsig_harb #(.PARA_NREQ(1)) arb (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_req(hs_req), .i_job_start(hs_start), .i_job_mode(hs_mode), .i_job_outlen(hs_outlen),
    .i_in_valid(hs_in_valid), .i_in_data(hs_in_data), .i_in_nb(hs_in_nb), .i_in_last(hs_in_last), .i_out_ready(hs_out_ready),
    .o_grant(g), .o_in_ready(ir), .o_out_valid(ov), .o_out_data(od), .o_out_nb(onb), .o_out_last(ol),
    .o_job_start(s_job_start), .o_job_mode(s_mode), .o_job_outlen(s_outlen), .o_in_valid(s_in_valid), .o_in_data(s_in_data), .o_in_nb(s_in_nb), .o_in_last(s_in_last),
    .i_in_ready(s_in_ready), .i_out_valid(s_out_valid), .i_out_data(s_out_data), .i_out_nb(s_out_nb), .i_out_last(s_out_last), .o_out_ready(s_out_ready));
  `HSEQ sq (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_job_start(s_job_start), .i_job_mode(s_mode), .i_job_outlen(s_outlen),
    .i_in_valid(s_in_valid), .i_in_data(s_in_data), .i_in_nb(s_in_nb), .i_in_last(s_in_last), .o_in_ready(s_in_ready),
    .o_out_valid(s_out_valid), .o_out_data(s_out_data), .o_out_nb(s_out_nb), .o_out_last(s_out_last), .i_out_ready(s_out_ready), .o_busy());

  // Behavioral buffer: 64 KB, read data one cycle after the request
  reg [7:0] bmem [0:65535];
  integer q;
  always @(posedge clk) begin
    rd_valid <= rd_en;
    if (rd_en) for (q = 0; q < 8; q = q + 1) rd_data[8*q +: 8] <= bmem[8 * rd_addr + q];
  end

  integer proto_fail = 0;
  always @(posedge clk) if (rst_n) begin
    if (done && err) begin proto_fail = proto_fail + 1; $display("PROTO: done and err together"); end
    if ((done || err) && !busy) begin proto_fail = proto_fail + 1; $display("PROTO: result pulse while idle"); end
  end

  integer nvec, first, maxcyc, i, fd, rc, nfail, cyc, ok, tot, zf;
  integer v_i, v_alg, v_slh, v_lt, v_lo, v_hl, v_x, v_lm, v_lc, v_om, v_os, v_op, v_ok, v_nb;
  reg [8*200-1:0] dir, path;


  // +ABORT=<n> (REQ-SEC-005, REQ-RESET-001): before each of the first n vectors the operation is started and stopped by i_clr, every
  // fourth time by the reset, in every state of the engine at a random visit of that state. The state is read only to choose the
  // moment. Checks: idle and no buffer, hash or result activity afterwards, the secret stores empty, no late pulse; the complete
  // vector that follows must give its normal result, so nothing of the stopped operation may be left.
  integer n_abort = 0, ab_s, ab_r, ab_skip, ab_t, ab_n = 0, ab_bad = 0, ab_seen = 0; reg ab_in;
  task automatic abort_sweep;
    begin
      for (ab_s = 1; ab_s < 16; ab_s = ab_s + 1) for (ab_r = 0; ab_r < 3; ab_r = ab_r + 1) begin
        ab_skip = $urandom % (1 << (4 * ab_r)); ab_in = 0;
        @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0;
        for (ab_t = 0; ab_t < 60000 && !(done || err) && !(dut.reg_fsm_hbs_current_state == ab_s && ab_skip == 0); ab_t = ab_t + 1) begin
          if (dut.reg_fsm_hbs_current_state == ab_s && !ab_in) ab_skip = ab_skip - 1;
          ab_in = (dut.reg_fsm_hbs_current_state == ab_s);
          @(posedge clk); #1;
        end
        if (dut.reg_fsm_hbs_current_state == ab_s) ab_seen = ab_seen | (1 << ab_s);
        if (ab_n % 4 == 3) begin rst_n = 0; repeat (2) @(posedge clk); #1 rst_n = 1; end
        clr = 1; @(posedge clk); #1 clr = 0; @(posedge clk); #1;
        if (busy || rd_en || hs_req || !cleared) begin ab_bad = ab_bad + 1; $display("ABORT in state %0d: busy %0b read %0b hash %0b cleared %0b", ab_s, busy, rd_en, hs_req, cleared); end
        repeat (8) begin @(posedge clk); #1 if (done || err || rd_en || hs_req) begin ab_bad = ab_bad + 1; $display("ABORT in state %0d: late activity", ab_s); end end
        ab_n = ab_n + 1;
      end
    end
  endtask

  initial begin : main
    if (!$value$plusargs("ABORT=%d", n_abort)) n_abort = 0;
    if (!$value$plusargs("DIR=%s", dir)) dir = "vec";
    if (!$value$plusargs("NVEC=%d", nvec)) nvec = 1;
    if (!$value$plusargs("FIRST=%d", first)) first = 0;
    if (!$value$plusargs("MAXCYC=%d", maxcyc)) maxcyc = 40000000;
    nfail = 0;
    repeat (4) @(posedge clk); #1 rst_n = 1; repeat (2) @(posedge clk);
    $sformat(path, "%0s/hbs_vecs.txt", dir);
    fd = $fopen(path, "r");
    for (i = 0; i < nvec + first; i = i + 1) begin
      rc = $fscanf(fd, "%d %d %d %d %d %d %d %d %d %d %d %d %d %d\n", v_i, v_alg, v_slh, v_lt, v_lo, v_hl, v_x, v_lm, v_lc, v_om, v_os, v_op, v_ok, v_nb);
      if (rc != 14) begin $display("vector list ended at %0d", i); $finish; end
      if (i >= first) begin
        ok = 1;
        $sformat(path, "%0s/hbs_v%0d.hex", dir, v_i);
        $readmemh(path, bmem);
        alg = v_alg; slh = v_slh[3:0]; lmstype = v_lt; lmots = v_lo; hsslvl = v_hl; xmss = v_x; len_msg = v_lm; len_ctx = v_lc;
        off_msg = v_om; off_sig = v_os; off_pk = v_op; form = v_slh[5:4]; hsh = v_slh[8:6];
        if (i - first < n_abort) abort_sweep;
        @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0;
        cyc = 0;
        while (!(done || err) && cyc < maxcyc) begin @(posedge clk); #1 cyc = cyc + 1; end
        if (cyc >= maxcyc) begin ok = 0; $display("VEC %0d TIMEOUT", v_i); end
        else begin
          if (err) begin ok = 0; $display("VEC %0d: error flags %0h", v_i, err_flags); end
          else if (sigok != v_ok[0]) begin ok = 0; $display("VEC %0d: sigok %0b, expected %0d", v_i, sigok, v_ok); end
        end
        // clear and the zeroization check
        @(posedge clk); #1 clr = 1; @(posedge clk); #1 clr = 0; @(posedge clk); #1;
        zf = 0;
        for (q = 0; q < 32; q = q + 1) if (dut.reg_rf[q] != 64'd0) zf = zf + 1;
        if (dut.reg_head != 2048'd0) zf = zf + 1;
        if (zf != 0 || !cleared || busy) begin ok = 0; $display("VEC %0d: not zeroized after clear (%0d)", v_i, zf); end
        if (!ok) nfail = nfail + 1;
        $display("VEC %0d %s cycles=%0d", v_i, ok ? "PASS" : "FAIL", cyc);
      end
    end
    // an algorithm of another engine: error end with the unsupported-operation flag (section 12), no bus or hash activity, no done
    if (n_abort != 0) for (i = 0; i < 16; i = i + 1) if (i < 12 || i > 14) begin
      alg = i; @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0; cyc = 0; ab_t = 0;
      while (!err && cyc < 20) begin if (done || rd_en || hs_req) ab_t = 1; @(posedge clk); #1 cyc = cyc + 1; end
      if (!err || done || ab_t != 0 || err_flags != 12'h002) begin ab_bad = ab_bad + 1; $display("ALG %0d: err %0b flags %0h activity %0d", i, err, err_flags, ab_t); end
      clr = 1; ab_t = 0; while (ab_t < 4 || (!cleared && ab_t < 100000)) begin @(posedge clk); #1 ab_t = ab_t + 1; end clr = 0; repeat (3) @(posedge clk); #1;
      if (busy) begin ab_bad = ab_bad + 1; $display("ALG %0d: busy after the clear", i); end
    end
    if (n_abort != 0) begin $display("abort sweep: %0d aborts, states reached %h, %0d failed", ab_n, ab_seen, ab_bad); if (ab_bad != 0) nfail = nfail + 1; end
    if (proto_fail != 0) nfail = nfail + 1;
    $display("tb_hbs: %0d vectors, %0d failed, %0d protocol failures", nvec, nfail, proto_fail);
    if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL");
    $finish;
  end
endmodule
