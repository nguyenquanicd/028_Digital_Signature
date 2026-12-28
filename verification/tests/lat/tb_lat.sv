// tb_lat.sv - RTL test of m_vlsit_dsig_lat with the real hash arbiter, sequencer and cores and a behavioral buffer of 64 KB.
// Vectors from gen_lat_vec.py (OpenSSL 3.5 or later: public keys, deterministic signatures, valid signatures; the reference model for
// the hedged signature). Plusargs: +DIR=<vector directory> +NVEC=<count> +FIRST=<first index> +MAXCYC=<cycles per operation>.
`timescale 1ns/1ps
// TB_HPIPE: the hash blocks of PARA_PIPE 1 (DEC-083)
`ifdef TB_HPIPE
  `define HSEQ m_vlsit_dsig_hseqp
`else
  `define HSEQ m_vlsit_dsig_hseq
`endif
module tb_lat;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0;
  reg clr = 0, start = 0, vas_start = 0;
  reg [3:0] alg = 0; reg [1:0] op_op = 0, form = 0; reg hedged = 0; reg [2:0] hsh = 0;
  reg [31:0] len_msg = 0; reg [7:0] len_ctx = 0; reg [16:0] off_msg = 0, off_sig = 0, off_pk = 0, off_res = 0;
  reg [543:0] key = 0; reg [767:0] pool = 0;
  wire busy, done, err, sigok, vas_done, vas_ok, cleared; wire [11:0] err_flags;
  wire rd_en, wr_en; wire [12:0] rd_addr, wr_addr; reg [63:0] rd_data = 0; reg rd_valid = 0; wire [63:0] wr_data; wire [7:0] wr_strb;
  wire hs_req, hs_start, hs_in_valid, hs_in_last, hs_out_ready; wire [3:0] hs_mode, hs_in_nb; wire [15:0] hs_outlen; wire [63:0] hs_in_data;
  wire [0:0] g, ir, ov, ol; wire [63:0] od; wire [3:0] onb;
  wire s_job_start, s_in_valid, s_in_last, s_out_ready, s_in_ready, s_out_valid, s_out_last; wire [3:0] s_mode, s_in_nb, s_out_nb; wire [15:0] s_outlen; wire [63:0] s_in_data, s_out_data;

`ifndef TB_DPA
  `define TB_DPA 0
`endif
`ifndef TB_PIPE
  `define TB_PIPE 0
`endif
  m_vlsit_dsig_lat #(.PARA_WA(13), .PARA_EN_DPA(`TB_DPA), .PARA_PIPE(`TB_PIPE)) dut (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(start), .i_vas_start(vas_start), .i_run_alg(alg), .i_run_op(op_op),
    .i_run_form(form), .i_run_hedged(hedged), .i_run_hash(hsh), .i_run_len_msg(len_msg), .i_run_len_ctx(len_ctx),
    .i_run_off_msg(off_msg), .i_run_off_sig(off_sig), .i_run_off_pk(off_pk), .i_run_off_res(off_res),
    .o_busy(busy), .o_done(done), .o_err(err), .o_err_flags(err_flags), .o_sigok(sigok), .o_vas_done(vas_done), .o_vas_ok(vas_ok), .o_cleared(cleared),
    .i_key(key), .i_pool(pool),
    .o_rd_en(rd_en), .o_rd_addr(rd_addr), .i_rd_data(rd_data), .i_rd_valid(rd_valid),
    .o_wr_en(wr_en), .o_wr_addr(wr_addr), .o_wr_data(wr_data), .o_wr_strb(wr_strb),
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

  // Behavioral buffer: 64 KB, read data one cycle after the request, byte-lane writes
  reg [7:0] bmem [0:65535];
  integer q;
  always @(posedge clk) begin
    rd_valid <= rd_en;
    if (rd_en) for (q = 0; q < 8; q = q + 1) rd_data[8*q +: 8] <= bmem[8 * rd_addr + q];
    if (wr_en) for (q = 0; q < 8; q = q + 1) if (wr_strb[q]) bmem[8 * wr_addr + q] <= wr_data[8*q +: 8];
  end

  integer proto_fail = 0;
  always @(posedge clk) if (rst_n) begin
    if (done && err) begin proto_fail = proto_fail + 1; $display("PROTO: done and err together"); end
    if ((done || err || vas_done) && !busy) begin proto_fail = proto_fail + 1; $display("PROTO: result pulse while idle"); end
    if (rd_en && wr_en) begin proto_fail = proto_fail + 1; $display("PROTO: read and write in one cycle"); end
  end

  reg [7:0] expb [0:8191];
  integer nvec, first, maxcyc, i, j, fd, rc, nfail, cyc, ok, zf, wait_clr, op_cyc, vas_cyc;
  // monitor of PARA_EN_DPA_PQ: writes into the mask polynomial (words 31744 to 31999, polynomial 124 of lat_prog.py)
  integer n_mask_wr = 0, n_mask_vec = 0, mask_wr_q = 0, mask_wr_op = 0;
  always @(posedge clk) if (dut.w_ram_we && dut.w_ram_waddr >= 31744 && dut.w_ram_waddr < 32000) n_mask_wr = n_mask_wr + 1;
  integer v_i, v_alg, v_op, v_hd, v_lm, v_lc, v_om, v_os, v_op2, v_or, v_ok, v_el, v_vas, v_nb;
  reg [8*200-1:0] keyhex, poolhex;
  reg [8*200-1:0] dir, path;
  reg [7:0] hb;

  function [7:0] hexbyte(input [8*200-1:0] s, input integer pos, input integer len);
    // character pos (0-based from the left) of a string of len characters held right-aligned
    reg [7:0] c1, c2; integer v1, v2;
    begin
      c1 = s[8*(len - 1 - 2*pos) +: 8]; c2 = s[8*(len - 2 - 2*pos) +: 8];
      v1 = (c1 >= "a") ? (c1 - "a" + 10) : (c1 - "0"); v2 = (c2 >= "a") ? (c2 - "a" + 10) : (c2 - "0");
      hexbyte = v1 * 16 + v2;
    end
  endfunction

  task automatic wait_result;
    begin
      cyc = 0;
      while (!(done || err || vas_done) && cyc < maxcyc) begin @(posedge clk); #1 cyc = cyc + 1; end
      if (cyc >= maxcyc) cyc = -1;
    end
  endtask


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
        for (ab_t = 0; ab_t < 60000 && !(done || err) && !(dut.reg_fsm_lat_current_state == ab_s && ab_skip == 0); ab_t = ab_t + 1) begin
          if (dut.reg_fsm_lat_current_state == ab_s && !ab_in) ab_skip = ab_skip - 1;
          ab_in = (dut.reg_fsm_lat_current_state == ab_s);
          @(posedge clk); #1;
        end
        // PARA_PIPE 1: an instruction has up to ten phases in the state EXEC; stop in any of them
        if (`TB_PIPE && ab_s == 2) begin repeat ($urandom % 10) @(posedge clk); #1; end
        if (dut.reg_fsm_lat_current_state == ab_s) ab_seen = ab_seen | (1 << ab_s);
        if (ab_n % 4 == 3) begin rst_n = 0; repeat (2) @(posedge clk); #1 rst_n = 1; end
        clr = 1; ab_t = 0; while (!cleared && ab_t < 100000) begin @(posedge clk); #1 ab_t = ab_t + 1; end
        clr = 0; repeat (3) @(posedge clk); #1;
        if (busy || rd_en || wr_en || hs_req || !cleared) begin ab_bad = ab_bad + 1; $display("ABORT in state %0d: busy %0b read %0b hash %0b cleared %0b", ab_s, busy, rd_en, hs_req, cleared); end
        repeat (8) begin @(posedge clk); #1 if (done || err || vas_done || rd_en || wr_en || hs_req) begin ab_bad = ab_bad + 1; $display("ABORT in state %0d: late activity", ab_s); end end
        ab_n = ab_n + 1;
      end
    end
  endtask

  integer klen, plen;
  initial begin : main
    if (!$value$plusargs("ABORT=%d", n_abort)) n_abort = 0;
    if (!$value$plusargs("DIR=%s", dir)) dir = "vec";
    if (!$value$plusargs("NVEC=%d", nvec)) nvec = 1;
    if (!$value$plusargs("FIRST=%d", first)) first = 0;
    if (!$value$plusargs("MAXCYC=%d", maxcyc)) maxcyc = 120000000;
    nfail = 0;
    repeat (4) @(posedge clk); #1 rst_n = 1; repeat (2) @(posedge clk);
    // the word RAM is empty at power-up only after a clear: the control block clears at the end of every operation
    #1 clr = 1; wait_clr = 0; while (!cleared && wait_clr < 100000) begin @(posedge clk); #1 wait_clr = wait_clr + 1; end
    clr = 0; repeat (3) @(posedge clk); #1;
    if (!cleared || wait_clr > 40000) begin nfail = nfail + 1; $display("initial clear did not finish (%0d cycles)", wait_clr); end
    $sformat(path, "%0s/lat_vecs.txt", dir);
    fd = $fopen(path, "r");
    for (i = 0; i < nvec + first; i = i + 1) begin
      rc = $fscanf(fd, "%d %d %d %d %d %d %d %d %d %d %d %d %d %d %s %s\n", v_i, v_alg, v_op, v_hd, v_lm, v_lc, v_om, v_os, v_op2, v_or, v_ok, v_el, v_vas, v_nb, keyhex, poolhex);
      if (rc != 16) begin $display("vector list ended at %0d (rc %0d)", i, rc); $finish; end
      if (i >= first) begin
        ok = 1;
        $sformat(path, "%0s/lat_v%0d.hex", dir, v_i);
        $readmemh(path, bmem);
        $sformat(path, "%0s/lat_e%0d.hex", dir, v_i);
        $readmemh(path, expb);
        if (v_op != 2) for (j = v_or; j < v_or + v_el; j = j + 1) bmem[j] = 8'd0;     // the result area of this vector
        // key and pool bytes from the hex strings
        klen = 0; while (klen < 200 && keyhex[8*klen +: 8] != 0) klen = klen + 1;
        plen = 0; while (plen < 200 && poolhex[8*plen +: 8] != 0) plen = plen + 1;
        key = 0; pool = 0;
        for (j = 0; j < klen / 2; j = j + 1) key[8*j +: 8] = hexbyte(keyhex, j, klen);
        for (j = 0; j < plen / 2; j = j + 1) pool[8*j +: 8] = hexbyte(poolhex, j, plen);
        // PARA_EN_DPA_PQ: a fresh mask seed in the pool bytes 32 to 63 (the results must not change)
        if (`TB_DPA) for (j = 32; j < 64; j = j + 1) pool[8*j +: 8] = $urandom;
        alg = v_alg; op_op = v_op[1:0]; hedged = v_hd[0]; len_msg = v_lm; len_ctx = v_lc;
        off_msg = v_om; off_sig = v_os; off_pk = v_op2; off_res = v_or; form = v_hd[2:1]; hsh = v_hd[5:3];
        if (i - first < n_abort) abort_sweep;
        mask_wr_q = n_mask_wr;
        @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0;
        wait_result;
        op_cyc = cyc; vas_cyc = 0;      // cycles of the operation itself (the verify-after-sign runs are counted apart)
        if (cyc < 0) begin ok = 0; $display("VEC %0d TIMEOUT", v_i); end
        else begin
          if (err) begin ok = 0; $display("VEC %0d: error flags %0h", v_i, err_flags); end
          else if (v_op == 2) begin
            if (sigok != v_ok[0]) begin ok = 0; $display("VEC %0d: sigok %0b, expected %0d", v_i, sigok, v_ok); end
          end else begin
            for (j = 0; j < v_el; j = j + 1) begin
              if (bmem[off_res + j] != expb[j]) begin ok = 0; $display("VEC %0d: result byte %0d is %02x, expected %02x", v_i, j, bmem[off_res + j], expb[j]); j = v_el; end
            end
            if (v_vas) begin
              @(posedge clk); #1 vas_start = 1; @(posedge clk); #1 vas_start = 0;
              wait_result;
              vas_cyc = cyc;
              if (cyc < 0) begin ok = 0; $display("VEC %0d VAS TIMEOUT", v_i); end
              else if (!vas_done || !vas_ok) begin ok = 0; $display("VEC %0d: verify-after-sign vas_done %0b vas_ok %0b", v_i, vas_done, vas_ok); end
              else begin
                // the same data with one signature byte flipped must fail
                bmem[off_res + 100] = bmem[off_res + 100] ^ 8'h01;
                @(posedge clk); #1 vas_start = 1; @(posedge clk); #1 vas_start = 0;
                wait_result;
                if (cyc < 0) begin ok = 0; $display("VEC %0d VAS2 TIMEOUT", v_i); end
                else if (!vas_done || vas_ok) begin ok = 0; $display("VEC %0d: verify-after-sign accepts a corrupted signature", v_i); end
              end
            end
          end
        end
        mask_wr_op = n_mask_wr - mask_wr_q;      // writes of the operation and its verify-after-sign runs, before the clear
        // clear, wait for the empty flag, and check the word RAM
        @(posedge clk); #1 clr = 1; wait_clr = 0;
        while (!cleared && wait_clr < 100000) begin @(posedge clk); #1 wait_clr = wait_clr + 1; end
        clr = 0; repeat (3) @(posedge clk); #1;
        zf = 0;
        for (j = 0; j < 32768; j = j + 1) if (dut.reg_wram[j] != 32'd0) zf = zf + 1;
        for (j = 0; j < 32; j = j + 1) if (dut.reg_rf[j] != 32'd0) zf = zf + 1;
        if (zf != 0 || !cleared || busy) begin ok = 0; $display("VEC %0d: not zeroized after clear (%0d, flag %0b)", v_i, zf, cleared); end
        // a signing vector must use the mask polynomial exactly when the build masks (PARA_EN_DPA_PQ)
        if (v_op == 1) begin
          if (`TB_DPA && mask_wr_op == 0) begin ok = 0; $display("VEC %0d: PARA_EN_DPA_PQ 1 but no mask written", v_i); end
          if (!`TB_DPA && mask_wr_op != 0) begin ok = 0; $display("VEC %0d: mask written without PARA_EN_DPA_PQ", v_i); end
          if (mask_wr_op != 0) n_mask_vec = n_mask_vec + 1;
        end
        if (!ok) nfail = nfail + 1;
        $display("VEC %0d %s cycles=%0d vas=%0d clear=%0d", v_i, ok ? "PASS" : "FAIL", op_cyc, vas_cyc, wait_clr);
      end
    end
    // an algorithm of another engine: error end with the unsupported-operation flag (section 12), no bus or hash activity, no done
    if (n_abort != 0) for (i = 0; i < 16; i = i + 1) if (i < 9 || i > 11) begin
      alg = i; @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0; cyc = 0; ab_t = 0;
      while (!err && cyc < 20) begin if (done || rd_en || hs_req) ab_t = 1; @(posedge clk); #1 cyc = cyc + 1; end
      if (!err || done || ab_t != 0 || err_flags != 12'h002) begin ab_bad = ab_bad + 1; $display("ALG %0d: err %0b flags %0h activity %0d", i, err, err_flags, ab_t); end
      clr = 1; ab_t = 0; while (ab_t < 4 || (!cleared && ab_t < 100000)) begin @(posedge clk); #1 ab_t = ab_t + 1; end clr = 0; repeat (3) @(posedge clk); #1;
      if (busy) begin ab_bad = ab_bad + 1; $display("ALG %0d: busy after the clear", i); end
    end
    if (n_abort != 0) begin $display("abort sweep: %0d aborts, states reached %h, %0d failed", ab_n, ab_seen, ab_bad); if (ab_bad != 0) nfail = nfail + 1; end
    if (proto_fail != 0) nfail = nfail + 1;
    $display("masking monitor: %0d signing vectors wrote the mask polynomial", n_mask_vec);
    $display("tb_lat: %0d vectors, %0d failed, %0d protocol failures", nvec, nfail, proto_fail);
    if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL");
    $finish;
  end
endmodule
