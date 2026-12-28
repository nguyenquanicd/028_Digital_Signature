// tb_hash_ext.sv - extended test of the hash path: job feeder, arbiter, stream sequencer and hash cores.
// Purpose     : large jobs and aborts, which the vector tests tb_hseq and tb_hfeed do not reach.
// Requirements: REQ-FUNC-011 (shared hash engine), REQ-SEC-005 (clear at any time), REQ-RESET-001.
// Priority    : high (an engine that hangs after an abort blocks the IP until reset, see PB-02).
// Stimulus    : part 1 - vectors of models/hash/gen_hash_ext_vec.py with a random source latency of 1 to 4 cycles;
//               part 2 - for each of 10 jobs, i_clr or the reset at every 1st to 7th cycle of the job, then the complete job.
// Checks      : 1 digest equal to hashlib, 2 one o_done pulse per job, 3 no o_done after a clear, 4 o_busy, o_hs_req and the
//               sequencer busy are 0 one cycle after the clear, 5 o_digest is 0 after the clear, 6 the next job after each
//               abort gives the right digest within its time limit, 7 bytes of the digest above the output length are 0.
// Oracle      : hashlib. Target defect: a state that ignores the clear, a counter too narrow, a lost source word.
// Software flow: not applicable (block test). Replay: run_unit.py hash_ext +VEC=<file> [+SEED=n].
`timescale 1ns/1ps
// TB_HPIPE: the hash blocks of PARA_PIPE 1 (DEC-083)
`ifdef TB_HPIPE
  `define HSEQ m_vlsit_dsig_hseqp
  `define HFEED m_vlsit_dsig_hfeedp
`else
  `define HSEQ m_vlsit_dsig_hseq
  `define HFEED m_vlsit_dsig_hfeed
`endif
module tb_hash_ext;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0, clr = 0;
  reg go = 0; reg [3:0] mode = 0; reg [15:0] outlen = 0; reg [1023:0] head = 0, mid = 0; reg [8:0] hlen = 0, midlen = 0;
  reg [23:0] taddr = 0, tlen = 0, taddr2 = 0, tlen2 = 0;
  wire [511:0] digest; wire done, busy, sq_busy;
  wire tr_en; wire [20:0] tr_addr; reg [63:0] tr_data = 0; reg tr_valid = 0;
  wire hs_req, hs_start, hs_in_valid, hs_in_last, hs_out_ready; wire [3:0] hs_mode, hs_in_nb; wire [15:0] hs_outlen; wire [63:0] hs_in_data;
  wire s_job_start, s_in_valid, s_in_last, s_out_ready, s_in_ready, s_out_valid, s_out_last; wire [3:0] s_mode, s_in_nb, s_out_nb;
  wire [15:0] s_outlen; wire [63:0] s_in_data, s_out_data;
  wire [0:0] g, ir, ov, ol; wire [63:0] od; wire [3:0] onb;

  `HFEED #(.PARA_MID_BYTES(128)) dut (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_go(go), .i_mode(mode),
    .i_outlen(outlen), .i_head(head), .i_head_len(hlen), .i_tail_addr(taddr), .i_tail_len(tlen), .i_tail2_addr(taddr2), .i_tail2_len(tlen2),
    .i_mid(mid), .i_mid_len(midlen), .o_digest(digest), .o_done(done), .o_busy(busy), .o_tr_en(tr_en), .o_tr_addr(tr_addr),
    .i_tr_data(tr_data), .i_tr_valid(tr_valid), .o_hs_req(hs_req), .i_hs_grant(g[0]), .o_hs_start(hs_start), .o_hs_mode(hs_mode),
    .o_hs_outlen(hs_outlen), .o_hs_in_valid(hs_in_valid), .o_hs_in_data(hs_in_data), .o_hs_in_nb(hs_in_nb), .o_hs_in_last(hs_in_last),
    .i_hs_in_ready(ir[0]), .i_hs_out_valid(ov[0]), .i_hs_out_data(od), .i_hs_out_nb(onb), .i_hs_out_last(ol[0]), .o_hs_out_ready(hs_out_ready));
  m_vlsit_dsig_harb #(.PARA_NREQ(1)) arb (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_req(hs_req), .i_job_start(hs_start), .i_job_mode(hs_mode),
    .i_job_outlen(hs_outlen), .i_in_valid(hs_in_valid), .i_in_data(hs_in_data), .i_in_nb(hs_in_nb), .i_in_last(hs_in_last), .i_out_ready(hs_out_ready),
    .o_grant(g), .o_in_ready(ir), .o_out_valid(ov), .o_out_data(od), .o_out_nb(onb), .o_out_last(ol),
    .o_job_start(s_job_start), .o_job_mode(s_mode), .o_job_outlen(s_outlen), .o_in_valid(s_in_valid), .o_in_data(s_in_data), .o_in_nb(s_in_nb),
    .o_in_last(s_in_last), .i_in_ready(s_in_ready), .i_out_valid(s_out_valid), .i_out_data(s_out_data), .i_out_nb(s_out_nb), .i_out_last(s_out_last),
    .o_out_ready(s_out_ready));
  `HSEQ sq (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_job_start(s_job_start), .i_job_mode(s_mode), .i_job_outlen(s_outlen),
    .i_in_valid(s_in_valid), .i_in_data(s_in_data), .i_in_nb(s_in_nb), .i_in_last(s_in_last), .o_in_ready(s_in_ready),
    .o_out_valid(s_out_valid), .o_out_data(s_out_data), .o_out_nb(s_out_nb), .o_out_last(s_out_last), .i_out_ready(s_out_ready), .o_busy(sq_busy));

  integer seed = 11, ncheck = 0, nfail = 0, ndone = 0;
  function automatic [7:0] f_mem(input [23:0] i);
    f_mem = (i * 73) ^ ((i >> 5) * 37) ^ ((i >> 11) * 91) ^ ((i >> 17) * 113) ^ 8'h5A;
  endfunction
  function automatic [7:0] f_head(input integer n, input integer i);
    f_head = ((i + 1) * (2 * n + 167)) ^ ((i * i * 29) >> 2) ^ (n >> 1);
  endfunction
  function automatic [7:0] f_mid(input integer n, input integer i);
    f_mid = ((i + 3) * (2 * n + 91)) ^ ((i * i * 13) >> 3) ^ 8'hA5;
  endfunction

  // Source memory: one read at a time, answered after 1 to 4 cycles
  integer lat = 0, q; reg [20:0] ra;
  always @(posedge clk) begin
    tr_valid <= 1'b0;
    if (!rst_n || clr) lat = 0;
    else begin
      if (tr_en) begin ra = tr_addr; lat = 1 + ($unsigned($random(seed)) % 4); end
      if (lat != 0) begin
        lat = lat - 1;
        if (lat == 0) begin tr_valid <= 1'b1; for (q = 0; q < 8; q = q + 1) tr_data[8*q +: 8] <= f_mem({ra, 3'd0} + q); end
      end
    end
  end
  always @(posedge clk) if (done) ndone = ndone + 1;

  task automatic check(input integer cond, input [8*72-1:0] what);
    begin ncheck = ncheck + 1; if (!cond) begin nfail = nfail + 1; if (nfail < 12) $display("FAIL: %0s (time %0t)", what, $time); end end
  endtask

  integer vn [0:255], vmode [0:255], vol [0:255], vhl [0:255], vta [0:255], vtl [0:255], vta2 [0:255], vtl2 [0:255], vml [0:255];
  reg [511:0] vdig [0:255];
  integer nv = 0, fd, rc, i, j, k, t, cyc, step, sel, d0;
  reg [8*200-1:0] path; reg [8*128-1:0] hx; reg [7:0] c1, c2;

  task automatic drive(input integer v);
    integer b;
    begin
      for (b = 0; b < 128; b = b + 1) begin
        head[8*b +: 8] = (b < vhl[v]) ? f_head(vn[v], b) : 8'd0;
        mid[8*b +: 8]  = (b < vml[v]) ? f_mid(vn[v], b) : 8'd0;
      end
      mode = vmode[v]; outlen = vol[v]; hlen = vhl[v]; taddr = vta[v]; tlen = vtl[v]; taddr2 = vta2[v]; tlen2 = vtl2[v]; midlen = vml[v];
      @(posedge clk); #1 go = 1; @(posedge clk); #1 go = 0;
    end
  endtask
  task automatic finish_job(input integer v);
    begin
      d0 = ndone; cyc = 0;
      while (!done && cyc < 400000) begin @(posedge clk); #1 cyc = cyc + 1; end
      check(cyc < 400000, "job ends within its time limit");
      check(digest == vdig[v], "digest equal to hashlib, unused bytes 0");
      repeat (3) @(posedge clk); #1;
      check(ndone == d0 + 1 && !busy && !hs_req, "one done pulse, then idle");
    end
  endtask

  initial begin : main
    if (!$value$plusargs("VEC=%s", path)) path = "hash_ext_vec.txt";
    if (!$value$plusargs("SEED=%d", seed)) seed = 11;
    fd = $fopen(path, "r");
    if (fd == 0) begin $display("RESULT: FAIL (no vector file)"); $finish; end
    while (!$feof(fd) && nv < 256) begin
      rc = $fscanf(fd, "%d %d %d %d %d %d %d %d %d %s\n", vn[nv], vmode[nv], vol[nv], vhl[nv], vta[nv], vtl[nv], vta2[nv], vtl2[nv], vml[nv], hx);
      if (rc == 10) begin
        vdig[nv] = 0; k = vol[nv] < 64 ? vol[nv] : 64;
        for (j = 0; j < k; j = j + 1) begin
          c1 = hx[8*(2*k - 1 - 2*j) +: 8]; c2 = hx[8*(2*k - 2 - 2*j) +: 8];
          vdig[nv][8*j +: 8] = ((c1 >= "a") ? c1 - "a" + 10 : c1 - "0") * 16 + ((c2 >= "a") ? c2 - "a" + 10 : c2 - "0");
        end
        nv = nv + 1;
      end
    end
    repeat (4) @(posedge clk); #1 rst_n = 1; repeat (2) @(posedge clk); #1;
    for (i = 0; i < nv; i = i + 1) begin drive(i); finish_job(i); end
    $display("part 1: %0d jobs", nv);
    // part 2: the first 32 vectors are 4 jobs per mode; abort sweeps over the jobs with all parts and over short jobs
    for (sel = 0; sel < 10; sel = sel + 1) begin
      i = (sel < 8) ? 4 * sel : (sel == 8 ? 2 : 30);
      drive(i); finish_job(i); t = cyc; step = 1;
      for (k = 0; k < t; k = k + step) begin
        step = (k < 40) ? 1 : 1 + ($unsigned($random(seed)) % ((t / 40) + 1));
        drive(i); repeat (k) @(posedge clk); #1;
        d0 = ndone;
        if (k % 5 == 4) begin rst_n = 0; #3 check(!busy && !sq_busy, "reset: idle at once"); @(posedge clk); #1 rst_n = 1; end
        else begin clr = 1; @(posedge clk); #1 clr = 0; end
        check(!busy && !hs_req && !sq_busy, "abort: feeder, request and sequencer idle after one cycle");
        check(digest == 512'd0, "abort: digest cleared");
        repeat (3) @(posedge clk); #1;
        check(ndone <= d0 + 1 && !done, "abort: no done pulse later");
        drive(32 + (k % 8)); finish_job(32 + (k % 8));
      end
    end
    $display("tb_hash_ext: %0d jobs in the file, %0d checks, %0d failed", nv, ncheck, nfail);
    if (nfail == 0 && nv > 100) $display("RESULT: PASS"); else $display("RESULT: FAIL");
    $finish;
  end
endmodule
