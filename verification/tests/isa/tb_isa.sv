// ---------------------------------------------------------------------------------------------------------------------
// Testcase       : TEST-047 instruction-level test of the engine processors (ISA_LAT, ISA_HBS, ISA_EC select the engine)
// Purpose        : every instruction of the three processors gives the documented result, also the instructions that the product
//                  programs do not use (DEC-052), for random operands, program addresses and buffer response times
// Risk priority  : medium: a wrong unused instruction shows only when a program is extended
// Requirements   : instruction sets of models/lat/ltp_isa.py, models/hbs/htp_isa.py, models/ec/ec_isa.py; REQ-SEC-005 (clear)
// Configuration  : one engine with the hash arbiter, sequencer and cores; the program ROM is replaced by a test memory (isa_rom.sv),
//                  its tables stay real; PARA_PIPE_ROM of the curve engine and PARA_PIPE of the lattice engine 0 or 1 (TB_PIPE)
// Preconditions  : reset and clear done; buffer filled with random bytes
// Flow           : load program, snapshot, key, pool -> start -> end pulse (optionally the verify-after-sign start in the same cycle
//                  and its end pulse) -> compare -> clear -> compare; software-visible flow N/A (engine level)
// Stimulus       : gen_isa_vec.py: legal random programs; the buffer answers after 1 to 4 cycles, in order
// Expected       : end state of the bit-exact engine model, never of the RTL
// Checks         : 1 kind of the end pulse, error flags and result; 2 all 32 registers; 3 the 8 flags; 4 the whole local RAM; 5 all
//                  64 KB of the buffer; 6 no result pulse while idle, never two together; 7 registers and flags zero after the clear;
//                  8 with +ABORT: stop in every state, then no activity and a normal following program
// Oracle         : models/isa/gen_isa_vec.py on the engine models (the models are proved by the algorithm vectors)
// Target defects : M45 to M48 of env/misc/run_mutants.py (wrong XOR, arithmetic shift, POW with exponent 1, flag OR)
// Replay         : python env/misc/run_codecov.py --builds isa_lat,isa_lat_pipe,isa_hbs,isa_ec,isa_ec_pipe
// Waveform       : none
// ---------------------------------------------------------------------------------------------------------------------
`timescale 1ns/1ps
// TB_HPIPE: the hash blocks of PARA_PIPE 1 (DEC-083)
`ifdef TB_HPIPE
  `define HSEQ m_vlsit_dsig_hseqp
  `define HBS m_vlsit_dsig_hbsp
`else
  `define HSEQ m_vlsit_dsig_hseq
  `define HBS m_vlsit_dsig_hbs
`endif
`ifndef TB_PIPE
  `define TB_PIPE 0
`endif
`ifdef ISA_LAT
  `define ENG_ST dut.reg_fsm_lat_current_state
  `define EXST (`ENG_ST == 2 && dut.w_go)
`elsif ISA_HBS
  `define ENG_ST dut.reg_fsm_hbs_current_state
  `define EXST (`ENG_ST == 2)
`else
  `define ENG_ST dut.reg_fsm_ec_current_state
  `ifdef TB_PIPE_2
  `define EXST (`ENG_ST == 2 && dut.reg_ep == 1)
  `else
  `define EXST (`ENG_ST == 2 && !dut.w_fetch)
  `endif
`endif
`ifdef TB_PIPE_2
  `define STOP_DLY 10
`else
  `define STOP_DLY (`TB_PIPE ? 10 : 4)
`endif
module tb_isa;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0, clr = 0, start = 0, vas_start = 0;
  reg [63:0] pmem [0:8191]; reg [12:0] ent_a = 0, ent_b = 0; integer sel [0:31];
  reg [543:0] key = 0; reg [767:0] pool = 0;
  wire busy, done, err, sigok, cleared; wire [11:0] err_flags; wire rd_en; wire [12:0] rd_addr; reg [63:0] rd_data = 0; reg rd_valid = 0;
  wire hs_req, hs_start, hs_in_valid, hs_in_last, hs_out_ready; wire [3:0] hs_mode, hs_in_nb; wire [15:0] hs_outlen; wire [63:0] hs_in_data;
  wire [0:0] g, ir, ov, ol; wire [63:0] od; wire [3:0] onb;
  wire s_job_start, s_in_valid, s_in_last, s_out_ready, s_in_ready, s_out_valid, s_out_last; wire [3:0] s_mode, s_in_nb, s_out_nb; wire [15:0] s_outlen; wire [63:0] s_in_data, s_out_data;
`define HSP .o_hs_req(hs_req), .i_hs_grant(g[0]), .o_hs_start(hs_start), .o_hs_mode(hs_mode), .o_hs_outlen(hs_outlen), .o_hs_in_valid(hs_in_valid), \
    .o_hs_in_data(hs_in_data), .o_hs_in_nb(hs_in_nb), .o_hs_in_last(hs_in_last), .i_hs_in_ready(ir[0]), .i_hs_out_valid(ov[0]), .i_hs_out_data(od), \
    .i_hs_out_nb(onb), .i_hs_out_last(ol[0]), .o_hs_out_ready(hs_out_ready), .o_rd_en(rd_en), .o_rd_addr(rd_addr), .i_rd_data(rd_data), .i_rd_valid(rd_valid), \
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(start), .o_busy(busy), .o_done(done), .o_err(err), .o_err_flags(err_flags), \
    .o_sigok(sigok), .o_cleared(cleared), .i_run_alg(sel[0][3:0]), .i_run_form(sel[2][1:0]), .i_run_hash(sel[4][2:0]), .i_run_len_msg(sel[5]), \
    .i_run_len_ctx(sel[6][7:0]), .i_run_off_msg(sel[16][16:0]), .i_run_off_sig(sel[17][16:0]), .i_run_off_pk(sel[18][16:0])
`ifdef ISA_HBS
  localparam int NRAM = 2048, RW = 64;
  wire vas_done = 0, vas_ok = 0, wr_en = 0; wire [12:0] wr_addr = 0; wire [63:0] wr_data = 0; wire [7:0] wr_strb = 0;
  `HBS #(.PARA_WA(13)) dut (`HSP, .i_run_slh(sel[8][3:0]), .i_run_lmstype(sel[9][4:0]), .i_run_lmots(sel[10][3:0]), .i_run_hsslvl(sel[11][3:0]), .i_run_xmss(sel[12][5:0]));
  function [63:0] ramv(input integer a); ramv = dut.reg_ram[a]; endfunction
`else
  wire vas_done, vas_ok, wr_en; wire [12:0] wr_addr; wire [63:0] wr_data; wire [7:0] wr_strb;
  `ifdef ISA_LAT
  localparam int NRAM = 32768, RW = 32;
  m_vlsit_dsig_lat #(.PARA_WA(13), .PARA_EN_DPA(0), .PARA_PIPE(`TB_PIPE)) dut (`HSP, .i_run_op(sel[1][1:0]), .i_run_hedged(sel[3][0]),
  `else
  localparam int NRAM = 0, RW = 576;
    `ifdef TB_PIPE_2
  m_vlsit_dsig_ecp #(.PARA_WA(13), .PARA_KEX_MASK(32'h1E9)) dut (`HSP, .i_run_op(sel[1][2:0]), .i_run_det(sel[7][0]),
    `else
  m_vlsit_dsig_ec #(.PARA_WA(13), .PARA_KEX_MASK(32'h1E9), .PARA_PIPE_ROM(`TB_PIPE)) dut (`HSP, .i_run_op(sel[1][2:0]), .i_run_det(sel[7][0]),
    `endif
  `endif
    .i_vas_start(vas_start), .i_run_off_res(sel[19][16:0]), .o_vas_done(vas_done), .o_vas_ok(vas_ok), .i_key(key), .i_pool(pool),
    .o_wr_en(wr_en), .o_wr_addr(wr_addr), .o_wr_data(wr_data), .o_wr_strb(wr_strb));
  `ifdef ISA_LAT
  function [63:0] ramv(input integer a); ramv = {32'd0, dut.reg_wram[a]}; endfunction
  `else
  function [63:0] ramv(input integer a); ramv = 64'd0; endfunction
  `endif
`endif
  m_vlsit_dsig_harb #(.PARA_NREQ(1)) arb (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_req(hs_req), .i_job_start(hs_start), .i_job_mode(hs_mode), .i_job_outlen(hs_outlen),
    .i_in_valid(hs_in_valid), .i_in_data(hs_in_data), .i_in_nb(hs_in_nb), .i_in_last(hs_in_last), .i_out_ready(hs_out_ready),
    .o_grant(g), .o_in_ready(ir), .o_out_valid(ov), .o_out_data(od), .o_out_nb(onb), .o_out_last(ol),
    .o_job_start(s_job_start), .o_job_mode(s_mode), .o_job_outlen(s_outlen), .o_in_valid(s_in_valid), .o_in_data(s_in_data), .o_in_nb(s_in_nb), .o_in_last(s_in_last),
    .i_in_ready(s_in_ready), .i_out_valid(s_out_valid), .i_out_data(s_out_data), .i_out_nb(s_out_nb), .i_out_last(s_out_last), .o_out_ready(s_out_ready));
  `HSEQ sq (.i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_job_start(s_job_start), .i_job_mode(s_mode), .i_job_outlen(s_outlen),
    .i_in_valid(s_in_valid), .i_in_data(s_in_data), .i_in_nb(s_in_nb), .i_in_last(s_in_last), .o_in_ready(s_in_ready),
    .o_out_valid(s_out_valid), .o_out_data(s_out_data), .o_out_nb(s_out_nb), .o_out_last(s_out_last), .i_out_ready(s_out_ready), .o_busy());

  // Buffer of 64 KB: answers in order, 1 cycle after the request or up to slow cycles later
  reg [63:0] bmem [0:8191], bexp [0:8191], rexp [0:32767], fq [0:15], q0;
  integer q, slow = 0, wt = 0; reg [3:0] wp = 0, rp = 0;
  always @(posedge clk) begin
    rd_valid <= 0;
    if (rd_en && slow == 0) begin rd_valid <= 1; rd_data <= bmem[rd_addr]; end
    else begin
      if (rd_en) begin fq[wp] <= bmem[rd_addr]; wp <= wp + 1; end
      if (wt > 0) wt <= wt - 1;
      else if (wp != rp) begin rd_valid <= 1; rd_data <= fq[rp]; rp <= rp + 1; wt <= $urandom % (slow + 1); end
    end
    if (!busy) begin wp <= 0; rp <= 0; end
    if (wr_en) for (q = 0; q < 8; q = q + 1) if (wr_strb[q]) bmem[wr_addr][8*q +: 8] <= wr_data[8*q +: 8];
  end

  integer nfail = 0, nchk = 0, np = 0, fd, rc, cyc, i, bad; longint tot = 0;
  always @(posedge clk) if (rst_n && ((int'(done) + int'(err) + int'(vas_done)) > 1 || ((done || err || vas_done) && !busy))) begin nfail = nfail + 1; $display("PROTO: result pulse at %0t", $time); end
  task chk(input logic ok, input string s); begin nchk = nchk + 1; if (ok !== 1'b1) begin nfail = nfail + 1; if (nfail < 40) $display("FAIL program %0d: %s", np, s); end end endtask

  // +TRACE=<program>: address, flags and the exclusive-or of all registers before every instruction (to find a first difference)
  integer trc = -1, ti; reg [575:0] tx; initial if (!$value$plusargs("TRACE=%d", trc)) trc = -1;
  always @(posedge clk) if (np == trc && busy && `EXST) begin tx = 0; for (ti = 0; ti < 32; ti = ti + 1) tx = tx ^ 576'(dut.reg_rf[ti]); $display("T %h %h %h", dut.reg_pc, dut.reg_f, tx); end

  // +ABORT=<n>: before a program the engine is started and stopped by i_clr (every third round: by i_rst_n_core) n times, in the states 1, 2, ... in turn at a random visit
  // (REQ-SEC-005, REQ-RESET-001). The state is read only to choose the moment. Then idle, no late pulse or request, registers zero; the
  // program that follows must give its normal result.
  integer nab = 0, ab_i, ab_s, ab_k, ab_n = 0, ab_all = 0, ab_c = 0; reg ab_in; reg [15:0] ab_seen = 0;
  task stop_runs; begin
    for (ab_i = 0; ab_i < nab; ab_i = ab_i + 1) begin
      ab_s = 1 + ab_c % 13; ab_c = ab_c + 1; ab_k = $urandom % (1 << ($urandom % 7)); ab_in = 0; @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0;
      for (i = 0; i < 40000 && !(done || err) && !(`ENG_ST == ab_s && ab_k <= 0); i = i + 1) begin
        if (`ENG_ST == ab_s && !ab_in) ab_k = ab_k - 1; ab_in = (`ENG_ST == ab_s); @(posedge clk); #1; end
      if (`ENG_ST == ab_s) begin ab_n = ab_n + 1; ab_seen[ab_s] = 1; end ab_all = ab_all + 1;
      if ($urandom % 2) begin repeat ($urandom % (`STOP_DLY)) @(posedge clk); #1; end
      if (ab_c / 13 % 3 == 2) begin rst_n = 0; #1 chk(!busy && !done && !err && !hs_req && !wr_en, "reset: idle at once"); @(posedge clk); #1 rst_n = 1; end     // every third round: a reset
      clr = 1; repeat (3) @(posedge clk); for (i = 0; !cleared && i < 40000; i = i + 1) @(posedge clk); #1 chk(cleared, "cleared after a stop"); clr = 0; repeat (2) @(posedge clk); #1;
      bad = 0; repeat (8) begin if (busy || done || err || vas_done || rd_en || wr_en || hs_req) bad = bad + 1; @(posedge clk); #1; end chk(bad == 0, "no activity after a stop");
      bad = (dut.reg_f !== 0); for (i = 0; i < 32; i = i + 1) if (dut.reg_rf[i] !== 0) bad = bad + 1; chk(bad == 0, "registers and flags zero after a stop");
      for (i = 0; i < 8192; i = i + 1) bmem[i] = bexp[i];                                          // the stopped program may have written the buffer
  `ifdef ISA_HBS
      for (i = 0; i < NRAM; i = i + 1) dut.reg_ram[i] = rexp[i];                                   // and its local RAM, which the clear does not touch
  `endif
    end end endtask

  // Unused state encodings (injected fault): the default branch of every state machine must give its safe value, the idle state, in the
  // next cycle (RTL design rule COM-03) without a result, a request or a write; the programs that follow must run normally.
  integer il;
  /* verilator lint_off ENUMVALUE */
  `define ILL(sig, lo, hi) for (il = lo; il <= hi; il = il + 1) begin @(posedge clk); #1 sig = il; #1 chk(!done && !err && !vas_done && !wr_en, "illegal state: no result and no write"); \
      @(posedge clk); #1 chk(sig == 0, "illegal state goes to idle in one cycle"); repeat (3) @(posedge clk); #1 chk(!busy && !hs_req, "idle after an illegal state"); end
  // The simulator counts no FSM transition of an instance whose state register the bench writes: a second build with TB_NO_ILL leaves this part out.
  task illegal; begin
  `ifndef TB_NO_ILL
  `ifndef ISA_LAT
    `ILL(dut.u_hfeed.reg_fsm_hfeed_current_state, 10, 15)
  `endif
  `ifdef TB_HPIPE
    `ILL(sq.reg_fsm_hseq_current_state, 14, 15)
  `else
    `ILL(sq.reg_fsm_hseq_current_state, 9, 15)
  `endif
  `ifdef ISA_LAT
    `ILL(dut.reg_fsm_lat_current_state, 14, 15)
  `elsif ISA_HBS
    `ifdef TB_HPIPE
    `ILL(dut.reg_fsm_hbs_current_state, 11, 15)
    `else
    `ILL(dut.reg_fsm_hbs_current_state, 6, 15)
    `endif
  `else
    `ILL(dut.reg_fsm_ec_current_state, 10, 15)
    `ILL(dut.u_brd.reg_fsm_brd_current_state, 4, 7)
    `ILL(dut.u_bwr.reg_fsm_bwr_current_state, 3, 3)
  `endif
  `endif
  end endtask
  /* verilator lint_on ENUMVALUE */

  string fn, k; reg [575:0] v1, v2; reg [14:0] got; reg [RW-1:0] ri;
  initial begin
    if (!$value$plusargs("VEC=%s", fn)) fn = "isa.txt"; if (!$value$plusargs("ABORT=%d", nab)) nab = 0;
    for (i = 0; i < 32; i = i + 1) sel[i] = 0; for (i = 0; i < 32768; i = i + 1) rexp[i] = 0;
    fd = $fopen(fn, "r"); repeat (4) @(posedge clk); #1 rst_n = 1; clr = 1; repeat (4) @(posedge clk);
    for (i = 0; !cleared && i < 40000; i = i + 1) @(posedge clk); #1 clr = 0; repeat (3) @(posedge clk); #1;
    illegal; k = "";
    while (k != "Q") begin
      rc = $fscanf(fd, "%s", k); if (rc != 1) begin $display("FAIL: vector file ends early"); nfail = nfail + 1; k = "Q"; end
      case (k)
        "Z": begin for (i = 0; i < 8192; i = i + 1) pmem[i] = 64'hA400_0000_0000_000F; end        // no instruction here: never reached by a legal program
        "P": begin rc = $fscanf(fd, "%h %h", v1, v2); pmem[v1[12:0]] = v2[63:0]; end
        "A": begin rc = $fscanf(fd, "%h", v1); ent_a = v1[12:0]; end
        "B": begin rc = $fscanf(fd, "%h", v1); ent_b = v1[12:0]; end
        "S": begin rc = $fscanf(fd, "%h %h", v1, v2); sel[v1[4:0]] = v2[31:0]; end
        "K": begin rc = $fscanf(fd, "%h", v1); key = v1[543:0]; end
        "O": rc = $fscanf(fd, "%h", pool);
        "T": begin rc = $fscanf(fd, "%h", v1); slow = v1[7:0]; end
        "D": begin rc = $fscanf(fd, "%h %h", v1, v2); bmem[v1[12:0]] = v2[63:0]; bexp[v1[12:0]] = v2[63:0]; end
        "G": begin
          rc = $fscanf(fd, "%h", v1);
          if (v1[0]) begin vas_start = 1; @(posedge clk); #1 vas_start = 0; end                    // still in the cycle of the end pulse
          else begin stop_runs; @(posedge clk); #1 start = 1; @(posedge clk); #1 start = 0; end
          cyc = 0; while (!(done || err || vas_done) && cyc < 3000000) begin @(posedge clk); #1 cyc = cyc + 1; end
          tot = tot + cyc; chk(cyc < 3000000, "the program ends");
          got = {vas_done, vas_done ? |err_flags : err, err_flags, vas_done ? vas_ok : sigok};
        end
        "X": begin rc = $fscanf(fd, "%h", v1); chk(got === v1[14:0], "end pulse, error flags and result"); if (got !== v1[14:0]) $display("  got %h expected %h", got, v1[14:0]); end
        "F": begin rc = $fscanf(fd, "%h", v1); chk(dut.reg_f === v1[7:0], "flags"); end
        "R": begin rc = $fscanf(fd, "%h %h", v1, v2); ri = dut.reg_rf[v1[4:0]]; chk(ri === v2[RW-1:0], $sformatf("register %0d", v1[4:0])); if (ri !== v2[RW-1:0] && nfail < 12) $display("  got %h expected %h", ri, v2[RW-1:0]); end
        "M": begin rc = $fscanf(fd, "%h %h", v1, v2); rexp[v1[14:0]] = v2[63:0]; end
        "C": begin rc = $fscanf(fd, "%h %h", v1, v2); bexp[v1[12:0]] = v2[63:0]; end
        "N": begin
          repeat (2) @(posedge clk); #1 chk(!busy, "idle after the end pulse");
          bad = 0; for (i = 0; i < NRAM; i = i + 1) if (ramv(i) !== rexp[i]) begin bad = bad + 1; if (bad < 4) $display("  local RAM %0h: got %h expected %h", i, ramv(i), rexp[i]); end
          chk(bad == 0, "local RAM"); bad = 0; for (i = 0; i < 8192; i = i + 1) if (bmem[i] !== bexp[i]) begin bad = bad + 1; if (bad < 6) $display("  buffer word %0h: got %h expected %h", i, bmem[i], bexp[i]); end chk(bad == 0, "buffer");
          clr = 1; repeat (3) @(posedge clk); for (i = 0; !cleared && i < 40000; i = i + 1) @(posedge clk); #1 chk(cleared, "cleared"); clr = 0; repeat (3) @(posedge clk); #1;
          bad = (dut.reg_f !== 0); for (i = 0; i < 32; i = i + 1) if (dut.reg_rf[i] !== 0) bad = bad + 1; chk(bad == 0, "registers and flags zero after the clear");
  `ifdef ISA_LAT
          for (i = 0; i < 32768; i = i + 1) rexp[i] = 0; bad = 0; for (i = 0; i < NRAM; i = i + 1) if (ramv(i) !== 0) bad = bad + 1; chk(bad == 0, "local RAM zero after the clear");
  `endif
          np = np + 1;
        end
        default: ;
      endcase
    end
    chk(np > 0, "at least one program");
    if (nab != 0) $display("stop test: %0d stops, %0d in the chosen state, states %h", ab_all, ab_n, ab_seen);
    $display("tb_isa: %0d programs, %0d cycles, %0d checks, %0d failed", np, tot, nchk, nfail); if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL"); $finish;
  end
endmodule
