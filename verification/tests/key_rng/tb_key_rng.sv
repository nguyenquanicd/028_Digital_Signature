// tb_key_rng.sv - directed test of m_vlsit_dsig_key and m_vlsit_dsig_rng (specification: FEAT-015, OP-007,
// REQ-SEC-001, REQ-SEC-005, REQ-SEC-007). Self-checking; prints RESULT: PASS or RESULT: FAIL.
`timescale 1ns/1ps
`ifndef TB_PIPE
  `define TB_PIPE 0
`endif
module tb_key_rng;
  reg clk = 0; always #5 clk = ~clk;
  reg rst_n = 0;
  reg clr = 0;
  // key block
  reg k_start = 0; reg [3:0] k_alg = 0; reg [15:0] k_tmo = 1;
  wire k_done, k_tmo_o, k_req; wire [4:0] k_idx; reg k_valid = 0; reg [31:0] k_data = 0;
  reg [543:0] k_reg = 0; wire [543:0] k_key; wire k_cleared;
  m_vlsit_dsig_key #(.PARA_EN_KEYIF(1), .PARA_EN_KEYREG(1), .PARA_KEY_SRC(2), .PARA_PIPE(`TB_PIPE)) ukey (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(k_start), .i_run_alg(k_alg), .i_tmo_key(k_tmo),
    .o_done(k_done), .o_tmo(k_tmo_o), .o_key_req(k_req), .o_key_idx(k_idx), .i_key_valid(k_valid), .i_key_data(k_data),
    .i_key_reg(k_reg), .o_key(k_key), .o_cleared(k_cleared));
  // the fixed sources with both sources built (PARA_KEY_SRC 0: port, 1: registers; section 8, DEC-051), same inputs
  wire p_done, p_req; wire [4:0] p_idx; wire [543:0] p_key;
  wire g_done, g_req; wire [4:0] g_idx; wire [543:0] g_key;
  m_vlsit_dsig_key #(.PARA_EN_KEYIF(1), .PARA_EN_KEYREG(1), .PARA_KEY_SRC(0), .PARA_PIPE(`TB_PIPE)) ukey_p (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(k_start), .i_run_alg(k_alg), .i_tmo_key(k_tmo),
    .o_done(p_done), .o_tmo(), .o_key_req(p_req), .o_key_idx(p_idx), .i_key_valid(k_valid), .i_key_data(k_data),
    .i_key_reg(k_reg), .o_key(p_key), .o_cleared());
  m_vlsit_dsig_key #(.PARA_EN_KEYIF(1), .PARA_EN_KEYREG(1), .PARA_KEY_SRC(1), .PARA_PIPE(`TB_PIPE)) ukey_g (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(k_start), .i_run_alg(k_alg), .i_tmo_key(k_tmo),
    .o_done(g_done), .o_tmo(), .o_key_req(g_req), .o_key_idx(g_idx), .i_key_valid(k_valid), .i_key_data(k_data),
    .i_key_reg(k_reg), .o_key(g_key), .o_cleared());
  // builds with one source only (PARA_EN_KEYREG 0, PARA_EN_KEYIF 0): PARA_KEY_SRC asks for the source that is not built and is ignored
  wire po_done, po_req, ro_done, ro_req, po_tmo; wire [4:0] po_idx; wire [543:0] po_key, ro_key; wire po_clr, ro_clr;
  m_vlsit_dsig_key #(.PARA_EN_KEYIF(1), .PARA_EN_KEYREG(0), .PARA_KEY_SRC(1), .PARA_PIPE(`TB_PIPE)) ukey_po (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(k_start), .i_run_alg(k_alg), .i_tmo_key(k_tmo),
    .o_done(po_done), .o_tmo(po_tmo), .o_key_req(po_req), .o_key_idx(po_idx), .i_key_valid(k_valid), .i_key_data(k_data),
    .i_key_reg(k_reg), .o_key(po_key), .o_cleared(po_clr));
  m_vlsit_dsig_key #(.PARA_EN_KEYIF(0), .PARA_EN_KEYREG(1), .PARA_KEY_SRC(0), .PARA_PIPE(`TB_PIPE)) ukey_ro (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(k_start), .i_run_alg(k_alg), .i_tmo_key(k_tmo),
    .o_done(ro_done), .o_tmo(), .o_key_req(ro_req), .o_key_idx(), .i_key_valid(k_valid), .i_key_data(k_data),
    .i_key_reg(k_reg), .o_key(ro_key), .o_cleared(ro_clr));
  // random block
  reg r_start = 0; reg [15:0] r_tmo = 1; wire r_done, r_tmo_o, r_req; reg r_valid = 0; reg [31:0] r_data = 0; reg reseed = 0;
  wire reseed_clr, r_ready, r_due; wire [767:0] r_pool; wire r_cleared;
  m_vlsit_dsig_rng urng (
    .i_clk_core(clk), .i_rst_n_core(rst_n), .i_clr(clr), .i_start(r_start), .i_tmo_ent(r_tmo), .o_done(r_done), .o_tmo(r_tmo_o),
    .o_ent_req(r_req), .i_ent_valid(r_valid), .i_ent_data(r_data), .i_reseed(reseed), .o_reseed_clr(reseed_clr), .o_ready(r_ready), .o_due(r_due),
    .o_pool(r_pool), .o_cleared(r_cleared));

  integer nfail = 0, ncheck = 0, i, w, nw, pulses, t, idx_ok;
  task automatic check(input integer cond, input [8*60-1:0] what);
    begin ncheck = ncheck + 1; if (!cond) begin nfail = nfail + 1; $display("FAIL: %0s (time %0t)", what, $time); end end
  endtask
  function [31:0] word(input integer seed, input integer n); begin word = 32'h9E3779B9 * (seed + 1) + 32'h85EBCA6B * n + n; end endfunction

  // Run one key load from the port: the responder answers each request after "gap" cycles.
  task automatic key_port(input [3:0] alg, input integer words, input integer gap, input integer seed);
    begin
      k_alg = alg;
      @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0;
      pulses = 0; idx_ok = 1;
      for (w = 0; w < words; w = w + 1) begin
        t = 0;
        while (!k_req && t < 50) begin @(posedge clk); #1 t = t + 1; end
        if (k_idx != w) idx_ok = 0;
        repeat (gap) begin @(posedge clk); #1; end
        k_data = word(seed, w); k_valid = 1; @(posedge clk); #1 k_valid = 0;
      end
      t = 0;
      while (!k_done && t < 50) begin @(posedge clk); #1 t = t + 1; end
    end
  endtask

  task automatic rng_run(input integer gap, input integer seed);
    begin
      @(posedge clk); #1 r_start = 1; @(posedge clk); #1 r_start = 0;
      idx_ok = 1;
      for (w = 0; w < 24; w = w + 1) begin
        t = 0;
        while (!r_req && t < 50) begin @(posedge clk); #1 t = t + 1; end
        repeat (gap) begin @(posedge clk); #1; end
        r_data = word(seed, w); r_valid = 1; @(posedge clk); #1 r_valid = 0;
      end
      t = 0;
      while (!r_done && t < 50) begin @(posedge clk); #1 t = t + 1; end
    end
  endtask

  initial begin : main
    repeat (4) @(posedge clk); #1 rst_n = 1; repeat (2) @(posedge clk); #1;
    check(k_cleared && r_cleared, "both stores empty after reset");
    // 1. key from the port, word counts per algorithm
    for (i = 0; i < 6; i = i + 1) begin
      case (i)
        0: begin nw = 8;  k_alg = 4'd0; end
        1: begin nw = 15; k_alg = 4'd3; end
        2: begin nw = 8;  k_alg = 4'd5; end
        3: begin nw = 12; k_alg = 4'd6; end
        4: begin nw = 17; k_alg = 4'd7; end
        default: begin nw = 8; k_alg = 4'd8; end
      endcase
      key_port(k_alg, nw, i % 3, i);
      check(k_done, "key port: o_done after the last word");
      check(idx_ok, "key port: word index follows 0..n-1");
      for (w = 0; w < 17; w = w + 1)
        check(k_key[32*w +: 32] == (w < nw ? word(i, w) : 32'd0), "key port: word value and zero above the needed words");
      check(!k_cleared, "key port: store not empty");
      pulse_clr;
      check(k_key == 544'd0 && k_cleared, "key store empty after i_clr");
    end
    // 2. key from the registers (any non-zero register word selects the registers)
    for (w = 0; w < 17; w = w + 1) k_reg[32*w +: 32] = word(77, w);
    k_alg = 4'd6;
    @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0;
    t = 0; while (!k_done && t < 20) begin @(posedge clk); #1 t = t + 1; end
    check(k_done, "key registers: o_done");
    check(!k_req, "key registers: no request on the port");
    for (w = 0; w < 17; w = w + 1)
      check(k_key[32*w +: 32] == (w < 12 ? word(77, w) : 32'd0), "key registers: P-384 takes 12 words, the rest is masked");
    pulse_clr; k_reg = 544'd0;
    // 3. key timeout: no answer at all, and an answer that stops half way
    k_tmo = 1; k_alg = 4'd0;
    @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0;
    pulses = 0;
    for (t = 0; t < 1200; t = t + 1) begin @(posedge clk); #1 if (k_tmo_o) pulses = pulses + 1; end
    check(pulses == 1, "key timeout: exactly one o_tmo pulse, no answer");
    check(!k_done, "key timeout: no o_done");
    check(k_cleared, "key timeout: store empty");
    @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0;
    for (w = 0; w < 4; w = w + 1) begin
      t = 0; while (!k_req && t < 20) begin @(posedge clk); #1 t = t + 1; end
      k_data = 32'hA5A5_0000 + w; k_valid = 1; @(posedge clk); #1 k_valid = 0;
    end
    check(!k_cleared, "key partial: words are in the store while loading");
    pulses = 0;
    for (t = 0; t < 1200; t = t + 1) begin @(posedge clk); #1 if (k_tmo_o) pulses = pulses + 1; end
    check(pulses == 1, "key partial: one o_tmo pulse");
    check(k_key == 544'd0, "key partial: store cleared by the timeout");
    // 3b. the first word arrives around the limit of 1024 clocks: either it is taken and the load goes on with word 1, without a late
    // timeout, or the timeout ends the load, the store is empty and the word is dropped. Never both. Both results must occur.
    begin : g_edge
      integer ntake, ntmo; ntake = 0; ntmo = 0;
      for (i = 1015; i < 1035; i = i + 1) begin
        @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0; pulses = 0;
        for (t = 0; t < i; t = t + 1) begin @(posedge clk); #1 if (k_tmo_o) pulses = pulses + 1; end
        k_data = 32'hC0DE_0001; k_valid = 1; @(posedge clk); #1 k_valid = 0; if (k_tmo_o) pulses = pulses + 1;
        for (t = 0; t < 20; t = t + 1) begin @(posedge clk); #1 if (k_tmo_o) pulses = pulses + 1; end
        check((pulses == 0 && k_req && k_idx == 1 && k_key[31:0] == 32'hC0DE_0001) || (pulses == 1 && !k_req && k_cleared), "key at the limit: taken or timeout, not both");
        if (pulses == 0) ntake = ntake + 1; else ntmo = ntmo + 1;
        pulse_clr;
      end
      check(ntake > 5 && ntmo > 5, "key at the limit: both sides reached");
    end
    // 4. random pool
    rng_run(0, 3);
    check(r_done, "rng: o_done after 24 words");
    for (w = 0; w < 24; w = w + 1) check(r_pool[32*w +: 32] == word(3, w), "rng: pool word");
    check(!r_cleared, "rng: pool not empty");
    pulse_clr;
    check(r_pool == 768'd0 && r_cleared, "rng: pool empty after i_clr");
    rng_run(2, 9);
    check(r_done, "rng slow source: o_done");
    for (w = 0; w < 24; w = w + 1) check(r_pool[32*w +: 32] == word(9, w), "rng slow source: pool word");
    pulse_clr;
    @(posedge clk); #1 r_start = 1; @(posedge clk); #1 r_start = 0;
    pulses = 0;
    for (t = 0; t < 1200; t = t + 1) begin @(posedge clk); #1 if (r_tmo_o) pulses = pulses + 1; end
    check(pulses == 1, "rng timeout: one o_tmo pulse");
    check(!r_done, "rng timeout: no o_done");
    check(r_cleared, "rng timeout: pool empty");
    // 5. reseed command is taken at once, the generator is always ready
    reseed = 1; #1; check(reseed_clr, "rng: reseed command cleared at once"); reseed = 0;
    check(r_ready && !r_due, "rng: ready and not due");
    // 6. clear in the middle of a load
    k_alg = 4'd0;
    @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0;
    for (w = 0; w < 3; w = w + 1) begin
      t = 0; while (!k_req && t < 20) begin @(posedge clk); #1 t = t + 1; end
      k_data = 32'h1234_0000 + w; k_valid = 1; @(posedge clk); #1 k_valid = 0;
    end
    pulse_clr;
    check(k_key == 544'd0 && !k_req && !k_done, "key: clear in the middle of a load stops it and empties the store");
    // 7. fixed source with both built: register words not zero; source 0 still asks the port, source 1 never does
    for (w = 0; w < 17; w = w + 1) k_reg[32*w +: 32] = word(55, w);
    k_alg = 4'd0;
    @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0;
    pulses = 0; idx_ok = 1;
    for (w = 0; w < 8; w = w + 1) begin
      t = 0; while (!p_req && t < 50) begin @(posedge clk); #1 if (g_req) pulses = pulses + 1; t = t + 1; end
      if (p_idx != w) idx_ok = 0;
      k_data = word(66, w); k_valid = 1; @(posedge clk); #1 k_valid = 0; if (g_req) pulses = pulses + 1;
    end
    t = 0; while (!p_done && t < 50) begin @(posedge clk); #1 t = t + 1; end
    check(idx_ok, "KEY_SRC 0: port asked for words 0..7, registers set");
    for (w = 0; w < 17; w = w + 1)
      check(p_key[32*w +: 32] == (w < 8 ? word(66, w) : 32'd0), "KEY_SRC 0: key from the port words");
    check(pulses == 0, "KEY_SRC 1: no request on the port");
    for (w = 0; w < 17; w = w + 1)
      check(g_key[32*w +: 32] == (w < 8 ? word(55, w) : 32'd0), "KEY_SRC 1: key from the register words");
    pulse_clr; k_reg = 544'd0;
    check(p_key == 544'd0 && g_key == 544'd0, "KEY_SRC 0 and 1: store empty after i_clr");
    illegal_states;
    reset_in_load;
    random_loads;
    if ($test$plusargs("TMOMAX")) tmo_max;
    $display("tb_key_rng: %0d checks, %0d failed", ncheck, nfail);
    if (nfail == 0) $display("RESULT: PASS"); else $display("RESULT: FAIL");
    $finish;
  end

  // 8. random loads (FEAT-015, REQ-SEC-001, REQ-SEC-005, REQ-SEC-007): random algorithm, register and port words, answer delays,
  // time-out values, and an i_clr or a reset at a random cycle. Oracle: the word count table of section 6.6 and the source rule of
  // section 8 written out here. Target defect: a word of another length kept, a source mixed with the other, a store not cleared.
  task automatic random_loads;
    integer it, n, stop, waited, cyc; reg [543:0] ereg, eport; reg [31:0] pw [0:16]; reg sel_reg;
    begin
      for (it = 0; it < 400; it = it + 1) begin
        k_alg = $urandom % 9; n = (k_alg == 3 || k_alg == 4) ? 15 : (k_alg == 6) ? 12 : (k_alg == 7) ? 17 : 8;
        for (w = 0; w < 17; w = w + 1) begin k_reg[32*w +: 32] = $urandom; pw[w] = $urandom; end
        if (it % 3 == 0) k_reg = 544'd0; if (it % 7 == 1) k_reg = 544'd1 << ($urandom % 544);
        sel_reg = (k_reg != 0); ereg = 0; eport = 0;
        for (w = 0; w < n; w = w + 1) begin ereg[32*w +: 32] = k_reg[32*w +: 32]; eport[32*w +: 32] = pw[w]; end
        k_tmo = 1 + $urandom % 65535; stop = (it % 5 == 4) ? 1 + $urandom % 30 : 1000;
        @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0; waited = 0;
        for (cyc = 1; cyc < stop && waited < 4; cyc = cyc + 1) begin
          if (!po_req) waited = waited + 1; else waited = 0;
          k_valid = po_req && ($urandom % 3 != 0); k_data = k_valid ? pw[po_idx] : $urandom;
          @(posedge clk); #1 k_valid = 0;
        end
        if (stop < 1000) begin
          if (it % 2) begin rst_n = 0; #2 check(k_key == 0 && po_key == 0 && ro_key == 0, "random: stores empty at once in reset"); @(posedge clk); #1 rst_n = 1; @(posedge clk); #1; end
          else pulse_clr;
          check(!k_req && !po_req && !k_done && !po_done && !ro_done, "random: stopped load leaves no request and no done");
          check(k_cleared && po_clr && ro_clr && k_key == 0 && po_key == 0 && ro_key == 0 && p_key == 0 && g_key == 0, "random: stopped load leaves no key bit");
        end else begin
          check(po_key == eport && p_key == eport, "random: port build and source 0 take the port words");
          check(ro_key == ereg && g_key == ereg, "random: register build and source 1 take the register words");
          check(k_key == (sel_reg ? ereg : eport), "random: source 2 takes the registers when one of them is not zero");
          check(!ro_req && !g_req, "random: no port request from the register sources");
          pulse_clr; check(k_cleared && po_clr && ro_clr, "random: stores empty after i_clr");
        end
      end
      // i_clr in each of the first cycles after the start (cycle 1 is the one-cycle load from the registers), REQ-SEC-005: the outputs
      // are watched in every cycle, so a load that ignores the clear and ends with done is seen
      k_alg = 7;
      for (it = 0; it < 6; it = it + 1) begin
        for (w = 0; w < 17; w = w + 1) k_reg[32*w +: 32] = $urandom | 1;
        @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0; repeat (it) @(posedge clk); #1 clr = 1; @(posedge clk); #1 clr = 0;
        for (cyc = 0; cyc < 5; cyc = cyc + 1) begin
          check(!k_done && !g_done && !ro_done && !p_done && !po_done && !k_req && !p_req && !po_req, "clear right after the start: no done, no request");
          check(k_key == 0 && g_key == 0 && ro_key == 0 && p_key == 0 && po_key == 0, "clear right after the start: stores empty");
          @(posedge clk); #1;
        end
      end
      // time-out after limit x 1024 cycles for a value of 0 (counts as 1), 3 and 70
      k_reg = 0; k_alg = 0;
      for (it = 0; it < 3; it = it + 1) begin
        k_tmo = (it == 0) ? 0 : (it == 1) ? 3 : 70; n = 1024 * ((it == 0) ? 1 : k_tmo);
        @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0; cyc = 0;
        while (!po_tmo && cyc < 80000) begin @(posedge clk); #1 cyc = cyc + 1; end
        check(cyc >= n && cyc <= n + 2, "key time-out after limit x 1024 cycles"); repeat (3) @(posedge clk); #1;
        check(k_cleared && !po_req, "key time-out: store empty, no request");
      end
    end
  endtask

  // Unused state encodings (injected fault): the default branch gives the safe value, the idle state, in the next cycle (RTL design rule
  // COM-03), without a request or a result.
  integer il;
  /* verilator lint_off ENUMVALUE */
  // The simulator counts no FSM transition of an instance whose state register the bench writes: a second build with TB_NO_ILL leaves this part out.
  task automatic illegal_states;
    begin
    `ifndef TB_NO_ILL
      for (il = 5; il <= 15; il = il + 1) if (il != 10) begin
        @(posedge clk); #1 if (il < 8) begin ukey.reg_fsm_key_current_state = il; ukey_po.reg_fsm_key_current_state = il; end if (il > 10) urng.reg_fsm_rng_current_state = il;
        #1 check(!k_req && !po_req && !r_req, "illegal state: no request"); @(posedge clk); #1;
        check(ukey.reg_fsm_key_current_state == 0 && ukey_po.reg_fsm_key_current_state == 0 && urng.reg_fsm_rng_current_state == 0, "illegal state goes to idle in one cycle");
        repeat (3) begin check(!k_req && !po_req && !r_req && !r_tmo_o && !po_tmo, "nothing after an illegal state"); @(posedge clk); #1; end
      end
    `endif
    end
  endtask
  /* verilator lint_on ENUMVALUE */

  // Reset in every cycle of a key load from the registers and from the port (REQ-RESET-001): no request and no end pulse after it
  task automatic reset_in_load;
    begin
      for (il = 0; il < 8; il = il + 1) begin
        k_reg = (il % 2) ? 544'd0 : {17{32'hA5A5_0001}}; k_valid = 0; k_alg = 0; @(posedge clk); #1 k_start = 1; @(posedge clk); #1 k_start = 0; repeat (il / 2) @(posedge clk);
        #2 rst_n = 0; #1 check(!k_req && !k_done && !po_req && !ro_done && !p_req && !g_done, "reset in a key load: no request, no end pulse"); @(posedge clk); #1 rst_n = 1;
        repeat (4) begin @(posedge clk); #1 check(!k_req && !k_done && !po_req && !ro_done && !p_req && !g_done, "idle after a reset in a key load"); end
        pulse_clr; check(k_cleared && po_clr && ro_clr, "stores empty after a reset and a clear"); k_reg = 544'd0;
      end
    end
  endtask

  // +TMOMAX (REQ-SEC-007, section 6.6): the largest time-out value, 65535 x 1024 clocks, on both blocks at the same time. Oracle: the unit
  // of 1024 clocks of the specification. The pulse must not come early (a counter bit that is lost gives an early time-out).
  integer tk, tr, n, cyc;
  task automatic tmo_max;
    begin
      k_tmo = 16'hFFFF; r_tmo = 16'hFFFF; k_valid = 0; r_valid = 0; k_alg = 0; tk = -1; tr = -1; n = 65535 * 1024;
      @(posedge clk); #1 k_start = 1; r_start = 1; @(posedge clk); #1 k_start = 0; r_start = 0;
      for (cyc = 0; cyc < n + 8; cyc = cyc + 1) begin if (po_tmo && tk < 0) tk = cyc; if (r_tmo_o && tr < 0) tr = cyc; @(posedge clk); #1; end
      check(tk >= n && tk <= n + 2, "largest key time-out after 65535 x 1024 cycles"); check(tr >= n && tr <= n + 2, "largest entropy time-out after 65535 x 1024 cycles");
      check(k_cleared && r_cleared && !po_req && !r_req, "stores empty and no request after the largest time-out");
    end
  endtask

  task automatic pulse_clr;
    begin @(posedge clk); #1 clr = 1; @(posedge clk); #1 clr = 0; @(posedge clk); #1; end
  endtask
endmodule
