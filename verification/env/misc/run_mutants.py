"""Strength check of the checkers added in the second phase: each mutant puts one defect back into a copy of the RTL and runs
the test that is meant to catch it; the mutant must make that test FAIL. The original RTL is never edited: the mutated file
is written to a scratch folder and put in front of the file list of the test (same module name).

Mutants:
  M1 secret-dependent scalar multiplication (ADD only for a 1 bit)        -> tb_ec ct with +CT
  M2 Ed25519ph accepted in the pure form (ASM-023 check removed)            -> tb_top_err
  M3 deterministic nonce accepted with SHA3 (ASM-024 check removed)         -> tb_top_err
  M4 Hash_DRBG reseed counter not reset by a seed                           -> tb_rng_drbg
  M5 hybrid: Ed25519 result not latched in edok                             -> tb_top_sys
  M6 DMA output request ignores the acknowledge                             -> tb_top_sys
  M7 scalar blinding never taken (LDV 2 returns 0)                          -> tb_top_ec det with PARA_EN_DPA_EC (monitor)
  M8 curve and hash pairing applied to key generation (fixed bug put back)  -> phase 1 T05 is not used: tb_top_ec det (keygen P-384)
  M9 ML-DSA masking never taken (LDS 6 default returns 0)                   -> tb_lat quick with PARA_EN_DPA_PQ (mask monitor)
  M10 AXI4 write: refusal of the buffer in the middle of a burst ignored    -> tb_axi (mid-burst busy, DEC-050)
  M11 AXI4 read: refusal of the buffer in the middle of a burst ignored     -> tb_axi (mid-burst busy, DEC-050)
  M12 PARA_KEY_SRC 0 takes the key registers instead of the port            -> tb_key_rng (DEC-051)
  M14 SHAKE output length 0 not raised to one byte (hseq)                  -> tb_hseq
  M15 reseed lost when it coincides with a clear (rng)                      -> tb_rng_drbg
  M13 SHA3-256 (dsig_op.hash 3) mapped to SHA-256 in the EC engine          -> tb_ec sha3 (DEC-018)
  M16 to M23 key agreement, the programs of the engine (ec_progs.py, ROM regenerated), M24 the engine takes only 2 bits of the operation:
  M16 ECDH: on-curve check of the peer point removed                          -> tb_ec ecdh
  M17 ECDH: range check of the peer coordinates removed                       -> tb_ec ecdh
  M18 ECDH: range check of the private key removed                            -> tb_ec ecdh
  M19 X25519 and X448: all-zero result not rejected                           -> tb_ec xdh
  M20 X25519 and X448: u not reduced modulo p                                 -> model test (the instruction contract: operands below p)
  M21 X25519: bit 255 of u not masked                                         -> tb_ec xdh
  M22 scrub program wipes one byte less than the result                       -> tb_ec ecdh
  M23 X25519 and X448: the masking factor lambda not applied to z3            -> tb_ec xdh with the masking (EC_DPA)
  M24 engine: the operation 4 (key agreement) taken as the operation 0         -> tb_ec ecdh
  M51 to M53 the RTL before the corrections of PB-16, PB-17 and PB-18          -> top_rev/t7, top_if/s1, isa_ec/pb18
  M54 to M56 a clear command while busy lost, a gap in busy, a done event of a cleared operation; M57 no error event of the AXI port -> top_rev/t10, t11
  M25 to M50 tests written for the code coverage: see the table MUT           -> run_codecov.py builds
Usage: python run_mutants.py [M1 ...]"""
import os
import re
import shutil
import subprocess
import sys

V = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')).replace(chr(92), '/')
R = os.path.normpath(V + '/../rtl').replace(chr(92), '/')
S = V + '/sim'
WORK = S + '/mutants'
PY = sys.executable

MUT = {
    'M1': ('m_vlsit_dsig_ec.sv', "              if (!reg_sm_bitq) begin\n                reg_rf[0] <= reg_sm_sh[575:0];",
           "              if (1'b0) begin\n                reg_rf[0] <= reg_sm_sh[575:0];",
           # with the restore removed the result is wrong too; make the time secret-dependent instead: skip ADD for a 0 bit
           None, 'ec_ct'),
    'M2': ('m_vlsit_dsig_ctl.sv', "& ({30'd0, reg_run_form} != LPARA_FORM_PREHASH))\n      w_f_opuns = 1'b1;",
           "& 1'b0)\n      w_f_opuns = 1'b1;", None, 'top_err'),
    'M3': ('m_vlsit_dsig_ctl.sv', "if (w_is_ecdsa & w_is_sign & w_det & (reg_run_hash > 3'd2))", "if (1'b0)", None, 'top_err'),
    'M4': ('m_vlsit_dsig_drbg.sv', "            reg_cnt  <= 32'd1;\n", "", None, 'rng_drbg'),
    'M5': ('m_vlsit_dsig_ctl.sv', "assign w_ed_nxt    = (w_alg32 == LPARA_ALG_ED25519) ? reg_raw_ok : reg_edok;",
           "assign w_ed_nxt    = reg_edok;", None, 'top_sys'),
    'M6': ('m_vlsit_dsig_axi.sv', "assign o_dma_out_req = i_resvld & ~reg_out_done;", "assign o_dma_out_req = i_resvld;", None, 'top_sys'),
    'M7': ('m_vlsit_dsig_ec.sv', "                2'd2:    reg_rf[w_rd] <= 576'(PARA_EN_DPA[0]);", "                2'd2:    reg_rf[w_rd] <= 576'd0;",
           None, 'top_ec_dpa'),
    'M8': ('m_vlsit_dsig_ctl.sv', "if (w_is_ecdsa & (w_is_sign | w_is_vrfy) & (w_dig_len < w_min_len))",
           "if (w_is_ecdsa & (w_dig_len < w_min_len))", None, 'top_ec_dpa'),
}
MUT['M9'] = ('m_vlsit_dsig_lat.sv', "                default: reg_rf[w_rd] <= {31'd0, PARA_EN_DPA[0]};",
             "                default: reg_rf[w_rd] <= 32'd0;", None, 'lat_dpa')
# M10, M11: a refusal of the buffer in the middle of a burst is ignored (write, read): the burst would end with OKAY
MUT['M10'] = ('m_vlsit_dsig_axi.sv', "          if (i_buf_wr_rej | (w_wbeat & (i_axi_wlast != w_wlast_exp)))\n            reg_werr <= 1'b1;\n        end\n        ENUM_ST_W_WAIT: begin\n          if (i_buf_wr_rej)\n            reg_werr <= 1'b1;",
              "          if (w_wbeat & (i_axi_wlast != w_wlast_exp))\n            reg_werr <= 1'b1;\n        end\n        ENUM_ST_W_WAIT: begin\n          if (1'b0)\n            reg_werr <= 1'b1;", None, 'axi')
MUT['M11'] = ('m_vlsit_dsig_axi.sv', "            if (i_buf_rd_rej)\n              reg_rerr <= 1'b1;",
              "            if (1'b0)\n              reg_rerr <= 1'b1;", None, 'axi')
# M12: PARA_KEY_SRC 0 (port) takes the registers instead
MUT['M12'] = ('m_vlsit_dsig_key.sv', "32'd0:   w_use_port = 1'b1;", "32'd0:   w_use_reg  = 1'b1;", None, 'key_rng')
# M13: SHA3-256 of dsig_op.hash 3 mapped to SHA-256 in the elliptic-curve engine
MUT['M13'] = ('m_vlsit_dsig_ec.sv', "3'd3:    w_hf_mode_map = 4'd9;", "3'd3:    w_hf_mode_map = 4'd1;", None, 'ec_sha3')
# M14: SHAKE output length 0 not raised to 1 byte (hseq); M15: reseed command lost when it coincides with a clear (rng)
MUT['M14'] = ('m_vlsit_dsig_hseq.sv', "reg_outlen    <= (i_job_outlen == 16'd0) ? 16'd1 : i_job_outlen;", "reg_outlen    <= i_job_outlen;", None, 'hseq')
MUT['M15'] = ('m_vlsit_dsig_rng.sv', "      reg_go      <= 1'b0;\n      if (i_reseed)\n        reg_rs_pend <= 1'b1;\n",
             "      reg_go      <= 1'b0;\n", None, 'rng_drbg')
# M1: the restore stays, but ADD is skipped for a 0 bit (the original double-and-add): result right, time secret-dependent
MUT['M1'] = ('m_vlsit_dsig_ec.sv', "          2'd2:    w_fsm_ec_nxt_state = ENUM_ST_EXEC;",
             "          2'd2:    w_fsm_ec_nxt_state = w_sm_bit ? ENUM_ST_EXEC : ENUM_ST_SMUL;", None, 'ec_ct')

# M16 to M23: a defect in a program of the engine (the model ec_progs.py); the ROM is generated again from the changed model
PROG = 'ec_progs.py'
MUT['M16'] = (PROG, "a.ldc(18, 'B'); a.add(17, 17, 18); a.eq(3, 16, 17); a.brn(3, 'BADPT')   # y^2 = x^3 + a x + b",
              "a.ldc(18, 'B'); a.add(17, 17, 18)   # y^2 = x^3 + a x + b", None, 'ec_ecdh')
MUT['M17'] = (PROG, "a.ldc(16, 'P'); a.ltu(1, 8, 16); a.ltu(2, 9, 16); a.fand(1, 1, 2); a.brn(1, 'BADPT')\n    a.mul(16, 9, 9); a.mul(17, 8, 8); a.mul(17, 17, 8); a.mul(18, 28, 8); a.add(17, 17, 18)\n    a.ldc(18, 'B'); a.add(17, 17, 18); a.eq(3, 16, 17); a.brn(3, 'BADPT')   # y^2",
              "a.mul(16, 9, 9); a.mul(17, 8, 8); a.mul(17, 17, 8); a.mul(18, 28, 8); a.add(17, 17, 18)\n    a.ldc(18, 'B'); a.add(17, 17, 18); a.eq(3, 16, 17); a.brn(3, 'BADPT')   # y^2", None, 'ec_ecdh')
MUT['M18'] = (PROG, "a.ldk(25, 0, nb, BE)                              # d\n    a.ldc(16, 'N'); a.ltu(0, 25, 16); a.isz(1, 25); a.fnot(1, 1); a.fand(0, 0, 1); a.brn(0, 'BADKEY')",
              "a.ldk(25, 0, nb, BE)                              # d", None, 'ec_ecdh')
MUT['M19'] = (PROG, "    a.isz(6, 21); a.brf(6, 'BADPT')\n    a.wrb(21, AREA_RES, 0, nb, LE)", "    a.wrb(21, AREA_RES, 0, nb, LE)", None, 'ec_xdh')
MUT['M20'] = (PROG, "        a.ldc(16, 'MASKY'); a.and_(8, 8, 16)            # bit 255 of u is ignored\n    a.red(8, 8)",
              "        a.ldc(16, 'MASKY'); a.and_(8, 8, 16)            # bit 255 of u is ignored", None, 'model_kex')
MUT['M21'] = (PROG, "        a.ldc(16, 'MASKY'); a.and_(8, 8, 16)            # bit 255 of u is ignored\n", "        pass\n", None, 'ec_xdh')
MUT['M22'] = (PROG, "    a.wrb(0, AREA_RES, 0, nb, BE if be else LE)", "    a.wrb(0, AREA_RES, 0, nb - 1, BE if be else LE)", None, 'ec_ecdh')
MUT['M23'] = (PROG, "    a.mov(0, 14); a.mul(2, 8, 14); a.mov(3, 14)", "    a.mov(0, 14); a.mul(2, 8, 14); a.ldi(3, 1)", None, 'ec_xdh_dpa')
MUT['M24'] = ('m_vlsit_dsig_ec.sv', "reg_op        <= i_vas_start ? 3'd3 : i_run_op;", "reg_op        <= i_vas_start ? 3'd3 : {1'b0, i_run_op[1:0]};", None, 'ec_ecdh')

# M25 to M50: the tests written for the code coverage (run_codecov.py builds); test name cov:<build>/<run>
CLR = "    if (i_clr)\n      w_fsm_%s_nxt_state = ENUM_ST_IDLE;"
CLM = "    if (i_clr & (reg_fsm_%s_current_state != %s))\n      w_fsm_%s_nxt_state = ENUM_ST_IDLE;"
MUT['M25'] = ('m_vlsit_dsig_rng.sv', CLR % 'rng', CLM % ('rng', 'ENUM_ST_REQ', 'rng'), None, 'cov:rng_drbg/abort')
MUT['M26'] = ('m_vlsit_dsig_key.sv', CLR % 'key', CLM % ('key', 'ENUM_ST_REG', 'key'), None, 'cov:key_rng/r')
MUT['M27'] = ('m_vlsit_dsig_ec.sv', CLR % 'ec', CLM % ('ec', 'ENUM_ST_MUL', 'ec'), None, 'cov:isa_ec/r')
MUT['M28'] = ('m_vlsit_dsig_lat.sv', "assign w_unsup     = (i_run_alg < 4'd9) | (i_run_alg > 4'd11);", "assign w_unsup     = (i_run_alg < 4'd9);", None, 'cov:lat/abort')
MUT['M29'] = ('m_vlsit_dsig_hbs.sv', "| (i_run_alg < 4'd12) | (i_run_alg > 4'd14))", "| (i_run_alg < 4'd12))", None, 'cov:hbs/abort')
MUT['M30'] = ('m_vlsit_dsig_hbs.sv', "reg_len_msg   <= i_run_len_msg;", "reg_len_msg   <= {17'd0, i_run_len_msg[14:0]};", None, 'cov:hbs/place')
MUT['M31'] = ('m_vlsit_dsig_lat.sv', "reg_off_pk    <= i_run_off_pk;", "reg_off_pk    <= {2'd0, i_run_off_pk[14:0]};", None, 'cov:lat/place')
MUT['M32'] = ('m_vlsit_dsig_ctl.sv', "6'd15, 6'd31: w_len_sig = 18'd5403;", "6'd15, 6'd31: w_len_sig = 18'd5404;", None, 'cov:p1sets/v')
MUT['M33'] = ('m_vlsit_dsig_hseq.sv', "LPARA_M_SK128: begin w_blkb = 8'd168;", "LPARA_M_SK128: begin w_blkb = 8'd136;", None, 'cov:hash_ext/r')
MUT['M34'] = ('m_vlsit_dsig_bwr.sv', "reg_strb <= reg_strb >> 8;", "reg_strb <= reg_strb >> 7;", None, 'cov:helpers/s5')
MUT['M35'] = ('m_vlsit_dsig_harb.sv', "if (reg_grant[i] & i_req[i])", "if (i_req[i])", None, 'cov:helpers/s5')
MUT['M36'] = ('m_vlsit_dsig_ctl.sv', "(w_chk_pass & (reg_cnt_ops != 32'hFFFFFFFF))", "(w_chk_pass)", None, 'cov:top_cfg/s1')
MUT['M37'] = ('m_vlsit_dsig_axi.sv', "assign o_buf_wr_strb = i_axi_wstrb;", "assign o_buf_wr_strb = {LPARA_LANES{1'b1}};", None, 'cov:axi_wide/r')
MUT['M38'] = ('m_vlsit_dsig_ctl.sv', "      reg_fsm_ctl_current_state <= ENUM_ST_IDLE;\n", "      reg_fsm_ctl_current_state <= (reg_fsm_ctl_current_state == ENUM_ST_KEY) ? ENUM_ST_KEY : ENUM_ST_IDLE;\n", None, 'cov:top_rev/t8')
MUT['M39'] = ('csr/m_vlsit_csr_dsig.sv', "w_dsig_version_value[31:16] = i_dsig_version_major;", "w_dsig_version_value[31:16] = {1'b0, i_dsig_version_major[14:0]};", None, 'cov:csr/s1')
MUT['M40'] = ('csr/m_vlsit_csr_dsig.sv', "assign w_dsig_err_buserr_nxt = (i_hw_we_dsig_err_buserr) ? i_hw_wdata_dsig_err_buserr", "assign w_dsig_err_buserr_nxt = (i_hw_we_dsig_err_buserr & ~w_we_dsig_err) ? i_hw_wdata_dsig_err_buserr", None, 'cov:csr/s1')
MUT['M41'] = ('m_vlsit_dsig_ctl.sv', "        reg_alg_act <= w_alg_cap;", "        reg_alg_act <= {1'b0, w_alg_cap[13:0]};", None, 'cov:top_if/s1')
MUT['M42'] = ('m_vlsit_dsig_ctl.sv', "      if (~reg_locked)\n        reg_alg_act", "      if (1'b1)\n        reg_alg_act", None, 'cov:top_if/s1')
MUT['M43'] = ('m_vlsit_dsig_mmul.sv', "assign w_qm    = {{PARA_MUL_W{1'b0}}, reg_m} *", "assign w_qm    = {{PARA_MUL_W{1'b0}}, 55'd0, reg_m[520:0]} *", None, 'cov:mmul/r')
MUT['M44'] = ('m_vlsit_dsig_hfeed.sv', "            reg_mid       <= i_mid;", "            reg_mid       <= i_mid & {1'b0, {(8*PARA_MID_BYTES-1){1'b1}}};", None, 'cov:hfeed_wide/r')
MUT['M45'] = ('m_vlsit_dsig_hbs.sv', "LPARA_OP_XOR:  reg_rf[w_rd] <= w_ra_v ^ w_rb_v;", "LPARA_OP_XOR:  reg_rf[w_rd] <= w_ra_v | w_rb_v;", None, 'cov:isa_hbs/r')
MUT['M46'] = ('m_vlsit_dsig_lat.sv', "w_fill = x[31] ? ~(32'hFFFF_FFFF >> n) : 32'd0;", "w_fill = 32'd0;", None, 'cov:isa_lat/r')
MUT['M47'] = ('m_vlsit_dsig_ec.sv', "              else if (w_e_msb == 10'd0)\n                reg_rf[w_rd] <= w_ra_v;", "              else if (w_e_msb == 10'd0)\n                reg_rf[w_rd] <= 576'd1;", None, 'cov:isa_ec/r')
MUT['M48'] = ('m_vlsit_dsig_ec.sv', "reg_f[w_rd[2:0]] <= reg_f[w_ra[2:0]] | reg_f[w_rb[2:0]];", "reg_f[w_rd[2:0]] <= reg_f[w_ra[2:0]] ^ reg_f[w_rb[2:0]];", None, 'cov:isa_ec/r')
MUT['M49'] = ('m_vlsit_dsig_lat.sv', "      default: w_fsm_lat_nxt_state = ENUM_ST_IDLE;\n    endcase\n    if (i_clr)", "      default: w_fsm_lat_nxt_state = ENUM_ST_EXEC;\n    endcase\n    if (i_clr)", None, 'cov:isa_lat/r')
MUT['M50'] = ('m_vlsit_dsig_axi.sv', "        if (i_buf_rd_valid)\n          w_fsm_axir_nxt_state = ENUM_ST_R_DATA;", "        if (1'b1)\n          w_fsm_axir_nxt_state = ENUM_ST_R_DATA;", None, 'cov:axi/r')
# the RTL before the corrections of the findings PB-16, PB-17 and PB-18
MUT['M51'] = ('m_vlsit_dsig_ctl.sv', "i_eng_done, w_vas_en & ~reg_scrub})", "i_eng_done, w_vas_en})", None, 'cov:top_rev/t7')
MUT['M52'] = ('m_vlsit_dsig_top.sv', "assign w_apb_pstrb = i_apb_pstrb | {4{~i_slverr_en}};", "assign w_apb_pstrb = i_apb_pstrb;", None, 'cov:top_if/s1')
MUT['M53'] = ('m_vlsit_dsig_ec.sv', "if (w_brd_done & ~reg_dig_buf)", "if (w_brd_done)", None, 'cov:isa_ec/pb18')
# PB-07 (clear command while busy) and PB-08 (error event of a refused AXI burst)
MUT['M54'] = ('m_vlsit_dsig_ctl.sv', "        reg_clr_pend <= 1'b1;", "        reg_clr_pend <= 1'b0;", None, 'cov:top_rev/t10')
MUT['M55'] = ('m_vlsit_dsig_ctl.sv', "ENUM_ST_IDLE: o_busy = reg_clr_pend;", "ENUM_ST_IDLE: o_busy = 1'b0;", None, 'cov:top_rev/t10')
MUT['M56'] = ('m_vlsit_dsig_ctl.sv', "w_clr_exit & reg_done_pend & ~w_clr_req;", "w_clr_exit & reg_done_pend;", None, 'cov:top_rev/t10')
MUT['M57'] = ('m_vlsit_dsig_ctl.sv', "(i_axi_err ? LPARA_ERRF_BUSERR[11:0] : 12'd0)", "12'd0", None, 'cov:top_rev/t11')
# F-01, PB-11, F-02 of the review of 2026-12-23
MUT['M58'] = ('m_vlsit_dsig_rst.sv', ".i_clk_dst   (i_clk_core),", ".i_clk_dst   (~i_clk_core),", None, 'cov:top_rev/t12')
MUT['M59'] = ('m_vlsit_dsig_rst.sv', "assign o_core_rdy = reg_core_rdy;", "assign o_core_rdy = 1'b1;", None, 'cov:top_rev/t12')
MUT['M60'] = ('m_vlsit_dsig_rst.sv', "assign o_apb_seen = reg_apb_seen;", "assign o_apb_seen = 1'b1;", None, 'cov:top_rev/t12')
MUT['M61'] = ('m_vlsit_dsig_axi.sv', "(w_wend > {1'b0, PARA_BUF_BYTES})", "(w_wend[31:0] > PARA_BUF_BYTES)", None, 'cov:axi_aw32/r')
MUT['M62'] = ('m_vlsit_dsig_axi.sv', "(w_rend > {1'b0, PARA_BUF_BYTES})", "(w_rend[31:0] > PARA_BUF_BYTES)", None, 'cov:axi_aw32/r')
MUT['M63'] = ('m_vlsit_dsig_buf.sv', "assign w_win_wr_ev = PARA_EN_WIN[0] & i_reg_wr_en &", "assign w_win_wr_ev = i_reg_wr_en &", None, 'cov:top_rev_nowin/t13')
MUT['M64'] = ('m_vlsit_dsig_buf.sv', "reg_win_sel    <= PARA_EN_WIN[0] & ~(", "reg_win_sel    <= ~(", None, 'cov:top_rev_nowin/t13')
MUT['M65'] = ('m_vlsit_dsig_buf.sv', "assign o_win_addr_we    = ~PARA_EN_WIN[0] | reg_win_wr_pend", "assign o_win_addr_we    = reg_win_wr_pend", None, 'cov:top_rev_nowin/t13')
# faults in the corrections of PB-12 to PB-15, F-07 and of a start and a clear in one write (2026-12-26)
MUT['M66'] = ('m_vlsit_dsig_axi.sv', "assign o_buf_wr_en   = w_wbeat & ~w_wbad & ~reg_wfull;", "assign o_buf_wr_en   = w_wbeat & ~w_wbad;", None, 'cov:axi/r')
MUT['M67'] = ('m_vlsit_dsig_axi.sv', "(w_wbeat & (i_axi_wlast != w_wlast_exp))", "(w_wbeat & i_axi_wlast & ~w_wlast_exp)", None, 'cov:axi/r')
MUT['M68'] = ('m_vlsit_dsig_axi.sv', "(w_wbeat & (i_axi_wlast != w_wlast_exp))", "(w_wbeat & ~i_axi_wlast & w_wlast_exp)", None, 'cov:axi/r')
MUT['M69'] = ('m_vlsit_dsig_axi.sv', "assign w_wstart = ($bits(w_wstart)'(i_axi_awaddr) >> i_axi_awsize) << i_axi_awsize;", "assign w_wstart = $bits(w_wstart)'(i_axi_awaddr);", None, 'cov:axi/r')
MUT['M70'] = ('m_vlsit_dsig_axi.sv', "assign w_rstart = ($bits(w_rstart)'(i_axi_araddr) >> i_axi_arsize) << i_axi_arsize;", "assign w_rstart = $bits(w_rstart)'(i_axi_araddr);", None, 'cov:axi/r')
MUT['M71'] = ('m_vlsit_dsig_buf.sv', "assign o_axi_wr_rdy = ~reg_win_wr_pend;", "assign o_axi_wr_rdy = 1'b1;", None, 'cov:axi/r')
MUT['M72'] = ('m_vlsit_dsig_top.sv', ".i_buf_wr_rdy      (w_axb_wr_rdy)", ".i_buf_wr_rdy      (1'b1)", None, 'cov:top_rev/t14')
MUT['M73'] = ('m_vlsit_dsig_ctl.sv', "i_cmd_start & ~w_clr_req;", "i_cmd_start & ~reg_clr_pend;", None, 'cov:top_rev/t16')
MUT['M74'] = ('m_vlsit_dsig_ctl.sv', "!= ENUM_ST_IDLE) | w_clr_req) & i_cmd_start)", "!= ENUM_ST_IDLE) | reg_clr_pend) & i_cmd_start)", None, 'cov:top_rev/t16')
MUT['M75'] = ('m_vlsit_dsig_ctl.sv', "if (((w_alg32 <= LPARA_ALG_ED25519CTX) | (w_alg32 == LPARA_ALG_ED448)) & (w_is_sign | w_is_vrfy) &", "if ((w_alg32 == LPARA_ALG_ED448) & (w_is_sign | w_is_vrfy) &", None, 'cov:top_rev/t15')
MUT['M76'] = ('m_vlsit_dsig_ctl.sv', "(w_alg32 == LPARA_ALG_ED448)) & (w_is_sign | w_is_vrfy) &", "(w_alg32 == LPARA_ALG_ED448)) &", None, 'cov:top_rev/t15')
MUT['M77'] = ('m_vlsit_dsig_top.sv', "m_vlsit_dsig_hseq #(\n        .PARA_EN_S256      (LPARA_EN_S256),\n        .PARA_EN_S512      (LPARA_EN_S512),\n        .PARA_EN_KECCAK    (LPARA_EN_KECCAK),",
              "m_vlsit_dsig_hseq #(\n        .PARA_EN_S256      (LPARA_EN_S256),\n        .PARA_EN_S512      (LPARA_EN_S512),\n        .PARA_EN_KECCAK    (1),", None, 'cov:top_rev_ed/t17')
# faults in the protection check of the AXI4 port (F-53, DEC-077); M78 and M79 are the RTL before the change for one channel
MUT['M78'] = ('m_vlsit_dsig_axi.sv', "assign w_wprot_bad = i_protect_en & i_axi_awprot[1];", "assign w_wprot_bad = 1'b0;", None, 'cov:axi/r')
MUT['M79'] = ('m_vlsit_dsig_axi.sv', "assign w_rprot_bad = i_protect_en & i_axi_arprot[1];", "assign w_rprot_bad = 1'b0;", None, 'cov:axi/r')
MUT['M80'] = ('m_vlsit_dsig_axi.sv', "assign w_rprot_bad = i_protect_en & i_axi_arprot[1];", "assign w_rprot_bad = i_protect_en & i_axi_awprot[1];", None, 'cov:axi/r')
MUT['M81'] = ('m_vlsit_dsig_axi.sv', "assign w_wprot_bad = i_protect_en & i_axi_awprot[1];", "assign w_wprot_bad = i_axi_awprot[1];", None, 'cov:axi/r')
MUT['M82'] = ('m_vlsit_dsig_top.sv', "    .i_protect_en      (i_protect_en),\n    .i_busy", "    .i_protect_en      (1'b0),\n    .i_busy", None, 'cov:top_rev/t18')


def mutate(m):
    f, old, new, _, test = MUT[m]
    if f.endswith('.py'):
        # copy the model, change it, generate the ROM of the mutant and use it in place of rtl/m_vlsit_dsig_ec_rom.sv
        d = WORK + '/' + m
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(V + '/models/ec', d + '/models/ec', ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copytree(V + '/models/common', d + '/models/common', ignore=shutil.ignore_patterns('__pycache__'))
        src = open(d + '/models/ec/' + f, encoding='utf-8').read()
        assert src.count(old) == 1, (m, 'pattern not found once')
        open(d + '/models/ec/' + f, 'w', encoding='utf-8').write(src.replace(old, new))
        rom = d + '/m_vlsit_dsig_ec_rom.sv'
        subprocess.run([PY, d + '/models/ec/gen_ec_rom.py', rom], check=True, capture_output=True)
        return rom, test
    src = open(R + '/' + f, encoding='utf-8').read()
    assert src.count(old) == 1, (m, 'pattern not found once')
    d = WORK + '/' + m
    os.makedirs(os.path.dirname(d + '/' + f), exist_ok=True)
    txt = src.replace(old, new)
    if m == 'M1':
        # phase 2 must not call ADD for a 0 bit either
        a = "              reg_sm_ph   <= 2'd3;\n              reg_pc      <= reg_sm_add;\n              reg_sm_call <= 1'b1;\n"
        assert txt.count(a) == 1
        txt = txt.replace(a, "              reg_sm_ph   <= 2'd3;\n              if (w_sm_bit) begin\n                reg_pc      <= reg_sm_add;\n"
                             "                reg_sm_call <= 1'b1;\n              end\n")
    open(d + '/' + f, 'w', encoding='utf-8').write(txt)
    return d + '/' + f, test


def run(m):
    path, test = mutate(m)
    env = dict(os.environ)
    env['UNIT_TAG'] = '_mut_' + m
    env['MUT_FILE'] = path
    if test.startswith('cov:'):
        b, r = test[4:].split('/')
        env['COV_TAG'] = '_mut_' + m
        cmd = [PY, 'env/misc/run_codecov.py', '--jobs', '1', '--builds', b, '--runs', test[4:]]
        log = S + '/cc_%s_mut_%s/%s.log' % (b, m, r)
        if os.path.exists(log):
            os.remove(log)
    elif test == 'ec_sha3':
        env['EC_TAG'] = 'ec_mut_' + m
        cmd = [PY, 'env/ec/run_ec.py', 'sha3']
        log = S + '/ec_mut_%s/sha3.log' % m
    elif test == 'model_kex':
        # the mutated model is run by its own test: the ISA contract (operands below the modulus) is asserted by the model
        d = os.path.dirname(path) + '/models/ec'
        r = subprocess.run([PY, 'test_kex_model.py'], cwd=d, capture_output=True, text=True)
        out = r.stdout + r.stderr
        os.makedirs(S + '/mutants/' + m, exist_ok=True)
        open(S + '/mutants/%s/model.log' % m, 'w').write(out)
        return r.returncode != 0, True, [l for l in out.splitlines() if 'Error' in l][:2]
    elif test in ('ec_ecdh', 'ec_xdh', 'ec_xdh_dpa'):
        env['EC_TAG'] = 'ec_mut_' + m
        if test == 'ec_xdh_dpa':
            env['EC_DPA'] = '1'
        sname = 'ecdh' if test == 'ec_ecdh' else 'xdh'
        cmd = [PY, 'env/ec/run_ec.py', sname]
        log = S + '/ec_mut_%s/%s.log' % (m, sname)
    elif test == 'ec_ct':
        env['EC_TAG'] = 'ec_mut_' + m
        cmd = [PY, 'env/ec/run_ec.py', 'ct']
        log = S + '/ec_mut_%s/ct.log' % m
    elif test == 'top_ec_dpa':
        env['UNIT_DEFS'] = '-DTB_RNG_SRC=1 -DTB_DPA_EC=1'
        cmd = [PY, 'env/misc/run_unit.py', 'top_ec', '+VEC=' + S + '/det.hex', '+NVEC=26']
        log = S + '/top_ec_mut_%s/run.log' % m
    elif test == 'lat_dpa':
        env['UNIT_DEFS'] = '-DTB_DPA=1'
        env['LAT_SET_TAG'] = '_mut'
        cmd = [PY, 'env/lat/run_lat.py', 'quick']
        log = S + '/lat_quick_mut/run.log'
    elif test == 'rng_drbg':
        cmd = [PY, 'env/misc/run_unit.py', 'rng_drbg', '+VEC=' + S + '/drbg_vec.txt']
        log = S + '/rng_drbg_mut_%s/run.log' % m
    elif test == 'hseq':
        cmd = [PY, 'env/misc/run_unit.py', 'hseq', '+VEC=' + S + '/hseq_final.txt']
        log = S + '/hseq_mut_%s/run.log' % m
    elif test == 'top_sys':
        cmd = [PY, 'env/misc/run_unit.py', 'top_sys', '+DIR=' + S + '/sys']
        log = S + '/top_sys_mut_%s/run.log' % m
    else:
        cmd = [PY, 'env/misc/run_unit.py', test]
        log = S + '/%s_mut_%s/run.log' % (test, m)
    subprocess.run(cmd, cwd=V, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = open(log, errors='replace').read() if os.path.exists(log) else ''
    killed = 'RESULT: FAIL' in out or ('RESULT: PASS' not in out and out != '')
    fails = [l for l in out.splitlines() if 'FAIL' in l][:2]
    return killed, out != '', fails


def main(ms):
    nk = 0
    for m in ms:
        killed, ran, fails = run(m)
        nk += killed
        print('%s %-9s %s' % (m, 'KILLED' if killed else ('SURVIVED' if ran else 'NO LOG'), fails))
    print('run_mutants: %d of %d mutants killed' % (nk, len(ms)))
    print('RESULT: %s' % ('PASS' if nk == len(ms) else 'FAIL'))


if __name__ == '__main__':
    main(sys.argv[1:] or sorted(MUT))
