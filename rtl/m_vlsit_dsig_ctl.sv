/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Sonnet 5.5 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-11-24
 * Description  : Control block of the digital signature IP. It takes the command, operation,
 *                parameter-set, length and offset fields of the CSR, checks them, runs the nine-
 *                state FSM of section 10.1 (IDLE, CHECK, KEY, RNG, RUN, VAS, RESULT, CLEAR,
 *                ERROR), starts the engine of the algorithm, the key block, the random block and
 *                the verify-after-sign check through handshakes, and reports status, error flags,
 *                alarm flags, interrupt events, hybrid results and the log counters to the CSR.
 *                The three-process FSM follows the Mealy example of the RTL generator. The enable
 *                bits of the algorithms follow the CSR until the lock request freezes them.
 *                Interfaces of the key block, the random block and the engines are handshakes:
 *                a start pulse, a done pulse, and error or timeout pulses. i_zero_done is a level
 *                that is high while the secret registers are zero.
 *                Defensive choice (assumption ASM-015): an engine error pulse with all error flags
 *                zero is reported as the invalid-point-or-format error.
 *                Deviation from HIE-02 (SHOULD): this module is a function block, not a design top.
 *                Decisions: DEC-002, DEC-010, DEC-016, DEC-030 to DEC-035.
 *                Requirements: REQ-FUNC-009, REQ-FUNC-012, REQ-REG-001, REQ-REG-002, REQ-ERR-001,
 *                REQ-SEC-005, REQ-SEC-006.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_ctl #(
  // Parameter Description: mask of the algorithms that are built, bit n for algorithm index n.
  // Parameter values: bits 14:0 used; default is 0x7FFF (all algorithms).
  // Parameter unit: none
  parameter logic [31:0] PARA_CAP_ALG = 32'h7FFF,
  // Parameter Description: mask of the algorithms with key generation built.
  // Parameter values: bits 14:0 used and a subset of PARA_CAP_ALG; default is 0x0FFF.
  // Parameter unit: none
  parameter logic [31:0] PARA_CAP_KGEN = 32'h0FFF,
  // Parameter Description: mask of the algorithms with signing built.
  // Parameter values: bits 14:0 used and a subset of PARA_CAP_ALG; default is 0x0FFF.
  // Parameter unit: none
  parameter logic [31:0] PARA_CAP_SIGN = 32'h0FFF,
  // Parameter Description: mask of the algorithms with verification built.
  // Parameter values: bits 14:0 used and a subset of PARA_CAP_ALG; default is 0x7FFF.
  // Parameter unit: none
  parameter logic [31:0] PARA_CAP_VRFY = 32'h7FFF,
  // Parameter Description: mask of the algorithms with key agreement built.
  // Parameter values: bits 0, 3 and 5 to 8 used and a subset of PARA_CAP_ALG; default is 0x000.
  // Parameter unit: none
  parameter logic [31:0] PARA_CAP_KEX = 32'h000,
  // Parameter Description: wipe of the shared secret of a key agreement (scrub run).
  // Parameter values: 1 when a key agreement is built, 0 otherwise; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_KEX_WIPE = 0,
  // Parameter Description: pure message form built (message in the buffer).
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_PURE = 1,
  // Parameter Description: prehash message form built (digest in the buffer).
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_PREHASH = 1,
  // Parameter Description: lock of the algorithm enable bits built.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_LOCK = 1,
  // Parameter Description: operation counters and their lock built.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_LOG = 1,
  // Parameter Description: verify-after-sign built; a signature is checked before it is released.
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_VAS = 0,
  // Parameter Description: hybrid verification policy built (latched Ed25519 and ML-DSA results).
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_HYBRID = 0,
  // Parameter Description: masking of the elliptic-curve engine built (needs random bytes).
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_DPA_EC = 0,
  // Parameter Description: masking of the lattice engine built (needs random bytes).
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_DPA_PQ = 0,
  // Parameter Description: ECDSA nonce mode of the build.
  // Parameter values: 0 random, 1 deterministic, 2 selected by dsig_op.nonce; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_ECDSA_NONCE = 0,
  // Parameter Description: size of the message buffer, used to check the message region.
  // Parameter values: 64 to 65536; default is 1024.
  // Parameter unit: byte
  parameter logic [31:0] PARA_BUF_BYTES = 1024,
  // Parameter Description: mask of the SLH-DSA parameter sets that are built.
  // Parameter values: bits 11:0 used; default is 0x001.
  // Parameter unit: none
  parameter logic [31:0] PARA_SLHDSA_SETS = 32'h001,
  // Parameter Description: mask of the LMS tree types that are built.
  // Parameter values: bits 19:0 used; default is 0x00001.
  // Parameter unit: none
  parameter logic [31:0] PARA_LMS_SETS = 32'h00001,
  // Parameter Description: mask of the LM-OTS types that are built.
  // Parameter values: bits 15:0 used; default is 0x0001.
  // Parameter unit: none
  parameter logic [31:0] PARA_LMOTS_SETS = 32'h0001,
  // Parameter Description: mask of the XMSS and XMSS^MT sets 0 to 31 that are built.
  // Parameter values: 32-bit mask; default is 0x00000001.
  // Parameter unit: none
  parameter logic [31:0] PARA_XMSS_SETS_LO = 32'h00000001,
  // Parameter Description: mask of the XMSS and XMSS^MT sets 32 to 43 that are built.
  // Parameter values: bits 11:0 used; default is 0x000.
  // Parameter unit: none
  parameter logic [31:0] PARA_XMSS_SETS_HI = 32'h000,
  // Parameter Description: short combinational paths for a high clock frequency, more cycles.
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_PIPE = 0,
  // Algorithm indices of dsig_op.alg (section 10.2 and the CSR workbook)
  localparam logic [31:0] LPARA_ALG_ED25519 = 0,
  localparam logic [31:0] LPARA_ALG_ED25519CTX = 1,
  localparam logic [31:0] LPARA_ALG_ED25519PH = 2,
  localparam logic [31:0] LPARA_ALG_ED448 = 3,
  localparam logic [31:0] LPARA_ALG_ED448PH = 4,
  localparam logic [31:0] LPARA_ALG_P256 = 5,
  localparam logic [31:0] LPARA_ALG_P384 = 6,
  localparam logic [31:0] LPARA_ALG_P521 = 7,
  localparam logic [31:0] LPARA_ALG_K256 = 8,
  localparam logic [31:0] LPARA_ALG_MLDSA44 = 9,
  localparam logic [31:0] LPARA_ALG_MLDSA65 = 10,
  localparam logic [31:0] LPARA_ALG_MLDSA87 = 11,
  localparam logic [31:0] LPARA_ALG_SLHDSA = 12,
  localparam logic [31:0] LPARA_ALG_LMS = 13,
  localparam logic [31:0] LPARA_ALG_XMSS = 14,
  localparam logic [31:0] LPARA_ALG_RSVD = 15,
  // Operation codes of dsig_op.op
  localparam logic [31:0] LPARA_OP_KGEN = 0,
  localparam logic [31:0] LPARA_OP_SIGN = 1,
  localparam logic [31:0] LPARA_OP_VRFY = 2,
  localparam logic [31:0] LPARA_OP_KEX = 3,
  // Error flag masks of dsig_err, one bit for each flag (section 12)
  localparam logic [31:0] LPARA_ERRF_ALGDIS = 1,
  localparam logic [31:0] LPARA_ERRF_OPUNS = 2,
  localparam logic [31:0] LPARA_ERRF_BADLEN = 4,
  localparam logic [31:0] LPARA_ERRF_BADPT = 16,
  localparam logic [31:0] LPARA_ERRF_BUFOVF = 32,
  localparam logic [31:0] LPARA_ERRF_BUSERR = 64,
  localparam logic [31:0] LPARA_ERRF_ENTTMO = 128,
  localparam logic [31:0] LPARA_ERRF_KEYTMO = 256,
  localparam logic [31:0] LPARA_ERRF_VASMIS = 512,
  localparam logic [31:0] LPARA_ERRF_LOCKV = 1024,
  localparam logic [31:0] LPARA_ERRF_BUSYCMD = 2048,
  // Alarm flag masks of dsig_alarm and event masks of dsig_irq_raw
  localparam logic [31:0] LPARA_ALM_FAULT = 1,
  localparam logic [31:0] LPARA_ALM_LOCKV = 2,
  localparam logic [31:0] LPARA_ALM_RNGFAIL = 4,
  // Digest lengths of the hash selections and group limits
  localparam logic [31:0] LPARA_DIG_32 = 32,
  localparam logic [31:0] LPARA_DIG_48 = 48,
  localparam logic [31:0] LPARA_DIG_64 = 64,
  localparam logic [31:0] LPARA_HSS_MAX = 8,
  // Codes of dsig_op.nonce, dsig_op.hash and dsig_op.hybpol, and the ECDSA nonce mode of the build
  localparam logic [31:0] LPARA_NONCE_CSR = 2,
  localparam logic [31:0] LPARA_HASH_SHA256 = 0,
  localparam logic [31:0] LPARA_HASH_SHA384 = 1,
  localparam logic [31:0] LPARA_HASH_SHA512 = 2,
  localparam logic [31:0] LPARA_HASH_SHA3_256 = 3,
  localparam logic [31:0] LPARA_HASH_SHA3_384 = 4,
  localparam logic [31:0] LPARA_HASH_SHA3_512 = 5,
  localparam logic [31:0] LPARA_POL_BOTH = 0,
  localparam logic [31:0] LPARA_POL_ED = 1,
  localparam logic [31:0] LPARA_POL_ML = 2,
  localparam logic [31:0] LPARA_POL_RSVD = 3,
  localparam logic [31:0] LPARA_FORM_PURE = 0,
  localparam logic [31:0] LPARA_FORM_PREHASH = 1,
  localparam logic [31:0] LPARA_SLH_N = 12,
  localparam logic [31:0] LPARA_LMS_N = 20,
  localparam logic [31:0] LPARA_XMSS_N = 44,
  // Last cycle of ENUM_ST_CHECK with PARA_PIPE 1: one cycle per register stage of the checks
  localparam logic [31:0] LPARA_CHK_LAST = 9,
  // Word address width of the buffer (64-bit words)
  localparam logic [31:0] LPARA_WA = $clog2(PARA_BUF_BYTES / 8)
) (
  // Clock and reset
  input  wire         i_clk_core,
  input  wire         i_rst_n_core,

  // CSR control inputs: IP enable, algorithm enables and lock
  input  wire         i_ctrl_en,
  input  wire  [14:0] i_alg_en,
  input  wire         i_lock_req,
  output logic        o_lock_req_clr,

  // CSR control inputs: operation, parameter sets, lengths and offsets
  input  wire  [3:0]  i_op_alg,
  input  wire  [1:0]  i_op_op,
  input  wire  [1:0]  i_op_form,
  input  wire         i_op_hedged,
  input  wire  [1:0]  i_op_nonce,
  input  wire  [2:0]  i_op_hash,
  input  wire  [1:0]  i_op_hybpol,
  input  wire  [3:0]  i_set_slh,
  input  wire  [4:0]  i_set_lmstype,
  input  wire  [3:0]  i_set_lmots,
  input  wire  [3:0]  i_set_hsslvl,
  input  wire  [5:0]  i_set_xmss,
  input  wire  [31:0] i_len_msg,
  input  wire  [7:0]  i_len_ctx,
  input  wire  [16:0] i_off_msg,
  input  wire  [16:0] i_off_sig,
  input  wire  [16:0] i_off_pk,
  input  wire  [16:0] i_off_res,

  // CSR commands and their hardware clear
  input  wire         i_cmd_start,
  input  wire         i_cmd_abort,
  input  wire         i_cmd_clr,
  output logic        o_cmd_start_clr,
  output logic        o_cmd_abort_clr,
  output logic        o_cmd_clr_clr,

  // CSR status outputs
  output logic        o_sts_busy,
  output logic        o_sts_resvld,
  output logic        o_sts_sigok,
  output logic        o_sts_edok,
  output logic        o_sts_mlok,
  output logic [14:0] o_alg_act,
  output logic        o_locked,

  // CSR error and alarm flags, set pulses
  output logic [11:0] o_err_set,
  output logic [2:0]  o_alarm_set,
  input  wire  [2:0]  i_alarm_flags,

  // CSR interrupt registers
  input  wire  [2:0]  i_irq_raw,
  input  wire  [2:0]  i_irq_en,
  input  wire  [2:0]  i_irq_inj,
  output logic [2:0]  o_irq_raw_set,
  output logic        o_flags_clr,
  output logic [2:0]  o_irq_sts,

  // CSR log counters and lock
  input  wire         i_log_lock_req,
  output logic        o_log_lock_clr,
  output logic        o_log_locked,
  output logic [31:0] o_cnt_ops,
  output logic [31:0] o_cnt_fail,

  // Interrupt and alarm outputs
  output logic        o_irq,
  output logic        o_alarm,

  // Engine start and the snapshot of the operation that the engines use
  output logic [2:0]  o_eng_start,
  output logic [3:0]  o_run_alg,
  output logic [2:0]  o_run_op,
  output logic [1:0]  o_run_form,
  output logic        o_run_hedged,
  output logic [1:0]  o_run_nonce,
  output logic [2:0]  o_run_hash,
  output logic [3:0]  o_run_slh,
  output logic [4:0]  o_run_lmstype,
  output logic [3:0]  o_run_lmots,
  output logic [3:0]  o_run_hsslvl,
  output logic [5:0]  o_run_xmss,
  output logic [31:0] o_run_len_msg,
  output logic [7:0]  o_run_len_ctx,
  output logic [16:0] o_run_off_msg,
  output logic [16:0] o_run_off_sig,
  output logic [16:0] o_run_off_pk,
  output logic [16:0] o_run_off_res,

  // Engine feedback
  input  wire         i_eng_done,
  input  wire         i_eng_err,
  input  wire  [11:0] i_eng_err_flags,
  input  wire         i_eng_sigok,

  // Key block, random block and verify-after-sign handshakes
  output logic        o_key_start,
  input  wire         i_key_done,
  input  wire         i_key_tmo,
  output logic        o_rng_start,
  input  wire         i_rng_done,
  input  wire         i_rng_tmo,
  output logic        o_vas_start,
  input  wire         i_vas_done,
  input  wire         i_vas_ok,

  // Secret clearing
  output logic        o_zero,
  input  wire         i_zero_done,

  // Buffer
  output logic        o_busy,
  output logic        o_wipe_en,
  output logic [LPARA_WA-1:0] o_wipe_addr,
  output logic [7:0]  o_wipe_strb,
  input  wire         i_buf_err_ovf,
  input  wire         i_buf_err_busy,

  // Error pulse of the AXI port: a burst was answered with SLVERR
  input  wire         i_axi_err
);

  // FSM states of the control block (section 10.1). The 4-bit encoding is binary; the unused
  // encodings 9 to 15 recover to ENUM_ST_CLEAR and raise the fault alarm (DEC-035).
  typedef enum logic [3:0] {
    ENUM_ST_IDLE   = 4'd0,
    ENUM_ST_CHECK  = 4'd1,
    ENUM_ST_KEY    = 4'd2,
    ENUM_ST_RNG    = 4'd3,
    ENUM_ST_RUN    = 4'd4,
    ENUM_ST_VAS    = 4'd5,
    ENUM_ST_RESULT = 4'd6,
    ENUM_ST_CLEAR  = 4'd7,
    ENUM_ST_ERR  = 4'd8
  } ctl_state_type_def;

  // Internal signal declarations
  ctl_state_type_def reg_fsm_ctl_current_state;
  ctl_state_type_def w_fsm_ctl_nxt_state;
  logic              w_state_bad;
  logic [31:0]       w_alg32;
  logic [31:0]       w_op32;

  logic              w_start_ok;
  logic [14:0]       w_alg_cap;
  logic              w_lock_viol;
  logic              w_alg_valid;
  logic              w_ec_group;
  logic [15:0]       w_alg_act16;
  logic [4:0]        w_alg_idx5;
  logic [4:0]        w_slh_idx5;
  logic [4:0]        w_lmots_idx5;
  logic              w_is_ecdsa;
  logic              w_is_mldsa;
  logic              w_is_vrfy;
  logic              w_is_sign;
  logic              w_is_kex;
  logic              w_scrub_now;
  logic              w_run_abort;
  logic              w_scr_sel;
  logic              w_run_ent;
  logic              w_kex_set;
  logic              w_kex_clr;
  logic              w_f_algdis;
  logic              w_f_opuns;
  logic              w_f_badlen;
  logic              w_f_bufovf;
  logic              w_set_bad;
  logic [17:0]       w_len_sig;
  logic [17:0]       w_len_pk;
  logic [17:0]       w_len_res;
  logic [17:0]       w_ots_len;
  logic [17:0]       w_hss_node;
  logic [17:0]       w_hss_lvl_len;
  logic [31:0]       w_sig_end;
  logic [31:0]       w_pk_end;
  logic [31:0]       w_res_end;
  logic              w_ec_group_dec;
  logic              w_is_ecdsa_dec;
  logic              w_is_mldsa_dec;
  logic              w_is_hbs_dec;
  logic              w_is_hbs;
  logic              w_lms_n24;
  logic              w_lms_n24_stg;
  logic [17:0]       w_ots_stg;
  logic [17:0]       w_node_stg;
  logic [17:0]       w_hss_sum_stg;
  logic [17:0]       w_len_sig_stg;
  logic [17:0]       w_len_pk_stg;
  logic [17:0]       w_len_res_stg;
  logic [33:0]       w_msg_lo;
  logic [33:0]       w_msg_lo_stg;
  logic [33:0]       w_msg_end_stg;
  logic [31:0]       w_sig_end_stg;
  logic [31:0]       w_pk_end_stg;
  logic [31:0]       w_res_end_stg;
  logic [4:0]        w_fail;
  logic [4:0]        w_fail_stg;
  logic              w_chk_ok_dec;
  logic [11:0]       w_chk_flag_dec;
  logic              w_chk_last;
  logic              w_chk_abort;
  logic              w_f_kexpend;
  logic              w_wipe_set;
  logic              w_wipe_last;
  logic [31:0]       w_wipe_base;
  logic [31:0]       w_wipe_end;
  logic              w_clr_exit;
  logic              w_res_ev;
  logic              w_chk_pass;
  logic              w_clr_req;
  logic              w_chk_ok;
  logic [11:0]       w_chk_flag;
  logic [31:0]       w_dig_len;
  logic [31:0]       w_min_len;
  logic [33:0]       w_msg_end;
  logic              w_uses_ctx;
  logic              w_uses_ctx_dec;
  logic              w_det;
  logic              w_needs_key;
  logic              w_needs_rng;
  logic              w_vas_en;
  logic [11:0]       w_err_nxt;
  logic              w_sigok_nxt;
  logic              w_ed_nxt;
  logic              w_ml_nxt;
  logic [2:0]        w_inj_rise;
  logic              w_done_ev;
  logic              w_err_ev;
  logic              w_sec_ev;
  logic [11:0]       w_err_pulse;

  logic [14:0]       reg_alg_act;
  logic [14:0]       reg_alg_prev;
  logic              reg_locked;
  logic              reg_log_locked;
  logic [3:0]        reg_run_alg;
  logic [1:0]        reg_run_op;
  logic [1:0]        reg_run_form;
  logic              reg_run_hedged;
  logic [1:0]        reg_run_nonce;
  logic [2:0]        reg_run_hash;
  logic [1:0]        reg_run_hybpol;
  logic [3:0]        reg_run_slh;
  logic [4:0]        reg_run_lmstype;
  logic [3:0]        reg_run_lmots;
  logic [3:0]        reg_run_hsslvl;
  logic [5:0]        reg_run_xmss;
  logic [31:0]       reg_run_len_msg;
  logic [7:0]        reg_run_len_ctx;
  logic [16:0]       reg_run_off_msg;
  logic [16:0]       reg_run_off_sig;
  logic [16:0]       reg_run_off_pk;
  logic [16:0]       reg_run_off_res;
  logic [11:0]       reg_err_flags;
  logic              reg_wipe;
  logic [LPARA_WA-1:0] reg_wipe_addr;
  logic              reg_res_pend;
  logic              reg_done_pend;
  logic              reg_clr_pend;
  logic              reg_scrub;
  logic              reg_kex_pend;
  logic [3:0]        reg_scr_alg;
  logic [16:0]       reg_scr_off;
  logic              reg_raw_ok;
  logic              reg_resvld;
  logic              reg_sigok;
  logic              reg_edok;
  logic              reg_mlok;
  logic [2:0]        reg_inj_prev;
  logic [31:0]       reg_cnt_ops;
  logic [31:0]       reg_cnt_fail;

  // Start acceptance: a start command is taken in IDLE; a disabled IP fails the first check of
  // ENUM_ST_CHECK like any other failing check (section 10.1, designer decision of 2026-11-24).
  // A clear command goes first, a waiting one or one of the same register write: the start of that
  // cycle is refused, so that a pending shared secret is always wiped (REQ-SEC-008).
  assign w_start_ok = (reg_fsm_ctl_current_state == ENUM_ST_IDLE) & i_cmd_start & ~w_clr_req;

  // Clear request: a clear command that arrives while the IP is busy waits in reg_clr_pend, because the
  // CSR bit can be overwritten by a later command, and is taken in the first cycle of ENUM_ST_IDLE.
  assign w_clr_req = i_cmd_clr | reg_clr_pend;

  // Zero-extended copies of the snapshot codes, so that comparisons with the 32-bit LPARA
  // constants have equal widths.
  assign w_alg32 = {28'd0, reg_run_alg};
  assign w_alg_idx5   = {1'b0, reg_run_alg};
  assign w_slh_idx5   = {1'b0, reg_run_slh};
  assign w_lmots_idx5 = {1'b0, reg_run_lmots};
  assign w_op32  = {30'd0, reg_run_op};

  // Algorithm classes of the snapshot: group of the engine, ECDSA, ML-DSA, operation.
  assign w_ec_group_dec = (w_alg32 <= LPARA_ALG_K256);
  assign w_alg_act16 = {1'b0, reg_alg_act};
  assign w_is_ecdsa_dec = (w_alg32 >= LPARA_ALG_P256) & (w_alg32 <= LPARA_ALG_K256);
  assign w_is_mldsa_dec = (w_alg32 >= LPARA_ALG_MLDSA44) & (w_alg32 <= LPARA_ALG_MLDSA87);
  assign w_is_hbs_dec = (w_alg32 >= LPARA_ALG_SLHDSA) & (w_alg32 <= LPARA_ALG_XMSS);
  assign w_is_vrfy  = (w_op32 == LPARA_OP_VRFY);
  assign w_is_sign  = (w_op32 == LPARA_OP_SIGN);
  assign w_is_kex   = (w_op32 == LPARA_OP_KEX);
  assign w_alg_valid = (w_alg32 != LPARA_ALG_RSVD);

  // Digest length selected by dsig_op.hash and the minimum length of the curve (DEC-032).
  always_comb begin : p_com_dig_len
    w_dig_len = 32'd0;
    case ({29'd0, reg_run_hash})
      LPARA_HASH_SHA256:   w_dig_len = LPARA_DIG_32;
      LPARA_HASH_SHA384:   w_dig_len = LPARA_DIG_48;
      LPARA_HASH_SHA512:   w_dig_len = LPARA_DIG_64;
      LPARA_HASH_SHA3_256: w_dig_len = LPARA_DIG_32;
      LPARA_HASH_SHA3_384: w_dig_len = LPARA_DIG_48;
      LPARA_HASH_SHA3_512: w_dig_len = LPARA_DIG_64;
      default:             w_dig_len = 32'd0;
    endcase
  end

  // Minimum digest length of the ECDSA curve: P-256 and secp256k1 32 bytes, P-384 48, P-521 64.
  always_comb begin : p_com_min_len
    w_min_len = LPARA_DIG_32;
    case (w_alg32)
      LPARA_ALG_P384:        w_min_len = LPARA_DIG_48;
      LPARA_ALG_P521:        w_min_len = LPARA_DIG_64;
      default:               w_min_len = LPARA_DIG_32;
    endcase
  end

  // Parameter-set validity of the hash-based algorithms: the code must be below the number of
  // sets and its bit must be set in the mask of the build.
  always_comb begin : p_com_set_bad
    w_set_bad = 1'b0;
    case (w_alg32)
      LPARA_ALG_SLHDSA: begin
        w_set_bad = ({28'd0, reg_run_slh} >= LPARA_SLH_N) | ~PARA_SLHDSA_SETS[w_slh_idx5];
      end
      LPARA_ALG_LMS: begin
        w_set_bad = ({27'd0, reg_run_lmstype} >= LPARA_LMS_N) | ~PARA_LMS_SETS[reg_run_lmstype] |
                    ~PARA_LMOTS_SETS[w_lmots_idx5];
      end
      LPARA_ALG_XMSS: begin
        if ({26'd0, reg_run_xmss} >= LPARA_XMSS_N)
          w_set_bad = 1'b1;
        else if (reg_run_xmss[5] == 1'b0)
          w_set_bad = ~PARA_XMSS_SETS_LO[reg_run_xmss[4:0]];
        else
          w_set_bad = ~PARA_XMSS_SETS_HI[reg_run_xmss[4:0]];
      end
      default: w_set_bad = 1'b0;
    endcase
  end

  // Check 1, IP disabled or algorithm disabled (section 12): the IP enable is 0, or the algorithm
  // is not built or its effective enable bit is 0. A reserved algorithm code is reported as
  // unsupported operation instead (unless the IP is disabled).
  assign w_f_algdis = ~i_ctrl_en |
                      (w_alg_valid & ~(PARA_CAP_ALG[w_alg_idx5] & w_alg_act16[reg_run_alg]));

  // Check 2, unsupported operation: reserved codes, operations and forms that are not built,
  // and parameter sets that are not built.
  always_comb begin : p_com_f_opuns
    w_f_opuns = ~w_alg_valid | w_set_bad;
    case (w_op32)
      LPARA_OP_KGEN: w_f_opuns = w_f_opuns | ~PARA_CAP_KGEN[w_alg_idx5];
      LPARA_OP_SIGN: w_f_opuns = w_f_opuns | ~PARA_CAP_SIGN[w_alg_idx5];
      LPARA_OP_VRFY: w_f_opuns = w_f_opuns | ~PARA_CAP_VRFY[w_alg_idx5];
      LPARA_OP_KEX:  w_f_opuns = w_f_opuns | ~PARA_CAP_KEX[w_alg_idx5];
      default:       w_f_opuns = 1'b1;
    endcase
    case ({30'd0, reg_run_form})
      LPARA_FORM_PURE:    w_f_opuns = w_f_opuns | ~PARA_EN_PURE[0];
      LPARA_FORM_PREHASH: w_f_opuns = w_f_opuns | ~PARA_EN_PREHASH[0];
      default: w_f_opuns = 1'b1;
    endcase
    if (w_is_ecdsa & w_is_sign & (PARA_ECDSA_NONCE == LPARA_NONCE_CSR) & reg_run_nonce[1])
      w_f_opuns = 1'b1;
    if ((w_is_ecdsa | ({30'd0, reg_run_form} == LPARA_FORM_PREHASH)) & (reg_run_hash[2:1] == 2'b11))
      w_f_opuns = 1'b1;
    if (PARA_EN_HYBRID[0] & w_is_vrfy & ((w_alg32 == LPARA_ALG_ED25519) | w_is_mldsa) &
        ({30'd0, reg_run_hybpol} == LPARA_POL_RSVD))
      w_f_opuns = 1'b1;
    // The deterministic ECDSA nonce (RFC 6979) is built for the SHA-2 hashes only.
    if (w_is_ecdsa & w_is_sign & w_det & (reg_run_hash > 3'd2))
      w_f_opuns = 1'b1;
    // Ed25519ph and Ed448ph take the digest PH(M) as the message: only the prehash form exists.
    if (((w_alg32 == LPARA_ALG_ED25519PH) | (w_alg32 == LPARA_ALG_ED448PH)) & ({30'd0, reg_run_form} != LPARA_FORM_PREHASH))
      w_f_opuns = 1'b1;
    // Ed25519, Ed25519ctx and Ed448 sign and verify the message itself: the prehash variants have their own codes.
    if (((w_alg32 <= LPARA_ALG_ED25519CTX) | (w_alg32 == LPARA_ALG_ED448)) & (w_is_sign | w_is_vrfy) &
        ({30'd0, reg_run_form} == LPARA_FORM_PREHASH))
      w_f_opuns = 1'b1;
  end

  // Check 3, bad length: hash shorter than the curve needs, HSS level count outside 1 to 8, and
  // a prehash digest whose length does not match the hash.
  always_comb begin : p_com_f_badlen
    w_f_badlen = 1'b0;
    if (w_is_ecdsa & (w_is_sign | w_is_vrfy) & (w_dig_len < w_min_len))
      w_f_badlen = 1'b1;
    if ((w_alg32 == LPARA_ALG_LMS) & ((reg_run_hsslvl == 4'd0) | ({28'd0, reg_run_hsslvl} > LPARA_HSS_MAX)))
      w_f_badlen = 1'b1;
    // Key generation has no message: only signing and verification check the digest length.
    if (({30'd0, reg_run_form} == LPARA_FORM_PREHASH) & (w_is_sign | w_is_vrfy)) begin
      if ((w_is_ecdsa | w_is_mldsa | (w_alg32 == LPARA_ALG_SLHDSA)) & (reg_run_len_msg != w_dig_len))
        w_f_badlen = 1'b1;
      if (((w_alg32 == LPARA_ALG_ED25519PH) | (w_alg32 == LPARA_ALG_ED448PH)) &
          (reg_run_len_msg != LPARA_DIG_64))
        w_f_badlen = 1'b1;
    end
  end

  // LM-OTS signature bytes of the LM-OTS type (type code, C and p chains) and node bytes h n + 24 + n
  // of one HSS level: one LMS signature has 8 more bytes, one LMS public key has 24 + n bytes.
  always_comb begin : p_com_hss_len
    w_ots_len = 18'd0;
    case (reg_run_lmots)
      4'd0, 4'd8:  w_ots_len = 18'd8516;
      4'd1, 4'd9:  w_ots_len = 18'd4292;
      4'd2, 4'd10: w_ots_len = 18'd2180;
      4'd3, 4'd11: w_ots_len = 18'd1124;
      4'd4, 4'd12: w_ots_len = 18'd4828;
      4'd5, 4'd13: w_ots_len = 18'd2452;
      4'd6, 4'd14: w_ots_len = 18'd1252;
      default:     w_ots_len = 18'd652;
    endcase
    w_hss_node = 18'd0;
    case (reg_run_lmstype)
      5'd0, 5'd10: w_hss_node = 18'd216;
      5'd1, 5'd11: w_hss_node = 18'd376;
      5'd2, 5'd12: w_hss_node = 18'd536;
      5'd3, 5'd13: w_hss_node = 18'd696;
      5'd4, 5'd14: w_hss_node = 18'd856;
      5'd5, 5'd15: w_hss_node = 18'd168;
      5'd6, 5'd16: w_hss_node = 18'd288;
      5'd7, 5'd17: w_hss_node = 18'd408;
      5'd8, 5'd18: w_hss_node = 18'd528;
      default:     w_hss_node = 18'd648;
    endcase
  end

  // One HSS level: LMS signature and LMS public key; the last level has no public key.
  assign w_hss_lvl_len = w_ots_stg + w_node_stg + 18'd8;

  // LMS types 5 to 9 and 15 to 19 have n = 24, the others n = 32: the public key has 52 or 60 bytes.
  assign w_lms_n24 = ((reg_run_lmstype >= 5'd5) & (reg_run_lmstype <= 5'd9)) | (reg_run_lmstype >= 5'd15);

  // Signature and public-key bytes of the algorithm and parameter set (section 10.2). The checks
  // before this one reject the codes that are reserved or not built.
  always_comb begin : p_com_reg_len
    w_len_sig = 18'd64;
    w_len_pk  = 18'd32;
    case (w_alg32)
      LPARA_ALG_ED448, LPARA_ALG_ED448PH: begin
        w_len_sig = 18'd114;
        w_len_pk  = 18'd57;
      end
      LPARA_ALG_P256, LPARA_ALG_K256: w_len_pk = 18'd64;
      LPARA_ALG_P384: begin
        w_len_sig = 18'd96;
        w_len_pk  = 18'd96;
      end
      LPARA_ALG_P521: begin
        w_len_sig = 18'd132;
        w_len_pk  = 18'd132;
      end
      LPARA_ALG_MLDSA44: begin
        w_len_sig = 18'd2420;
        w_len_pk  = 18'd1312;
      end
      LPARA_ALG_MLDSA65: begin
        w_len_sig = 18'd3309;
        w_len_pk  = 18'd1952;
      end
      LPARA_ALG_MLDSA87: begin
        w_len_sig = 18'd4627;
        w_len_pk  = 18'd2592;
      end
      LPARA_ALG_SLHDSA: begin
        case (reg_run_slh)
          4'd0, 4'd6: w_len_sig = 18'd7856;
          4'd1, 4'd7: w_len_sig = 18'd17088;
          4'd2, 4'd8: w_len_sig = 18'd16224;
          4'd3, 4'd9: w_len_sig = 18'd35664;
          4'd4, 4'd10: w_len_sig = 18'd29792;
          4'd5, 4'd11: w_len_sig = 18'd49856;
          default: w_len_sig = 18'd7856;
        endcase
        case (reg_run_slh)
          4'd2, 4'd3, 4'd8, 4'd9:   w_len_pk = 18'd48;
          4'd4, 4'd5, 4'd10, 4'd11: w_len_pk = 18'd64;
          default:                  w_len_pk = 18'd32;
        endcase
      end
      LPARA_ALG_LMS: begin
        // all levels, plus the 8 bytes of the level count and the message number, less one public key
        w_len_pk  = w_lms_n24 ? 18'd52 : 18'd60;
        w_len_sig = w_hss_sum_stg + 18'd8 - (w_lms_n24_stg ? 18'd52 : 18'd60);
      end
      LPARA_ALG_XMSS: begin
        case (reg_run_xmss)
          6'd0, 6'd6: w_len_sig = 18'd2500;
          6'd1, 6'd7: w_len_sig = 18'd1492;
          6'd2, 6'd8: w_len_sig = 18'd2692;
          6'd3, 6'd9: w_len_sig = 18'd1636;
          6'd4, 6'd10: w_len_sig = 18'd2820;
          6'd5, 6'd11: w_len_sig = 18'd1732;
          6'd12, 6'd28: w_len_sig = 18'd4963;
          6'd13, 6'd29: w_len_sig = 18'd2955;
          6'd14, 6'd30: w_len_sig = 18'd9251;
          6'd15, 6'd31: w_len_sig = 18'd5403;
          6'd16, 6'd32: w_len_sig = 18'd5605;
          6'd17, 6'd33: w_len_sig = 18'd3437;
          6'd18, 6'd34: w_len_sig = 18'd9893;
          6'd19, 6'd35: w_len_sig = 18'd5885;
          6'd20, 6'd36: w_len_sig = 18'd18469;
          6'd21, 6'd37: w_len_sig = 18'd10781;
          6'd22, 6'd38: w_len_sig = 18'd8392;
          6'd23, 6'd39: w_len_sig = 18'd5144;
          6'd24, 6'd40: w_len_sig = 18'd14824;
          6'd25, 6'd41: w_len_sig = 18'd8816;
          6'd26, 6'd42: w_len_sig = 18'd27688;
          6'd27, 6'd43: w_len_sig = 18'd16160;
          default: w_len_sig = 18'd2500;
        endcase
        case (reg_run_xmss)
          6'd1, 6'd3, 6'd5, 6'd7, 6'd9, 6'd11, 6'd13, 6'd15, 6'd17, 6'd19, 6'd21, 6'd23,
          6'd25, 6'd27, 6'd29, 6'd31, 6'd33, 6'd35, 6'd37, 6'd39, 6'd41, 6'd43: w_len_pk = 18'd52;
          default: w_len_pk = 18'd68;
        endcase
      end
      default: begin
        w_len_sig = 18'd64;
        w_len_pk  = 18'd32;
      end
    endcase
  end

  // Result bytes: signature, public key, or the shared secret (one coordinate; 56 bytes for X448).
  always_comb begin : p_com_res_len
    w_len_res = w_len_pk_stg;
    if (w_is_sign)
      w_len_res = w_len_sig_stg;
    else if (w_is_kex) begin
      case (w_alg32)
        LPARA_ALG_ED448: w_len_res = 18'd56;
        LPARA_ALG_P384:  w_len_res = 18'd48;
        LPARA_ALG_P521:  w_len_res = 18'd66;
        default:         w_len_res = 18'd32;
      endcase
    end
  end

  // Check 4, buffer overflow: every region that the operation uses must lie inside the buffer: the
  // message or digest, the signature and public key of a verification, the peer key of a key
  // agreement, and the result of the other operations.
  // The context of the algorithms that use one lies right after the message (ASM-020).
  assign w_uses_ctx_dec = ((w_alg32 >= LPARA_ALG_ED25519CTX) & (w_alg32 <= LPARA_ALG_ED448PH)) | w_is_mldsa | (w_alg32 == LPARA_ALG_SLHDSA);
  assign w_msg_lo   = {2'b00, reg_run_len_msg} + {17'd0, reg_run_off_msg};
  assign w_msg_end  = w_msg_lo_stg + (w_uses_ctx ? {26'd0, reg_run_len_ctx} : 34'd0);
  assign w_sig_end  = {15'd0, reg_run_off_sig} + {14'd0, w_len_sig_stg};
  assign w_pk_end   = {15'd0, reg_run_off_pk} + {14'd0, w_len_pk_stg};
  assign w_res_end  = {15'd0, reg_run_off_res} + {14'd0, w_len_res_stg};
  assign w_f_bufovf = (w_msg_end_stg > {2'b00, PARA_BUF_BYTES}) |
                      (w_is_vrfy & (w_sig_end_stg > PARA_BUF_BYTES)) |
                      ((w_is_vrfy | w_is_kex) & (w_pk_end_stg > PARA_BUF_BYTES)) |
                      (~w_is_vrfy & (w_res_end_stg > PARA_BUF_BYTES));

  // Check 5, shared secret pending: a second key agreement is refused until the clear command has
  // wiped the first secret, because the control block keeps one result offset for the wipe.
  assign w_f_kexpend = w_is_kex & reg_kex_pend;

  // Failing checks in the order of section 10.1, the first check in the highest bit.
  assign w_fail = {w_f_algdis, w_f_opuns, w_f_badlen, w_f_bufovf, w_f_kexpend};

  // Check result: the first failing check gives its flag.
  always_comb begin : p_com_chk
    w_chk_ok_dec   = 1'b0;
    w_chk_flag_dec = 12'd0;
    casez (w_fail_stg)
      5'b1????: w_chk_flag_dec = LPARA_ERRF_ALGDIS[11:0];
      5'b01???: w_chk_flag_dec = LPARA_ERRF_OPUNS[11:0];
      5'b001??: w_chk_flag_dec = LPARA_ERRF_BADLEN[11:0];
      5'b0001?: w_chk_flag_dec = LPARA_ERRF_BUFOVF[11:0];
      5'b00001: w_chk_flag_dec = LPARA_ERRF_BUSYCMD[11:0];
      default: w_chk_ok_dec = 1'b1;
    endcase
  end

  // Register stages of the checks. With PARA_PIPE 0 there is none and ENUM_ST_CHECK lasts one cycle.
  // With PARA_PIPE 1 the results pass, one stage per cycle, through: classes and table values, bytes of
  // one HSS level, two partial products, bytes of all levels, signature and key length, result length,
  // end addresses, failing checks, decision. The operation snapshot is stable from the first cycle of
  // ENUM_ST_CHECK to the end of the operation, so the stages need no enable, and the end address of the
  // result stays valid for the wipe. The state lasts until the decision is there; an abort command ends
  // it, because the command bit is consumed in the cycle in which it is seen.
  generate
    if (PARA_PIPE == 32'd0) begin : g_chk_comb
      // Single-cycle checks: every stage is a wire.
      assign w_ec_group    = w_ec_group_dec;
      assign w_is_ecdsa    = w_is_ecdsa_dec;
      assign w_is_mldsa    = w_is_mldsa_dec;
      assign w_is_hbs      = w_is_hbs_dec;
      assign w_uses_ctx    = w_uses_ctx_dec;
      assign w_lms_n24_stg = w_lms_n24;
      assign w_ots_stg     = w_ots_len;
      assign w_node_stg    = w_hss_node;
      assign w_hss_sum_stg = w_hss_lvl_len * {14'd0, reg_run_hsslvl};
      assign w_len_sig_stg = w_len_sig;
      assign w_len_pk_stg  = w_len_pk;
      assign w_len_res_stg = w_len_res;
      assign w_msg_lo_stg  = w_msg_lo;
      assign w_msg_end_stg = w_msg_end;
      assign w_sig_end_stg = w_sig_end;
      assign w_pk_end_stg  = w_pk_end;
      assign w_res_end_stg = w_res_end;
      assign w_fail_stg    = w_fail;
      assign w_chk_ok      = w_chk_ok_dec;
      assign w_chk_flag    = w_chk_flag_dec;
      assign w_chk_last    = 1'b1;
      assign w_chk_abort   = 1'b0;
    end else begin : g_chk_pipe
      logic        reg_ec_group;
      logic        reg_is_ecdsa;
      logic        reg_is_mldsa;
      logic        reg_is_hbs;
      logic        reg_uses_ctx;
      logic        reg_lms_n24;
      logic [17:0]  reg_ots;
      logic [17:0]  reg_node;
      logic [33:0]  reg_msg_lo;
      logic [33:0]  reg_msg_end;
      logic [17:0]  reg_lvl;
      logic [17:0]  reg_hss_a;
      logic [17:0]  reg_hss_b;
      logic [17:0]  reg_hss_sum;
      logic [17:0]  reg_len_sig;
      logic [17:0]  reg_len_pk;
      logic [17:0]  reg_len_res;
      logic [31:0]  reg_sig_end;
      logic [31:0]  reg_pk_end;
      logic [31:0]  reg_res_end;
      logic [4:0]   reg_fail;
      logic        reg_chk_ok;
      logic [11:0]  reg_chk_flag;
      logic [3:0]   reg_chk_cnt;
      logic [17:0] w_hss_a;
      logic [17:0] w_hss_b;

      // Product of the bytes of one HSS level and the number of levels: bits 1:0 and bits 3:2 of the
      // number of levels give one partial product each.
      assign w_hss_a = (reg_run_hsslvl[0] ? reg_lvl : 18'd0) + (reg_run_hsslvl[1] ? {reg_lvl[16:0], 1'b0} : 18'd0);
      assign w_hss_b = (reg_run_hsslvl[2] ? {reg_lvl[15:0], 2'b00} : 18'd0) +
                       (reg_run_hsslvl[3] ? {reg_lvl[14:0], 3'b000} : 18'd0);

      // Stages of the checks and the cycle counter of ENUM_ST_CHECK.
      always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_chk
        if (!i_rst_n_core) begin
          reg_ec_group  <= 1'b0;
          reg_is_ecdsa  <= 1'b0;
          reg_is_mldsa  <= 1'b0;
          reg_is_hbs    <= 1'b0;
          reg_uses_ctx  <= 1'b0;
          reg_lms_n24   <= 1'b0;
          reg_ots       <= 18'd0;
          reg_node      <= 18'd0;
          reg_msg_lo    <= 34'd0;
          reg_msg_end   <= 34'd0;
          reg_lvl       <= 18'd0;
          reg_hss_a     <= 18'd0;
          reg_hss_b     <= 18'd0;
          reg_hss_sum   <= 18'd0;
          reg_len_sig   <= 18'd0;
          reg_len_pk    <= 18'd0;
          reg_len_res   <= 18'd0;
          reg_sig_end   <= 32'd0;
          reg_pk_end    <= 32'd0;
          reg_res_end   <= 32'd0;
          reg_fail      <= 5'd0;
          reg_chk_ok    <= 1'b0;
          reg_chk_flag  <= 12'd0;
          reg_chk_cnt   <= 4'd0;
        end
        else begin
          reg_ec_group  <= w_ec_group_dec;
          reg_is_ecdsa  <= w_is_ecdsa_dec;
          reg_is_mldsa  <= w_is_mldsa_dec;
          reg_is_hbs    <= w_is_hbs_dec;
          reg_uses_ctx  <= w_uses_ctx_dec;
          reg_lms_n24   <= w_lms_n24;
          reg_ots       <= w_ots_len;
          reg_node      <= w_hss_node;
          reg_msg_lo    <= w_msg_lo;
          reg_msg_end   <= w_msg_end;
          reg_lvl       <= w_hss_lvl_len;
          reg_hss_a     <= w_hss_a;
          reg_hss_b     <= w_hss_b;
          reg_hss_sum   <= reg_hss_a + reg_hss_b;
          reg_len_sig   <= w_len_sig;
          reg_len_pk    <= w_len_pk;
          reg_len_res   <= w_len_res;
          reg_sig_end   <= w_sig_end;
          reg_pk_end    <= w_pk_end;
          reg_res_end   <= w_res_end;
          reg_fail      <= w_fail;
          reg_chk_ok    <= w_chk_ok_dec;
          reg_chk_flag  <= w_chk_flag_dec;
          if (reg_fsm_ctl_current_state == ENUM_ST_CHECK)
            reg_chk_cnt <= reg_chk_cnt + 4'd1;
          else
            reg_chk_cnt <= 4'd0;
        end
      end

      // Multi-cycle checks: every stage is a register.
      assign w_ec_group    = reg_ec_group;
      assign w_is_ecdsa    = reg_is_ecdsa;
      assign w_is_mldsa    = reg_is_mldsa;
      assign w_is_hbs      = reg_is_hbs;
      assign w_uses_ctx    = reg_uses_ctx;
      assign w_lms_n24_stg = reg_lms_n24;
      assign w_ots_stg     = reg_ots;
      assign w_node_stg    = reg_node;
      assign w_hss_sum_stg = reg_hss_sum;
      assign w_len_sig_stg = reg_len_sig;
      assign w_len_pk_stg  = reg_len_pk;
      assign w_len_res_stg = reg_len_res;
      assign w_msg_lo_stg  = reg_msg_lo;
      assign w_msg_end_stg = reg_msg_end;
      assign w_sig_end_stg = reg_sig_end;
      assign w_pk_end_stg  = reg_pk_end;
      assign w_res_end_stg = reg_res_end;
      assign w_fail_stg    = reg_fail;
      assign w_chk_ok      = reg_chk_ok;
      assign w_chk_flag    = reg_chk_flag;
      assign w_chk_last    = (reg_chk_cnt == LPARA_CHK_LAST[3:0]);
      assign w_chk_abort   = i_cmd_abort;
    end
  endgenerate

  // Needs of the operation (DEC-031): the key for signing and key generation; random bytes for
  // a random ECDSA nonce, hedged ML-DSA signing and masked engines.
  assign w_needs_key = (w_op32 == LPARA_OP_KGEN) | w_is_sign | w_is_kex;
  assign w_needs_rng = (w_is_ecdsa & w_is_sign & ((PARA_ECDSA_NONCE == 32'd0) |
                        ((PARA_ECDSA_NONCE == LPARA_NONCE_CSR) & ~reg_run_nonce[0]))) |
                       (w_is_mldsa & w_is_sign & reg_run_hedged) |
                       (PARA_EN_DPA_EC[0] & w_ec_group) | (PARA_EN_DPA_PQ[0] & w_is_mldsa);
  // Deterministic ECDSA nonce: PARA_ECDSA_NONCE 1, or 2 with dsig_op.nonce bit 0.
  assign w_det = (PARA_ECDSA_NONCE == 32'd1) | ((PARA_ECDSA_NONCE == LPARA_NONCE_CSR) & reg_run_nonce[0]);
  // Verify-after-sign runs only after a signing operation, and only when it is built.
  assign w_vas_en    = PARA_EN_VAS[0] & w_is_sign;

  // Error flags of the transition into ENUM_ST_ERR; the engine flags are forwarded, with the
  // invalid-point flag when the engine gives none (ASM-015).
  always_comb begin : p_com_err_nxt
    w_err_nxt = 12'd0;
    case (reg_fsm_ctl_current_state)
      ENUM_ST_CHECK: w_err_nxt = w_chk_flag;
      ENUM_ST_KEY:   w_err_nxt = LPARA_ERRF_KEYTMO[11:0];
      ENUM_ST_RNG:   w_err_nxt = LPARA_ERRF_ENTTMO[11:0];
      ENUM_ST_VAS:   w_err_nxt = LPARA_ERRF_VASMIS[11:0];
      ENUM_ST_RUN:   w_err_nxt = (i_eng_err_flags == 12'd0) ? LPARA_ERRF_BADPT[11:0] : i_eng_err_flags;
      default:       w_err_nxt = 12'd0;
    endcase
  end

  // Part 1, sequential: the current state of the control FSM.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_fsm_ctl
    if (!i_rst_n_core)
      reg_fsm_ctl_current_state <= ENUM_ST_IDLE;
    else
      reg_fsm_ctl_current_state <= w_fsm_ctl_nxt_state;
  end

  // Part 2, combinational: next state. An abort command has priority in KEY, RNG, RUN and VAS, but
  // it does not stop the scrub run in RUN. A clear command in ENUM_ST_IDLE enters ENUM_ST_CLEAR so
  // that the secret state is cleared (10.1). ENUM_ST_RESULT and ENUM_ST_ERR last one cycle,
  // ENUM_ST_CHECK too with PARA_PIPE 0. An unused encoding goes to ENUM_ST_CLEAR.
  always_comb begin : p_com_fsm_nxt
    w_fsm_ctl_nxt_state = reg_fsm_ctl_current_state;
    w_state_bad         = 1'b0;
    case (reg_fsm_ctl_current_state)
      ENUM_ST_IDLE: begin
        casez ({w_start_ok, w_clr_req})
          2'b1?:   w_fsm_ctl_nxt_state = ENUM_ST_CHECK;
          2'b01: begin
            if (w_scrub_now)
              w_fsm_ctl_nxt_state = ENUM_ST_RUN;
            else
              w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
          end
          default: w_fsm_ctl_nxt_state = ENUM_ST_IDLE;
        endcase
      end
      ENUM_ST_CHECK: begin
        casez ({w_chk_abort, w_chk_last, w_chk_ok, w_needs_key, w_needs_rng})
          5'b1????: w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
          5'b00???: w_fsm_ctl_nxt_state = ENUM_ST_CHECK;
          5'b010??: w_fsm_ctl_nxt_state = ENUM_ST_ERR;
          5'b0111?: w_fsm_ctl_nxt_state = ENUM_ST_KEY;
          5'b01101: w_fsm_ctl_nxt_state = ENUM_ST_RNG;
          default:  w_fsm_ctl_nxt_state = ENUM_ST_RUN;
        endcase
      end
      ENUM_ST_KEY: begin
        casez ({i_cmd_abort, i_key_tmo, i_key_done, w_needs_rng})
          4'b1???: w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
          4'b01??: w_fsm_ctl_nxt_state = ENUM_ST_ERR;
          4'b0011: w_fsm_ctl_nxt_state = ENUM_ST_RNG;
          4'b0010: w_fsm_ctl_nxt_state = ENUM_ST_RUN;
          default: w_fsm_ctl_nxt_state = ENUM_ST_KEY;
        endcase
      end
      ENUM_ST_RNG: begin
        casez ({i_cmd_abort, i_rng_tmo, i_rng_done})
          3'b1??:  w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
          3'b01?:  w_fsm_ctl_nxt_state = ENUM_ST_ERR;
          3'b001:  w_fsm_ctl_nxt_state = ENUM_ST_RUN;
          default: w_fsm_ctl_nxt_state = ENUM_ST_RNG;
        endcase
      end
      ENUM_ST_RUN: begin
        // the wipe run of the clear command is never followed by the verify-after-sign check
        casez ({w_run_abort, i_eng_err, i_eng_done, w_vas_en & ~reg_scrub})
          4'b1???: w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
          4'b01??: begin
            if (reg_scrub)
              w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
            else
              w_fsm_ctl_nxt_state = ENUM_ST_ERR;
          end
          4'b0011: w_fsm_ctl_nxt_state = ENUM_ST_VAS;
          4'b0010: begin
            if (reg_scrub)
              w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
            else
              w_fsm_ctl_nxt_state = ENUM_ST_RESULT;
          end
          default: w_fsm_ctl_nxt_state = ENUM_ST_RUN;
        endcase
      end
      ENUM_ST_VAS: begin
        casez ({i_cmd_abort, i_vas_done, i_vas_ok})
          3'b1??:  w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
          3'b011:  w_fsm_ctl_nxt_state = ENUM_ST_RESULT;
          3'b010:  w_fsm_ctl_nxt_state = ENUM_ST_ERR;
          default: w_fsm_ctl_nxt_state = ENUM_ST_VAS;
        endcase
      end
      ENUM_ST_RESULT: w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
      ENUM_ST_ERR:  w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
      ENUM_ST_CLEAR: begin
        if (w_clr_exit)
          w_fsm_ctl_nxt_state = ENUM_ST_IDLE;
      end
      default: begin
        w_fsm_ctl_nxt_state = ENUM_ST_CLEAR;
        w_state_bad         = 1'b1;
      end
    endcase
  end

  // Scrub of the shared secret of a key agreement: the clear command in IDLE with a secret pending
  // runs the scrub program of the elliptic-curve engine on the saved algorithm and result offset,
  // and then clears like a normal clear command. The operation snapshot is not used or changed.
  assign w_scrub_now = PARA_KEX_WIPE[0] & (reg_fsm_ctl_current_state == ENUM_ST_IDLE) & w_clr_req & reg_kex_pend;
  assign w_scr_sel   = reg_scrub | w_scrub_now;
  // Abort of an operation in ENUM_ST_RUN. The scrub run is not an operation: an abort command does
  // not stop it, so that the secret is gone when busy falls after a clear command.
  assign w_run_abort = i_cmd_abort & ~reg_scrub;
  assign w_run_ent   = (w_fsm_ctl_nxt_state == ENUM_ST_RUN) & (reg_fsm_ctl_current_state != ENUM_ST_RUN);
  assign w_kex_set   = PARA_KEX_WIPE[0] & w_run_ent & w_is_kex & ~w_scr_sel;
  assign w_kex_clr   = PARA_KEX_WIPE[0] & (reg_fsm_ctl_current_state == ENUM_ST_RUN) & reg_scrub & i_eng_done;

  // Wipe of an unverified signature: when the verify-after-sign check fails, or an abort ends a signing
  // operation that would be checked, the result area is overwritten with zeros, one word in each cycle
  // of ENUM_ST_CLEAR. The engines are cleared in that state and do not write.
  assign w_wipe_set  = w_vas_en & ~reg_scrub &
                       (((reg_fsm_ctl_current_state == ENUM_ST_RUN) & i_cmd_abort) |
                        ((reg_fsm_ctl_current_state == ENUM_ST_VAS) & (i_cmd_abort | (i_vas_done & ~i_vas_ok))));
  assign w_wipe_base = 32'({reg_wipe_addr, 3'd0});
  assign w_wipe_end  = w_wipe_base + 32'd8;
  assign w_wipe_last = (w_wipe_end >= w_res_end_stg);
  assign o_wipe_en   = reg_wipe & (reg_fsm_ctl_current_state == ENUM_ST_CLEAR);
  assign o_wipe_addr = reg_wipe_addr;

  // Byte strobes of the wipe: only the bytes of the result area, not their neighbors in the word.
  always_comb begin : p_com_wipe_strb
    o_wipe_strb = 8'd0;
    for (int idx = 0; idx < 8; idx++)
      o_wipe_strb[idx] = ((w_wipe_base + 32'(idx)) >= {15'd0, reg_run_off_res}) & ((w_wipe_base + 32'(idx)) < w_res_end_stg);
  end

  // End of ENUM_ST_CLEAR: every block is cleared and the wipe is finished. The buffer is readable from
  // the next cycle, so the done event and the result flags belong to this cycle.
  assign w_clr_exit = (reg_fsm_ctl_current_state == ENUM_ST_CLEAR) & i_zero_done & ~reg_wipe;
  // A waiting clear command discards the result: no result flag and no done event.
  assign w_res_ev   = w_clr_exit & reg_res_pend & ~w_clr_req;
  // The operation has passed all checks: its last cycle of ENUM_ST_CHECK.
  assign w_chk_pass = (reg_fsm_ctl_current_state == ENUM_ST_CHECK) & w_chk_last & w_chk_ok & ~w_chk_abort;

  // Wipe counter and the events and the clear command that wait for the end of ENUM_ST_CLEAR.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_wipe
    if (!i_rst_n_core) begin
      reg_wipe      <= 1'b0;
      reg_wipe_addr <= '0;
      reg_res_pend  <= 1'b0;
      reg_done_pend <= 1'b0;
      reg_clr_pend  <= 1'b0;
    end
    else begin
      if (reg_fsm_ctl_current_state == ENUM_ST_IDLE)
        reg_clr_pend <= 1'b0;
      else if (i_cmd_clr)
        reg_clr_pend <= 1'b1;
      if (w_wipe_set) begin
        reg_wipe      <= 1'b1;
        reg_wipe_addr <= reg_run_off_res[3 +: LPARA_WA];
      end
      else if (o_wipe_en) begin
        reg_wipe      <= ~w_wipe_last;
        reg_wipe_addr <= reg_wipe_addr + 1'b1;
      end
      if (w_state_bad | w_clr_exit) begin
        reg_res_pend  <= 1'b0;
        reg_done_pend <= 1'b0;
      end
      else if (reg_fsm_ctl_current_state == ENUM_ST_RESULT) begin
        reg_res_pend  <= 1'b1;
        reg_done_pend <= 1'b1;
      end
      else if (reg_fsm_ctl_current_state == ENUM_ST_ERR)
        reg_done_pend <= 1'b1;
    end
  end

  // Part 3, combinational: handshake outputs. Each start pulse is the entry into its state; the
  // clearing request and the busy level follow the current state; busy stays 1 without a gap while a
  // clear command waits.
  always_comb begin : p_com_fsm_out
    o_key_start = 1'b0;
    o_rng_start = 1'b0;
    o_vas_start = 1'b0;
    o_eng_start = 3'd0;
    o_zero      = 1'b0;
    o_busy      = 1'b1;
    case (reg_fsm_ctl_current_state)
      ENUM_ST_IDLE: o_busy = reg_clr_pend;
      ENUM_ST_CLEAR: o_zero = 1'b1;
      default: o_busy = 1'b1;
    endcase
    if ((w_fsm_ctl_nxt_state == ENUM_ST_KEY) & (reg_fsm_ctl_current_state != ENUM_ST_KEY))
      o_key_start = 1'b1;
    if ((w_fsm_ctl_nxt_state == ENUM_ST_RNG) & (reg_fsm_ctl_current_state != ENUM_ST_RNG))
      o_rng_start = 1'b1;
    if ((w_fsm_ctl_nxt_state == ENUM_ST_VAS) & (reg_fsm_ctl_current_state != ENUM_ST_VAS))
      o_vas_start = 1'b1;
    if (w_run_ent) begin
      o_eng_start[0] = w_ec_group | w_scr_sel;
      o_eng_start[1] = w_is_mldsa & ~w_scr_sel;
      o_eng_start[2] = w_is_hbs & ~w_scr_sel;
    end
  end

  // Command consumption: each command bit is cleared by hardware in the cycle in which the
  // control block sees it, so the FSM sees a one-cycle pulse.
  assign o_cmd_start_clr = i_cmd_start;
  assign o_cmd_abort_clr = i_cmd_abort;
  assign o_cmd_clr_clr   = i_cmd_clr;
  assign o_lock_req_clr  = i_lock_req;
  assign o_log_lock_clr  = i_log_lock_req;

  // Algorithm enable follow-up and lock: the effective enables follow the CSR bits, masked by the
  // built algorithms, until the lock request is seen; then they are held (DEC-034). The lock
  // violation is a change of the CSR bits after the lock that differs from the held value.
  assign w_alg_cap   = i_alg_en & PARA_CAP_ALG[14:0];
  assign w_lock_viol = reg_locked & (w_alg_cap != reg_alg_prev) & (w_alg_cap != reg_alg_act);

  // Held enables and lock: the effective enables follow the CSR until the lock request sets the
  // lock flag; the previous value feeds the violation detector. All state is reset to zero.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_lock
    if (!i_rst_n_core) begin
      reg_alg_act  <= 15'd0;
      reg_alg_prev <= 15'd0;
      reg_locked   <= 1'b0;
    end
    else begin
      reg_alg_prev <= w_alg_cap;
      if (~reg_locked)
        reg_alg_act <= w_alg_cap;
      if (i_lock_req & PARA_EN_LOCK[0])
        reg_locked <= 1'b1;
    end
  end

  // Scrub state: saved algorithm and offset of the last key agreement, pending flag, run flag.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_scrub
    if (!i_rst_n_core) begin
      reg_scrub    <= 1'b0;
      reg_kex_pend <= 1'b0;
      reg_scr_alg  <= 4'd0;
      reg_scr_off  <= 17'd0;
    end
    else begin
      if (w_scrub_now)
        reg_scrub <= 1'b1;
      else if (reg_fsm_ctl_current_state == ENUM_ST_CLEAR)
        reg_scrub <= 1'b0;
      if (w_kex_set) begin
        reg_kex_pend <= 1'b1;
        reg_scr_alg  <= reg_run_alg;
        reg_scr_off  <= reg_run_off_res;
      end
      else if (w_kex_clr)
        reg_kex_pend <= 1'b0;
    end
  end

  // Snapshot of the operation: the fields are copied when the start command is accepted, so that
  // a later change of the CSR has no effect on the running operation.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_run
    if (!i_rst_n_core) begin
      reg_run_alg     <= 4'd0;
      reg_run_op      <= 2'd0;
      reg_run_form    <= 2'd0;
      reg_run_hedged  <= 1'b0;
      reg_run_nonce   <= 2'd0;
      reg_run_hash    <= 3'd0;
      reg_run_hybpol  <= 2'd0;
      reg_run_slh     <= 4'd0;
      reg_run_lmstype <= 5'd0;
      reg_run_lmots   <= 4'd0;
      reg_run_hsslvl  <= 4'd0;
      reg_run_xmss    <= 6'd0;
      reg_run_len_msg <= 32'd0;
      reg_run_len_ctx <= 8'd0;
      reg_run_off_msg <= 17'd0;
      reg_run_off_sig <= 17'd0;
      reg_run_off_pk  <= 17'd0;
      reg_run_off_res <= 17'd0;
    end
    else if (w_start_ok) begin
      reg_run_alg     <= i_op_alg;
      reg_run_op      <= i_op_op;
      reg_run_form    <= i_op_form;
      reg_run_hedged  <= i_op_hedged;
      reg_run_nonce   <= i_op_nonce;
      reg_run_hash    <= i_op_hash;
      reg_run_hybpol  <= i_op_hybpol;
      reg_run_slh     <= i_set_slh;
      reg_run_lmstype <= i_set_lmstype;
      reg_run_lmots   <= i_set_lmots;
      reg_run_hsslvl  <= i_set_hsslvl;
      reg_run_xmss    <= i_set_xmss;
      reg_run_len_msg <= i_len_msg;
      reg_run_len_ctx <= i_len_ctx;
      reg_run_off_msg <= i_off_msg;
      reg_run_off_sig <= i_off_sig;
      reg_run_off_pk  <= i_off_pk;
      reg_run_off_res <= i_off_res;
    end
  end

  // Hybrid policy (DEC-030): the result of the Ed25519 or ML-DSA verification that just ended
  // replaces its latched flag; sigok is then the policy of both flags. Other verifications and
  // builds without hybrid return the raw result.
  assign w_ed_nxt    = (w_alg32 == LPARA_ALG_ED25519) ? reg_raw_ok : reg_edok;
  assign w_ml_nxt    = w_is_mldsa ? reg_raw_ok : reg_mlok;

  // Policy result: the raw verification result, or the policy of the latched flags in a hybrid
  // build for Ed25519 and ML-DSA verifications.
  always_comb begin : p_com_sigok
    w_sigok_nxt = reg_raw_ok;
    if (PARA_EN_HYBRID[0] & ((w_alg32 == LPARA_ALG_ED25519) | w_is_mldsa)) begin
      case ({30'd0, reg_run_hybpol})
        LPARA_POL_BOTH: w_sigok_nxt = w_ed_nxt & w_ml_nxt;
        LPARA_POL_ED:   w_sigok_nxt = w_ed_nxt;
        LPARA_POL_ML:   w_sigok_nxt = w_ml_nxt;
        default:        w_sigok_nxt = 1'b0;
      endcase
    end
  end

  // Result registers: the raw engine result is latched when the engine is done; the result flags
  // are set at the end of ENUM_ST_CLEAR after a result and cleared at a new start or by the clear command in IDLE.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_res
    if (!i_rst_n_core) begin
      reg_raw_ok    <= 1'b0;
      reg_resvld    <= 1'b0;
      reg_sigok     <= 1'b0;
      reg_edok      <= 1'b0;
      reg_mlok      <= 1'b0;
      reg_err_flags <= 12'd0;
    end
    else begin
      if (i_eng_done)
        reg_raw_ok <= i_eng_sigok;
      if (w_fsm_ctl_nxt_state == ENUM_ST_ERR)
        reg_err_flags <= w_err_nxt;
      else
        reg_err_flags <= 12'd0;
      casez ({(reg_fsm_ctl_current_state == ENUM_ST_IDLE) & w_clr_req,
              w_chk_pass,
              w_res_ev})
        3'b1??: begin
          reg_resvld <= 1'b0;
          reg_sigok  <= 1'b0;
          reg_edok   <= 1'b0;
          reg_mlok   <= 1'b0;
        end
        3'b01?: begin
          reg_resvld <= 1'b0;
          reg_sigok  <= 1'b0;
        end
        3'b001: begin
          reg_resvld <= 1'b1;
          if (w_is_vrfy) begin
            reg_sigok <= w_sigok_nxt;
            if (PARA_EN_HYBRID[0]) begin
              reg_edok <= w_ed_nxt;
              reg_mlok <= w_ml_nxt;
            end
          end
        end
        default: begin
          reg_resvld <= reg_resvld;
        end
      endcase
    end
  end

  // Error and alarm pulses of the cycle: the flags of the error state, the immediate errors
  // (start while busy, buffer errors, refused AXI burst, lock violation).
  assign w_err_pulse = (((reg_fsm_ctl_current_state == ENUM_ST_ERR) ? reg_err_flags : 12'd0) |
                        ((((reg_fsm_ctl_current_state != ENUM_ST_IDLE) | w_clr_req) & i_cmd_start) ? LPARA_ERRF_BUSYCMD[11:0] : 12'd0) |
                        (i_buf_err_busy ? LPARA_ERRF_BUSYCMD[11:0] : 12'd0) |
                        (i_buf_err_ovf ? LPARA_ERRF_BUFOVF[11:0] : 12'd0) |
                        (i_axi_err ? LPARA_ERRF_BUSERR[11:0] : 12'd0) |
                        (w_lock_viol ? LPARA_ERRF_LOCKV[11:0] : 12'd0));
  // Error and alarm outputs: set pulses to the sticky flags of the CSR. The alarm flags follow
  // the verify-after-sign mismatch, the entropy timeout, an unused state encoding and the lock.
  assign o_err_set = w_err_pulse;
  assign o_alarm_set = (((reg_fsm_ctl_current_state == ENUM_ST_ERR) & (reg_err_flags != 12'd0) &
                         ((reg_err_flags & LPARA_ERRF_VASMIS[11:0]) != 12'd0)) ? LPARA_ALM_FAULT[2:0] : 3'd0) |
                       (((reg_fsm_ctl_current_state == ENUM_ST_ERR) &
                         ((reg_err_flags & LPARA_ERRF_ENTTMO[11:0]) != 12'd0)) ? LPARA_ALM_RNGFAIL[2:0] : 3'd0) |
                       (w_state_bad ? LPARA_ALM_FAULT[2:0] : 3'd0) |
                       (w_lock_viol ? LPARA_ALM_LOCKV[2:0] : 3'd0);

  // Interrupt events: done at the end of ENUM_ST_CLEAR after a result or an error, error for any error flag except the lock
  // violation, security for alarm flags. Injection raises the event on the rising edge.
  assign w_done_ev = w_clr_exit & reg_done_pend & ~w_clr_req;
  assign w_err_ev  = ((w_err_pulse & ~LPARA_ERRF_LOCKV[11:0]) != 12'd0);
  assign w_sec_ev  = (o_alarm_set != 3'd0);
  assign w_inj_rise = i_irq_inj & ~reg_inj_prev;
  assign o_irq_raw_set = {w_sec_ev, w_err_ev, w_done_ev} | w_inj_rise;
  assign o_irq_sts     = i_irq_raw & i_irq_en;
  // Clear command in IDLE: the CSR also clears the error flags and the done and error events.
  assign o_flags_clr   = (reg_fsm_ctl_current_state == ENUM_ST_IDLE) & w_clr_req;
  assign o_irq         = (o_irq_sts != 3'd0);
  assign o_alarm       = (i_alarm_flags != 3'd0);

  // Injection edge detector and the log counters. The counters saturate at all ones and stop at
  // the log lock; they exist only when the log is built.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_log
    if (!i_rst_n_core) begin
      reg_inj_prev   <= 3'd0;
      reg_log_locked <= 1'b0;
      reg_cnt_ops    <= 32'd0;
      reg_cnt_fail   <= 32'd0;
    end
    else begin
      reg_inj_prev <= i_irq_inj;
      if (PARA_EN_LOG[0]) begin
        if (i_log_lock_req)
          reg_log_locked <= 1'b1;
        if (~reg_log_locked) begin
          if (w_chk_pass & (reg_cnt_ops != 32'hFFFFFFFF))
            reg_cnt_ops <= reg_cnt_ops + 32'd1;
          if (((reg_fsm_ctl_current_state == ENUM_ST_ERR) |
               ((reg_fsm_ctl_current_state == ENUM_ST_RESULT) & w_is_vrfy & ~reg_raw_ok)) &
              (reg_cnt_fail != 32'hFFFFFFFF))
            reg_cnt_fail <= reg_cnt_fail + 32'd1;
        end
      end
    end
  end

  // Output mapping: status, held enables, counters and the snapshot for the engines.
  assign o_sts_busy    = o_busy;
  assign o_sts_resvld  = reg_resvld;
  assign o_sts_sigok   = reg_sigok;
  assign o_sts_edok    = reg_edok;
  assign o_sts_mlok    = reg_mlok;
  assign o_alg_act     = reg_alg_act;
  assign o_locked      = reg_locked;
  assign o_log_locked  = reg_log_locked;
  assign o_cnt_ops     = reg_cnt_ops;
  assign o_cnt_fail    = reg_cnt_fail;
  assign o_run_alg     = w_scr_sel ? reg_scr_alg : reg_run_alg;
  assign o_run_op      = w_scr_sel ? 3'd5 : (w_is_kex ? 3'd4 : {1'b0, reg_run_op});
  assign o_run_form    = reg_run_form;
  assign o_run_hedged  = reg_run_hedged;
  assign o_run_nonce   = reg_run_nonce;
  assign o_run_hash    = reg_run_hash;
  assign o_run_slh     = reg_run_slh;
  assign o_run_lmstype = reg_run_lmstype;
  assign o_run_lmots   = reg_run_lmots;
  assign o_run_hsslvl  = reg_run_hsslvl;
  assign o_run_xmss    = reg_run_xmss;
  assign o_run_len_msg = reg_run_len_msg;
  assign o_run_len_ctx = reg_run_len_ctx;
  assign o_run_off_msg = reg_run_off_msg;
  assign o_run_off_sig = reg_run_off_sig;
  assign o_run_off_pk  = reg_run_off_pk;
  assign o_run_off_res = w_scr_sel ? reg_scr_off : reg_run_off_res;

endmodule
