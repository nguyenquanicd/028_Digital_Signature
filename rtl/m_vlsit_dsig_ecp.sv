/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-27
 * Description  : Elliptic-curve engine for PARA_PIPE 1 (DEC-083): the multi-cycle form of
 *                m_vlsit_dsig_ec with the same ports, instruction set, programs, register file
 *                and results. An instruction takes several short steps in ENUM_ST_EXEC (reg_ep):
 *                0 fetch from the program ROM, 1 read of two registers, 2 and more execution;
 *                the last step loads one write register, and the register file takes it in the
 *                next cycle. The units are shared: one two-step adder (m_vlsit_dsig_csadd) for
 *                add, subtract, compare and the serial multiply and reduce; one 1024-bit right
 *                shifter for the shifts and the byte strings; the multi-cycle Montgomery
 *                multiplier m_vlsit_dsig_mmulp. The number of steps depends on the instruction
 *                only, never on an operand (REQ-SEC-002). A change of the function must be made
 *                here and in m_vlsit_dsig_ec. Requirements: OP-001 to OP-008, ALG-001 to
 *                ALG-006, section 14.2. Deviation from MOD-02 (SHOULD, one function per module
 *                size): the engine is one processor; its datapath and its sequencer are not
 *                split because they share the registers.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_ecp #(
  // Parameter Description: width of the word address of the buffer port.
  // Parameter values: 4 to 16; default is 7.
  // Parameter unit: bit
  parameter logic [31:0] PARA_WA = 7,
  // Parameter Description: scalar blinding of the secret scalar multiplications (PARA_EN_DPA_EC).
  // Parameter values: 0 or 1; default is 0.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_DPA = 0,
  // Parameter Description: digit width of the Montgomery multiplier (odd moduli p and n).
  // Parameter values: 32, 64 or 128; default is 64.
  // Parameter unit: bit
  parameter logic [31:0] PARA_MUL_W = 64,
  // Parameter Description: mask of the key-agreement programs built, bit n for algorithm index n.
  // Parameter values: bits 0, 3, 5 to 8 (X25519, X448, ECDH on four curves); default is 0x000.
  // Parameter unit: none
  parameter logic [31:0] PARA_KEX_MASK = 32'h000,
  localparam logic [31:0] LPARA_MULW_CODE = (PARA_MUL_W == 32'd128) ? 32'd2 : ((PARA_MUL_W == 32'd32) ? 32'd0 : 32'd1),
  localparam logic [31:0] LPARA_OP_ADD = 32'd1,
  localparam logic [31:0] LPARA_OP_SUB = 32'd2,
  localparam logic [31:0] LPARA_OP_MUL = 32'd3,
  localparam logic [31:0] LPARA_OP_RED = 32'd4,
  localparam logic [31:0] LPARA_OP_MOV = 32'd5,
  localparam logic [31:0] LPARA_OP_LDI = 32'd6,
  localparam logic [31:0] LPARA_OP_LDC = 32'd7,
  localparam logic [31:0] LPARA_OP_SETM = 32'd8,
  localparam logic [31:0] LPARA_OP_POW = 32'd9,
  localparam logic [31:0] LPARA_OP_SMUL = 32'd10,
  localparam logic [31:0] LPARA_OP_EQ = 32'd11,
  localparam logic [31:0] LPARA_OP_LTU = 32'd12,
  localparam logic [31:0] LPARA_OP_BIT = 32'd13,
  localparam logic [31:0] LPARA_OP_ISZ = 32'd14,
  localparam logic [31:0] LPARA_OP_FNOT = 32'd15,
  localparam logic [31:0] LPARA_OP_FAND = 32'd16,
  localparam logic [31:0] LPARA_OP_FOR = 32'd17,
  localparam logic [31:0] LPARA_OP_FSET = 32'd18,
  localparam logic [31:0] LPARA_OP_CMOV = 32'd19,
  localparam logic [31:0] LPARA_OP_AND = 32'd20,
  localparam logic [31:0] LPARA_OP_OR = 32'd21,
  localparam logic [31:0] LPARA_OP_SHR = 32'd22,
  localparam logic [31:0] LPARA_OP_SHL = 32'd23,
  localparam logic [31:0] LPARA_OP_SETB = 32'd24,
  localparam logic [31:0] LPARA_OP_TRUNCE = 32'd25,
  localparam logic [31:0] LPARA_OP_CALL = 32'd26,
  localparam logic [31:0] LPARA_OP_RET = 32'd27,
  localparam logic [31:0] LPARA_OP_JMP = 32'd28,
  localparam logic [31:0] LPARA_OP_BRF = 32'd29,
  localparam logic [31:0] LPARA_OP_BRN = 32'd30,
  localparam logic [31:0] LPARA_OP_END = 32'd31,
  localparam logic [31:0] LPARA_OP_ERR = 32'd32,
  localparam logic [31:0] LPARA_OP_RDB = 32'd33,
  localparam logic [31:0] LPARA_OP_WRB = 32'd34,
  localparam logic [31:0] LPARA_OP_LDK = 32'd35,
  localparam logic [31:0] LPARA_OP_LDR = 32'd36,
  localparam logic [31:0] LPARA_OP_HDCLR = 32'd37,
  localparam logic [31:0] LPARA_OP_HDREG = 32'd38,
  localparam logic [31:0] LPARA_OP_HDIMM = 32'd39,
  localparam logic [31:0] LPARA_OP_HGO = 32'd40,
  localparam logic [31:0] LPARA_OP_HRD = 32'd41,
  localparam logic [31:0] LPARA_OP_HRDV = 32'd42,
  localparam logic [31:0] LPARA_OP_HMID = 32'd43,
  localparam logic [31:0] LPARA_OP_LDV = 32'd44,
  localparam logic [31:0] LPARA_OP_XORB = 32'd45,
  localparam logic [31:0] LPARA_CID_NBITS = 32'd24,
  localparam logic [31:0] LPARA_CID_IDENT0 = 32'd20,
  localparam logic [31:0] LPARA_HMODE_OP = 32'd15,
  localparam logic [31:0] LPARA_ERRF_OPUNS = 32'd2,
  localparam logic [31:0] LPARA_IO_RDB = 32'd0,
  localparam logic [31:0] LPARA_IO_WRB = 32'd1,
  localparam logic [31:0] LPARA_IO_HGO = 32'd2,
  localparam logic [31:0] LPARA_SRC_XA = 32'd0,
  localparam logic [31:0] LPARA_SRC_XAREV = 32'd1,
  localparam logic [31:0] LPARA_SRC_XABYTE = 32'd2,
  localparam logic [31:0] LPARA_SRC_KEY = 32'd3,
  localparam logic [31:0] LPARA_SRC_POOL = 32'd4,
  localparam logic [31:0] LPARA_SRC_DIG = 32'd5,
  localparam logic [31:0] LPARA_SRC_BRD = 32'd6
) (
  // Clock, reset and clearing (i_clr zeroizes every register that can hold a secret)
  input  wire                i_clk_core,
  input  wire                i_rst_n_core,
  input  wire                i_clr,

  // Start pulses and the snapshot of the operation
  input  wire                i_start,
  input  wire                i_vas_start,
  input  wire  [3:0]         i_run_alg,
  input  wire  [2:0]         i_run_op,
  input  wire  [2:0]         i_run_hash,
  input  wire  [31:0]        i_run_len_msg,
  input  wire  [7:0]         i_run_len_ctx,
  input  wire                i_run_det,
  input  wire  [1:0]         i_run_form,
  input  wire  [16:0]        i_run_off_msg,
  input  wire  [16:0]        i_run_off_sig,
  input  wire  [16:0]        i_run_off_pk,
  input  wire  [16:0]        i_run_off_res,

  // Result
  output logic               o_busy,
  output logic               o_done,
  output logic               o_err,
  output logic [11:0]        o_err_flags,
  output logic               o_sigok,
  output logic               o_vas_done,
  output logic               o_vas_ok,
  output logic               o_cleared,

  // Private key and random pool
  input  wire  [543:0]       i_key,
  input  wire  [767:0]       i_pool,

  // Buffer ports (64-bit words)
  output logic               o_rd_en,
  output logic [PARA_WA-1:0] o_rd_addr,
  input  wire  [63:0]        i_rd_data,
  input  wire                i_rd_valid,
  output logic               o_wr_en,
  output logic [PARA_WA-1:0] o_wr_addr,
  output logic [63:0]        o_wr_data,
  output logic [7:0]         o_wr_strb,

  // Hash arbiter side
  output logic               o_hs_req,
  input  wire                i_hs_grant,
  output logic               o_hs_start,
  output logic [3:0]         o_hs_mode,
  output logic [15:0]        o_hs_outlen,
  output logic               o_hs_in_valid,
  output logic [63:0]        o_hs_in_data,
  output logic [3:0]         o_hs_in_nb,
  output logic               o_hs_in_last,
  input  wire                i_hs_in_ready,
  input  wire                i_hs_out_valid,
  input  wire  [63:0]        i_hs_out_data,
  input  wire  [3:0]         i_hs_out_nb,
  input  wire                i_hs_out_last,
  output logic               o_hs_out_ready
);

  // States
  typedef enum logic [3:0] {
    ENUM_ST_IDLE  = 4'd0,
    ENUM_ST_ENTRY = 4'd1,
    ENUM_ST_EXEC  = 4'd2,
    ENUM_ST_MUL   = 4'd3,
    ENUM_ST_RED   = 4'd4,
    ENUM_ST_POW   = 4'd5,
    ENUM_ST_SMUL  = 4'd6,
    ENUM_ST_IOW   = 4'd7,
    ENUM_ST_FIN   = 4'd8,
    ENUM_ST_MM    = 4'd9
  } ec_state_type_def;

  // Internal signal declarations
  ec_state_type_def reg_fsm_ec_current_state;
  ec_state_type_def w_fsm_ec_nxt_state;
  logic [4:0]       w_fsm_sel;

  // Register file with one write register, flags, modulus and program counter
  logic [575:0]  reg_rf [32];
  logic          reg_we;
  logic [4:0]    reg_wa;
  logic [575:0]  reg_wd;
  logic [7:0]    reg_f;
  logic [575:0]  reg_m;
  logic [9:0]    reg_mbits;
  logic [12:0]   reg_pc;
  logic [12:0]   w_pc_inc;
  logic [12:0]   reg_ret_pc;

  // Operation snapshot
  logic [2:0]    reg_curve;
  logic [2:0]    reg_op;
  logic [2:0]    reg_hash;
  logic          reg_vas;
  logic [31:0]   reg_len_msg;
  logic [7:0]    reg_len_ctx;
  logic          reg_f_ph;
  logic          reg_det;
  logic          reg_prehash;
  logic [16:0]   reg_off_msg;
  logic [16:0]   reg_off_sig;
  logic [16:0]   reg_off_pk;
  logic [16:0]   reg_off_res;

  // Result
  logic          reg_err;
  logic [11:0]   reg_err_flags;
  logic          reg_sigok;
  logic          reg_cleared;

  // Instruction register, step of the instruction, operand and constant registers
  logic [63:0]   w_ins_rom;
  logic [63:0]   reg_insf;
  logic [2:0]    reg_ep;
  logic [2:0]    reg_ep_last;
  logic [2:0]    w_ep_last;
  logic          w_exec;
  logic          w_last;
  logic [5:0]    w_op;
  logic [4:0]    w_rd;
  logic [4:0]    w_ra;
  logic [4:0]    w_rb;
  logic [42:0]   w_imm;
  logic [4:0]    w_ra_sel;
  logic          w_wrb;
  logic [575:0]  reg_xa;
  logic [575:0]  reg_xb;
  logic [4:0]    reg_cid;
  logic [575:0]  reg_k;

  // ROM tables
  logic [575:0]  w_const;
  logic [12:0]   w_entry;
  logic [255:0]  w_str;
  logic [7:0]    w_str_len;
  logic [127:0]  w_rom_mp;
  logic [575:0]  w_rom_r2;
  logic [4:0]    w_rom_nd;

  // Two-step adder: operands reg_p, reg_q and reg_ci, sum two cycles after they are loaded
  logic [579:0]  reg_p;
  logic [579:0]  reg_q;
  logic          reg_ci;
  logic [579:0]  w_s;
  logic [579:0]  w_s_sel;
  logic [579:0]  w_m_neg;

  // Serial multiply (even modulus) and reduce, Montgomery multiplier (odd modulus)
  logic [2:0]    reg_sp;
  logic [9:0]    reg_cnt;
  logic          w_ser_end;
  logic          reg_mul_ret;
  logic          reg_modd;
  logic [127:0]  reg_mp;
  logic [575:0]  reg_r2;
  logic [4:0]    reg_nd;
  logic          reg_mm_ph;
  logic          reg_mm_go;
  logic          w_mm_done;
  logic [575:0]  w_mm_r;
  logic          w_sq;
  logic [575:0]  w_opa;
  logic [575:0]  w_opb;
  logic          w_mulbit;

  // Power
  logic [9:0]    reg_msb;
  logic          reg_e_zero;
  logic          reg_wsum;
  logic [31:0]   reg_fw;
  logic [31:0]   w_fw;
  logic          w_pw_none;
  logic [575:0]  reg_pw_acc;
  logic [9:0]    reg_pw_i;
  logic [1:0]    reg_pw_ph;
  logic          w_pw_bit;

  // Scalar multiplication
  logic [12:0]   reg_sm_dbl;
  logic [12:0]   reg_sm_add;
  logic [12:0]   reg_sm_ret;
  logic [9:0]    reg_sm_i;
  logic [4:0]    reg_sm_k;
  logic [1:0]    reg_sm_c;
  logic [1:0]    reg_sm_ph;
  logic [1:0]    reg_sm_st;
  logic          reg_sm_call;
  logic          reg_sm_bitq;
  logic [2303:0] reg_sm_sh;
  logic          w_sm_bit;

  // Shifter and byte strings
  logic [2:0]    reg_ssel;
  logic [10:0]   reg_sh;
  logic [1023:0] w_sh_in;
  logic [1023:0] reg_sh_mid;
  logic [4:0]    reg_sh_fine;
  logic [575:0]  w_sh_out;
  logic [575:0]  w_sh_rev;
  logic [575:0]  w_xa_rev;
  logic [575:0]  w_xa_byte;
  logic [7:0]    reg_ln;
  logic          reg_be;
  logic [7:0]    w_ln_gap;
  logic [575:0]  w_xa_mask;
  logic [575:0]  w_conv;
  logic          w_conv_a;
  logic          w_conv_b;
  logic          w_src;
  logic          w_imstr;
  logic [10:0]   w_dbits;
  logic [10:0]   w_trunce_sh;

  // I/O
  logic [1:0]    reg_io_kind;
  logic [1:0]    reg_io_st;
  logic [19:0]   reg_io_addr;
  logic [7:0]    reg_io_len;
  logic          reg_go;
  logic [1023:0] reg_head;
  logic [8:0]    reg_head_len;
  logic [2047:0] reg_mid;
  logic [8:0]    reg_mid_len;
  logic          reg_hsel;
  logic [3:0]    reg_hmode;
  logic [15:0]   reg_hout;
  logic [1:0]    reg_htail;
  logic [7:0]    reg_dlen;
  logic          reg_dig_buf;
  logic [23:0]   reg_ctx_addr;
  logic          w_htail_ctx;
  logic          w_htail_msg;
  logic [16:0]   w_area_base;
  logic [3:0]    w_hash_mode;
  logic [3:0]    w_hf_mode_map;
  logic [7:0]    w_dlen_new;
  logic          w_dig_buf_new;
  logic [575:0]  w_brd_data;
  logic          w_brd_done;
  logic          w_bwr_done;
  logic          w_hf_done;
  logic [1023:0] w_digest;
  logic          w_rd_en_b;
  logic [PARA_WA-1:0] w_rd_addr_b;
  logic          w_tr_en;
  logic [PARA_WA-1:0] w_tr_addr;
  logic [20:0]   w_tr_addr_full;
  logic [2:0]    w_curve_new;
  logic          w_start_any;

  // Function: index of the most significant 1 of x (0 when x is 0 or 1), as a tree of 10 levels
  function automatic logic [9:0] f_msb(input logic [575:0] x);
    logic [1023:0]      w_nz;
    logic [1023:0][9:0] w_ix;
    begin
      w_nz = {448'd0, x};
      w_ix = '0;
      for (int l = 0; l < 10; l++)
        for (int i = 0; i < (512 >> l); i++) begin
          w_ix[i] = w_nz[2 * i + 1] ? (w_ix[2 * i + 1] | (10'd1 << l)) : w_ix[2 * i];
          w_nz[i] = w_nz[2 * i + 1] | w_nz[2 * i];
        end
      f_msb = w_ix[0];
    end
  endfunction

  // Curve number of an algorithm (the unsupported variants give 7).
  function automatic logic [2:0] f_curve(input logic [3:0] alg);
    case (alg)
      4'd0:    f_curve = 3'd0;
      4'd1:    f_curve = 3'd6;
      4'd2:    f_curve = 3'd6;
      4'd3:    f_curve = 3'd1;
      4'd4:    f_curve = 3'd1;
      4'd5:    f_curve = 3'd2;
      4'd6:    f_curve = 3'd3;
      4'd7:    f_curve = 3'd4;
      4'd8:    f_curve = 3'd5;
      default: f_curve = 3'd7;
    endcase
  endfunction

  // ---------------------------------------------------------------------------------------------
  // Program ROM and tables
  // ---------------------------------------------------------------------------------------------
  m_vlsit_dsig_ec_rom #(
    .PARA_KEX_MASK (PARA_KEX_MASK)
  ) u_rom (
    .i_pc      (reg_pc),
    .o_ins     (w_ins_rom),
    .i_curve   (reg_curve),
    .i_cid     (reg_cid),
    .o_const   (w_const),
    .i_op      (reg_op),
    .i_det     (reg_det),
    .i_hsel    (reg_hash[1:0]),
    .o_entry   (w_entry),
    .i_str_id  (w_imm[3:0]),
    .o_str     (w_str),
    .o_str_len (w_str_len),
    .i_msel    (w_imm[0]),
    .i_mulw    (LPARA_MULW_CODE[1:0]),
    .o_mp      (w_rom_mp),
    .o_r2      (w_rom_r2),
    .o_nd      (w_rom_nd)
  );

  // Instruction fields
  assign w_op  = reg_insf[63:58];
  assign w_rd  = reg_insf[57:53];
  assign w_ra  = reg_insf[52:48];
  assign w_rb  = reg_insf[47:43];
  assign w_imm = reg_insf[42:0];

  // Step 1 reads the register of the field ra; WRB names its source in the field rd, read in step 2
  assign w_wrb    = (w_op == LPARA_OP_WRB[5:0]);
  assign w_ra_sel = reg_ep[1] ? w_rd : w_ra;

  // Last step of an instruction (loaded in step 1, compared from step 2)
  always_comb begin : p_com_ep_last
    w_ep_last = 3'd2;
    case (w_op)
      LPARA_OP_ADD[5:0],
      LPARA_OP_SUB[5:0]:    w_ep_last = 3'd6;
      LPARA_OP_LDK[5:0],
      LPARA_OP_LDR[5:0],
      LPARA_OP_HRD[5:0],
      LPARA_OP_HRDV[5:0]:   w_ep_last = 3'd7;
      LPARA_OP_LTU[5:0],
      LPARA_OP_TRUNCE[5:0],
      LPARA_OP_HDREG[5:0],
      LPARA_OP_WRB[5:0]:    w_ep_last = 3'd5;
      LPARA_OP_SETM[5:0],
      LPARA_OP_SHR[5:0],
      LPARA_OP_SHL[5:0]:    w_ep_last = 3'd4;
      LPARA_OP_LDC[5:0],
      LPARA_OP_EQ[5:0],
      LPARA_OP_BIT[5:0],
      LPARA_OP_ISZ[5:0],
      LPARA_OP_POW[5:0],
      LPARA_OP_HDIMM[5:0]:  w_ep_last = 3'd3;
      default:              w_ep_last = 3'd2;
    endcase
  end

  assign w_exec = (reg_fsm_ec_current_state == ENUM_ST_EXEC);
  assign w_last = w_exec & (reg_ep[2] | reg_ep[1]) & (reg_ep == reg_ep_last);

  // ---------------------------------------------------------------------------------------------
  // Arithmetic
  // ---------------------------------------------------------------------------------------------
  // Adder: the sum of the operand registers is valid two cycles after they are loaded
  m_vlsit_dsig_csadd #(
    .PARA_W       (32'd580)
  ) u_add (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_a          (reg_p),
    .i_b          (reg_q),
    .i_ci         (reg_ci),
    .o_s          (w_s)
  );

  // Trial subtraction of the modulus: the old value stays when the difference is negative
  assign w_m_neg = {4'hF, ~reg_m};
  assign w_s_sel = w_s[579] ? reg_p : w_s;

  // Operands of a multiplication: MUL a b, square of the power, power times the base
  assign w_sq     = reg_mul_ret & (reg_pw_ph == 2'd0);
  assign w_opa    = w_sq ? reg_pw_acc : reg_xa;
  assign w_opb    = reg_mul_ret ? reg_pw_acc : reg_xb;
  assign w_mulbit = (reg_fsm_ec_current_state == ENUM_ST_RED) ? reg_xa[reg_cnt] : w_opb[reg_cnt];

  // Last step of the last bit of a serial multiply or reduce
  assign w_ser_end = (reg_sp == 3'd6) & (reg_cnt == 10'd0);

  // Digit-serial Montgomery multiplier (phase 0: a b R^-1; phase 1: times R^2 R^-1, so a b mod m)
  m_vlsit_dsig_mmulp #(
    .PARA_MUL_W   (PARA_MUL_W)
  ) u_mmul (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_start      (reg_mm_go),
    .i_a          (reg_mm_ph ? w_mm_r : w_opa),
    .i_b          (reg_mm_ph ? reg_r2 : w_opb),
    .i_m          (reg_m),
    .i_mp         (reg_mp),
    .i_nd         (reg_nd),
    .o_done       (w_mm_done),
    .o_r          (w_mm_r)
  );

  // First step of EQ and ISZ (one bit for each 32-bit word that is equal or zero) and of BIT (word)
  always_comb begin : p_com_fw
    w_fw = (w_imm[9:5] < 5'd18) ? reg_xa[32 * w_imm[9:5] +: 32] : 32'd0;
    if (w_op != LPARA_OP_BIT[5:0]) begin
      for (int i = 0; i < 18; i++)
        w_fw[i] = (reg_xa[32 * i +: 32] == ((w_op == LPARA_OP_EQ[5:0]) ? reg_xb[32 * i +: 32] : 32'd0));
    end
  end

  // Power: no multiplication for the exponents 0 and 1; exponent bit; bit of the scalar of SMUL
  assign w_pw_none = reg_e_zero | (reg_msb == 10'd0);
  assign w_pw_bit  = reg_xb[reg_pw_i];
  assign w_sm_bit  = reg_xa[reg_sm_i];

  // ---------------------------------------------------------------------------------------------
  // Shifter and byte strings
  // ---------------------------------------------------------------------------------------------
  // Bit-reversed operand (a left shift is a right shift between two reversals), byte-reversed one
  always_comb begin : p_com_rev
    w_xa_rev  = 576'd0;
    w_xa_byte = 576'd0;
    for (int i = 0; i < 576; i++)
      w_xa_rev[i] = reg_xa[575 - i];
    for (int i = 0; i < 72; i++)
      w_xa_byte[8 * i +: 8] = reg_xa[8 * (71 - i) +: 8];
  end

  // Source of the shifter
  always_comb begin : p_com_sh_in
    w_sh_in = 1024'd0;
    case (reg_ssel)
      LPARA_SRC_XA[2:0]:     w_sh_in = {448'd0, reg_xa};
      LPARA_SRC_XAREV[2:0]:  w_sh_in = {448'd0, w_xa_rev};
      LPARA_SRC_XABYTE[2:0]: w_sh_in = {448'd0, w_xa_byte};
      LPARA_SRC_KEY[2:0]:    w_sh_in = {480'd0, i_key};
      LPARA_SRC_POOL[2:0]:   w_sh_in = {256'd0, i_pool};
      LPARA_SRC_DIG[2:0]:    w_sh_in = w_digest;
      LPARA_SRC_BRD[2:0]:    w_sh_in = {448'd0, w_brd_data};
      default:               w_sh_in = 1024'd0;
    endcase
  end
  // Shift by whole 32-bit words into reg_sh_mid, then by 0 to 31 bits: valid one cycle after reg_sh
  assign w_sh_out = 576'(reg_sh_mid >> reg_sh_fine);

  // Result of a left shift
  always_comb begin : p_com_sh_rev
    w_sh_rev = 576'd0;
    for (int i = 0; i < 576; i++)
      w_sh_rev[i] = w_sh_out[575 - i];
  end

  // Byte string conversion in three cycles: a keeps the low reg_ln bytes, then the shifter runs,
  // and b takes for the big-endian form the byte-reversed value shifted right by the bytes not used
  always_comb begin : p_com_mask
    w_xa_mask = 576'd0;
    for (int i = 0; i < 72; i++)
      w_xa_mask[8 * i +: 8] = reg_xa[8 * i +: 8] & {8{8'(i) < reg_ln}};
  end
  assign w_ln_gap = 8'd72 - reg_ln;
  assign w_conv   = reg_be ? w_sh_out : reg_xa;
  assign w_conv_a = (w_exec & (((reg_ep == 3'd2) & (w_op == LPARA_OP_HDREG[5:0])) |
                               ((reg_ep == 3'd3) & w_wrb) |
                               ((reg_ep == 3'd5) & (reg_ep_last == 3'd7)))) |
                    ((reg_fsm_ec_current_state == ENUM_ST_IOW) & (reg_io_st == 2'd1));
  assign w_conv_b = w_exec & (((reg_ep == 3'd4) & (w_op == LPARA_OP_HDREG[5:0])) |
                              ((reg_ep == 3'd5) & w_wrb));

  // Bytes of the key, the pool or a digest from the shifter; immediate string of HDIMM
  assign w_src    = w_exec & (reg_ep == 3'd4) & (reg_ep_last == 3'd7);
  assign w_imstr  = w_exec & (reg_ep == 3'd2) & (w_op == LPARA_OP_HDIMM[5:0]);

  // TRUNCE shift: the bits of the digest beyond the bit length of n
  assign w_dbits     = {reg_dlen, 3'b000};
  assign w_trunce_sh = (w_dbits > {1'b0, reg_k[9:0]}) ? (w_dbits - {1'b0, reg_k[9:0]}) : 11'd0;

  // ---------------------------------------------------------------------------------------------
  // I/O units
  // ---------------------------------------------------------------------------------------------
  assign w_area_base = (w_ra[1:0] == 2'd0) ? reg_off_msg :
                       (w_ra[1:0] == 2'd1) ? reg_off_sig :
                       (w_ra[1:0] == 2'd2) ? reg_off_pk  : reg_off_res;

  // Prehash form of ECDSA: the message area holds the digest H(M), so the hash of the message
  // (HGO with the message as the only tail) becomes a read of the digest bytes from the buffer.
  assign w_dig_buf_new = reg_prehash & (w_rb[1:0] == 2'd1);

  // Hash selected by dsig_op.hash
  always_comb begin : p_com_hmap
    w_hf_mode_map = 4'd1;
    case (reg_hash)
      3'd0:    w_hf_mode_map = 4'd1;
      3'd1:    w_hf_mode_map = 4'd2;
      3'd2:    w_hf_mode_map = 4'd3;
      3'd3:    w_hf_mode_map = 4'd9;
      3'd4:    w_hf_mode_map = 4'd10;
      3'd5:    w_hf_mode_map = 4'd11;
      default: w_hf_mode_map = 4'd1;
    endcase
  end

  // Length of the digest that HGO produces
  always_comb begin : p_com_dlen
    w_dlen_new = w_imm[7:0];
    w_hash_mode = (w_ra == LPARA_HMODE_OP[4:0]) ? w_hf_mode_map : w_ra[3:0];
    case (w_hash_mode)
      4'd1:    w_dlen_new = 8'd32;
      4'd2:    w_dlen_new = 8'd48;
      4'd3:    w_dlen_new = 8'd64;
      4'd9:    w_dlen_new = 8'd32;
      4'd10:   w_dlen_new = 8'd48;
      4'd11:   w_dlen_new = 8'd64;
      default: w_dlen_new = w_imm[7:0];
    endcase
  end

  m_vlsit_dsig_brd #(.PARA_WA(PARA_WA)) u_brd (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_go         (reg_go & (reg_io_kind == LPARA_IO_RDB[1:0]) & (reg_fsm_ec_current_state == ENUM_ST_IOW)),
    .i_addr       (reg_io_addr),
    .i_len        (reg_io_len),
    .o_data       (w_brd_data),
    .o_done       (w_brd_done),
    .o_rd_en      (w_rd_en_b),
    .o_rd_addr    (w_rd_addr_b),
    .i_rd_data    (i_rd_data),
    .i_rd_valid   (i_rd_valid)
  );

  m_vlsit_dsig_bwr #(.PARA_WA(PARA_WA)) u_bwr (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_go         (reg_go & (reg_io_kind == LPARA_IO_WRB[1:0]) & (reg_fsm_ec_current_state == ENUM_ST_IOW)),
    .i_addr       (reg_io_addr),
    .i_len        (reg_io_len),
    .i_data       (reg_xa),
    .o_done       (w_bwr_done),
    .o_wr_en      (o_wr_en),
    .o_wr_addr    (o_wr_addr),
    .o_wr_data    (o_wr_data),
    .o_wr_strb    (o_wr_strb)
  );

  // Tails of the hash input: 1 the message, 2 the context and the message
  assign w_htail_ctx = (reg_htail == 2'd2);
  assign w_htail_msg = (reg_htail == 2'd1);

  m_vlsit_dsig_hfeedp #(.PARA_HEAD_BYTES(128), .PARA_DIG_BYTES(128), .PARA_TA_W(24), .PARA_MID_BYTES(256)) u_hfeed (
    .i_clk_core     (i_clk_core),
    .i_rst_n_core   (i_rst_n_core),
    .i_clr          (i_clr),
    .i_go           (reg_go & (reg_io_kind == LPARA_IO_HGO[1:0]) & (reg_fsm_ec_current_state == ENUM_ST_IOW)),
    .i_mode         (reg_hmode),
    .i_outlen       (reg_hout),
    .i_head         (reg_head),
    .i_head_len     (reg_head_len),
    .i_mid          (reg_mid),
    .i_mid_len      (reg_htail[1] ? reg_mid_len : 9'd0),
    .i_tail_addr    (w_htail_ctx ? reg_ctx_addr : (w_htail_msg ? {7'd0, reg_off_msg} : 24'd0)),
    .i_tail_len     (w_htail_ctx ? {16'd0, reg_len_ctx} : (w_htail_msg ? reg_len_msg[23:0] : 24'd0)),
    .i_tail2_addr   (w_htail_ctx ? {7'd0, reg_off_msg} : 24'd0),
    .i_tail2_len    (w_htail_ctx ? reg_len_msg[23:0] : 24'd0),
    .o_digest       (w_digest),
    .o_done         (w_hf_done),
    .o_busy         (),
    .o_tr_en        (w_tr_en),
    .o_tr_addr      (w_tr_addr_full),
    .i_tr_data      (i_rd_data),
    .i_tr_valid     (i_rd_valid),
    .o_hs_req       (o_hs_req),
    .i_hs_grant     (i_hs_grant),
    .o_hs_start     (o_hs_start),
    .o_hs_mode      (o_hs_mode),
    .o_hs_outlen    (o_hs_outlen),
    .o_hs_in_valid  (o_hs_in_valid),
    .o_hs_in_data   (o_hs_in_data),
    .o_hs_in_nb     (o_hs_in_nb),
    .o_hs_in_last   (o_hs_in_last),
    .i_hs_in_ready  (i_hs_in_ready),
    .i_hs_out_valid (i_hs_out_valid),
    .i_hs_out_data  (i_hs_out_data),
    .i_hs_out_nb    (i_hs_out_nb),
    .i_hs_out_last  (i_hs_out_last),
    .o_hs_out_ready (o_hs_out_ready)
  );

  // The tail of the hash and the byte reader share the buffer read port (never active together).
  assign w_tr_addr = w_tr_addr_full[PARA_WA-1:0];
  assign o_rd_en   = w_rd_en_b | w_tr_en;
  assign o_rd_addr = w_tr_en ? w_tr_addr : w_rd_addr_b;

  // ---------------------------------------------------------------------------------------------
  // Start decode
  // ---------------------------------------------------------------------------------------------
  assign w_start_any   = i_start | i_vas_start;
  assign w_curve_new   = f_curve(i_run_alg);

  // ---------------------------------------------------------------------------------------------
  // FSM
  // ---------------------------------------------------------------------------------------------
  // Part 1: state register
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_fsm_ec
    if (!i_rst_n_core)
      reg_fsm_ec_current_state <= ENUM_ST_IDLE;
    else
      reg_fsm_ec_current_state <= w_fsm_ec_nxt_state;
  end

  // Part 2: next state; i_clr selects no branch, so the default gives the idle state
  assign w_fsm_sel = {i_clr, reg_fsm_ec_current_state};

  always_comb begin : p_com_fsm_nxt
    w_fsm_ec_nxt_state = reg_fsm_ec_current_state;
    case (w_fsm_sel)
      {1'b0, ENUM_ST_IDLE}: begin
        if (w_start_any)
          w_fsm_ec_nxt_state = ENUM_ST_ENTRY;
      end
      {1'b0, ENUM_ST_ENTRY}: begin
        if (reg_err)
          w_fsm_ec_nxt_state = ENUM_ST_FIN;
        else
          w_fsm_ec_nxt_state = ENUM_ST_EXEC;
      end
      {1'b0, ENUM_ST_EXEC}: begin
        if (w_last) begin
          case (w_op)
            LPARA_OP_MUL[5:0]:  w_fsm_ec_nxt_state = reg_modd ? ENUM_ST_MM : ENUM_ST_MUL;
            LPARA_OP_RED[5:0]:  w_fsm_ec_nxt_state = ENUM_ST_RED;
            LPARA_OP_POW[5:0]:  w_fsm_ec_nxt_state = w_pw_none ? ENUM_ST_EXEC : ENUM_ST_POW;
            LPARA_OP_SMUL[5:0]: w_fsm_ec_nxt_state = ENUM_ST_SMUL;
            LPARA_OP_RET[5:0]:  w_fsm_ec_nxt_state = reg_sm_call ? ENUM_ST_SMUL : ENUM_ST_EXEC;
            LPARA_OP_END[5:0],
            LPARA_OP_ERR[5:0]:  w_fsm_ec_nxt_state = ENUM_ST_FIN;
            LPARA_OP_RDB[5:0],
            LPARA_OP_WRB[5:0],
            LPARA_OP_HGO[5:0]:  w_fsm_ec_nxt_state = ENUM_ST_IOW;
            default:            w_fsm_ec_nxt_state = ENUM_ST_EXEC;
          endcase
        end
      end
      {1'b0, ENUM_ST_MUL}: begin
        if (w_ser_end)
          w_fsm_ec_nxt_state = reg_mul_ret ? ENUM_ST_POW : ENUM_ST_EXEC;
      end
      {1'b0, ENUM_ST_RED}: begin
        if (w_ser_end)
          w_fsm_ec_nxt_state = ENUM_ST_EXEC;
      end
      {1'b0, ENUM_ST_MM}: begin
        if (w_mm_done & reg_mm_ph)
          w_fsm_ec_nxt_state = reg_mul_ret ? ENUM_ST_POW : ENUM_ST_EXEC;
      end
      {1'b0, ENUM_ST_POW}: begin
        if (!reg_pw_ph[1])
          w_fsm_ec_nxt_state = reg_modd ? ENUM_ST_MM : ENUM_ST_MUL;
        else if (reg_pw_i == 10'd0)
          w_fsm_ec_nxt_state = ENUM_ST_EXEC;
      end
      {1'b0, ENUM_ST_SMUL}: begin
        case (reg_sm_ph)
          2'd0:    w_fsm_ec_nxt_state = ENUM_ST_SMUL;
          2'd1:    w_fsm_ec_nxt_state = ENUM_ST_EXEC;
          2'd2:    w_fsm_ec_nxt_state = reg_sm_st[0] ? ENUM_ST_EXEC : ENUM_ST_SMUL;
          default: begin
            if ((reg_sm_c == 2'd3) & (reg_sm_i == 10'd0))
              w_fsm_ec_nxt_state = ENUM_ST_EXEC;
          end
        endcase
      end
      {1'b0, ENUM_ST_IOW}: begin
        case (reg_io_kind)
          LPARA_IO_RDB[1:0]: begin
            if ((w_brd_done & reg_dig_buf) | (reg_io_st == 2'd3))
              w_fsm_ec_nxt_state = ENUM_ST_EXEC;
          end
          LPARA_IO_WRB[1:0]: begin
            if (w_bwr_done)
              w_fsm_ec_nxt_state = ENUM_ST_EXEC;
          end
          default: begin
            if (w_hf_done)
              w_fsm_ec_nxt_state = ENUM_ST_EXEC;
          end
        endcase
      end
      {1'b0, ENUM_ST_FIN}: begin
        // The verify-after-sign start of the control block arrives in the cycle of the end pulse.
        if (w_start_any)
          w_fsm_ec_nxt_state = ENUM_ST_ENTRY;
        else
          w_fsm_ec_nxt_state = ENUM_ST_IDLE;
      end
      default:     w_fsm_ec_nxt_state = ENUM_ST_IDLE;
    endcase
  end

  // Part 3: outputs that follow the state
  assign o_busy      = (reg_fsm_ec_current_state != ENUM_ST_IDLE);
  assign o_done      = (reg_fsm_ec_current_state == ENUM_ST_FIN) & ~reg_vas & ~reg_err;
  assign o_err       = (reg_fsm_ec_current_state == ENUM_ST_FIN) & ~reg_vas & reg_err;
  assign o_err_flags = reg_err_flags;
  assign o_sigok     = reg_sigok;
  assign o_vas_done  = (reg_fsm_ec_current_state == ENUM_ST_FIN) & reg_vas;
  assign o_vas_ok    = reg_sigok & ~reg_err;
  assign o_cleared   = reg_cleared;

  // ---------------------------------------------------------------------------------------------
  // Data registers: they can hold secret values, i_clr zeroizes all of them
  // ---------------------------------------------------------------------------------------------
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_dp
    if (!i_rst_n_core) begin
      for (int i = 0; i < 32; i++)
        reg_rf[i] <= 576'd0;
      reg_we       <= 1'b0;
      reg_wa       <= 5'd0;
      reg_wd       <= 576'd0;
      reg_xa       <= 576'd0;
      reg_xb       <= 576'd0;
      reg_sh_mid   <= 1024'd0;
      reg_sh_fine  <= 5'd0;
      reg_k        <= 576'd0;
      reg_p        <= 580'd0;
      reg_q        <= 580'd0;
      reg_ci       <= 1'b0;
      reg_pw_acc   <= 576'd0;
      reg_msb      <= 10'd0;
      reg_e_zero   <= 1'b0;
      reg_fw       <= 32'd0;
      reg_wsum     <= 1'b0;
      reg_sm_sh    <= 2304'd0;
      reg_sm_bitq  <= 1'b0;
      reg_head     <= 1024'd0;
      reg_head_len <= 9'd0;
      reg_mid      <= 2048'd0;
      reg_mid_len  <= 9'd0;
      reg_hsel     <= 1'b0;
      reg_f        <= 8'd0;
    end
    else if (i_clr) begin
      for (int i = 0; i < 32; i++)
        reg_rf[i] <= 576'd0;
      reg_we       <= 1'b0;
      reg_wa       <= 5'd0;
      reg_wd       <= 576'd0;
      reg_xa       <= 576'd0;
      reg_xb       <= 576'd0;
      reg_sh_mid   <= 1024'd0;
      reg_sh_fine  <= 5'd0;
      reg_k        <= 576'd0;
      reg_p        <= 580'd0;
      reg_q        <= 580'd0;
      reg_ci       <= 1'b0;
      reg_pw_acc   <= 576'd0;
      reg_msb      <= 10'd0;
      reg_e_zero   <= 1'b0;
      reg_fw       <= 32'd0;
      reg_wsum     <= 1'b0;
      reg_sm_sh    <= 2304'd0;
      reg_sm_bitq  <= 1'b0;
      reg_head     <= 1024'd0;
      reg_head_len <= 9'd0;
      reg_mid      <= 2048'd0;
      reg_mid_len  <= 9'd0;
      reg_hsel     <= 1'b0;
      reg_f        <= 8'd0;
    end
    else begin
      // Write port of the register file: one register per cycle, one cycle after the last step
      reg_we      <= 1'b0;
      reg_wsum    <= 1'b0;
      reg_sh_mid  <= w_sh_in >> {reg_sh[10:5], 5'd0};
      reg_sh_fine <= reg_sh[4:0];
      if (reg_we)
        reg_rf[reg_wa] <= reg_wsum ? reg_p[575:0] : reg_wd;
      case (reg_fsm_ec_current_state)
        ENUM_ST_IDLE,
        ENUM_ST_FIN: begin
          if (w_start_any) begin
            reg_f        <= 8'd0;
            reg_head_len <= 9'd0;
          end
        end
        ENUM_ST_EXEC: begin
          // Step 1: operands
          if (reg_ep == 3'd1)
            reg_xb <= reg_rf[w_rb];
          // Steps shared by several instructions: table constant, exponent, byte strings
          if (reg_ep == 3'd2) begin
            reg_k      <= w_const;
            reg_msb    <= f_msb(reg_xb);
            reg_e_zero <= (reg_xb == 576'd0);
            reg_fw     <= w_fw;
          end
          case (1'b1)
            w_conv_a: reg_xa <= w_xa_mask;
            w_conv_b: reg_xa <= w_conv;
            w_src:    reg_xa <= w_sh_out;
            w_imstr:  reg_xa <= {320'd0, w_str};
            default: begin
              if ((reg_ep == 3'd1) | ((reg_ep == 3'd2) & w_wrb))
                reg_xa <= reg_rf[w_ra_sel];
            end
          endcase
          if ((reg_ep == 3'd3) & (w_op == LPARA_OP_SETM[5:0]))
            reg_msb <= f_msb(reg_k);
          // Adder: ADD a + b then - m; SUB a - b then + m when negative; LTU a - b, sign in reg_p
          if (reg_ep == 3'd2) begin
            reg_p  <= {4'd0, reg_xa};
            reg_q  <= (w_op == LPARA_OP_ADD[5:0]) ? {4'd0, reg_xb} : {4'hF, ~reg_xb};
            reg_ci <= (w_op != LPARA_OP_ADD[5:0]);
          end else if (reg_ep == 3'd4) begin
            reg_p  <= w_s;
            reg_q  <= (w_op == LPARA_OP_ADD[5:0]) ? w_m_neg : ({4'd0, reg_m} & {580{w_s[579]}});
            reg_ci <= (w_op == LPARA_OP_ADD[5:0]);
          end
          if (w_last) begin
            reg_wa <= w_rd;
            case (w_op)
              // A sum goes through the operand register reg_p to the register file
              LPARA_OP_ADD[5:0]: begin
                reg_we   <= 1'b1;
                reg_wsum <= 1'b1;
                reg_p    <= w_s_sel;
              end
              LPARA_OP_SUB[5:0]: begin
                reg_we   <= 1'b1;
                reg_wsum <= 1'b1;
                reg_p    <= w_s;
              end
              LPARA_OP_MUL[5:0],
              LPARA_OP_RED[5:0]: reg_p <= 580'd0;
              LPARA_OP_MOV[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= reg_xa;
              end
              LPARA_OP_LDI[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= {533'd0, w_imm};
              end
              LPARA_OP_LDC[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= reg_k;
              end
              LPARA_OP_POW[5:0]: begin
                reg_we     <= w_pw_none;
                reg_wd     <= reg_e_zero ? 576'd1 : reg_xa;
                reg_pw_acc <= reg_xa;
              end
              LPARA_OP_EQ[5:0]:   reg_f[w_rd[2:0]] <= (reg_fw[17:0] == 18'h3FFFF);
              LPARA_OP_LTU[5:0]:  reg_f[w_rd[2:0]] <= reg_p[579];
              LPARA_OP_BIT[5:0]:  reg_f[w_rd[2:0]] <= reg_fw[w_imm[4:0]];
              LPARA_OP_ISZ[5:0]:  reg_f[w_rd[2:0]] <= (reg_fw[17:0] == 18'h3FFFF);
              LPARA_OP_FNOT[5:0]: reg_f[w_rd[2:0]] <= ~reg_f[w_ra[2:0]];
              LPARA_OP_FAND[5:0]: reg_f[w_rd[2:0]] <= reg_f[w_ra[2:0]] & reg_f[w_rb[2:0]];
              LPARA_OP_FOR[5:0]:  reg_f[w_rd[2:0]] <= reg_f[w_ra[2:0]] | reg_f[w_rb[2:0]];
              LPARA_OP_FSET[5:0]: reg_f[w_rd[2:0]] <= w_imm[0];
              LPARA_OP_CMOV[5:0]: begin
                reg_we <= reg_f[w_rb[2:0]];
                reg_wd <= reg_xa;
              end
              LPARA_OP_AND[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= reg_xa & reg_xb;
              end
              LPARA_OP_OR[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= reg_xa | reg_xb;
              end
              LPARA_OP_XORB[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= reg_xa ^ {72{w_imm[7:0]}};
              end
              LPARA_OP_SHR[5:0],
              LPARA_OP_TRUNCE[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= w_sh_out;
              end
              LPARA_OP_SHL[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= w_sh_rev;
              end
              LPARA_OP_SETB[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= reg_xa | ({575'd0, reg_f[w_rb[2:0]]} << w_imm[9:0]);
              end
              LPARA_OP_LDK[5:0],
              LPARA_OP_LDR[5:0],
              LPARA_OP_HRD[5:0],
              LPARA_OP_HRDV[5:0]: begin
                reg_we <= 1'b1;
                reg_wd <= w_conv;
              end
              LPARA_OP_LDV[5:0]: begin
                reg_we <= 1'b1;
                case (w_imm[1:0])
                  2'd0:    reg_wd <= {575'd0, reg_f_ph};
                  2'd1:    reg_wd <= {568'd0, reg_len_ctx};
                  2'd2:    reg_wd <= {575'd0, PARA_EN_DPA[0]};
                  default: reg_wd <= 576'd0;
                endcase
              end
              LPARA_OP_HDCLR[5:0]: begin
                reg_head     <= 1024'd0;
                reg_head_len <= 9'd0;
                reg_mid      <= 2048'd0;
                reg_mid_len  <= 9'd0;
                reg_hsel     <= 1'b0;
              end
              LPARA_OP_HDREG[5:0],
              LPARA_OP_HDIMM[5:0]: begin
                if (reg_hsel) begin
                  reg_mid      <= reg_mid | ({1472'd0, reg_xa} << {reg_mid_len, 3'b000});
                  reg_mid_len  <= reg_mid_len + {1'b0, reg_ln};
                end else begin
                  reg_head     <= reg_head | ({448'd0, reg_xa} << {reg_head_len, 3'b000});
                  reg_head_len <= reg_head_len + {1'b0, reg_ln};
                end
              end
              LPARA_OP_HMID[5:0]: reg_hsel <= 1'b1;
              default:            reg_we   <= 1'b0;
            endcase
          end
        end
        ENUM_ST_MUL,
        ENUM_ST_RED: begin
          // One bit in seven steps: 2 acc + addend, then two trial subtractions of the modulus
          // (the sum is smaller than 3 m)
          case (reg_sp)
            3'd0: begin
              reg_p  <= {reg_p[578:0], 1'b0};
              reg_q  <= (reg_fsm_ec_current_state == ENUM_ST_RED) ? {579'd0, w_mulbit} :
                        ({4'd0, w_opa} & {580{w_mulbit}});
              reg_ci <= 1'b0;
            end
            3'd2: begin
              reg_p  <= w_s;
              reg_q  <= w_m_neg;
              reg_ci <= 1'b1;
            end
            3'd4,
            3'd6:    reg_p <= w_s_sel;
            default: reg_p <= reg_p;
          endcase
          if (w_ser_end) begin
            reg_wa <= w_rd;
            reg_we   <= ~reg_mul_ret;
            reg_wsum <= 1'b1;
            if (reg_mul_ret)
              reg_pw_acc <= w_s_sel[575:0];
          end
        end
        ENUM_ST_MM: begin
          if (w_mm_done & reg_mm_ph) begin
            reg_wa <= w_rd;
            reg_we <= ~reg_mul_ret;
            reg_wd <= w_mm_r;
            if (reg_mul_ret)
              reg_pw_acc <= w_mm_r;
          end
        end
        ENUM_ST_POW: begin
          reg_p  <= 580'd0;
          reg_wa <= w_rd;
          reg_wd <= reg_pw_acc;
          reg_we <= reg_pw_ph[1] & (reg_pw_i == 10'd0);
        end
        ENUM_ST_SMUL: begin
          reg_k  <= w_const;
          reg_wa <= {3'd0, reg_sm_c};
          case (reg_sm_ph)
            2'd0: begin
              // Neutral element of the curve in the registers 0 to 3
              reg_we <= (reg_sm_st == 2'd2);
              reg_wd <= reg_k;
            end
            2'd1: reg_we <= 1'b0;
            2'd2: begin
              // double-and-add-always: ADD runs for every bit; the accumulator before ADD is kept
              // and put back in phase 3 when the bit is 0, so the time does not depend on the
              // scalar (REQ-SEC-002)
              reg_xa      <= reg_rf[reg_sm_k];
              reg_sm_bitq <= w_sm_bit;
              reg_sm_sh   <= {reg_rf[3], reg_rf[2], reg_rf[1], reg_rf[0]};
            end
            default: begin
              reg_we    <= ~reg_sm_bitq;
              reg_wd    <= reg_sm_sh[575:0];
              reg_sm_sh <= {576'd0, reg_sm_sh[2303:576]};
            end
          endcase
        end
        ENUM_ST_IOW: begin
          // Only RDB writes a register; HGO of the prehash form keeps the digest in the reader
          if (reg_io_st == 2'd1)
            reg_xa <= w_xa_mask;
          else if (w_brd_done)
            reg_xa <= w_brd_data;
          reg_wa <= w_rd;
          reg_wd <= w_conv;
          reg_we <= (reg_io_st == 2'd3);
        end
        default: reg_we <= 1'b0;
      endcase
    end
  end

  // ---------------------------------------------------------------------------------------------
  // Sequencer and configuration registers
  // ---------------------------------------------------------------------------------------------
  assign w_pc_inc = reg_pc + 13'd1;

  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_seq
    if (!i_rst_n_core) begin
      reg_mbits     <= 10'd0;
      reg_m         <= 576'd0;
      reg_modd      <= 1'b0;
      reg_mp        <= 128'd0;
      reg_r2        <= 576'd0;
      reg_nd        <= 5'd0;
      reg_pc        <= 13'd0;
      reg_ret_pc    <= 13'd0;
      reg_curve     <= 3'd0;
      reg_op        <= 3'd0;
      reg_hash      <= 3'd0;
      reg_vas       <= 1'b0;
      reg_len_msg   <= 32'd0;
      reg_len_ctx   <= 8'd0;
      reg_f_ph      <= 1'b0;
      reg_det       <= 1'b0;
      reg_prehash   <= 1'b0;
      reg_off_msg   <= 17'd0;
      reg_off_sig   <= 17'd0;
      reg_off_pk    <= 17'd0;
      reg_off_res   <= 17'd0;
      reg_cid       <= 5'd0;
      reg_sp        <= 3'd0;
      reg_cnt       <= 10'd0;
      reg_mul_ret   <= 1'b0;
      reg_mm_ph     <= 1'b0;
      reg_pw_i      <= 10'd0;
      reg_pw_ph     <= 2'd0;
      reg_sm_dbl    <= 13'd0;
      reg_sm_add    <= 13'd0;
      reg_sm_ret    <= 13'd0;
      reg_sm_i      <= 10'd0;
      reg_sm_k      <= 5'd0;
      reg_sm_c      <= 2'd0;
      reg_sm_ph     <= 2'd0;
      reg_sm_st     <= 2'd0;
      reg_ssel      <= 3'd0;
      reg_sh        <= 11'd0;
      reg_ln        <= 8'd0;
      reg_be        <= 1'b0;
      reg_io_kind   <= 2'd0;
      reg_io_addr   <= 20'd0;
      reg_io_len    <= 8'd0;
      reg_hmode     <= 4'd0;
      reg_hout      <= 16'd0;
      reg_htail     <= 2'd0;
      reg_ctx_addr  <= 24'd0;
      reg_insf      <= 64'd0;
      reg_ep        <= 3'd0;
      reg_ep_last   <= 3'd0;
      reg_err       <= 1'b0;
      reg_err_flags <= 12'd0;
      reg_sigok     <= 1'b0;
      reg_cleared   <= 1'b1;
      reg_mm_go     <= 1'b0;
      reg_sm_call   <= 1'b0;
      reg_io_st     <= 2'd0;
      reg_go        <= 1'b0;
      reg_dlen      <= 8'd0;
      reg_dig_buf   <= 1'b0;
    end
    else if (i_clr) begin
      reg_insf      <= 64'd0;
      reg_ep        <= 3'd0;
      reg_ep_last   <= 3'd0;
      reg_err       <= 1'b0;
      reg_err_flags <= 12'd0;
      reg_sigok     <= 1'b0;
      reg_cleared   <= 1'b1;
      reg_mm_go     <= 1'b0;
      reg_sm_call   <= 1'b0;
      reg_io_st     <= 2'd0;
      reg_go        <= 1'b0;
      reg_dlen      <= 8'd0;
      reg_dig_buf   <= 1'b0;
    end
    else begin
      reg_go       <= 1'b0;
      reg_mm_go    <= 1'b0;
      reg_ctx_addr <= {7'd0, reg_off_msg} + reg_len_msg[23:0];
      case (reg_fsm_ec_current_state)
        ENUM_ST_IDLE,
        ENUM_ST_FIN: begin
          if (w_start_any) begin
            reg_vas       <= i_vas_start;
            reg_curve     <= w_curve_new;
            reg_op        <= i_vas_start ? 3'd3 : i_run_op;
            reg_hash      <= i_run_hash;
            reg_len_msg   <= i_run_len_msg;
            reg_len_ctx   <= i_run_len_ctx;
            reg_f_ph      <= (i_run_alg == 4'd2) | (i_run_alg == 4'd4);
            reg_det       <= i_run_det;
            reg_prehash   <= (i_run_form == 2'd1) & (i_run_alg > 4'd4) & (i_run_alg < 4'd9);
            reg_dig_buf   <= 1'b0;
            reg_off_msg   <= i_run_off_msg;
            reg_off_sig   <= i_run_off_sig;
            reg_off_pk    <= i_run_off_pk;
            reg_off_res   <= i_run_off_res;
            reg_err       <= (w_curve_new == 3'd7);
            reg_err_flags <= (w_curve_new == 3'd7) ? LPARA_ERRF_OPUNS[11:0] : 12'd0;
            reg_sigok     <= 1'b0;
            reg_cleared   <= 1'b0;
            reg_sm_call   <= 1'b0;
          end
        end
        ENUM_ST_ENTRY: begin
          reg_ep <= 3'd0;
          reg_pc <= w_entry;
        end
        ENUM_ST_EXEC: begin
          reg_ep <= w_last ? 3'd0 : (reg_ep + 3'd1);
          // Step 0: fetch; step 1: number of steps, length and byte order of a byte string
          if (reg_ep == 3'd0)
            reg_insf <= w_ins_rom;
          if (reg_ep == 3'd1) begin
            reg_ep_last <= w_ep_last;
            reg_cid     <= (w_op == LPARA_OP_TRUNCE[5:0]) ? LPARA_CID_NBITS[4:0] : w_imm[4:0];
            reg_ln      <= (w_op == LPARA_OP_HRDV[5:0]) ? reg_dlen : w_imm[7:0];
            reg_be      <= (w_op == LPARA_OP_HRDV[5:0]) | w_rb[0];
          end else if (w_imstr) begin
            reg_ln      <= w_str_len;
          end
          // Shifter: source and amount for the next step
          if (w_conv_a) begin
            reg_ssel <= LPARA_SRC_XABYTE[2:0];
            reg_sh   <= {w_ln_gap, 3'b000};
          end else if (reg_ep == 3'd2) begin
            case (w_op)
              LPARA_OP_LDK[5:0]:  reg_ssel <= LPARA_SRC_KEY[2:0];
              LPARA_OP_LDR[5:0]:  reg_ssel <= LPARA_SRC_POOL[2:0];
              LPARA_OP_HRD[5:0]:  reg_ssel <= LPARA_SRC_DIG[2:0];
              LPARA_OP_HRDV[5:0]: reg_ssel <= reg_dig_buf ? LPARA_SRC_BRD[2:0] : LPARA_SRC_DIG[2:0];
              LPARA_OP_SHL[5:0]:  reg_ssel <= LPARA_SRC_XAREV[2:0];
              default:            reg_ssel <= LPARA_SRC_XA[2:0];
            endcase
            case (w_op)
              LPARA_OP_SHR[5:0],
              LPARA_OP_SHL[5:0]:  reg_sh <= {1'b0, w_imm[9:0]};
              LPARA_OP_HRDV[5:0]: reg_sh <= 11'd0;
              default:            reg_sh <= {w_imm[19:12], 3'b000};
            endcase
          end
          if ((reg_ep == 3'd3) & (w_op == LPARA_OP_TRUNCE[5:0]))
            reg_sh <= w_trunce_sh;
          // Modulus and its constants
          if (w_op == LPARA_OP_SETM[5:0]) begin
            if (reg_ep == 3'd2) begin
              reg_modd <= (w_imm[4:1] == 4'd0);
              reg_mp   <= w_rom_mp;
              reg_r2   <= w_rom_r2;
              reg_nd   <= w_rom_nd;
            end
            if (reg_ep == 3'd3)
              reg_m     <= reg_k;
            if (reg_ep == 3'd4)
              reg_mbits <= reg_msb + 10'd1;
          end
          // Address and length of a buffer access
          if (reg_ep == 3'd2) begin
            reg_io_addr <= (w_op == LPARA_OP_HGO[5:0]) ? {3'd0, reg_off_msg} : ({3'd0, w_area_base} + w_imm[31:12]);
            reg_io_len  <= (w_op == LPARA_OP_HGO[5:0]) ? w_dlen_new : w_imm[7:0];
          end
          if (w_last) begin
            reg_pc <= w_pc_inc;
            case (w_op)
              LPARA_OP_MUL[5:0]: begin
                reg_cnt     <= reg_mbits - 10'd1;
                reg_sp      <= 3'd0;
                reg_mul_ret <= 1'b0;
                reg_mm_go   <= reg_modd;
                reg_mm_ph   <= 1'b0;
              end
              LPARA_OP_RED[5:0]: begin
                reg_cnt     <= 10'd575;
                reg_sp      <= 3'd0;
                reg_mul_ret <= 1'b0;
              end
              LPARA_OP_POW[5:0]: begin
                reg_pw_i  <= reg_msb - 10'd1;
                reg_pw_ph <= 2'd0;
              end
              LPARA_OP_SMUL[5:0]: begin
                reg_sm_dbl  <= w_imm[28:16];
                reg_sm_add  <= w_imm[12:0];
                reg_sm_ret  <= w_pc_inc;
                reg_sm_i    <= w_imm[42:33] - 10'd1;
                reg_sm_k    <= w_ra;
                reg_sm_c    <= 2'd0;
                reg_sm_ph   <= 2'd0;
                reg_sm_st   <= 2'd0;
              end
              LPARA_OP_CALL[5:0]: begin
                reg_ret_pc <= w_pc_inc;
                reg_pc     <= w_imm[12:0];
              end
              LPARA_OP_RET[5:0]: begin
                reg_sm_call <= 1'b0;
                reg_pc      <= reg_ret_pc;
              end
              LPARA_OP_JMP[5:0]: reg_pc <= w_imm[12:0];
              LPARA_OP_BRF[5:0]: begin
                if (reg_f[w_ra[2:0]])
                  reg_pc <= w_imm[12:0];
              end
              LPARA_OP_BRN[5:0]: begin
                if (!reg_f[w_ra[2:0]])
                  reg_pc <= w_imm[12:0];
              end
              LPARA_OP_END[5:0]: reg_sigok <= reg_f[7];
              LPARA_OP_ERR[5:0]: begin
                reg_err       <= 1'b1;
                reg_err_flags <= 12'd1 << w_imm[3:0];
                reg_sigok     <= 1'b0;
              end
              LPARA_OP_RDB[5:0]: begin
                reg_io_kind <= LPARA_IO_RDB[1:0];
                reg_io_st   <= 2'd0;
                reg_dig_buf <= 1'b0;
                reg_go      <= 1'b1;
              end
              LPARA_OP_WRB[5:0]: begin
                reg_io_kind <= LPARA_IO_WRB[1:0];
                reg_io_st   <= 2'd0;
                reg_go      <= 1'b1;
              end
              LPARA_OP_HGO[5:0]: begin
                reg_io_kind <= w_dig_buf_new ? LPARA_IO_RDB[1:0] : LPARA_IO_HGO[1:0];
                reg_io_st   <= 2'd0;
                reg_dig_buf <= w_dig_buf_new;
                reg_go      <= 1'b1;
                reg_hmode   <= w_hash_mode;
                reg_hout    <= w_imm[15:0];
                reg_htail   <= w_rb[1:0];
                reg_dlen    <= w_dlen_new;
              end
              default: reg_pc <= w_pc_inc;
            endcase
          end
        end
        ENUM_ST_MUL,
        ENUM_ST_RED: begin
          reg_sp <= reg_sp + 3'd1;
          if (reg_sp == 3'd6) begin
            reg_sp  <= 3'd0;
            reg_cnt <= reg_cnt - 10'd1;
          end
          if (w_ser_end)
            reg_pw_ph <= (w_sq & w_pw_bit) ? 2'd1 : 2'd2;
        end
        ENUM_ST_MM: begin
          if (w_mm_done) begin
            if (!reg_mm_ph) begin
              // a b R^-1: multiply by R^2 to leave the Montgomery form
              reg_mm_ph <= 1'b1;
              reg_mm_go <= 1'b1;
            end else
              reg_pw_ph <= (w_sq & w_pw_bit) ? 2'd1 : 2'd2;
          end
        end
        ENUM_ST_POW: begin
          if (!reg_pw_ph[1]) begin
            reg_cnt     <= reg_mbits - 10'd1;
            reg_sp      <= 3'd0;
            reg_mul_ret <= 1'b1;
            reg_mm_go   <= reg_modd;
            reg_mm_ph   <= 1'b0;
          end else begin
            reg_pw_i  <= reg_pw_i - 10'd1;
            reg_pw_ph <= 2'd0;
          end
        end
        ENUM_ST_SMUL: begin
          case (reg_sm_ph)
            2'd0: begin
              // Three steps per register: constant id, table, write
              reg_cid   <= LPARA_CID_IDENT0[4:0] + {3'd0, reg_sm_c};
              reg_sm_st <= reg_sm_st + 2'd1;
              if (reg_sm_st == 2'd2) begin
                reg_sm_st <= 2'd0;
                reg_sm_c  <= reg_sm_c + 2'd1;
                if (reg_sm_c == 2'd3)
                  reg_sm_ph <= 2'd1;
              end
            end
            2'd1: begin
              reg_pc      <= reg_sm_dbl;
              reg_sm_call <= 1'b1;
              reg_sm_ph   <= 2'd2;
            end
            2'd2: begin
              // Two steps: read the scalar, take its bit
              reg_pc      <= reg_sm_add;
              reg_sm_call <= 1'b1;
              reg_sm_st   <= {1'b0, ~reg_sm_st[0]};
              if (reg_sm_st[0])
                reg_sm_ph <= 2'd3;
            end
            default: begin
              // Four cycles whatever the bit of the scalar
              reg_sm_c <= reg_sm_c + 2'd1;
              if (reg_sm_c == 2'd3) begin
                if (reg_sm_i == 10'd0) begin
                  reg_pc    <= reg_sm_ret;
                end else begin
                  reg_sm_i  <= reg_sm_i - 10'd1;
                  reg_sm_ph <= 2'd1;
                end
              end
            end
          endcase
        end
        ENUM_ST_IOW: begin
          // RDB: 0 wait for the bytes, 1 to 3 byte string conversion
          case (reg_io_st)
            2'd0:    reg_io_st <= {1'b0, w_brd_done & ~reg_dig_buf};
            2'd1: begin
              reg_io_st <= 2'd2;
              reg_ssel  <= LPARA_SRC_XABYTE[2:0];
              reg_sh    <= {w_ln_gap, 3'b000};
            end
            default: reg_io_st <= 2'd3;
          endcase
        end
        default: reg_go <= 1'b0;
      endcase
    end
  end

endmodule
