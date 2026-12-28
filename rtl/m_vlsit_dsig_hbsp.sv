/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-28
 * Description  : Hash-based signature verification engine for PARA_PIPE 1 (DEC-083): the
 *                multi-cycle form of m_vlsit_dsig_hbs with the same ports, instruction set,
 *                program ROM, local RAM and results. An instruction takes four cycles: fetch from
 *                the ROM, read of the registers, execution, write back; a product takes two more.
 *                The 64-bit adder is the two-step adder m_vlsit_dsig_csadd, the product comes
 *                from m_vlsit_dsig_mul32. The byte mover adds the area base in one setup cycle,
 *                then counts its addresses up; a byte takes 3 cycles from the RAM or the digest,
 *                4 with two operands and 4 or more from the buffer, whose data is registered
 *                first. The local RAM holds public data only and is not cleared by i_clr; the
 *                registers, the hash head and the digest are. A change of the function must be
 *                made here and in m_vlsit_dsig_hbs. Requirements: OP-004, OP-008, ALG-007 to
 *                ALG-009, section 14.2. Deviation from MOD-02 (SHOULD, one function per module
 *                size): the engine is one processor; its datapath and its sequencer share the
 *                registers and are not split.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_hbsp #(
  // Parameter Description: width of the word address of the buffer port.
  // Parameter values: 4 to 16; default is 7.
  // Parameter unit: bit
  parameter logic [31:0] PARA_WA = 7,
  // Parameter Description: SLH-DSA is built.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_SLHDSA = 1,
  // Parameter Description: LMS and HSS are built.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_LMS = 1,
  // Parameter Description: XMSS and XMSS^MT are built.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_XMSS = 1,
  // Parameter Description: size of the local RAM; 16384 bytes hold every set.
  // Parameter values: 4096 to 65536, a power of 2; default is 16384.
  // Parameter unit: byte
  parameter logic [31:0] PARA_RAM_BYTES = 16384,
  localparam logic [31:0] LPARA_RAM_W = $clog2(PARA_RAM_BYTES / 8),
  localparam logic [31:0] LPARA_OP_LDI = 32'd1,
  localparam logic [31:0] LPARA_OP_MOV = 32'd2,
  localparam logic [31:0] LPARA_OP_ADD = 32'd3,
  localparam logic [31:0] LPARA_OP_SUB = 32'd4,
  localparam logic [31:0] LPARA_OP_AND = 32'd5,
  localparam logic [31:0] LPARA_OP_OR = 32'd6,
  localparam logic [31:0] LPARA_OP_XOR = 32'd7,
  localparam logic [31:0] LPARA_OP_MUL = 32'd8,
  localparam logic [31:0] LPARA_OP_ADDI = 32'd9,
  localparam logic [31:0] LPARA_OP_SUBI = 32'd10,
  localparam logic [31:0] LPARA_OP_ANDI = 32'd11,
  localparam logic [31:0] LPARA_OP_SHLI = 32'd12,
  localparam logic [31:0] LPARA_OP_SHRI = 32'd13,
  localparam logic [31:0] LPARA_OP_SHL = 32'd14,
  localparam logic [31:0] LPARA_OP_SHR = 32'd15,
  localparam logic [31:0] LPARA_OP_LDT = 32'd16,
  localparam logic [31:0] LPARA_OP_LDS = 32'd17,
  localparam logic [31:0] LPARA_OP_EQ = 32'd18,
  localparam logic [31:0] LPARA_OP_LTU = 32'd19,
  localparam logic [31:0] LPARA_OP_EQI = 32'd20,
  localparam logic [31:0] LPARA_OP_ISZ = 32'd21,
  localparam logic [31:0] LPARA_OP_FNOT = 32'd22,
  localparam logic [31:0] LPARA_OP_FAND = 32'd23,
  localparam logic [31:0] LPARA_OP_FOR = 32'd24,
  localparam logic [31:0] LPARA_OP_FSET = 32'd25,
  localparam logic [31:0] LPARA_OP_BRF = 32'd26,
  localparam logic [31:0] LPARA_OP_BRN = 32'd27,
  localparam logic [31:0] LPARA_OP_JMP = 32'd28,
  localparam logic [31:0] LPARA_OP_CALL = 32'd29,
  localparam logic [31:0] LPARA_OP_RET = 32'd30,
  localparam logic [31:0] LPARA_OP_END = 32'd31,
  localparam logic [31:0] LPARA_OP_ERR = 32'd32,
  localparam logic [31:0] LPARA_OP_RLB = 32'd33,
  localparam logic [31:0] LPARA_OP_RSB = 32'd34,
  localparam logic [31:0] LPARA_OP_BLB = 32'd35,
  localparam logic [31:0] LPARA_OP_CPBR = 32'd36,
  localparam logic [31:0] LPARA_OP_CPRR = 32'd37,
  localparam logic [31:0] LPARA_OP_CMPRR = 32'd38,
  localparam logic [31:0] LPARA_OP_XORR = 32'd39,
  localparam logic [31:0] LPARA_OP_HCLR = 32'd40,
  localparam logic [31:0] LPARA_OP_HREG = 32'd41,
  localparam logic [31:0] LPARA_OP_HRAM = 32'd42,
  localparam logic [31:0] LPARA_OP_HBUF = 32'd43,
  localparam logic [31:0] LPARA_OP_HZERO = 32'd44,
  localparam logic [31:0] LPARA_OP_HZERI = 32'd45,
  localparam logic [31:0] LPARA_OP_HT1 = 32'd46,
  localparam logic [31:0] LPARA_OP_HT2 = 32'd47,
  localparam logic [31:0] LPARA_OP_HGO = 32'd48,
  localparam logic [31:0] LPARA_OP_DST = 32'd49,
  localparam logic [31:0] LPARA_OP_HMID = 32'd50,
  localparam logic [31:0] LPARA_MV_RLB = 32'd0,
  localparam logic [31:0] LPARA_MV_BLB = 32'd1,
  localparam logic [31:0] LPARA_MV_CPBR = 32'd2,
  localparam logic [31:0] LPARA_MV_CPRR = 32'd3,
  localparam logic [31:0] LPARA_MV_CMPRR = 32'd4,
  localparam logic [31:0] LPARA_MV_XORR = 32'd5,
  localparam logic [31:0] LPARA_MV_HRAM = 32'd6,
  localparam logic [31:0] LPARA_MV_HBUF = 32'd7,
  localparam logic [31:0] LPARA_MV_DST = 32'd8,
  localparam logic [31:0] LPARA_ERRF_OPUNS = 32'd2
) (
  // Clock, reset and clearing
  input  wire                i_clk_core,
  input  wire                i_rst_n_core,
  input  wire                i_clr,

  // Start and the snapshot of the operation
  input  wire                i_start,
  input  wire  [3:0]         i_run_alg,
  input  wire  [1:0]         i_run_form,
  input  wire  [3:0]         i_run_slh,
  input  wire  [4:0]         i_run_lmstype,
  input  wire  [3:0]         i_run_lmots,
  input  wire  [3:0]         i_run_hsslvl,
  input  wire  [5:0]         i_run_xmss,
  input  wire  [31:0]        i_run_len_msg,
  input  wire  [7:0]         i_run_len_ctx,
  input  wire  [2:0]         i_run_hash,
  input  wire  [16:0]        i_run_off_msg,
  input  wire  [16:0]        i_run_off_sig,
  input  wire  [16:0]        i_run_off_pk,

  // Result
  output logic               o_busy,
  output logic               o_done,
  output logic               o_err,
  output logic [11:0]        o_err_flags,
  output logic               o_sigok,
  output logic               o_cleared,

  // Buffer read port (64-bit words)
  output logic               o_rd_en,
  output logic [PARA_WA-1:0] o_rd_addr,
  input  wire  [63:0]        i_rd_data,
  input  wire                i_rd_valid,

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
    ENUM_ST_FETCH = 4'd2,
    ENUM_ST_READ  = 4'd3,
    ENUM_ST_EX    = 4'd4,
    ENUM_ST_MUL   = 4'd5,
    ENUM_ST_WB    = 4'd6,
    ENUM_ST_MSET  = 4'd7,
    ENUM_ST_MOVE  = 4'd8,
    ENUM_ST_HWAIT = 4'd9,
    ENUM_ST_FIN   = 4'd10
  } hbsp_state_type_def;

  // Internal signal declarations
  hbsp_state_type_def reg_fsm_hbs_current_state;
  hbsp_state_type_def w_fsm_hbs_nxt_state;

  // Registers of the processor
  logic [63:0]   reg_rf [32];
  logic [7:0]    reg_f;
  logic [11:0]   reg_pc;
  logic [11:0]   reg_stack [4];
  logic [2:0]    reg_sp;
  logic [63:0]   reg_ins;

  // Snapshot
  logic [3:0]    reg_alg;
  logic [1:0]    reg_form;
  logic [2:0]    reg_hash;
  logic [3:0]    reg_slh;
  logic [4:0]    reg_lmstype;
  logic [3:0]    reg_lmots;
  logic [3:0]    reg_hsslvl;
  logic [5:0]    reg_xmss;
  logic [31:0]   reg_len_msg;
  logic [7:0]    reg_len_ctx;
  logic [16:0]   reg_off_msg;
  logic [16:0]   reg_off_sig;
  logic [16:0]   reg_off_pk;

  // Result
  logic          reg_err;
  logic [11:0]   reg_err_flags;
  logic          reg_sigok;
  logic          reg_cleared;

  // Hash head, tails and job
  logic [2047:0] reg_head;
  logic [8:0]    reg_head_len;
  logic [127:0]  reg_mid;
  logic [8:0]    reg_mid_len;
  logic [23:0]   reg_t1_addr;
  logic [23:0]   reg_t1_len;
  logic [23:0]   reg_t2_addr;
  logic [23:0]   reg_t2_len;
  logic          reg_tsrc;
  logic [3:0]    reg_hmode;
  logic [15:0]   reg_hout;
  logic          reg_go;

  // Byte mover
  logic [3:0]    reg_mv_kind;
  logic [23:0]   reg_mv_n;
  logic [23:0]   reg_mv_a;
  logic [23:0]   reg_mv_b;
  logic [23:0]   reg_mv_d;
  logic [1:0]    reg_mv_area;
  logic [1:0]    reg_mv_ph;
  logic          reg_mv_last;
  logic [5:0]    reg_mv_didx;
  logic [7:0]    reg_mv_byte_a;
  logic [7:0]    reg_mv_byte_b;
  logic          reg_mv_eq;
  logic [4:0]    reg_mv_rd;

  // Local RAM
  logic [63:0]   reg_ram [2**LPARA_RAM_W-1:0];
  logic [63:0]   reg_ram_q;
  logic          reg_ram_vq;

  // Operands of the instruction (read), second adder operand with its carry-in, results (execution)
  logic [63:0]   reg_a;
  logic [63:0]   reg_b;
  logic [23:0]   reg_c;
  logic [23:0]   reg_len;
  logic [63:0]   reg_opb;
  logic          reg_ci;
  logic [63:0]   reg_x;
  logic [63:0]   reg_be;
  logic [63:0]   reg_tab;
  logic          reg_cmp;
  logic [1:0]    reg_mc;

  // Buffer data, registered before the byte is selected
  logic [63:0]   reg_bq;
  logic          reg_bqv;

  // Instruction decode
  logic [63:0]   w_ins;
  logic [31:0]   w_op;
  logic [31:0]   w_mv_kind;
  logic [4:0]    w_rd;
  logic [4:0]    w_ra;
  logic [4:0]    w_rb;
  logic [42:0]   w_imm;
  logic [63:0]   w_imm64;
  logic [16:0]   w_t_base;
  logic [63:0]   w_opb;
  logic          w_ci;
  logic [64:0]   w_sum;
  logic [63:0]   w_prod;
  logic [5:0]    w_sh;
  logic [63:0]   w_x;
  logic [63:0]   w_res;
  logic          w_rf_we;
  logic          w_f_we;
  logic          w_f_val;
  logic          w_is_mv;

  // ROM
  logic [63:0]   w_tab_val;
  logic [11:0]   w_entry;
  logic [1:0]    w_which;

  // Mover and RAM access
  logic [16:0]   w_area_base;
  logic          w_mv_is_buf;
  logic          w_mv_is_dig;
  logic          w_mv_need_b;
  logic [7:0]    w_mv_byte;
  logic [7:0]    w_mv_byte_b;
  logic          w_mv_eq;
  logic [LPARA_RAM_W-1:0] w_mv_raddr;
  logic [LPARA_RAM_W-1:0] w_ram_raddr;
  logic          w_ram_we;
  logic [LPARA_RAM_W+2:0] w_wr_addr;
  logic [7:0]    w_wr_byte;
  logic [7:0]    w_ram_wstrb;

  // Hash feeder
  logic [8*64-1:0] w_digest;
  logic          w_hf_done;
  logic          w_tr_en;
  logic [20:0]   w_tr_addr_full;
  logic [63:0]   w_tr_data;
  logic          w_tr_valid;

  // Function: the low n bytes of x, big endian, with byte 0 in bits [7:0] of the result
  function automatic logic [63:0] f_be(input logic [63:0] x, input logic [7:0] n);
    logic [63:0] r;
    logic [6:0]  sh;
    begin
      r = 64'd0;
      for (int i = 0; i < 8; i++)
        r[8*i +: 8] = x[8*(7-i) +: 8];
      sh = {1'b0, (3'd0 - n[2:0]), 3'b000};
      f_be = (n[7:3] != 5'd0) ? r : ((n[2:0] == 3'd0) ? 64'd0 : (r >> sh));
    end
  endfunction

  // Entry of the program of the algorithm
  always_comb begin : p_com_which
    w_which = 2'd2;
    case (reg_alg)
      4'd12:   w_which = 2'd0;
      4'd13:   w_which = 2'd1;
      default: w_which = 2'd2;
    endcase
  end

  m_vlsit_dsig_hbs_rom u_rom (
    .i_pc     (reg_pc),
    .o_ins    (w_ins),
    .i_tab    (w_imm[9:8]),
    .i_key    (reg_a[6:0]),
    .i_field  (w_imm[7:0]),
    .o_val    (w_tab_val),
    .i_which  (w_which),
    .o_entry  (w_entry)
  );

  // The fields come from the instruction register, which is stable from the read to the write back.
  assign w_op  = {26'd0, reg_ins[63:58]};
  assign w_rd  = reg_ins[57:53];
  assign w_ra  = reg_ins[52:48];
  assign w_rb  = reg_ins[47:43];
  assign w_imm = reg_ins[42:0];

  // ---------------------------------------------------------------------------------------------
  // Hash feeder with the head, the tails and the digest
  // ---------------------------------------------------------------------------------------------
  m_vlsit_dsig_hfeedp #(.PARA_HEAD_BYTES(256), .PARA_DIG_BYTES(64), .PARA_TA_W(24), .PARA_MID_BYTES(16)) u_hfeed (
    .i_clk_core     (i_clk_core),
    .i_rst_n_core   (i_rst_n_core),
    .i_clr          (i_clr),
    .i_go           (reg_go & (reg_fsm_hbs_current_state == ENUM_ST_HWAIT)),
    .i_mode         (reg_hmode),
    .i_outlen       (reg_hout),
    .i_head         (reg_head),
    .i_head_len     (reg_head_len),
    .i_tail_addr    (reg_t1_addr),
    .i_tail_len     (reg_t1_len),
    .i_tail2_addr   (reg_t2_addr),
    .i_tail2_len    (reg_t2_len),
    .i_mid          (reg_mid),
    .i_mid_len      (reg_mid_len),
    .o_digest       (w_digest),
    .o_done         (w_hf_done),
    .o_busy         (),
    .o_tr_en        (w_tr_en),
    .o_tr_addr      (w_tr_addr_full),
    .i_tr_data      (w_tr_data),
    .i_tr_valid     (w_tr_valid),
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

  // The tails come from the buffer (reg_tsrc = 1) or from the local RAM.
  assign w_tr_data  = reg_tsrc ? i_rd_data : reg_ram_q;
  assign w_tr_valid = reg_tsrc ? i_rd_valid : reg_ram_vq;

  // ---------------------------------------------------------------------------------------------
  // Read cycle: the second operand of the adder and of the comparison
  // ---------------------------------------------------------------------------------------------
  assign w_imm64 = {21'd0, w_imm};

  // Base address of the area that the instruction names
  always_comb begin : p_com_opb
    // Area of a hash tail that lies in the buffer
    w_t_base = reg_off_pk;
    case (w_imm[2:1])
      2'd0:    w_t_base = reg_off_msg;
      2'd1:    w_t_base = reg_off_sig;
      default: w_t_base = reg_off_pk;
    endcase
    w_opb = 64'd0;
    w_ci  = 1'b0;
    case (w_op)
      LPARA_OP_ADD,
      LPARA_OP_EQ:   w_opb = reg_rf[w_rb];
      LPARA_OP_SUB,
      LPARA_OP_LTU: begin
        w_opb = ~reg_rf[w_rb];
        w_ci  = 1'b1;
      end
      LPARA_OP_ADDI,
      LPARA_OP_ANDI,
      LPARA_OP_EQI,
      LPARA_OP_RLB,
      LPARA_OP_RSB:  w_opb = w_imm64;
      LPARA_OP_SUBI: begin
        w_opb = ~w_imm64;
        w_ci  = 1'b1;
      end
      LPARA_OP_BLB:  w_opb = {42'd0, w_imm[23:2]};
      LPARA_OP_HT1,
      LPARA_OP_HT2:  w_opb = w_imm[0] ? {47'd0, w_t_base} : 64'd0;
      default:       w_opb = 64'd0;
    endcase
  end

  // ---------------------------------------------------------------------------------------------
  // Execution: adder (the sum is valid in the write back), product, shifts, logic, selection fields
  // ---------------------------------------------------------------------------------------------
  // Bit 64 of the sum is the carry-out: 0 after a subtraction means a borrow.
  m_vlsit_dsig_csadd #(.PARA_W(65)) u_add (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_a          ({1'b0, reg_a}),
    .i_b          ({1'b0, reg_opb}),
    .i_ci         (reg_ci),
    .o_s          (w_sum)
  );

  m_vlsit_dsig_mul32 #(.PARA_PW(64), .PARA_SPLIT(1)) u_mul (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_clr        (i_clr),
    .i_en         ((reg_fsm_hbs_current_state == ENUM_ST_EX) | (reg_fsm_hbs_current_state == ENUM_ST_MUL)),
    .i_a          (reg_a[31:0]),
    .i_b          (reg_b[31:0]),
    .o_p          (w_prod)
  );

  // Shift distance: from a register or from the instruction
  assign w_sh = ((w_op == LPARA_OP_SHL) | (w_op == LPARA_OP_SHR)) ? reg_b[5:0] : w_imm[5:0];

  // Result of the instructions that need no adder
  always_comb begin : p_com_x
    w_x = reg_a;
    case (w_op)
      LPARA_OP_LDI:  w_x = w_imm64;
      LPARA_OP_AND:  w_x = reg_a & reg_b;
      LPARA_OP_OR:   w_x = reg_a | reg_b;
      LPARA_OP_XOR:  w_x = reg_a ^ reg_b;
      LPARA_OP_ANDI: w_x = reg_a & reg_opb;
      LPARA_OP_SHLI,
      LPARA_OP_SHL:  w_x = reg_a << w_sh;
      LPARA_OP_SHRI,
      LPARA_OP_SHR:  w_x = reg_a >> w_sh;
      LPARA_OP_LDS: begin
        case (w_imm[3:0])
          4'd0:    w_x = {32'd0, reg_len_msg};
          4'd1:    w_x = {56'd0, reg_len_ctx};
          4'd2:    w_x = {62'd0, reg_form};
          4'd3:    w_x = {60'd0, reg_slh};
          4'd4:    w_x = {59'd0, reg_lmstype};
          4'd5:    w_x = {60'd0, reg_lmots};
          4'd6:    w_x = {60'd0, reg_hsslvl};
          4'd7:    w_x = {58'd0, reg_xmss};
          4'd9:    w_x = {61'd0, reg_hash};
          default: w_x = {60'd0, reg_alg};
        endcase
      end
      default:       w_x = reg_a;
    endcase
  end

  // ---------------------------------------------------------------------------------------------
  // Write back: result, flag and the operations that start the mover
  // ---------------------------------------------------------------------------------------------
  always_comb begin : p_com_wb
    w_res   = reg_x;
    w_rf_we = 1'b0;
    w_f_we  = 1'b0;
    w_f_val = reg_cmp;
    w_is_mv = 1'b0;
    case (w_op)
      LPARA_OP_LDI,
      LPARA_OP_MOV,
      LPARA_OP_AND,
      LPARA_OP_OR,
      LPARA_OP_XOR,
      LPARA_OP_ANDI,
      LPARA_OP_SHLI,
      LPARA_OP_SHRI,
      LPARA_OP_SHL,
      LPARA_OP_SHR,
      LPARA_OP_LDS:  w_rf_we = 1'b1;
      LPARA_OP_ADD,
      LPARA_OP_SUB,
      LPARA_OP_ADDI,
      LPARA_OP_SUBI: begin
        w_rf_we = 1'b1;
        w_res   = w_sum[63:0];
      end
      LPARA_OP_MUL: begin
        w_rf_we = 1'b1;
        w_res   = w_prod;
      end
      LPARA_OP_LDT: begin
        w_rf_we = 1'b1;
        w_res   = reg_tab;
      end
      LPARA_OP_EQ,
      LPARA_OP_EQI,
      LPARA_OP_ISZ,
      LPARA_OP_FNOT,
      LPARA_OP_FAND,
      LPARA_OP_FOR,
      LPARA_OP_FSET: w_f_we = 1'b1;
      LPARA_OP_LTU: begin
        w_f_we  = 1'b1;
        w_f_val = ~w_sum[64];
      end
      LPARA_OP_RLB,
      LPARA_OP_BLB,
      LPARA_OP_CPBR,
      LPARA_OP_CPRR,
      LPARA_OP_CMPRR,
      LPARA_OP_XORR,
      LPARA_OP_HRAM,
      LPARA_OP_HBUF,
      LPARA_OP_DST:  w_is_mv = 1'b1;
      default:       w_rf_we = 1'b0;
    endcase
  end

  // ---------------------------------------------------------------------------------------------
  // Byte mover: phase 0 address, phase 1 first byte, phase 2 second byte, phase 3 use
  // ---------------------------------------------------------------------------------------------
  assign w_area_base = (reg_mv_area == 2'd0) ? reg_off_msg : ((reg_mv_area == 2'd1) ? reg_off_sig : reg_off_pk);
  assign w_mv_kind   = {28'd0, reg_mv_kind};
  assign w_mv_is_buf = (w_mv_kind == LPARA_MV_BLB) | (w_mv_kind == LPARA_MV_CPBR) | (w_mv_kind == LPARA_MV_HBUF);
  assign w_mv_is_dig = (w_mv_kind == LPARA_MV_DST);
  assign w_mv_need_b = (w_mv_kind == LPARA_MV_CMPRR) | (w_mv_kind == LPARA_MV_XORR);
  assign w_mv_byte_b = reg_ram_q[8 * reg_mv_b[2:0] +: 8];
  assign w_mv_eq     = reg_mv_eq & (reg_mv_byte_a == reg_mv_byte_b);
  assign w_mv_raddr  = (reg_mv_ph == 2'd1) ? reg_mv_b[LPARA_RAM_W+2:3] : reg_mv_a[LPARA_RAM_W+2:3];

  // Byte that the mover reads: buffer, digest or local RAM
  always_comb begin : p_com_mv_byte
    w_mv_byte = reg_ram_q[8 * reg_mv_a[2:0] +: 8];
    casez ({w_mv_is_buf, w_mv_is_dig})
      2'b1?:   w_mv_byte = reg_bq[8 * reg_mv_a[2:0] +: 8];
      2'b01:   w_mv_byte = w_digest[8 * reg_mv_didx +: 8];
      default: w_mv_byte = reg_ram_q[8 * reg_mv_a[2:0] +: 8];
    endcase
  end

  // RAM write: a byte of the mover (copy, exclusive-or, digest store) or of RSB
  always_comb begin : p_com_wr
    w_ram_we  = 1'b0;
    w_wr_addr = reg_mv_d[LPARA_RAM_W+2:0];
    w_wr_byte = (w_mv_kind == LPARA_MV_XORR) ? (reg_mv_byte_a ^ reg_mv_byte_b) : reg_mv_byte_a;
    if (reg_fsm_hbs_current_state == ENUM_ST_WB) begin
      w_ram_we  = (w_op == LPARA_OP_RSB);
      w_wr_addr = w_sum[LPARA_RAM_W+2:0];
      w_wr_byte = reg_b[7:0];
    end else if ((reg_fsm_hbs_current_state == ENUM_ST_MOVE) & (reg_mv_ph == 2'd3)) begin
      w_ram_we  = (w_mv_kind == LPARA_MV_CPBR) | (w_mv_kind == LPARA_MV_CPRR) |
                  (w_mv_kind == LPARA_MV_XORR) | (w_mv_kind == LPARA_MV_DST);
    end
    w_ram_wstrb = 8'd1 << w_wr_addr[2:0];
  end

  // RAM read address: the hash tail (word address) or the mover
  assign w_ram_raddr = w_tr_en ? w_tr_addr_full[LPARA_RAM_W-1:0] : w_mv_raddr;

  // RAM: one write port with byte lanes, one synchronous read port (data one cycle later)
  always_ff @(posedge i_clk_core) begin : p_ff_ram
    reg_ram_q <= reg_ram[w_ram_raddr];
    if (w_ram_we) begin
      for (int lane = 0; lane < 8; lane++) begin
        if (w_ram_wstrb[lane])
          reg_ram[w_wr_addr[LPARA_RAM_W+2:3]][8*lane +: 8] <= w_wr_byte;
      end
    end
  end

  // Buffer read port: the mover (buffer kinds) or the hash tail
  assign o_rd_en   = ((reg_fsm_hbs_current_state == ENUM_ST_MOVE) & w_mv_is_buf & (reg_mv_ph == 2'd0)) | (w_tr_en & reg_tsrc);
  assign o_rd_addr = (w_tr_en & reg_tsrc) ? w_tr_addr_full[PARA_WA-1:0] : reg_mv_a[PARA_WA+2:3];

  // ---------------------------------------------------------------------------------------------
  // FSM
  // ---------------------------------------------------------------------------------------------
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_fsm_hbs
    if (!i_rst_n_core)
      reg_fsm_hbs_current_state <= ENUM_ST_IDLE;
    else
      reg_fsm_hbs_current_state <= w_fsm_hbs_nxt_state;
  end

  // Next state; i_clr returns to idle from every state
  always_comb begin : p_com_fsm_nxt
    w_fsm_hbs_nxt_state = reg_fsm_hbs_current_state;
    if (i_clr) begin
      w_fsm_hbs_nxt_state = ENUM_ST_IDLE;
    end else begin
      case (reg_fsm_hbs_current_state)
        ENUM_ST_IDLE: begin
          if (i_start)
            w_fsm_hbs_nxt_state = ENUM_ST_ENTRY;
        end
        ENUM_ST_ENTRY: begin
          if (reg_err)
            w_fsm_hbs_nxt_state = ENUM_ST_FIN;
          else
            w_fsm_hbs_nxt_state = ENUM_ST_FETCH;
        end
        ENUM_ST_FETCH: w_fsm_hbs_nxt_state = ENUM_ST_READ;
        ENUM_ST_READ:  w_fsm_hbs_nxt_state = ENUM_ST_EX;
        ENUM_ST_EX: begin
          if (w_op == LPARA_OP_MUL)
            w_fsm_hbs_nxt_state = ENUM_ST_MUL;
          else
            w_fsm_hbs_nxt_state = ENUM_ST_WB;
        end
        ENUM_ST_MUL: begin
          if (reg_mc == 2'd1)
            w_fsm_hbs_nxt_state = ENUM_ST_WB;
        end
        ENUM_ST_WB: begin
          w_fsm_hbs_nxt_state = w_is_mv ? ENUM_ST_MSET : ENUM_ST_FETCH;
          case (w_op)
            LPARA_OP_HGO: w_fsm_hbs_nxt_state = ENUM_ST_HWAIT;
            LPARA_OP_END,
            LPARA_OP_ERR: w_fsm_hbs_nxt_state = ENUM_ST_FIN;
            default:      w_fsm_hbs_nxt_state = w_is_mv ? ENUM_ST_MSET : ENUM_ST_FETCH;
          endcase
        end
        ENUM_ST_MSET: begin
          if (reg_mv_n == 24'd0)
            w_fsm_hbs_nxt_state = ENUM_ST_FETCH;
          else
            w_fsm_hbs_nxt_state = ENUM_ST_MOVE;
        end
        ENUM_ST_MOVE: begin
          if ((reg_mv_ph == 2'd3) & reg_mv_last)
            w_fsm_hbs_nxt_state = ENUM_ST_FETCH;
        end
        ENUM_ST_HWAIT: begin
          if (w_hf_done)
            w_fsm_hbs_nxt_state = ENUM_ST_FETCH;
        end
        ENUM_ST_FIN: w_fsm_hbs_nxt_state = ENUM_ST_IDLE;
        default:     w_fsm_hbs_nxt_state = ENUM_ST_IDLE;
      endcase
    end
  end

  // Status outputs follow the state and the registered result
  assign o_busy      = (reg_fsm_hbs_current_state != ENUM_ST_IDLE);
  assign o_done      = (reg_fsm_hbs_current_state == ENUM_ST_FIN) & ~reg_err;
  assign o_err       = (reg_fsm_hbs_current_state == ENUM_ST_FIN) & reg_err;
  assign o_err_flags = reg_err_flags;
  assign o_sigok     = reg_sigok;
  assign o_cleared   = reg_cleared;

  // ---------------------------------------------------------------------------------------------
  // Data registers
  // ---------------------------------------------------------------------------------------------
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_dp
    if (!i_rst_n_core) begin
      for (int i = 0; i < 32; i++)
        reg_rf[i] <= 64'd0;
      for (int i = 0; i < 4; i++)
        reg_stack[i] <= 12'd0;
      reg_f         <= 8'd0;
      reg_pc        <= 12'd0;
      reg_sp        <= 3'd0;
      reg_ins       <= 64'd0;
      reg_alg       <= 4'd0;
      reg_form      <= 2'd0;
      reg_hash      <= 3'd0;
      reg_slh       <= 4'd0;
      reg_lmstype   <= 5'd0;
      reg_lmots     <= 4'd0;
      reg_hsslvl    <= 4'd0;
      reg_xmss      <= 6'd0;
      reg_len_msg   <= 32'd0;
      reg_len_ctx   <= 8'd0;
      reg_off_msg   <= 17'd0;
      reg_off_sig   <= 17'd0;
      reg_off_pk    <= 17'd0;
      reg_err       <= 1'b0;
      reg_err_flags <= 12'd0;
      reg_sigok     <= 1'b0;
      reg_cleared   <= 1'b1;
      reg_head      <= 2048'd0;
      reg_head_len  <= 9'd0;
      reg_mid       <= 128'd0;
      reg_mid_len   <= 9'd0;
      reg_t1_addr   <= 24'd0;
      reg_t1_len    <= 24'd0;
      reg_t2_addr   <= 24'd0;
      reg_t2_len    <= 24'd0;
      reg_tsrc      <= 1'b0;
      reg_hmode     <= 4'd0;
      reg_hout      <= 16'd0;
      reg_go        <= 1'b0;
      reg_mv_kind   <= 4'd0;
      reg_mv_n      <= 24'd0;
      reg_mv_a      <= 24'd0;
      reg_mv_b      <= 24'd0;
      reg_mv_d      <= 24'd0;
      reg_mv_area   <= 2'd0;
      reg_mv_ph     <= 2'd0;
      reg_mv_last   <= 1'b0;
      reg_mv_didx   <= 6'd0;
      reg_mv_byte_a <= 8'd0;
      reg_mv_byte_b <= 8'd0;
      reg_mv_eq     <= 1'b1;
      reg_mv_rd     <= 5'd0;
      reg_ram_vq    <= 1'b0;
      reg_a         <= 64'd0;
      reg_b         <= 64'd0;
      reg_c         <= 24'd0;
      reg_len       <= 24'd0;
      reg_opb       <= 64'd0;
      reg_ci        <= 1'b0;
      reg_x         <= 64'd0;
      reg_be        <= 64'd0;
      reg_tab       <= 64'd0;
      reg_cmp       <= 1'b0;
      reg_mc        <= 2'd0;
      reg_bq        <= 64'd0;
      reg_bqv       <= 1'b0;
    end
    else if (i_clr) begin
      for (int i = 0; i < 32; i++)
        reg_rf[i] <= 64'd0;
      reg_f         <= 8'd0;
      reg_ins       <= 64'd0;
      reg_err       <= 1'b0;
      reg_err_flags <= 12'd0;
      reg_sigok     <= 1'b0;
      reg_cleared   <= 1'b1;
      reg_head      <= 2048'd0;
      reg_head_len  <= 9'd0;
      reg_mid       <= 128'd0;
      reg_mid_len   <= 9'd0;
      reg_go        <= 1'b0;
      reg_mv_byte_a <= 8'd0;
      reg_mv_byte_b <= 8'd0;
      reg_ram_vq    <= 1'b0;
      reg_a         <= 64'd0;
      reg_b         <= 64'd0;
      reg_c         <= 24'd0;
      reg_len       <= 24'd0;
      reg_opb       <= 64'd0;
      reg_ci        <= 1'b0;
      reg_x         <= 64'd0;
      reg_be        <= 64'd0;
      reg_tab       <= 64'd0;
      reg_cmp       <= 1'b0;
      reg_mc        <= 2'd0;
      reg_bq        <= 64'd0;
      reg_bqv       <= 1'b0;
    end
    else begin
      reg_ram_vq <= w_tr_en & ~reg_tsrc;
      reg_bq     <= i_rd_data;
      reg_bqv    <= i_rd_valid;
      case (reg_fsm_hbs_current_state)
        ENUM_ST_IDLE: begin
          if (i_start) begin
            reg_alg       <= i_run_alg;
            reg_form      <= i_run_form;
            reg_hash      <= i_run_hash;
            reg_slh       <= i_run_slh;
            reg_lmstype   <= i_run_lmstype;
            reg_lmots     <= i_run_lmots;
            reg_hsslvl    <= i_run_hsslvl;
            reg_xmss      <= i_run_xmss;
            reg_len_msg   <= i_run_len_msg;
            reg_len_ctx   <= i_run_len_ctx;
            reg_off_msg   <= i_run_off_msg;
            reg_off_sig   <= i_run_off_sig;
            reg_off_pk    <= i_run_off_pk;
            reg_f         <= 8'd0;
            reg_sp        <= 3'd0;
            reg_sigok     <= 1'b0;
            reg_cleared   <= 1'b0;
            reg_head_len  <= 9'd0;
            reg_mid_len   <= 9'd0;
            reg_t1_len    <= 24'd0;
            reg_t2_len    <= 24'd0;
            // Unsupported algorithm: the group of the algorithm is not built.
            if (((i_run_alg == 4'd12) & (PARA_EN_SLHDSA == 32'd0)) | ((i_run_alg == 4'd13) & (PARA_EN_LMS == 32'd0)) |
                ((i_run_alg == 4'd14) & (PARA_EN_XMSS == 32'd0)) | (i_run_alg < 4'd12) | (i_run_alg > 4'd14)) begin
              reg_err       <= 1'b1;
              reg_err_flags <= LPARA_ERRF_OPUNS[11:0];
            end else begin
              reg_err       <= 1'b0;
              reg_err_flags <= 12'd0;
            end
          end
        end
        ENUM_ST_ENTRY: begin
          reg_pc <= w_entry;
        end
        ENUM_ST_FETCH: begin
          reg_ins <= w_ins;
          reg_pc  <= reg_pc + 12'd1;
        end
        ENUM_ST_READ: begin
          reg_a   <= reg_rf[w_ra];
          reg_b   <= reg_rf[w_rb];
          reg_c   <= reg_rf[w_rd][23:0];
          reg_len <= reg_rf[w_imm[4:0]][23:0];
          reg_opb <= w_opb;
          reg_ci  <= w_ci;
          reg_mc  <= 2'd0;
        end
        ENUM_ST_EX: begin
          reg_x   <= w_x;
          reg_be  <= f_be(reg_a, w_imm[7:0]);
          reg_tab <= w_tab_val;
          case (w_op)
            LPARA_OP_ISZ:  reg_cmp <= (reg_a == 64'd0);
            LPARA_OP_FNOT: reg_cmp <= ~reg_f[w_ra[2:0]];
            LPARA_OP_FAND: reg_cmp <= reg_f[w_ra[2:0]] & reg_f[w_rb[2:0]];
            LPARA_OP_FOR:  reg_cmp <= reg_f[w_ra[2:0]] | reg_f[w_rb[2:0]];
            LPARA_OP_FSET: reg_cmp <= w_imm[0];
            LPARA_OP_BRF:  reg_cmp <= reg_f[w_ra[2:0]];
            LPARA_OP_BRN:  reg_cmp <= ~reg_f[w_ra[2:0]];
            default:       reg_cmp <= (reg_a == reg_opb);
          endcase
        end
        ENUM_ST_MUL: begin
          reg_mc <= reg_mc + 2'd1;
        end
        ENUM_ST_WB: begin
          if (w_rf_we)
            reg_rf[w_rd] <= w_res;
          if (w_f_we)
            reg_f[w_rd[2:0]] <= w_f_val;
          // Mover job: the source is the sum (operand B is 0 for the plain copies)
          if (w_is_mv) begin
            reg_mv_a    <= w_sum[23:0];
            reg_mv_b    <= reg_b[23:0];
            reg_mv_d    <= (w_op == LPARA_OP_DST) ? reg_a[23:0] : reg_c;
            reg_mv_area <= w_imm[1:0];
            reg_mv_rd   <= w_rd;
            reg_mv_didx <= 6'd0;
            reg_mv_ph   <= 2'd0;
            reg_mv_eq   <= 1'b1;
          end
          case (w_op)
            LPARA_OP_BRF,
            LPARA_OP_BRN: begin
              if (reg_cmp)
                reg_pc <= w_imm[11:0];
            end
            LPARA_OP_JMP:  reg_pc <= w_imm[11:0];
            LPARA_OP_CALL: begin
              // The program counter already holds the return address.
              reg_stack[reg_sp[1:0]] <= reg_pc;
              reg_sp <= reg_sp + 3'd1;
              reg_pc <= w_imm[11:0];
            end
            LPARA_OP_RET: begin
              reg_sp <= reg_sp - 3'd1;
              reg_pc <= reg_stack[reg_sp[1:0] - 2'd1];
            end
            LPARA_OP_END:  reg_sigok <= reg_f[7];
            LPARA_OP_ERR: begin
              reg_err       <= 1'b1;
              reg_err_flags <= 12'd1 << w_imm[3:0];
              reg_sigok     <= 1'b0;
            end
            LPARA_OP_RLB: begin
              reg_mv_kind <= LPARA_MV_RLB[3:0];
              reg_mv_n    <= 24'd1;
            end
            LPARA_OP_BLB: begin
              reg_mv_kind <= LPARA_MV_BLB[3:0];
              reg_mv_n    <= 24'd1;
            end
            LPARA_OP_CPBR: begin
              reg_mv_kind <= LPARA_MV_CPBR[3:0];
              reg_mv_n    <= reg_b[23:0];
            end
            LPARA_OP_CPRR: begin
              reg_mv_kind <= LPARA_MV_CPRR[3:0];
              reg_mv_n    <= reg_b[23:0];
            end
            LPARA_OP_CMPRR: begin
              reg_mv_kind <= LPARA_MV_CMPRR[3:0];
              reg_mv_n    <= reg_len;
            end
            LPARA_OP_XORR: begin
              reg_mv_kind <= LPARA_MV_XORR[3:0];
              reg_mv_n    <= reg_len;
            end
            LPARA_OP_HRAM: begin
              reg_mv_kind <= LPARA_MV_HRAM[3:0];
              reg_mv_n    <= reg_b[23:0];
            end
            LPARA_OP_HBUF: begin
              reg_mv_kind <= LPARA_MV_HBUF[3:0];
              reg_mv_n    <= reg_b[23:0];
            end
            LPARA_OP_DST: begin
              reg_mv_kind <= LPARA_MV_DST[3:0];
              reg_mv_n    <= reg_b[23:0];
            end
            LPARA_OP_HCLR: begin
              reg_head     <= 2048'd0;
              reg_head_len <= 9'd0;
              reg_mid      <= 128'd0;
              reg_mid_len  <= 9'd0;
              reg_t1_len   <= 24'd0;
              reg_t2_len   <= 24'd0;
            end
            LPARA_OP_HREG: begin
              reg_head     <= reg_head | (2048'(reg_be) << {reg_head_len, 3'b000});
              reg_head_len <= reg_head_len + {1'b0, w_imm[7:0]};
            end
            LPARA_OP_HMID: begin
              reg_mid     <= reg_mid | (128'(reg_be) << {reg_mid_len, 3'b000});
              reg_mid_len <= reg_mid_len + {1'b0, w_imm[7:0]};
            end
            LPARA_OP_HZERO: reg_head_len <= reg_head_len + {1'b0, reg_a[7:0]};
            LPARA_OP_HZERI: reg_head_len <= reg_head_len + {1'b0, w_imm[7:0]};
            LPARA_OP_HT1: begin
              reg_tsrc    <= w_imm[0];
              reg_t1_len  <= reg_b[23:0];
              reg_t1_addr <= w_sum[23:0];
            end
            LPARA_OP_HT2: begin
              reg_t2_len  <= reg_b[23:0];
              reg_t2_addr <= w_sum[23:0];
              if (reg_t1_len == 24'd0)
                reg_tsrc <= w_imm[0];
            end
            LPARA_OP_HGO: begin
              reg_hmode <= w_imm[3:0];
              reg_hout  <= reg_a[15:0];
              reg_go    <= 1'b1;
            end
            default: begin
              reg_go <= 1'b0;
            end
          endcase
        end
        ENUM_ST_MSET: begin
          // Byte address in the buffer; an empty comparison is equal
          if (w_mv_is_buf)
            reg_mv_a <= reg_mv_a + {7'd0, w_area_base};
          reg_mv_last <= (reg_mv_n == 24'd1);
          if ((reg_mv_n == 24'd0) & (w_mv_kind == LPARA_MV_CMPRR))
            reg_f[reg_mv_rd[2:0]] <= 1'b1;
        end
        ENUM_ST_MOVE: begin
          case (reg_mv_ph)
            2'd0: begin
              // The source address is presented (RAM read address, buffer request).
              reg_mv_ph <= 2'd1;
            end
            2'd1: begin
              // The first byte arrives (the RAM has answered, the buffer must have valid data).
              if (~w_mv_is_buf | reg_bqv) begin
                reg_mv_byte_a <= w_mv_byte;
                reg_mv_ph     <= w_mv_need_b ? 2'd2 : 2'd3;
              end
            end
            2'd2: begin
              reg_mv_byte_b <= w_mv_byte_b;
              reg_mv_ph     <= 2'd3;
            end
            default: begin
              // The byte is used: a write, a compare, a head append or a register load.
              case (w_mv_kind)
                LPARA_MV_CMPRR: begin
                  reg_mv_eq <= w_mv_eq;
                  if (reg_mv_last)
                    reg_f[reg_mv_rd[2:0]] <= w_mv_eq;
                end
                LPARA_MV_HRAM,
                LPARA_MV_HBUF: begin
                  reg_head     <= reg_head | (2048'(reg_mv_byte_a) << {reg_head_len, 3'b000});
                  reg_head_len <= reg_head_len + 9'd1;
                end
                LPARA_MV_RLB,
                LPARA_MV_BLB: begin
                  reg_rf[reg_mv_rd] <= {56'd0, reg_mv_byte_a};
                end
                default: begin
                  reg_mv_eq <= reg_mv_eq;
                end
              endcase
              // Next byte
              reg_mv_a    <= reg_mv_a + 24'd1;
              reg_mv_b    <= reg_mv_b + 24'd1;
              reg_mv_d    <= reg_mv_d + 24'd1;
              reg_mv_didx <= reg_mv_didx + 6'd1;
              reg_mv_n    <= reg_mv_n - 24'd1;
              reg_mv_last <= (reg_mv_n == 24'd2);
              reg_mv_ph   <= 2'd0;
            end
          endcase
        end
        ENUM_ST_HWAIT: begin
          reg_go <= 1'b0;
          if (w_hf_done) begin
            reg_t1_len  <= 24'd0;
            reg_t2_len  <= 24'd0;
            reg_mid     <= 128'd0;
            reg_mid_len <= 9'd0;
          end
        end
        default: begin
          reg_go <= 1'b0;
        end
      endcase
    end
  end

endmodule
