/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-28
 * Description  : Hash_DRBG of NIST SP 800-90A Rev. 1 with SHA-512 for PARA_PIPE 1 (DEC-083). It
 *                has the ports, the commands and the output bytes of m_vlsit_dsig_drbg. The
 *                888-bit additions of the generate function (section 10.1.1.4) run in 74 cycles
 *                each, 12 bits per cycle, with V, C and H used as shift registers: V + 1 for the
 *                second Hashgen block, then + C, + H and + (reseed counter - 1), which gives the
 *                new V = V + C + H + reseed counter. Hash (0x03 || V) needs the old V, so it runs
 *                before V + 1. V is not a valid state while an addition runs; an abort clears it
 *                (i_zero), and i_clr alone clears the output pool only. o_due is registered.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_drbgp #(
  // Parameter Description: generate requests allowed between two seeds (reseed_interval).
  // Parameter values: 1 to 2^32 - 1 (SP 800-90A allows up to 2^48); default is 1024.
  // Parameter unit: request
  parameter logic [31:0] PARA_RESEED_INT = 1024,
  localparam logic [31:0] LPARA_H_SHA512 = 3
) (
  // Clock, reset and clearing of the pool
  input  wire          i_clk_core,
  input  wire          i_rst_n_core,
  input  wire          i_clr,

  // Commands and entropy
  input  wire          i_zero,
  input  wire          i_seed,
  input  wire          i_gen,
  input  wire  [767:0] i_ent,
  output logic         o_done,
  output logic         o_inst,
  output logic         o_due,
  output logic [767:0] o_pool,

  // Hash arbiter side
  output logic         o_hs_req,
  input  wire          i_hs_grant,
  output logic         o_hs_start,
  output logic [3:0]   o_hs_mode,
  output logic [15:0]  o_hs_outlen,
  output logic         o_hs_in_valid,
  output logic [63:0]  o_hs_in_data,
  output logic [3:0]   o_hs_in_nb,
  output logic         o_hs_in_last,
  input  wire          i_hs_in_ready,
  input  wire          i_hs_out_valid,
  input  wire  [63:0]  i_hs_out_data,
  input  wire  [3:0]   i_hs_out_nb,
  input  wire          i_hs_out_last,
  output logic         o_hs_out_ready
);

  // Steps: Hash_df of the seed material (two blocks), Hash_df of 0x00 || V (two blocks), Hashgen
  // block 1, Hash (0x03 || V), V + 1, Hashgen block 2, then the three additions of the update.
  typedef enum logic [3:0] {
    ENUM_ST_IDLE  = 4'd0,
    ENUM_ST_DF1   = 4'd1,
    ENUM_ST_DF2   = 4'd2,
    ENUM_ST_DC1   = 4'd3,
    ENUM_ST_DC2   = 4'd4,
    ENUM_ST_G1    = 4'd5,
    ENUM_ST_G2    = 4'd6,
    ENUM_ST_G3    = 4'd7,
    ENUM_ST_ADD1  = 4'd8,
    ENUM_ST_ADDC  = 4'd9,
    ENUM_ST_DONE  = 4'd10,
    ENUM_ST_ADDH  = 4'd11,
    ENUM_ST_ADDN  = 4'd12
  } drbgp_state_type_def;

  // Internal signal declarations
  drbgp_state_type_def reg_fsm_drbg_current_state;
  drbgp_state_type_def w_fsm_drbg_nxt_state;
  logic [887:0]   reg_v;
  logic [887:0]   reg_c;
  logic [31:0]    reg_cnt;
  logic           reg_inst;
  logic           reg_reseed;
  logic [767:0]   reg_ent;
  logic [511:0]   reg_t1;
  logic [511:0]   reg_h;
  logic [767:0]   reg_pool;
  logic           reg_go;
  logic           reg_due;
  logic [6:0]     reg_seg;
  logic           reg_add;
  logic           reg_sel_c;
  logic           reg_sel_h;
  logic [31:0]    reg_cm1;
  logic           reg_cm1_b;
  logic [15:0]    reg_cm1_h;
  logic           reg_cy;
  logic [2047:0]  w_head;
  logic [8:0]     w_head_len;
  logic [511:0]   w_dig;
  logic           w_hf_done;
  logic [887:0]   w_vstr;
  logic           w_add;
  logic           reg_seg_last;
  logic [11:0]    w_opnd;
  logic [12:0]    w_seg_sum;
  logic [887:0]   w_df_int;
  logic [511:0]   w_h_int;

  // Byte string of an 888-bit integer (byte 0 = most significant byte) and its inverse.
  function automatic logic [887:0] f_str(input logic [887:0] x);
    logic [887:0] r;
    begin
      for (int k = 0; k < 111; k++)
        r[8*k +: 8] = x[8*(110-k) +: 8];
      f_str = r;
    end
  endfunction

  // Integer of a 64-byte string (byte 0 = most significant byte).
  function automatic logic [511:0] f_int64(input logic [511:0] x);
    logic [511:0] r;
    begin
      for (int k = 0; k < 64; k++)
        r[8*k +: 8] = x[8*(63-k) +: 8];
      f_int64 = r;
    end
  endfunction

  // V as a byte string for the hash
  assign w_vstr   = f_str(reg_v);
  // V or C from the two Hash_df blocks: bytes 0 to 63 of block 1 and 0 to 46 of block 2
  assign w_df_int = f_str({w_dig[375:0], reg_t1});
  assign w_h_int  = f_int64(w_dig);

  // One 12-bit segment of an addition; the operand of V + 1 is 0 with a carry-in of 1. The
  // addition and its operand are selected by registers that follow the state.
  assign w_add      = (w_fsm_drbg_nxt_state == ENUM_ST_ADD1) | (w_fsm_drbg_nxt_state == ENUM_ST_ADDC) |
                      (w_fsm_drbg_nxt_state == ENUM_ST_ADDH) | (w_fsm_drbg_nxt_state == ENUM_ST_ADDN);
  // Operand and sum of the current segment
  assign w_opnd     = (reg_c[11:0] & {12{reg_sel_c}}) | (reg_h[11:0] & {12{reg_sel_h}});
  assign w_seg_sum  = {1'b0, reg_v[11:0]} + {1'b0, w_opnd} + {12'd0, reg_cy};

  // Hash input of each step: counter || no_of_bits_to_return (888 = 0x00000378) || input_string
  always_comb begin : p_com_head
    w_head     = 2048'd0;
    w_head_len = 9'd0;
    case (reg_fsm_drbg_current_state)
      ENUM_ST_DF1,
      ENUM_ST_DF2: begin
        if (reg_reseed) begin
          w_head     = 2048'({reg_ent, w_vstr, 8'h01, 8'h78, 8'h03, 8'h00, 8'h00,
                               (reg_fsm_drbg_current_state == ENUM_ST_DF1) ? 8'h01 : 8'h02});
          w_head_len = 9'd213;
        end else begin
          w_head     = 2048'({reg_ent, 8'h78, 8'h03, 8'h00, 8'h00,
                               (reg_fsm_drbg_current_state == ENUM_ST_DF1) ? 8'h01 : 8'h02});
          w_head_len = 9'd101;
        end
      end
      ENUM_ST_DC1,
      ENUM_ST_DC2: begin
        w_head     = 2048'({w_vstr, 8'h00, 8'h78, 8'h03, 8'h00, 8'h00,
                             (reg_fsm_drbg_current_state == ENUM_ST_DC1) ? 8'h01 : 8'h02});
        w_head_len = 9'd117;
      end
      ENUM_ST_G1,
      ENUM_ST_G2: begin
        w_head     = 2048'(w_vstr);
        w_head_len = 9'd111;
      end
      ENUM_ST_G3: begin
        w_head     = 2048'({w_vstr, 8'h03});
        w_head_len = 9'd112;
      end
      default: begin
        w_head     = 2048'd0;
        w_head_len = 9'd0;
      end
    endcase
  end

  m_vlsit_dsig_hfeedp #(.PARA_HEAD_BYTES(256), .PARA_DIG_BYTES(64), .PARA_TA_W(24), .PARA_MID_BYTES(8)) u_hfeed (
    .i_clk_core     (i_clk_core),
    .i_rst_n_core   (i_rst_n_core),
    .i_clr          (i_zero),
    .i_go           (reg_go),
    .i_mode         (LPARA_H_SHA512[3:0]),
    .i_outlen       (16'd0),
    .i_head         (w_head),
    .i_head_len     (w_head_len),
    .i_tail_addr    (24'd0),
    .i_tail_len     (24'd0),
    .i_tail2_addr   (24'd0),
    .i_tail2_len    (24'd0),
    .i_mid          (64'd0),
    .i_mid_len      (9'd0),
    .o_digest       (w_dig),
    .o_done         (w_hf_done),
    .o_busy         (),
    .o_tr_en        (),
    .o_tr_addr      (),
    .i_tr_data      (64'd0),
    .i_tr_valid     (1'b0),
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

  // Outputs
  assign o_done = (reg_fsm_drbg_current_state == ENUM_ST_DONE);
  assign o_inst = reg_inst;
  assign o_due  = reg_due;
  assign o_pool = reg_pool;

  // ---------------------------------------------------------------------------------------------
  // FSM
  // ---------------------------------------------------------------------------------------------
  // Part 1: state register
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_fsm_drbg
    if (!i_rst_n_core)
      reg_fsm_drbg_current_state <= ENUM_ST_IDLE;
    else
      reg_fsm_drbg_current_state <= w_fsm_drbg_nxt_state;
  end

  // Part 2: next state
  always_comb begin : p_com_fsm_nxt
    w_fsm_drbg_nxt_state = reg_fsm_drbg_current_state;
    if (i_zero) begin
      w_fsm_drbg_nxt_state = ENUM_ST_IDLE;
    end else begin
      case (reg_fsm_drbg_current_state)
        ENUM_ST_IDLE: begin
          if (i_seed)
            w_fsm_drbg_nxt_state = ENUM_ST_DF1;
          else if (i_gen)
            w_fsm_drbg_nxt_state = ENUM_ST_G1;
        end
        ENUM_ST_DF1: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_DF2;
        end
        ENUM_ST_DF2: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_DC1;
        end
        ENUM_ST_DC1: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_DC2;
        end
        ENUM_ST_DC2: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_DONE;
        end
        ENUM_ST_G1: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_G3;
        end
        ENUM_ST_G3: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_ADD1;
        end
        ENUM_ST_ADD1: begin
          if (reg_seg_last)
            w_fsm_drbg_nxt_state = ENUM_ST_G2;
        end
        ENUM_ST_G2: begin
          if (w_hf_done)
            w_fsm_drbg_nxt_state = ENUM_ST_ADDC;
        end
        ENUM_ST_ADDC: begin
          if (reg_seg_last)
            w_fsm_drbg_nxt_state = ENUM_ST_ADDH;
        end
        ENUM_ST_ADDH: begin
          if (reg_seg_last)
            w_fsm_drbg_nxt_state = ENUM_ST_ADDN;
        end
        ENUM_ST_ADDN: begin
          if (reg_seg_last)
            w_fsm_drbg_nxt_state = ENUM_ST_DONE;
        end
        default:      w_fsm_drbg_nxt_state = ENUM_ST_IDLE;
      endcase
    end
  end

  // Part 3: datapath
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_drbg
    if (!i_rst_n_core) begin
      reg_v      <= 888'd0;
      reg_c      <= 888'd0;
      reg_cnt    <= 32'd0;
      reg_inst   <= 1'b0;
      reg_reseed <= 1'b0;
      reg_ent    <= 768'd0;
      reg_t1     <= 512'd0;
      reg_h      <= 512'd0;
      reg_pool   <= 768'd0;
      reg_go     <= 1'b0;
      reg_due    <= 1'b0;
      reg_seg    <= 7'd0;
      reg_seg_last <= 1'b0;
      reg_cy     <= 1'b0;
      reg_add    <= 1'b0;
      reg_sel_c  <= 1'b0;
      reg_sel_h  <= 1'b0;
      reg_cm1    <= 32'd0;
      reg_cm1_b  <= 1'b0;
      reg_cm1_h  <= 16'd0;
    end
    else if (i_zero) begin
      // uninstantiate: the working state, the seed material and the pool are cleared (end of the
      // health test, or an abort while a seed or generate step runs)
      reg_v      <= 888'd0;
      reg_c      <= 888'd0;
      reg_cnt    <= 32'd0;
      reg_inst   <= 1'b0;
      reg_ent    <= 768'd0;
      reg_t1     <= 512'd0;
      reg_h      <= 512'd0;
      reg_pool   <= 768'd0;
      reg_go     <= 1'b0;
      reg_due    <= 1'b0;
      reg_seg    <= 7'd0;
      reg_seg_last <= 1'b0;
      reg_cy     <= 1'b0;
      reg_add    <= 1'b0;
      reg_sel_c  <= 1'b0;
      reg_sel_h  <= 1'b0;
      reg_cm1    <= 32'd0;
      reg_cm1_b  <= 1'b0;
      reg_cm1_h  <= 16'd0;
    end
    else begin
      // one go pulse of the hash feeder when a hash step begins
      reg_go  <= 1'b0;
      // Counter minus 1 in two halves; the borrow comes one cycle later, long before use
      reg_cm1[15:0]  <= reg_cnt[15:0] - 16'd1;
      reg_cm1_b      <= (reg_cnt[15:0] == 16'd0);
      reg_cm1_h      <= reg_cnt[31:16] - 16'd1;
      reg_cm1[31:16] <= reg_cm1_b ? reg_cm1_h : reg_cnt[31:16];
      reg_add <= w_add;
      reg_sel_c <= (w_fsm_drbg_nxt_state == ENUM_ST_ADDC);
      reg_sel_h <= (w_fsm_drbg_nxt_state == ENUM_ST_ADDH) | (w_fsm_drbg_nxt_state == ENUM_ST_ADDN);
      reg_due <= (reg_cnt > PARA_RESEED_INT);
      // a segment of an addition: V rotates by 12 bits, C with it when it is the operand
      reg_seg <= 7'd0;
      reg_cy  <= 1'b0;
      // set together with the last segment number, 73
      reg_seg_last <= reg_add & (reg_seg == 7'd72);
      if (reg_add) begin
        reg_v <= {w_seg_sum[11:0], reg_v[887:12]};
        if (!reg_seg_last) begin
          reg_seg <= reg_seg + 7'd1;
          reg_cy  <= w_seg_sum[12];
        end
      end
      if (i_clr)
        reg_pool <= 768'd0;
      case (reg_fsm_drbg_current_state)
        ENUM_ST_IDLE: begin
          if (i_seed) begin
            reg_ent    <= i_ent;
            reg_reseed <= reg_inst;
            reg_go     <= 1'b1;
          end else if (i_gen) begin
            reg_go     <= 1'b1;
          end
        end
        ENUM_ST_DF1: begin
          if (w_hf_done) begin
            reg_t1 <= w_dig;
            reg_go <= 1'b1;
          end
        end
        ENUM_ST_DF2: begin
          if (w_hf_done) begin
            reg_v  <= w_df_int;
            reg_go <= 1'b1;
          end
        end
        ENUM_ST_DC1: begin
          if (w_hf_done) begin
            reg_t1 <= w_dig;
            reg_go <= 1'b1;
          end
        end
        ENUM_ST_DC2: begin
          if (w_hf_done) begin
            reg_c    <= w_df_int;
            reg_cnt  <= 32'd1;
            reg_inst <= 1'b1;
            reg_ent  <= 768'd0;
          end
        end
        ENUM_ST_G1: begin
          if (w_hf_done) begin
            reg_pool[511:0] <= w_dig;
            reg_go          <= 1'b1;
          end
        end
        ENUM_ST_G3: begin
          // the carry-in of V + 1
          if (w_hf_done) begin
            reg_h  <= w_h_int;
            reg_cy <= 1'b1;
          end
        end
        ENUM_ST_ADD1: begin
          if (reg_seg_last)
            reg_go <= 1'b1;
        end
        ENUM_ST_G2: begin
          if (w_hf_done)
            reg_pool[767:512] <= w_dig[255:0];
        end
        ENUM_ST_ADDC: begin
          reg_c <= {reg_c[11:0], reg_c[887:12]};
        end
        ENUM_ST_ADDH: begin
          // H is used up; the 1 of V + 1 is part of the reseed counter
          reg_h <= {12'd0, reg_h[511:12]};
          if (reg_seg_last)
            reg_h <= {480'd0, reg_cm1};
        end
        ENUM_ST_ADDN: begin
          reg_h <= {12'd0, reg_h[511:12]};
          if (reg_seg_last)
            reg_cnt <= reg_cnt + 32'd1;
        end
        default: begin
          reg_go <= 1'b0;
        end
      endcase
    end
  end

endmodule
