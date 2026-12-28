/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-28
 * Description  : Hash stream sequencer of the digital signature IP for PARA_PIPE 1 (DEC-083). It
 *                has the ports, the modes and the results of m_vlsit_dsig_hseq, but every step is
 *                short enough for a clock of 800 MHz. An input word takes three cycles: it is
 *                registered, then the number of bytes that fit and the byte rotation are
 *                computed, then the bytes are written into the block. The padded block is written
 *                back into the block register before the hash core starts; the padding is built
 *                here, because the padder of 019 needs more than one short cycle. An output word
 *                takes two cycles: it is read from the state into a register, then offered. All
 *                outputs of the streams come from registers or from the state code. Byte 0 of a
 *                word is bits [7:0]; i_clr empties the job and the hash state. Requirements:
 *                OP-008, REQ-FUNC-011, section 10.4.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_hseqp #(
  // Parameter Description: build the SHA-256 core.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_S256 = 1,
  // Parameter Description: build the SHA-512 core.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_S512 = 1,
  // Parameter Description: build the Keccak core.
  // Parameter values: 0 or 1; default is 1.
  // Parameter unit: none
  parameter logic [31:0] PARA_EN_KECCAK = 1,
  // Parameter Description: rounds of SHA-256 per clock cycle.
  // Parameter values: divisors of 64; default is 1.
  // Parameter unit: round
  parameter logic [31:0] PARA_S256_UNR = 1,
  // Parameter Description: rounds of SHA-512 per clock cycle.
  // Parameter values: divisors of 80; default is 1.
  // Parameter unit: round
  parameter logic [31:0] PARA_S512_UNR = 1,
  // Parameter Description: Keccak rounds per clock cycle.
  // Parameter values: divisors of 24; default is 1.
  // Parameter unit: round
  parameter logic [31:0] PARA_KEC_UNR = 1,
  localparam logic [31:0] LPARA_M_S256 = 1,
  localparam logic [31:0] LPARA_M_S384 = 2,
  localparam logic [31:0] LPARA_M_S512 = 3,
  localparam logic [31:0] LPARA_M_H256 = 9,
  localparam logic [31:0] LPARA_M_H384 = 10,
  localparam logic [31:0] LPARA_M_H512 = 11,
  localparam logic [31:0] LPARA_M_SK128 = 12,
  localparam logic [31:0] LPARA_M_SK256 = 13,
  localparam logic [31:0] LPARA_FAM_S256 = 0,
  localparam logic [31:0] LPARA_FAM_S512 = 1,
  localparam logic [31:0] LPARA_FAM_KEC = 2
) (
  // Clock, reset and secret clearing
  input  wire         i_clk_core,
  input  wire         i_rst_n_core,
  input  wire         i_clr,

  // Job and input stream
  input  wire         i_job_start,
  input  wire  [3:0]  i_job_mode,
  input  wire  [15:0] i_job_outlen,
  input  wire         i_in_valid,
  input  wire  [63:0] i_in_data,
  input  wire  [3:0]  i_in_nb,
  input  wire         i_in_last,
  output logic        o_in_ready,

  // Output stream
  output logic        o_out_valid,
  output logic [63:0] o_out_data,
  output logic [3:0]  o_out_nb,
  output logic        o_out_last,
  input  wire         i_out_ready,

  // Status
  output logic        o_busy
);

  // States of the sequencer
  typedef enum logic [3:0] {
    ENUM_ST_IDLE   = 4'd0,
    ENUM_ST_SET    = 4'd1,
    ENUM_ST_FILL   = 4'd2,
    ENUM_ST_TAKE   = 4'd3,
    ENUM_ST_INS    = 4'd4,
    ENUM_ST_ABS_ST = 4'd5,
    ENUM_ST_ABS_WT = 4'd6,
    ENUM_ST_PAD    = 4'd7,
    ENUM_ST_PAD_ST = 4'd8,
    ENUM_ST_PAD_WT = 4'd9,
    ENUM_ST_RD     = 4'd10,
    ENUM_ST_OUT    = 4'd11,
    ENUM_ST_SQ_ST  = 4'd12,
    ENUM_ST_SQ_WT  = 4'd13
  } hseqp_state_type_def;

  // Internal signal declarations
  hseqp_state_type_def reg_fsm_hseq_current_state;
  hseqp_state_type_def w_fsm_hseq_nxt_state;

  // Job, with the block size, the family and the digest length of the mode
  logic [3:0]     reg_mode;
  logic [15:0]    reg_outlen;
  logic [7:0]     reg_blkb;
  logic [1:0]     reg_fam;
  logic [7:0]     reg_padb;
  logic [15:0]    reg_dlen;

  // Block, chaining state and counters
  logic [1343:0]  reg_blk;
  logic [7:0]     reg_cnt;
  logic [7:0]     reg_room;
  logic [63:0]    reg_tot;
  logic           reg_tot_c;
  logic [1599:0]  reg_state;

  // Input word, bytes taken and remainder
  logic [63:0]    reg_in;
  logic [3:0]     reg_in_nb;
  logic [3:0]     reg_take;
  logic [63:0]    reg_rot;
  logic [63:0]    reg_rem;
  logic [3:0]     reg_rem_nb;
  logic           reg_last_pend;
  logic           reg_empty_fin;
  logic           reg_second;
  logic           reg_two;

  // Output word
  logic [15:0]    reg_orem;
  logic [4:0]     reg_lane;
  logic [63:0]    reg_ow;
  logic [3:0]     reg_onb;
  logic           reg_olast;
  logic           reg_need_sq;

  logic [7:0]     w_blkb;
  logic [1:0]     w_fam;
  logic [15:0]    w_dlen;
  logic           w_is_keccak;
  logic [7:0]     w_padb;
  logic [3:0]     w_take;
  logic [63:0]    w_rot;
  logic [3:0]     w_rem_nb;
  logic           w_full;
  logic [7:0]     w_low;
  logic [15:0]    w_mask;
  logic [1343:0]  w_blk_ins;
  logic [1343:0]  w_pad_blk;
  logic [1343:0]  w_pad_first;
  logic [63:0]    w_in;
  logic [127:0]   w_bits;
  logic           w_fit;
  logic           w_two;
  logic           w_eng_start;
  logic           w_eng_done;
  logic [1599:0]  w_eng_result;
  logic [63:0]    w_lane;
  logic [63:0]    w_oword;

  // Block size in bytes, family and digest length of the selected mode.
  always_comb begin : p_com_mode
    w_blkb = 8'd64;
    w_fam  = LPARA_FAM_S256[1:0];
    w_dlen = 16'd32;
    case ({28'd0, reg_mode})
      LPARA_M_S256:  begin w_blkb = 8'd64;  w_fam = LPARA_FAM_S256[1:0]; w_dlen = 16'd32; end
      LPARA_M_S384:  begin w_blkb = 8'd128; w_fam = LPARA_FAM_S512[1:0]; w_dlen = 16'd48; end
      LPARA_M_S512:  begin w_blkb = 8'd128; w_fam = LPARA_FAM_S512[1:0]; w_dlen = 16'd64; end
      LPARA_M_H256:  begin w_blkb = 8'd136; w_fam = LPARA_FAM_KEC[1:0];  w_dlen = 16'd32; end
      LPARA_M_H384:  begin w_blkb = 8'd104; w_fam = LPARA_FAM_KEC[1:0];  w_dlen = 16'd48; end
      LPARA_M_H512:  begin w_blkb = 8'd72;  w_fam = LPARA_FAM_KEC[1:0];  w_dlen = 16'd64; end
      LPARA_M_SK128: begin w_blkb = 8'd168; w_fam = LPARA_FAM_KEC[1:0];  w_dlen = reg_outlen; end
      LPARA_M_SK256: begin w_blkb = 8'd136; w_fam = LPARA_FAM_KEC[1:0];  w_dlen = reg_outlen; end
      default:       begin w_blkb = 8'd64;  w_fam = LPARA_FAM_S256[1:0]; w_dlen = 16'd32; end
    endcase
    w_is_keccak = (w_fam == LPARA_FAM_KEC[1:0]);
    // First padding byte: SHA-2 0x80, SHA-3 0x06, SHAKE 0x1F (domain bits and first padding bit)
    w_padb = 8'h80;
    if (w_is_keccak)
      w_padb = (({28'd0, reg_mode} == LPARA_M_SK128) | ({28'd0, reg_mode} == LPARA_M_SK256)) ? 8'h1F : 8'h06;
  end

  // Initial hash value of the SHA-2 modes (FIPS 180-4 sections 5.3.3 to 5.3.5); Keccak starts at 0.
  function automatic logic [1599:0] f_iv(input logic [3:0] i_m);
    logic [1599:0] w_ivv;
    begin
      w_ivv = 1600'd0;
      case ({28'd0, i_m})
        LPARA_M_S256: w_ivv = 1600'h5be0cd191f83d9ab9b05688c510e527fa54ff53a3c6ef372bb67ae856a09e667;
        LPARA_M_S384: w_ivv = 1600'h47b5481dbefa4fa4db0c2e0d64f98fa78eb44a876858151167332667ffc00b31152fecd8f70e59399159015a3070dd17629a292a367cd507cbbb9d5dc1059ed8;
        LPARA_M_S512: w_ivv = 1600'h5be0cd19137e21791f83d9abfb41bd6b9b05688c2b3e6c1f510e527fade682d1a54ff53a5f1d36f13c6ef372fe94f82bbb67ae8584caa73b6a09e667f3bcc908;
        default:      w_ivv = 1600'd0;
      endcase
      return w_ivv;
    end
  endfunction

  // Second cycle of an input word: the bytes that fit into the block, and the word rotated to the
  // byte position of the block counter.
  always_comb begin : p_com_take
    w_take = ({4'd0, reg_in_nb} > reg_room) ? reg_room[3:0] : reg_in_nb;
    w_rot  = 64'd0;
    for (int l = 0; l < 8; l++)
      w_rot[8 * l +: 8] = reg_in[8 * 3'(3'(l) - reg_cnt[2:0]) +: 8];
  end

  // Third cycle: byte enables of the two block words that the taken bytes can touch.
  always_comb begin : p_com_ins
    w_rem_nb  = reg_in_nb - reg_take;
    w_full    = ({4'd0, reg_take} == reg_room);
    w_low     = 8'd0;
    for (int l = 0; l < 8; l++)
      w_low[l] = (4'(l) < reg_take);
    w_mask    = {8'd0, w_low} << reg_cnt[2:0];
    w_blk_ins = reg_blk;
    for (int w = 0; w < 21; w++) begin
      for (int l = 0; l < 8; l++) begin
        if (((reg_cnt[7:3] == 5'(w)) & w_mask[l]) | ((reg_cnt[7:3] == 5'(w - 1)) & w_mask[l + 8]))
          w_blk_ins[64 * w + 8 * l +: 8] = reg_rot[8 * l +: 8];
      end
    end
  end

  // Bytes of the input word that are not valid become 0, so the block is 0 behind the message.
  always_comb begin : p_com_in
    w_in = 64'd0;
    for (int l = 0; l < 8; l++)
      w_in[8 * l +: 8] = (4'(l) < i_in_nb) ? i_in_data[8 * l +: 8] : 8'd0;
  end

  // Padding (FIPS 180-4 section 5.1, FIPS 202 section 5.1): the first padding byte behind the
  // message, the length of the message in bits (SHA-2) and the last padding bit (Keccak) are
  // written into zero bytes. A SHA-2 length that does not fit goes into a second block, which
  // holds nothing else.
  always_comb begin : p_com_pad_first
    w_pad_first = reg_blk;
    for (int b = 0; b < 168; b++) begin
      if (~reg_second & (reg_cnt == 8'(b)))
        w_pad_first[8 * b +: 8] = reg_padb;
    end
  end

  // Length field of SHA-2 or last padding bit of Keccak.
  always_comb begin : p_com_pad
    w_fit     = (reg_fam == LPARA_FAM_S256[1:0]) ? (reg_room >= 8'd9) : (reg_room >= 8'd17);
    w_two     = (reg_fam != LPARA_FAM_KEC[1:0]) & ~reg_second & ~w_fit;
    w_bits    = {61'd0, reg_tot, 3'b000};
    w_pad_blk = w_pad_first;
    case (reg_fam)
      LPARA_FAM_S256[1:0]: begin
        for (int b = 0; b < 8; b++) begin
          if (!w_two)
            w_pad_blk[8 * (56 + b) +: 8] = w_bits[8 * (7 - b) +: 8];
        end
      end
      LPARA_FAM_S512[1:0]: begin
        for (int b = 0; b < 16; b++) begin
          if (!w_two)
            w_pad_blk[8 * (112 + b) +: 8] = w_bits[8 * (15 - b) +: 8];
        end
      end
      default: begin
        for (int b = 9; b < 22; b = b + 4) begin
          if (reg_blkb[7:3] == 5'(b))
            w_pad_blk[64 * b - 1] = 1'b1;
        end
      end
    endcase
  end

  // Block engine.
  m_vlsit_sha_eng #(
    .PARA_EN_S256  (PARA_EN_S256),
    .PARA_EN_S512  (PARA_EN_S512),
    .PARA_EN_KECCAK(PARA_EN_KECCAK),
    .PARA_S256_UNR (PARA_S256_UNR),
    .PARA_S512_UNR (PARA_S512_UNR),
    .PARA_KEC_UNR  (PARA_KEC_UNR)
  ) u_eng (
    .i_clk_core   (i_clk_core),
    .i_rst_n_core (i_rst_n_core),
    .i_start      (w_eng_start),
    .i_clr        (i_clr),
    .i_fam        (reg_fam),
    .i_block      (reg_blk),
    .i_state      (reg_state),
    .o_done       (w_eng_done),
    .o_result     (w_eng_result)
  );

  // Engine request: the block register holds a full block, the padded block or, for a squeeze,
  // zeros.
  assign w_eng_start = (reg_fsm_hseq_current_state == ENUM_ST_ABS_ST) |
                       (reg_fsm_hseq_current_state == ENUM_ST_PAD_ST) |
                       (reg_fsm_hseq_current_state == ENUM_ST_SQ_ST);

  // Output word: the next lane of the state, SHA-2 words big-endian, Keccak lanes little-endian.
  always_comb begin : p_com_out
    w_lane  = reg_state[64 * reg_lane +: 64];
    w_oword = w_lane;
    for (int k = 0; k < 8; k++) begin
      case (reg_fam)
        LPARA_FAM_S256[1:0]: w_oword[8 * k +: 8] = w_lane[8 * (k ^ 3) +: 8];
        LPARA_FAM_S512[1:0]: w_oword[8 * k +: 8] = w_lane[8 * (7 - k) +: 8];
        default:             w_oword[8 * k +: 8] = w_lane[8 * k +: 8];
      endcase
    end
  end

  // Stream controls follow the state; the output word comes from registers.
  assign o_out_valid = (reg_fsm_hseq_current_state == ENUM_ST_OUT);
  assign o_out_data  = reg_ow;
  assign o_out_nb    = reg_onb;
  assign o_out_last  = reg_olast;
  assign o_in_ready  = (reg_fsm_hseq_current_state == ENUM_ST_FILL);
  assign o_busy      = (reg_fsm_hseq_current_state != ENUM_ST_IDLE);

  // Part 1 of the FSM: state register.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_fsm_hseq
    if (!i_rst_n_core)
      reg_fsm_hseq_current_state <= ENUM_ST_IDLE;
    else
      reg_fsm_hseq_current_state <= w_fsm_hseq_nxt_state;
  end

  // Part 2 of the FSM: next state.
  always_comb begin : p_com_fsm_nxt
    w_fsm_hseq_nxt_state = reg_fsm_hseq_current_state;
    if (i_clr) begin
      w_fsm_hseq_nxt_state = ENUM_ST_IDLE;
    end else begin
      case (reg_fsm_hseq_current_state)
        ENUM_ST_IDLE: begin
          if (i_job_start)
            w_fsm_hseq_nxt_state = ENUM_ST_SET;
        end
        ENUM_ST_SET: w_fsm_hseq_nxt_state = ENUM_ST_FILL;
        ENUM_ST_FILL: begin
          if (i_in_valid)
            w_fsm_hseq_nxt_state = ENUM_ST_TAKE;
        end
        ENUM_ST_TAKE: w_fsm_hseq_nxt_state = ENUM_ST_INS;
        ENUM_ST_INS: begin
          // A full block is hashed first, also when bytes of the word are left; then the last
          // word pads.
          casez ({w_full, reg_last_pend})
            2'b1?:   w_fsm_hseq_nxt_state = ENUM_ST_ABS_ST;
            2'b01:   w_fsm_hseq_nxt_state = ENUM_ST_PAD;
            default: w_fsm_hseq_nxt_state = ENUM_ST_FILL;
          endcase
        end
        ENUM_ST_ABS_ST: w_fsm_hseq_nxt_state = ENUM_ST_ABS_WT;
        ENUM_ST_ABS_WT: begin
          if (w_eng_done)
            w_fsm_hseq_nxt_state = reg_last_pend ? ENUM_ST_PAD : ENUM_ST_FILL;
        end
        ENUM_ST_PAD:    w_fsm_hseq_nxt_state = ENUM_ST_PAD_ST;
        ENUM_ST_PAD_ST: w_fsm_hseq_nxt_state = ENUM_ST_PAD_WT;
        ENUM_ST_PAD_WT: begin
          if (w_eng_done)
            w_fsm_hseq_nxt_state = reg_two ? ENUM_ST_PAD : ENUM_ST_RD;
        end
        ENUM_ST_RD: w_fsm_hseq_nxt_state = ENUM_ST_OUT;
        ENUM_ST_OUT: begin
          if (i_out_ready) begin
            casez ({reg_olast, reg_need_sq})
              2'b1?:   w_fsm_hseq_nxt_state = ENUM_ST_IDLE;
              2'b01:   w_fsm_hseq_nxt_state = ENUM_ST_SQ_ST;
              default: w_fsm_hseq_nxt_state = ENUM_ST_RD;
            endcase
          end
        end
        ENUM_ST_SQ_ST: w_fsm_hseq_nxt_state = ENUM_ST_SQ_WT;
        ENUM_ST_SQ_WT: begin
          if (w_eng_done)
            w_fsm_hseq_nxt_state = ENUM_ST_RD;
        end
        default: w_fsm_hseq_nxt_state = ENUM_ST_IDLE;
      endcase
    end
  end

  // Data registers: job parameters, block, chaining state, remainder and output counters.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_dp
    if (!i_rst_n_core) begin
      reg_mode      <= 4'd0;
      reg_outlen    <= 16'd0;
      reg_blkb      <= 8'd0;
      reg_fam       <= 2'd0;
      reg_padb      <= 8'd0;
      reg_dlen      <= 16'd0;
      reg_blk       <= 1344'd0;
      reg_cnt       <= 8'd0;
      reg_room      <= 8'd0;
      reg_tot       <= 64'd0;
      reg_tot_c     <= 1'b0;
      reg_state     <= 1600'd0;
      reg_in        <= 64'd0;
      reg_in_nb     <= 4'd0;
      reg_take      <= 4'd0;
      reg_rot       <= 64'd0;
      reg_rem       <= 64'd0;
      reg_rem_nb    <= 4'd0;
      reg_last_pend <= 1'b0;
      reg_empty_fin <= 1'b0;
      reg_second    <= 1'b0;
      reg_two       <= 1'b0;
      reg_orem      <= 16'd0;
      reg_lane      <= 5'd0;
      reg_ow        <= 64'd0;
      reg_onb       <= 4'd0;
      reg_olast     <= 1'b0;
      reg_need_sq   <= 1'b0;
    end
    else if (i_clr) begin
      reg_blk       <= 1344'd0;
      reg_cnt       <= 8'd0;
      reg_room      <= 8'd0;
      reg_tot       <= 64'd0;
      reg_tot_c     <= 1'b0;
      reg_state     <= 1600'd0;
      reg_in        <= 64'd0;
      reg_in_nb     <= 4'd0;
      reg_take      <= 4'd0;
      reg_rot       <= 64'd0;
      reg_rem       <= 64'd0;
      reg_rem_nb    <= 4'd0;
      reg_last_pend <= 1'b0;
      reg_empty_fin <= 1'b0;
      reg_second    <= 1'b0;
      reg_two       <= 1'b0;
      reg_orem      <= 16'd0;
      reg_lane      <= 5'd0;
      reg_ow        <= 64'd0;
      reg_onb       <= 4'd0;
      reg_olast     <= 1'b0;
      reg_need_sq   <= 1'b0;
    end
    else begin
      case (reg_fsm_hseq_current_state)
        ENUM_ST_IDLE: begin
          if (i_job_start) begin
            reg_mode   <= i_job_mode;
            reg_outlen <= (i_job_outlen == 16'd0) ? 16'd1 : i_job_outlen;
          end
        end
        ENUM_ST_SET: begin
          reg_blkb      <= w_blkb;
          reg_fam       <= w_fam;
          reg_padb      <= w_padb;
          reg_dlen      <= w_dlen;
          reg_room      <= w_blkb;
          reg_state     <= f_iv(reg_mode);
          reg_blk       <= 1344'd0;
          reg_cnt       <= 8'd0;
          reg_tot       <= 64'd0;
          reg_second    <= 1'b0;
          reg_two       <= 1'b0;
          reg_empty_fin <= 1'b0;
        end
        ENUM_ST_FILL: begin
          if (i_in_valid) begin
            reg_in        <= w_in;
            reg_in_nb     <= i_in_nb;
            reg_last_pend <= i_in_last;
          end
        end
        ENUM_ST_TAKE: begin
          reg_take                   <= w_take;
          reg_rot                    <= w_rot;
          {reg_tot_c, reg_tot[31:0]} <= {1'b0, reg_tot[31:0]} + {29'd0, reg_in_nb};
        end
        ENUM_ST_INS: begin
          reg_blk        <= w_blk_ins;
          reg_cnt        <= reg_cnt + {4'd0, reg_take};
          reg_room       <= reg_room - {4'd0, reg_take};
          reg_tot[63:32] <= reg_tot[63:32] + {31'd0, reg_tot_c};
          reg_rem        <= reg_in >> {reg_take, 3'b000};
          reg_rem_nb     <= w_rem_nb;
          reg_empty_fin  <= (w_rem_nb == 4'd0);
        end
        ENUM_ST_ABS_WT: begin
          if (w_eng_done) begin
            // The bytes that did not fit start the next block.
            reg_state <= w_eng_result;
            reg_blk   <= {1280'd0, reg_empty_fin ? 64'd0 : reg_rem};
            reg_cnt   <= {4'd0, reg_rem_nb};
            reg_room  <= reg_blkb - {4'd0, reg_rem_nb};
          end
        end
        ENUM_ST_PAD: begin
          reg_blk    <= w_pad_blk;
          reg_two    <= w_two;
          reg_second <= 1'b1;
        end
        ENUM_ST_PAD_WT: begin
          if (w_eng_done) begin
            // An empty block: for the second padding block or for a squeeze
            reg_state <= w_eng_result;
            reg_blk   <= 1344'd0;
            if (!reg_two) begin
              reg_orem <= reg_dlen;
              reg_lane <= 5'd0;
            end
          end
        end
        ENUM_ST_RD: begin
          reg_ow      <= w_oword;
          reg_onb     <= (reg_orem > 16'd8) ? 4'd8 : reg_orem[3:0];
          reg_olast   <= (reg_orem <= 16'd8);
          reg_need_sq <= (reg_fam == LPARA_FAM_KEC[1:0]) & ((reg_lane + 5'd1) == reg_blkb[7:3]);
        end
        ENUM_ST_OUT: begin
          if (i_out_ready) begin
            reg_orem <= reg_orem - 16'd8;
            reg_lane <= reg_need_sq ? 5'd0 : (reg_lane + 5'd1);
          end
        end
        ENUM_ST_SQ_WT: begin
          if (w_eng_done)
            reg_state <= w_eng_result;
        end
        default: begin
          reg_mode <= reg_mode;
        end
      endcase
    end
  end

endmodule
