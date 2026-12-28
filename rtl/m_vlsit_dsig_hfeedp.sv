/*
 * Project      : VLSIT Common RTL library
 * Author       : Nguyen Quan and Claude Opus 5.6 (user)
 * AI Flow      : VLSIT RTL Generator AI Automation Flow
 * AI Flow Page : https://github.com/nguyenquanicd/VLSIT_RTL_Generator_AI_Model
 * Date         : 2026-12-28
 * Description  : Hash job feeder for PARA_PIPE 1 (DEC-083). It has the ports, the job and the
 *                result of m_vlsit_dsig_hfeed: one go pulse computes Hash(head || tail || mid ||
 *                tail 2). Two paths are cut for a clock of 800 MHz: every word to the sequencer
 *                is first put into an output register (the joined tail word included), which
 *                holds it until the sequencer takes it, and the place of an output word in
 *                o_digest comes from a one-hot register, because every output word but the last
 *                has 8 bytes. Digest bytes above PARA_DIG_BYTES are ignored. i_clr empties the
 *                output register, the job data and the digest. Requirements: OP-008, section
 *                10.4.
 */
`timescale 1ns/1ps

module m_vlsit_dsig_hfeedp #(
  // Parameter Description: largest head in bytes.
  // Parameter values: 8 to 256, a multiple of 8; default is 128.
  // Parameter unit: byte
  parameter logic [31:0] PARA_HEAD_BYTES = 128,
  // Parameter Description: largest digest collected in bytes.
  // Parameter values: 8 to 128, a multiple of 8; default is 64.
  // Parameter unit: byte
  parameter logic [31:0] PARA_DIG_BYTES = 64,
  // Parameter Description: width of the tail byte address.
  // Parameter values: 8 to 32; default is 24.
  // Parameter unit: bit
  parameter logic [31:0] PARA_TA_W = 24,
  // Parameter Description: largest mid segment in bytes (sent between the two tails).
  // Parameter values: 8 to 256, a multiple of 8; default is 8.
  // Parameter unit: byte
  parameter logic [31:0] PARA_MID_BYTES = 8
) (
  // Clock, reset and clearing
  input  wire                          i_clk_core,
  input  wire                          i_rst_n_core,
  input  wire                          i_clr,

  // Job
  input  wire                          i_go,
  input  wire  [3:0]                   i_mode,
  input  wire  [15:0]                  i_outlen,
  input  wire  [8*PARA_HEAD_BYTES-1:0] i_head,
  input  wire  [8:0]                   i_head_len,
  input  wire  [PARA_TA_W-1:0]         i_tail_addr,
  input  wire  [PARA_TA_W-1:0]         i_tail_len,
  input  wire  [PARA_TA_W-1:0]         i_tail2_addr,
  input  wire  [PARA_TA_W-1:0]         i_tail2_len,
  input  wire  [8*PARA_MID_BYTES-1:0]  i_mid,
  input  wire  [8:0]                   i_mid_len,

  // Result
  output logic [8*PARA_DIG_BYTES-1:0]  o_digest,
  output logic                         o_done,
  output logic                         o_busy,

  // Tail read source
  output logic                         o_tr_en,
  output logic [PARA_TA_W-4:0]         o_tr_addr,
  input  wire  [63:0]                  i_tr_data,
  input  wire                          i_tr_valid,

  // Hash arbiter side
  output logic                         o_hs_req,
  input  wire                          i_hs_grant,
  output logic                         o_hs_start,
  output logic [3:0]                   o_hs_mode,
  output logic [15:0]                  o_hs_outlen,
  output logic                         o_hs_in_valid,
  output logic [63:0]                  o_hs_in_data,
  output logic [3:0]                   o_hs_in_nb,
  output logic                         o_hs_in_last,
  input  wire                          i_hs_in_ready,
  input  wire                          i_hs_out_valid,
  input  wire  [63:0]                  i_hs_out_data,
  input  wire  [3:0]                   i_hs_out_nb,
  input  wire                          i_hs_out_last,
  output logic                         o_hs_out_ready
);

  // States
  typedef enum logic [3:0] {
    ENUM_ST_IDLE  = 4'd0,
    ENUM_ST_GRANT = 4'd1,
    ENUM_ST_START = 4'd2,
    ENUM_ST_HEAD  = 4'd3,
    ENUM_ST_TRD   = 4'd4,
    ENUM_ST_TWT   = 4'd5,
    ENUM_ST_TSND  = 4'd6,
    ENUM_ST_OUT   = 4'd7,
    ENUM_ST_DONE  = 4'd8,
    ENUM_ST_MID   = 4'd9
  } hfeedp_state_type_def;

  // Internal signal declarations
  hfeedp_state_type_def reg_fsm_hfeed_current_state;
  hfeedp_state_type_def w_fsm_hfeed_nxt_state;

  logic [3:0]                    reg_mode;
  logic [15:0]                   reg_outlen;
  logic [8*PARA_HEAD_BYTES-1:0]  reg_head;
  logic [8:0]                    reg_head_left;
  logic [8*PARA_MID_BYTES-1:0]   reg_mid;
  logic [8:0]                    reg_mid_left;
  logic [PARA_TA_W-1:0]          reg_tail_left;
  logic [PARA_TA_W-1:0]          reg_tail_dec;
  logic [PARA_TA_W-1:0]          reg_tail2_left;
  logic [PARA_TA_W-1:0]          reg_tail2_addr;
  logic [PARA_TA_W-4:0]          reg_tword;
  logic [2:0]                    reg_toff;
  logic [63:0]                   reg_tprev;
  logic                          reg_tprev_v;
  logic [63:0]                   reg_tcur;
  logic [8*PARA_DIG_BYTES-1:0]   reg_digest;
  logic [PARA_DIG_BYTES/8-1:0]   reg_dsel;
  logic                          reg_ov;
  logic [63:0]                   reg_odata;
  logic [3:0]                    reg_onb;
  logic                          reg_olast;
  logic                          w_take;
  logic                          w_oload;
  logic [63:0]                   w_odata;
  logic [3:0]                    w_onb;
  logic                          w_olast;
  logic [63:0]                   w_tword;
  logic [3:0]                    w_tnb;
  logic                          reg_tlast;
  logic                          w_tlast_all;
  logic [63:0]                   w_hword;
  logic [3:0]                    w_hnb;
  logic                          w_hlast;
  logic                          w_head_only;
  logic                          w_tail2_pend;
  logic                          w_mid_pend;
  logic [63:0]                   w_mword;
  logic [3:0]                    w_mnb;
  logic                          w_mlast;

  // Head word: the next up to 8 head bytes; it is the last word when no tail follows.
  assign w_tail2_pend = (reg_tail2_left != '0);
  assign w_mid_pend   = (reg_mid_left != 9'd0);
  assign w_head_only  = (reg_tail_left == '0) & ~w_tail2_pend & ~w_mid_pend;
  assign w_mnb        = (reg_mid_left > 9'd8) ? 4'd8 : reg_mid_left[3:0];
  assign w_mword      = reg_mid[63:0];
  assign w_mlast      = (reg_mid_left <= 9'd8) & ~w_tail2_pend;
  assign w_hnb       = (reg_head_left > 9'd8) ? 4'd8 : reg_head_left[3:0];
  assign w_hword     = reg_head[63:0];
  assign w_hlast     = w_head_only & (reg_head_left <= 9'd8);

  // Tail word: bytes from the byte address, joined from two aligned words if not aligned.
  always_comb begin : p_com_tword
    w_tword = reg_tcur;
    if (reg_toff != 3'd0)
      w_tword = (reg_tprev >> {reg_toff, 3'b000}) | (reg_tcur << {(3'd0 - reg_toff), 3'b000});
    w_tnb   = reg_tlast ? reg_tail_left[3:0] : 4'd8;
    w_tlast_all = reg_tlast & ~w_tail2_pend & ~w_mid_pend;
  end

  // Status, request and stream controls follow the state; the job values come from registers.
  assign o_busy         = (reg_fsm_hfeed_current_state != ENUM_ST_IDLE);
  assign o_hs_req       = (reg_fsm_hfeed_current_state != ENUM_ST_IDLE) & (reg_fsm_hfeed_current_state != ENUM_ST_DONE);
  assign o_hs_start     = (reg_fsm_hfeed_current_state == ENUM_ST_START);
  assign o_hs_mode      = reg_mode;
  assign o_hs_outlen    = reg_outlen;
  assign o_hs_out_ready = (reg_fsm_hfeed_current_state == ENUM_ST_OUT);
  assign o_done         = (reg_fsm_hfeed_current_state == ENUM_ST_DONE);
  assign o_digest       = reg_digest;
  assign o_tr_en        = (reg_fsm_hfeed_current_state == ENUM_ST_TRD);
  assign o_tr_addr      = reg_tword;

  // Next word for the output register; it is loaded when the register is empty or taken in this
  // cycle.
  assign w_take        = ~reg_ov | i_hs_in_ready;
  assign o_hs_in_valid = reg_ov;
  assign o_hs_in_data  = reg_odata;
  assign o_hs_in_nb    = reg_onb;
  assign o_hs_in_last  = reg_olast;

  // Source of the next word: head, tail or mid segment, chosen by the state.
  always_comb begin : p_com_in
    w_oload = 1'b0;
    w_odata = w_hword;
    w_onb   = w_hnb;
    w_olast = w_hlast;
    case (reg_fsm_hfeed_current_state)
      ENUM_ST_HEAD: w_oload = w_take;
      ENUM_ST_MID: begin
        w_oload = w_take;
        w_odata = w_mword;
        w_onb   = w_mnb;
        w_olast = w_mlast;
      end
      ENUM_ST_TSND: begin
        w_oload = w_take;
        w_odata = w_tword;
        w_onb   = w_tnb;
        w_olast = w_tlast_all;
      end
      default: w_oload = 1'b0;
    endcase
  end

  // Part 1 of the FSM: state register.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_fsm_hfeed
    if (!i_rst_n_core)
      reg_fsm_hfeed_current_state <= ENUM_ST_IDLE;
    else
      reg_fsm_hfeed_current_state <= w_fsm_hfeed_nxt_state;
  end

  // Part 2 of the FSM: next state.
  always_comb begin : p_com_fsm_nxt
    w_fsm_hfeed_nxt_state = reg_fsm_hfeed_current_state;
    if (i_clr) begin
      w_fsm_hfeed_nxt_state = ENUM_ST_IDLE;
    end else begin
      case (reg_fsm_hfeed_current_state)
        ENUM_ST_IDLE: begin
          if (i_go)
            w_fsm_hfeed_nxt_state = ENUM_ST_GRANT;
        end
        ENUM_ST_GRANT: begin
          if (i_hs_grant)
            w_fsm_hfeed_nxt_state = ENUM_ST_START;
        end
        ENUM_ST_START: begin
          casez ({(reg_head_left != 9'd0), (reg_tail_left != '0), w_mid_pend})
            3'b1??:  w_fsm_hfeed_nxt_state = ENUM_ST_HEAD;
            3'b01?:  w_fsm_hfeed_nxt_state = ENUM_ST_TRD;
            3'b001:  w_fsm_hfeed_nxt_state = ENUM_ST_MID;
            default: w_fsm_hfeed_nxt_state = ENUM_ST_HEAD;
          endcase
        end
        ENUM_ST_HEAD: begin
          casez ({w_take, w_hlast, (reg_head_left <= 9'd8), (reg_tail_left != '0)})
            4'b11??: w_fsm_hfeed_nxt_state = ENUM_ST_OUT;
            4'b1011: w_fsm_hfeed_nxt_state = ENUM_ST_TRD;
            4'b1010: w_fsm_hfeed_nxt_state = ENUM_ST_MID;
            default: w_fsm_hfeed_nxt_state = ENUM_ST_HEAD;
          endcase
        end
        ENUM_ST_TRD: w_fsm_hfeed_nxt_state = ENUM_ST_TWT;
        ENUM_ST_TWT: begin
          if (i_tr_valid) begin
            if ((reg_toff != 3'd0) & ~reg_tprev_v)
              w_fsm_hfeed_nxt_state = ENUM_ST_TRD;
            else
              w_fsm_hfeed_nxt_state = ENUM_ST_TSND;
          end
        end
        ENUM_ST_TSND: begin
          if (w_take) begin
            if (w_tlast_all)
              w_fsm_hfeed_nxt_state = ENUM_ST_OUT;
            else if (reg_tlast & w_mid_pend)
              w_fsm_hfeed_nxt_state = ENUM_ST_MID;
            else
              w_fsm_hfeed_nxt_state = ENUM_ST_TRD;
          end
        end
        ENUM_ST_MID: begin
          if (w_take) begin
            if (reg_mid_left > 9'd8)
              w_fsm_hfeed_nxt_state = ENUM_ST_MID;
            else if (w_tail2_pend)
              w_fsm_hfeed_nxt_state = ENUM_ST_TRD;
            else
              w_fsm_hfeed_nxt_state = ENUM_ST_OUT;
          end
        end
        ENUM_ST_OUT: begin
          if (i_hs_out_valid & i_hs_out_last)
            w_fsm_hfeed_nxt_state = ENUM_ST_DONE;
        end
        ENUM_ST_DONE: w_fsm_hfeed_nxt_state = ENUM_ST_IDLE;
        default:      w_fsm_hfeed_nxt_state = ENUM_ST_IDLE;
      endcase
    end
  end

  // Data registers.
  always_ff @(posedge i_clk_core, negedge i_rst_n_core) begin : p_ff_dp
    if (!i_rst_n_core) begin
      reg_mode      <= 4'd0;
      reg_outlen    <= 16'd0;
      reg_head      <= '0;
      reg_head_left <= 9'd0;
      reg_mid       <= '0;
      reg_mid_left  <= 9'd0;
      reg_tail_left <= '0;
      reg_tail2_left <= '0;
      reg_tail2_addr <= '0;
      reg_tword     <= '0;
      reg_toff      <= 3'd0;
      reg_tprev     <= 64'd0;
      reg_tprev_v   <= 1'b0;
      reg_tcur      <= 64'd0;
      reg_digest    <= '0;
      reg_dsel      <= '0;
      reg_tlast     <= 1'b0;
      reg_tail_dec  <= '0;
      reg_ov        <= 1'b0;
      reg_odata     <= 64'd0;
      reg_onb       <= 4'd0;
      reg_olast     <= 1'b0;
    end
    else if (i_clr) begin
      reg_head      <= '0;
      reg_mid       <= '0;
      reg_tprev     <= 64'd0;
      reg_tcur      <= 64'd0;
      reg_digest    <= '0;
      reg_ov        <= 1'b0;
      reg_odata     <= 64'd0;
    end
    else begin
      // Output register: a new word, or empty after the sequencer took the word
      if (w_oload) begin
        reg_ov    <= 1'b1;
        reg_odata <= w_odata;
        reg_onb   <= w_onb;
        reg_olast <= w_olast;
      end else if (i_hs_in_ready) begin
        reg_ov    <= 1'b0;
      end
      case (reg_fsm_hfeed_current_state)
        ENUM_ST_IDLE: begin
          if (i_go) begin
            reg_mode      <= i_mode;
            reg_outlen    <= i_outlen;
            reg_head      <= i_head;
            reg_head_left <= i_head_len;
            reg_mid       <= i_mid;
            reg_mid_left  <= i_mid_len;
            // An empty first tail is replaced by the second one when there is no mid segment.
            reg_tail_left <= ((i_tail_len == '0) & (i_mid_len == 9'd0)) ? i_tail2_len : i_tail_len;
            reg_tail2_left <= ((i_tail_len == '0) & (i_mid_len == 9'd0)) ? '0 : i_tail2_len;
            reg_tail2_addr <= i_tail2_addr;
            reg_tword     <= ((i_tail_len == '0) & (i_mid_len == 9'd0)) ? i_tail2_addr[PARA_TA_W-1:3] : i_tail_addr[PARA_TA_W-1:3];
            reg_toff      <= ((i_tail_len == '0) & (i_mid_len == 9'd0)) ? i_tail2_addr[2:0] : i_tail_addr[2:0];
            reg_tprev_v   <= 1'b0;
            reg_digest    <= '0;
            reg_dsel      <= {{(PARA_DIG_BYTES/8-1){1'b0}}, 1'b1};
          end
        end
        ENUM_ST_HEAD: begin
          if (w_take) begin
            reg_head      <= reg_head >> 64;
            reg_head_left <= (reg_head_left > 9'd8) ? (reg_head_left - 9'd8) : 9'd0;
          end
        end
        ENUM_ST_TRD: begin
          // The tail count is stable from here to the end of ENUM_ST_TSND
          reg_tlast    <= (reg_tail_left <= {{(PARA_TA_W-4){1'b0}}, 4'd8});
          reg_tail_dec <= reg_tail_left - {{(PARA_TA_W-4){1'b0}}, 4'd8};
        end
        ENUM_ST_TWT: begin
          if (i_tr_valid) begin
            if ((reg_toff != 3'd0) & ~reg_tprev_v) begin
              reg_tprev   <= i_tr_data;
              reg_tprev_v <= 1'b1;
              reg_tword   <= reg_tword + 1'b1;
            end else begin
              reg_tcur <= i_tr_data;
            end
          end
        end
        ENUM_ST_TSND: begin
          if (w_take) begin
            if (reg_tlast & w_mid_pend) begin
              // The first tail is finished: the mid segment follows, then the second tail.
              reg_tail_left <= '0;
            end else if (reg_tlast & w_tail2_pend) begin
              // The first tail is finished: the second one starts at its own byte address.
              reg_tail_left  <= reg_tail2_left;
              reg_tail2_left <= '0;
              reg_tword      <= reg_tail2_addr[PARA_TA_W-1:3];
              reg_toff       <= reg_tail2_addr[2:0];
              reg_tprev_v    <= 1'b0;
            end else begin
              reg_tail_left <= reg_tlast ? '0 : reg_tail_dec;
              reg_tprev     <= reg_tcur;
              reg_tword     <= reg_tword + 1'b1;
            end
          end
        end
        ENUM_ST_MID: begin
          if (w_take) begin
            reg_mid      <= reg_mid >> 64;
            reg_mid_left <= (reg_mid_left > 9'd8) ? (reg_mid_left - 9'd8) : 9'd0;
            if ((reg_mid_left <= 9'd8) & w_tail2_pend) begin
              reg_tail_left  <= reg_tail2_left;
              reg_tail2_left <= '0;
              reg_tword      <= reg_tail2_addr[PARA_TA_W-1:3];
              reg_toff       <= reg_tail2_addr[2:0];
              reg_tprev_v    <= 1'b0;
            end
          end
        end
        ENUM_ST_OUT: begin
          if (i_hs_out_valid) begin
            for (int w = 0; w < PARA_DIG_BYTES/8; w++) begin
              for (int k = 0; k < 8; k++) begin
                if (reg_dsel[w] && (4'(k) < i_hs_out_nb))
                  reg_digest[64 * w + 8 * k +: 8] <= i_hs_out_data[8 * k +: 8];
              end
            end
            reg_dsel <= reg_dsel << 1;
          end
        end
        default: begin
          reg_mode <= reg_mode;
        end
      endcase
    end
  end

endmodule
