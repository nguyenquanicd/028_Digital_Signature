// Stubs of the multiplier and of the hash feeder for the depth measurement of m_vlsit_dsig_ecp only
// (env/misc/run_depth_blocks.py, block ecp). Every input ends in a register and every output starts at a register, so the
// paths of the engine end at the ports. Not a functional model: never use it in a simulation.
module m_vlsit_dsig_mmulp #(parameter logic [31:0] PARA_MUL_W = 64) (input wire i_clk_core, input wire i_rst_n_core, input wire i_clr, input wire i_start,
 input wire [575:0] i_a, input wire [575:0] i_b, input wire [575:0] i_m, input wire [127:0] i_mp, input wire [4:0] i_nd, output logic o_done, output logic [575:0] o_r);
 // cut: inputs end in registers, outputs start from registers
 logic [575:0] reg_ca; logic [575:0] reg_cb; logic reg_cs;
 always_ff @(posedge i_clk_core) begin reg_ca <= i_a; reg_cb <= i_b; reg_cs <= i_start; o_r <= reg_ca ^ reg_cb ^ i_m; o_done <= reg_cs ^ (^i_nd) ^ (^i_mp); end
endmodule
module m_vlsit_dsig_hfeed #(parameter PARA_HEAD_BYTES=128, parameter PARA_DIG_BYTES=128, parameter PARA_TA_W=24, parameter PARA_MID_BYTES=256) (input wire i_clk_core, input wire i_rst_n_core, input wire i_clr, input wire i_go,
 input wire [3:0] i_mode, input wire [15:0] i_outlen, input wire [1023:0] i_head, input wire [8:0] i_head_len, input wire [2047:0] i_mid, input wire [8:0] i_mid_len,
 input wire [23:0] i_tail_addr, input wire [23:0] i_tail_len, input wire [23:0] i_tail2_addr, input wire [23:0] i_tail2_len, output logic [1023:0] o_digest, output logic o_done, output logic o_busy,
 output logic o_tr_en, output logic [20:0] o_tr_addr, input wire [63:0] i_tr_data, input wire i_tr_valid, output logic o_hs_req, input wire i_hs_grant, output logic o_hs_start, output logic [3:0] o_hs_mode, output logic [15:0] o_hs_outlen,
 output logic o_hs_in_valid, output logic [63:0] o_hs_in_data, output logic [3:0] o_hs_in_nb, output logic o_hs_in_last, input wire i_hs_in_ready, input wire i_hs_out_valid, input wire [63:0] i_hs_out_data, input wire [3:0] i_hs_out_nb, input wire i_hs_out_last, output logic o_hs_out_ready);
 logic [2047:0] reg_h;
 always_ff @(posedge i_clk_core) begin reg_h <= i_mid ^ {i_head, i_head} ^ {i_head_len, i_mid_len, i_mode, i_outlen, i_tail_addr, i_tail_len, i_tail2_addr, i_tail2_len, i_go}; o_digest <= reg_h[2047:1024] ^ reg_h[1023:0]; {o_done, o_busy, o_tr_en, o_tr_addr} <= reg_h[23:0]; end
endmodule
