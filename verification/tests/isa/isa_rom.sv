// isa_rom.sv - test program memories of the instruction-level test (tb_isa.sv). Each module has the name and the ports of the
// program ROM of an engine. The instructions and the entry address come from the memory of the bench; every table (constants,
// parameters, zeta powers) comes from the real ROM, which the build script copies under the name <module>_real.
`timescale 1ns/1ps
`ifdef ISA_LAT
module m_vlsit_dsig_lat_rom (input wire [11:0] i_pc, output logic [63:0] o_ins, input wire [7:0] i_z, output logic [22:0] o_zeta,
  input wire [3:0] i_alg, input wire [3:0] i_field, output logic [31:0] o_val, input wire i_which, output logic [11:0] o_entry);
  m_vlsit_dsig_lat_rom_real u_real (.i_pc(i_pc), .o_ins(), .i_z(i_z), .o_zeta(o_zeta), .i_alg(i_alg), .i_field(i_field), .o_val(o_val), .i_which(i_which), .o_entry());
  assign o_ins = tb_isa.pmem[{1'b0, i_pc}];
  assign o_entry = i_which ? tb_isa.ent_b[11:0] : tb_isa.ent_a[11:0];
endmodule
`elsif ISA_HBS
module m_vlsit_dsig_hbs_rom (input wire [11:0] i_pc, output logic [63:0] o_ins, input wire [1:0] i_tab, input wire [6:0] i_key, input wire [7:0] i_field,
  output logic [63:0] o_val, input wire [1:0] i_which, output logic [11:0] o_entry);
  m_vlsit_dsig_hbs_rom_real u_real (.i_pc(i_pc), .o_ins(), .i_tab(i_tab), .i_key(i_key), .i_field(i_field), .o_val(o_val), .i_which(i_which), .o_entry());
  assign o_ins = tb_isa.pmem[{1'b0, i_pc}];
  assign o_entry = (i_which == 2'(tb_isa.sel[0] - 12)) ? tb_isa.ent_a[11:0] : 12'hFFF;
endmodule
`else
module m_vlsit_dsig_ec_rom #(parameter logic [31:0] PARA_KEX_MASK = 32'h0) (input wire [12:0] i_pc, output logic [63:0] o_ins, input wire [2:0] i_curve,
  input wire [4:0] i_cid, output logic [575:0] o_const, input wire [2:0] i_op, input wire i_det, input wire [1:0] i_hsel, output logic [12:0] o_entry,
  input wire [3:0] i_str_id, output logic [255:0] o_str, output logic [7:0] o_str_len, input wire i_msel, input wire [1:0] i_mulw,
  output logic [127:0] o_mp, output logic [575:0] o_r2, output logic [4:0] o_nd);
  m_vlsit_dsig_ec_rom_real #(.PARA_KEX_MASK(PARA_KEX_MASK)) u_real (.i_pc(i_pc), .o_ins(), .i_curve(i_curve), .i_cid(i_cid), .o_const(o_const), .i_op(i_op), .i_det(i_det),
    .i_hsel(i_hsel), .o_entry(), .i_str_id(i_str_id), .o_str(o_str), .o_str_len(o_str_len), .i_msel(i_msel), .i_mulw(i_mulw), .o_mp(o_mp), .o_r2(o_r2), .o_nd(o_nd));
  assign o_ins = tb_isa.pmem[i_pc];
  assign o_entry = (i_op == 3'd3) ? tb_isa.ent_b[12:0] : tb_isa.ent_a[12:0];
endmodule
`endif
