// tb_ref.svh - reference model of the control block written from the specification only:
//   section 10.1 (order of the checks of ENUM_ST_CHECK) and DEC-038 (priority),
//   section 10.2 (DEC-031 random bytes, DEC-032 curve and hash pairing, DEC-030 hybrid policy),
//   section 12 (error table) and the field descriptions of the workbook (reserved codes, limits).
// Included inside module tb_dsig_p1.

  // Digest length in bytes of the hash select (workbook: dsig_op.hash); 0 for a reserved code
  function automatic integer f_dig_len(input [2:0] h);
    begin
      case (h)
        3'd0, 3'd3: f_dig_len = 32;
        3'd1, 3'd4: f_dig_len = 48;
        3'd2, 3'd5: f_dig_len = 64;
        default:    f_dig_len = 0;
      endcase
    end
  endfunction

  function automatic logic f_is_ecdsa(input [3:0] a);
    begin
      f_is_ecdsa = (a >= ALG_P256) & (a <= ALG_K256);
    end
  endfunction

  function automatic logic f_is_ec(input [3:0] a);
    begin
      f_is_ec = (a <= ALG_K256);
    end
  endfunction

  function automatic logic f_is_mldsa(input [3:0] a);
    begin
      f_is_mldsa = (a >= ALG_MLDSA44) & (a <= ALG_MLDSA87);
    end
  endfunction

  // Minimum digest length in bits for the curve (DEC-032)
  function automatic integer f_min_bits(input [3:0] a);
    begin
      case (a)
        ALG_P256, ALG_K256: f_min_bits = 256;
        ALG_P384:           f_min_bits = 384;
        ALG_P521:           f_min_bits = 512;
        default:            f_min_bits = 0;
      endcase
    end
  endfunction

  // Signature bytes from the formulas of the standards: RFC 8032, FIPS 186-5 (r and s), FIPS 204 table 2, FIPS 205
  // table 2 ((1 + k(1 + a) + h + d len) n), RFC 8554 sections 4.5, 5.4 and 6.2, RFC 8391 sections 4.1.8 and 4.2.3
  function automatic integer f_sig_len(input [3:0] a, input [3:0] slh, input [4:0] lmst, input [3:0] lmots,
                                       input [3:0] lvl, input [5:0] xm);
    integer n, h, d, p, ln, one, g;
    begin
      f_sig_len = 64;
      case (a)
        ALG_ED448, ALG_ED448PH: f_sig_len = 114;
        ALG_P384:    f_sig_len = 96;
        ALG_P521:    f_sig_len = 132;
        ALG_MLDSA44: f_sig_len = 2420;
        ALG_MLDSA65: f_sig_len = 3309;
        ALG_MLDSA87: f_sig_len = 4627;
        ALG_SLHDSA:
          case (slh % 6)
            0: f_sig_len = (1 + 14 * (1 + 12) + 63 + 7 * 35) * 16;
            1: f_sig_len = (1 + 33 * (1 + 6) + 66 + 22 * 35) * 16;
            2: f_sig_len = (1 + 17 * (1 + 14) + 63 + 7 * 51) * 24;
            3: f_sig_len = (1 + 33 * (1 + 8) + 66 + 22 * 51) * 24;
            4: f_sig_len = (1 + 22 * (1 + 14) + 64 + 8 * 67) * 32;
            default: f_sig_len = (1 + 35 * (1 + 9) + 68 + 17 * 67) * 32;
          endcase
        ALG_LMS: begin
          n = ((lmst / 5) % 2 == 1) ? 24 : 32;
          h = 5 * ((lmst % 5) + 1);
          if ((lmots / 4) % 2 == 1) p = (lmots % 4 == 0) ? 200 : (lmots % 4 == 1) ? 101 : (lmots % 4 == 2) ? 51 : 26;
          else                      p = (lmots % 4 == 0) ? 265 : (lmots % 4 == 1) ? 133 : (lmots % 4 == 2) ? 67 : 34;
          one = 4 + (4 + (((lmots / 4) % 2 == 1) ? 24 : 32) * (p + 1)) + 4 + h * n;
          f_sig_len = 4 + lvl * one + (lvl - 1) * (24 + n);
        end
        ALG_XMSS: begin
          n = xm[0] ? 24 : 32;
          ln = xm[0] ? 51 : 67;
          if (xm < 12) f_sig_len = 4 + n + (ln + ((xm / 2) % 3 == 0 ? 10 : (xm / 2) % 3 == 1 ? 16 : 20)) * n;
          else begin
            g = ((xm - 12) % 16) / 2;
            h = (g < 2) ? 20 : (g < 5) ? 40 : 60;
            case (g)
              0, 2: d = 2;
              1, 3: d = 4;
              4: d = 8;
              5: d = 3;
              6: d = 6;
              default: d = 12;
            endcase
            f_sig_len = (h + 7) / 8 + n + d * (ln + h / d) * n;
          end
        end
        default: f_sig_len = 64;
      endcase
    end
  endfunction

  // Public-key bytes (same standards; ECDSA and ECDH: x then y)
  function automatic integer f_pk_len(input [3:0] a, input [3:0] slh, input [4:0] lmst, input [5:0] xm);
    begin
      case (a)
        ALG_ED448, ALG_ED448PH: f_pk_len = 57;
        ALG_P256, ALG_K256: f_pk_len = 64;
        ALG_P384:    f_pk_len = 96;
        ALG_P521:    f_pk_len = 132;
        ALG_MLDSA44: f_pk_len = 1312;
        ALG_MLDSA65: f_pk_len = 1952;
        ALG_MLDSA87: f_pk_len = 2592;
        ALG_SLHDSA:  f_pk_len = 32 + 16 * ((slh % 6) / 2);
        ALG_LMS:     f_pk_len = 28 + (((lmst / 5) % 2 == 1) ? 24 : 32);
        ALG_XMSS:    f_pk_len = 4 + 2 * (xm[0] ? 24 : 32);
        default:     f_pk_len = 32;
      endcase
    end
  endfunction

  // Shared-secret bytes (SP 800-56A section 5.7.1.2, RFC 7748)
  function automatic integer f_sec_len(input [3:0] a);
    begin
      case (a)
        ALG_ED448: f_sec_len = 56;
        ALG_P384:  f_sec_len = 48;
        ALG_P521:  f_sec_len = 66;
        default:   f_sec_len = 32;
      endcase
    end
  endfunction

  // Result of ENUM_ST_CHECK: -1 when every check passes, otherwise the number of the error flag
  // of the first failing check (section 10.1 order, DEC-038 priority).
  function automatic integer f_ref_err(
    input        ctrl_en,
    input [14:0] eff_en,
    input [3:0]  alg,
    input [1:0]  op,
    input [1:0]  form,
    input [1:0]  nonce,
    input [2:0]  hash,
    input [1:0]  hybpol,
    input [3:0]  slh,
    input [4:0]  lmst,
    input [3:0]  lmots,
    input [3:0]  hsslvl,
    input [5:0]  xm,
    input [31:0] len_msg,
    input [16:0] off_msg,
    input [7:0]  len_ctx,
    input [16:0] off_sig,
    input [16:0] off_pk,
    input [16:0] off_res
  );
    integer r;
    reg     bad;
    reg [63:0] end_pos;
    begin
      r = -1;
      // 1. IP enabled, algorithm built, effective enable bit
      if (!ctrl_en) r = E_ALGDIS;
      else if (alg <= ALG_XMSS) begin
        if (!P_CAP_ALG[alg] || !eff_en[alg]) r = E_ALGDIS;
      end
      // 2. operation, form, hash code, nonce code, parameter set built and not reserved
      if (r < 0) begin
        bad = 1'b0;
        if (alg == ALG_RSVD) bad = 1'b1;
        else begin
          if (op == OP_KEX && !P_CAP_KEX[alg]) bad = 1'b1;          // op 3 is key agreement; reserved when no build has it
          else if (op == OP_KGEN && !P_CAP_KGEN[alg]) bad = 1'b1;
          else if (op == OP_SIGN && !P_CAP_SIGN[alg]) bad = 1'b1;
          else if (op == OP_VRFY && !P_CAP_VRFY[alg]) bad = 1'b1;
          if (form > 2'd1) bad = 1'b1;
          if (form == FORM_PURE && !P_EN_PURE[0]) bad = 1'b1;
          if (form == FORM_PREHASH && !P_EN_PREHASH[0]) bad = 1'b1;
          if ((f_is_ecdsa(alg) || form == FORM_PREHASH) && hash > 3'd5) bad = 1'b1;
          if (f_is_ecdsa(alg) && op == OP_SIGN && P_ECDSA_NONCE == 2 && nonce >= 2'd2) bad = 1'b1;
          // ASM-024: the deterministic nonce (RFC 6979) is built for SHA-2 only
          if (f_is_ecdsa(alg) && op == OP_SIGN && hash > 3'd2 &&
              (P_ECDSA_NONCE == 1 || (P_ECDSA_NONCE == 2 && nonce == 2'd1))) bad = 1'b1;
          // ASM-023: Ed25519ph and Ed448ph take the digest PH(M): prehash form only
          if ((alg == ALG_ED25519PH || alg == ALG_ED448PH) && form != FORM_PREHASH) bad = 1'b1;
          // DEC-072: Ed25519, Ed25519ctx and Ed448 sign and verify in the pure form only
          if ((alg == ALG_ED25519 || alg == ALG_ED25519CTX || alg == ALG_ED448) && form == FORM_PREHASH && (op == OP_SIGN || op == OP_VRFY)) bad = 1'b1;
          if (P_EN_HYBRID[0] && op == OP_VRFY && (alg == ALG_ED25519 || f_is_mldsa(alg)) &&
              hybpol == 2'd3) bad = 1'b1;
          if (alg == ALG_SLHDSA && (slh >= 4'd12 || !P_SLH_SETS[slh])) bad = 1'b1;
          if (alg == ALG_LMS && (lmst >= 5'd20 || !P_LMS_SETS[lmst] || !P_LMOTS_SETS[lmots]))
            bad = 1'b1;
          if (alg == ALG_XMSS) begin
            if (xm >= 6'd44) bad = 1'b1;
            else if (xm < 6'd32) begin if (!P_XMSS_LO[xm]) bad = 1'b1; end
            else begin if (!P_XMSS_HI[xm - 6'd32]) bad = 1'b1; end
          end
        end
        if (bad) r = E_OPUNS;
      end
      // 3. lengths: curve and hash pairing, HSS level count, prehash digest length
      if (r < 0) begin
        bad = 1'b0;
        // DEC-032 and the digest length: signing and verification only (key generation uses no message)
        if (f_is_ecdsa(alg) && (op == OP_SIGN || op == OP_VRFY) && (f_dig_len(hash) * 8 < f_min_bits(alg))) bad = 1'b1;
        if (alg == ALG_LMS && (hsslvl < 4'd1 || hsslvl > 4'd8)) bad = 1'b1;
        if (form == FORM_PREHASH && (op == OP_SIGN || op == OP_VRFY) && (f_is_ecdsa(alg) || f_is_mldsa(alg) || alg == ALG_SLHDSA) &&
            (len_msg != f_dig_len(hash))) bad = 1'b1;
        // ASM-023: the digest of Ed25519ph and Ed448ph has 64 bytes whatever the hash code
        if (form == FORM_PREHASH && (op == OP_SIGN || op == OP_VRFY) && (alg == ALG_ED25519PH || alg == ALG_ED448PH) &&
            len_msg != 32'd64) bad = 1'b1;
        if (bad) r = E_BADLEN;
      end
      // 4. region inside the buffer
      if (r < 0) begin
        // ASM-020: the context of Ed25519ctx/ph, Ed448(ph), ML-DSA and SLH-DSA follows the message
        end_pos = {32'h0, len_msg} + {47'h0, off_msg} +
                  (((alg >= 4'd1 && alg <= 4'd4) || f_is_mldsa(alg) || alg == ALG_SLHDSA) ? {56'h0, len_ctx} : 64'h0);
        if (end_pos > {32'h0, P_BUF_BYTES}) r = E_BUFOVF;
        // DEC-060: the other regions that the operation uses
        if (op == OP_VRFY && off_sig + f_sig_len(alg, slh, lmst, lmots, hsslvl, xm) > P_BUF_BYTES) r = E_BUFOVF;
        if ((op == OP_VRFY || op == OP_KEX) && off_pk + f_pk_len(alg, slh, lmst, xm) > P_BUF_BYTES) r = E_BUFOVF;
        if (op == OP_SIGN && off_res + f_sig_len(alg, slh, lmst, lmots, hsslvl, xm) > P_BUF_BYTES) r = E_BUFOVF;
        if (op == OP_KGEN && off_res + f_pk_len(alg, slh, lmst, xm) > P_BUF_BYTES) r = E_BUFOVF;
        if (op == OP_KEX && off_res + f_sec_len(alg) > P_BUF_BYTES) r = E_BUFOVF;
      end
      f_ref_err = r;
    end
  endfunction

  // Random bytes needed by a signing operation (DEC-031)
  function automatic logic f_ref_rng(input [3:0] alg, input [1:0] op, input hedged, input [1:0] nonce);
    reg nrand;
    begin
      f_ref_rng = 1'b0;
      if (op == OP_SIGN) begin
        nrand = (P_ECDSA_NONCE == 0) || (P_ECDSA_NONCE == 2 && nonce == 2'd0);
        if (f_is_ecdsa(alg) && nrand) f_ref_rng = 1'b1;
        if (f_is_mldsa(alg) && hedged) f_ref_rng = 1'b1;
      end
      // DEC-031: a masked engine needs random bytes for every operation of its group
      if (f_is_ec(alg) && P_EN_DPA_EC[0]) f_ref_rng = 1'b1;
      if (f_is_mldsa(alg) && P_EN_DPA_PQ[0]) f_ref_rng = 1'b1;
    end
  endfunction

  // Engine group of an algorithm (section 14.2: elliptic-curve, lattice, hash-based engines)
  function automatic integer f_ref_grp(input [3:0] alg);
    begin
      if (alg <= ALG_K256) f_ref_grp = 0;
      else if (alg <= ALG_MLDSA87) f_ref_grp = 1;
      else f_ref_grp = 2;
    end
  endfunction

  // Hybrid state of the reference model (DEC-030): latched verification results
  reg ref_edok;
  reg ref_mlok;
  initial begin ref_edok = 1'b0; ref_mlok = 1'b0; end

  // sigok after a verification with the given result
  function automatic logic f_ref_sigok(input [3:0] alg, input [1:0] hybpol, input res,
                                       input edok_new, input mlok_new);
    begin
      f_ref_sigok = res;
      if (P_EN_HYBRID[0] && (alg == ALG_ED25519 || f_is_mldsa(alg))) begin
        case (hybpol)
          2'd0:    f_ref_sigok = edok_new & mlok_new;
          2'd1:    f_ref_sigok = edok_new;
          default: f_ref_sigok = mlok_new;
        endcase
      end
    end
  endfunction
