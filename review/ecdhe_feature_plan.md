# Plan: key agreement (ECDH / ECDHE) in the Digital Signature IP

Status 2026-12-02: the plan was approved as proposed ("Hay lam nhu ban de xuat") and phases T0, A0, A, P and B were built and verified
(section 8). Phases A2 (secret-output port, `PARA_KEX_SINK`) and C (IP-internal ephemeral key, `PARA_EN_EPH`, `PARA_PIPE_KEY`) were not built:
the decisions D2 and D3 chose the result area and a key from software, so the parameters of those two phases do not exist in the RTL.
The specification (sections 1, 3, 4, 8, 10, 11, 12, 13, 15, 18, 19, 20) and the RTL carry the result; this file keeps the plan.

Origin: review comment "support ECDHE". ECDHE is ECDH with a fresh key pair per session. The hardware primitives are (1) generate a key
pair and (2) compute the shared secret `x(d * Q)`. "Ephemeral" is a property of the key lifetime: software gives a fresh `d` for each
session (phases A and B) or the IP creates it and keeps it inside (phase C).

## 1. What exists and is reused (read from the current code)

| Item | Current state | Use for the feature |
|---|---|---|
| EC engine `m_vlsit_dsig_ec` | Microcoded; ops `LDK RDB WRB SMUL POW CMOV SHR SHL BIT LDR ERR` already exist | No new opcode for phase A; phase B probably none (to be confirmed by the model prototype, B1) |
| Program ROM | 6379 of 8192 words used (13-bit pc) | Phase A adds about 4 x 100 words; phase B about 2 x 100 |
| Entry table key | `{curve[2:0], op[1:0], det, hsel[1:0]}`; op 3 is the internal verify-after-sign | `op` widens to 3 bits (internal op, not a CSR change) |
| CSR `dsig_op.op` | 2 bits, codes 0, 1, 2 used, 3 reserved (`opuns`) | Code 3 = key agreement: no CSR regeneration |
| CSR `dsig_op.alg` | 4 bits, codes 0 to 14 used, 15 reserved | Phase B reuses alg 0 (X25519) and 3 (X448) with op 3 (decision D1) |
| Capability masks | `PARA_OP_KGEN / SIGN / VRFY`, one bit per algorithm | New mask `PARA_OP_KEX` in the same style |
| DPA countermeasure | `smul_secret` blinds the scalar; variable base is already tested (`edvar`) | Used for `d * Q` unchanged |
| Timing options | `PARA_MUL_W` (32/64/128), hash unroll `PARA_*_UNR` | Reused; two new options in section 3 |

## 2. Feature parameters

All new parameters default to 0: a build that does not set them is bit-for-bit the present IP (acceptance rule R1 of section 5).

| Parameter | Default | Values | Dependencies | Effect |
|---|---|---|---|---|
| `PARA_OP_KEX` | 0 | Mask indexed by algorithm. Legal bits: 0 X25519, 3 X448, 5 P-256, 6 P-384, 7 P-521, 8 secp256k1 | Bit 0 needs `PARA_EN_ED25519`, bit 3 needs `PARA_EN_ED448`, bits 5 to 8 need their ECDSA curve; bits 1, 2, 4, 9 to 14 are illegal (no distinct key agreement) | Key-agreement program of each marked algorithm is built; the ROM entry exists only for built bits |
| `PARA_KEX_SINK` (not built) | 0 | 0 shared secret goes to the result buffer; 1 shared secret goes to a secret output port and never enters the buffer | Needs `PARA_OP_KEX` nonzero | Phase A2, not built: the control block takes the internal `PARA_KEX_WIPE` (1 with a key agreement) instead |
| `PARA_EN_EPH` (not built) | 0 | 0 or 1 | Needs `PARA_OP_KEX` nonzero, a random source, and `PARA_KEX_SINK` or the ephemeral slot output rule of D3 | One-shot internal key slot and the ephemeral key-generation operation (phase C) |
| `PARA_PIPE_ROM` | 0 | 0 or 1 | None | Timing: register between the program ROM and the instruction register; built (phase P): +1 cycle per instruction, measured delta equal to the instruction count of the model |
| `PARA_PIPE_KEY` (not built) | 0 | 0 or 1 | Needs `PARA_EN_EPH` 1 | Timing: register after the key-source multiplexer that the slot adds |

Parameters considered and rejected (a parameter needs a real cost or benefit that the integrator can choose):

- a per-curve enable (`PARA_EN_ECDH_P256` and so on): `PARA_OP_KEX` already is that mask, in the style of the other operation masks;
- a switch for the all-zero output check of X25519/X448: always on (RFC 8446 section 7.4.2 requires the abort; the check is one compare, and
  a second configuration would double the vectors for no benefit);
- a switch for the on-curve check of the peer point: always on (REQ-SEC-002, invalid-curve attacks);
- a pipeline option for the multiplier: `PARA_MUL_W` already trades area for time and the feature adds no multiplier path.

Configuration added to section 8: `CFG-KEX` = `CFG-SIGNER` plus `PARA_OP_KEX` for P-256 and X25519 (a TLS server that signs and agrees keys).
`CFG-FULL` takes the full mask, `PARA_KEX_SINK` 1 and `PARA_EN_EPH` 1.

## 3. Timing

No timing tool or library exists in this environment (DEC-053), so timing is handled as the 027 ChaCha IP did (DEC-036): logic depth by
yosys on the flattened block, options that default to 0, and a rule that an option changes cycles but not behavior.

Where the feature touches timing, and what is not touched:

| Path | Touched by | Risk | Option |
|---|---|---|---|
| Program counter -> ROM -> instruction register | Larger ROM (about 400 to 600 more words; the case decode gets about one gate level deeper at most) | Low | `PARA_PIPE_ROM` 1 adds one register stage: one extra cycle per instruction fetch; no effect on the 576-bit datapath |
| Control block decode of op 3, `w_needs_key`, `w_f_opuns` | One more case arm | Very low | None needed; measured in T0 |
| Key-source multiplexer (port, registers, slot) | Phase C only: a third source on a 576-bit bus | Medium | `PARA_PIPE_KEY` 1 registers the multiplexer output; adds a cycle at key load only |
| Secret output port `o_kex_*` | `PARA_KEX_SINK` 1 | Low | Port is driven directly by flip-flops (rule of the VLSIT RTL), so there is no combinational path to the pin; SDC constraint of the new pins added to the 58 constrained ports |
| Modular multiplier, 576-bit add, subtract, compare | Not touched: same instructions | Unchanged | `PARA_MUL_W` (existing) |
| Fan-out of `clear` | Phase C slot flip-flops join the clear | Low | Reset-style clear of the slot only, no new buffering option |

Escalation when timing fails (a ladder, each step measured before the next):

1. `PARA_PIPE_ROM` 1: if the failing path starts at the program counter or ends at the instruction register.
2. `PARA_MUL_W` 32: if the failing path is the multiplier; costs latency, halves the multiplier area.
3. `PARA_PIPE_KEY` 1: if the failing path ends at the key bus (phase C).
4. If the failing path is in the existing datapath and not on a path listed above, it is not caused by this feature: record it with the
   measured depth as a separate item under TBD-012 and do not add an option here.

Rules for every timing option:

- T1: with the option 0 the cycle count and the outputs equal the baseline exactly; with 1 the outputs are equal and only the latency changes by a
  documented constant per instruction or per key load.
- T2: execution time must not depend on a secret: the added cycles are the same for every key and every message (REQ-SEC-002).
- T3: every register added on a path that can carry a secret (the ROM stage carries instructions, not secrets; the key stage does) is
  cleared by the secret clear within the existing 100-cycle limit (REQ-SEC-005, PERF-003).
- T4: the verification runs the EC sets and `top_sys` with each option at 0 and at 1.

Timing evidence to produce (plan step T0, before any option is written): logic depth by yosys (`ltp`) of `ec`, `ec_rom`, `ctl`, `key` and
`mmul` with and without the feature, in `syn/depth_results.md`. The feature is accepted when it adds no path deeper than the present
deepest path of the block; the number is a comparison, not an STA result.

## 4. Phases and work

| Phase | Content | RTL change | Spec change | Verification | Size |
|---|---|---|---|---|---|
| T0 | Depth baseline of five blocks, script `syn/depth.sh` | None | None | Result file | Small |
| A0 | Check how the result buffer is cleared (abort, reset, clear command, next start) because it will hold a secret | None | Rule text only | Existing tests, one new check if a gap shows | Small |
| A | ECDH on the four Weierstrass curves; `d` from the key port or registers; peer point `Q` from the public-key area (x then y, big endian); result `x` (n bytes) | `prog_ecdh` in `ec_progs.py`; `gen_ec_rom.py` (op 3 bits, 4 programs); `m_vlsit_dsig_ec.sv` (`reg_op` 3 bits); `m_vlsit_dsig_ctl.sv` (op 3 legal for algs 5 to 8, `PARA_CAP_KEX`, `w_needs_key`, length check of `Q`); `m_vlsit_dsig_top.sv` (parameter plumbing) | Sections 1, 8, 9, 10.2, 10.3, 11 (value text of `dsig_op.op`), 12, 15, 17, 18, 19, 20; FEAT-024, REQ-FUNC-013, REQ-PARAM rows, DEC rows | See section 5 | Medium |
| A2 | `PARA_KEX_SINK` 1 | Output port group, ctl state to hand the secret to the port and keep the buffer empty | Section 6.2 ports, SDC pins | Port tests, mutant "secret also left in the buffer" | Small to medium |
| P | `PARA_PIPE_ROM` | `m_vlsit_dsig_ec.sv` (stage), ROM wrapper | Section 8, 13 | Section 3 rules T1 to T4 | Small |
| B | X25519 and X448 (RFC 7748): Montgomery ladder with constant-time conditional swaps, clamping, bit 255 mask for X25519, all-zero check | `prog_x25519`, `prog_x448` (constants `A24` 121665 and 39081; clamp constants of Ed25519 and Ed448 already exist); ROM and entry table | Section 9, 10.2, 10.3 | Section 5 | Medium to large |
| C | Internal ephemeral key (`PARA_EN_EPH`, `PARA_PIPE_KEY`) | Key slot (written once from the random pool, used once, cleared on use, abort, reset), a second operation code, so `dsig_op.op` grows to 3 bits: workbook change, CSR regeneration, phase 1 re-run | Sections 6, 10, 11, 18 | Phase 1 again, new mutants | Large |

Order: T0, A0, A, P, A2, B, then C only after the decision D3. Each phase ends with the gates of section 5.

Prototype first (B1): the ladder needs a loop without `SMUL`: shift the scalar left by 1, test a fixed top bit with `BIT`, use a counter with
`SUB`, `ISZ` and `BRF`, swap with three `CMOV`. The Python model proves that this fits the instruction set before any RTL is written; if it does
not, the plan for phase B changes to one new opcode (`CSWAP`) and the size becomes large.

## 5. Verification plan (small, each case with a stated checker)

Independent references: OpenSSL `pkeyutl -derive`, RFC 5903 (P-256, P-384, P-521 ECDH vectors), RFC 7748 sections 5.2 and 6.1.

| Phase | Vectors | Checker |
|---|---|---|
| A | Per curve: 1 valid `d * Q` (RFC 5903 for P-256, P-384, P-521; OpenSSL for secp256k1). Negative: peer point not on the curve, 4 (one per curve, each curve has its own ROM program); coordinate >= p, 2 (P-256, P-521); `d` = 0 (BADKEY), 1. About 11 vectors | `tb_ec` set `ecdh`; result against the model and OpenSSL; error flag against the expected code |
| A | The same valid vectors under `PARA_EN_DPA_EC` 1 and with the sign operation of the same build, 2 curves | `EC_DPA` run |
| A | Phase 1 (Icarus, real control block): op 3 on ML-DSA, SLH-DSA, LMS, XMSS (`opuns`); op 3 on a curve whose mask bit is 0 (`opuns`); algorithm disabled (`algdis`); wrong `Q` length (`badlen`); buffer overflow; busy command | `tb_tests.svh` `t_errors` rows, and `t_random` draws op 3 |
| A | Top: signature then key agreement in one session, arbitration of the hash engine untouched | `tb_top_sys` row |
| A2 | Secret on the port and absent from the buffer (read the whole result area); clear on abort | `tb_top_sys` row, mutant |
| B | RFC 7748: 2 vectors per function (5.2), Alice/Bob (6.1) per curve, X25519 iterated 1 and 1000 times, low-order input with zero output (error), `u` >= p, `u` with bit 255 set (X25519 only). About 14 vectors | `tb_ec` set `x25519x448`; OpenSSL for random pairs |
| P | Section 3 rules T1 to T4 on every EC set and `top_sys` | Regression with the option 0 and 1, output equality, cycle difference equals the documented constant |

Mutants to add (each must be killed, as for M1 to M15): the peer-point check skipped; op 3 accepted for a non-EC algorithm; `w_needs_key` without
op 3; `Q` length check skipped; the all-zero check skipped (B); the secret left in the buffer after a sink run (A2); the clear omitted for the ROM
stage register that carries a pipeline option (P is checked by T3).

Functional coverage: group B7 added to `func_cover.py`: curve x {valid, bad point, bad range} for the Weierstrass curves and
{X25519, X448} x {valid, zero output, non-canonical `u`}; the count of bins is computed from the legal combinations as in the other groups.

Gates at the end of each phase (the same set that closed the present verification):

- R1: with the default parameters the regression equals the present one: matrix rows unchanged, phase 1 regression PASS, mutants 15 of 15 and
  40 of 40, line coverage not below 95.4 percent with every new unhit line recorded in `COVERAGE_LINE_REVIEW.md`, functional bins all hit;
- R2: spec check PASS, `vlsit_rtl_check` 0 errors, lint 0 errors, synthesis of `ec`, `ctl`, `key` without latches, `check_cdc` 0 violations
  (the CSR is unchanged in A to B), `check_sdc` with the new ports;
- R3: the PPA and PERF rows: new row PERF-004 for the time of one key agreement (cycle count from simulation, same condition as PERF-002).

## 6. Decisions the user must take

| ID | Question | Recommendation | Consequence of the other answer |
|---|---|---|---|
| D1 | Phase B: X25519 and X448 as op 3 on algorithm 0 and 3, or new algorithm codes | Reuse codes 0 and 3. The Montgomery form is the same curve as the Edwards form and shares constants and clamping. No CSR change | New codes need the algorithm field of 5 bits: workbook change, CSR regeneration, phase 1 re-run |
| D2 | Where the shared secret goes in phase A | Result buffer by default (`PARA_KEX_SINK` 0), port as an option (A2) | Port-only removes the secret from the buffer but adds a port group and a handshake to the SoC key store |
| D3 | Phase C: is an IP-internal ephemeral key needed | Not now. With D2 = port the secret does not leave the IP; `d` is the SoC's fresh random key | Needs a second operation code, so the CSR changes |
| D4 | Shared-secret clearing in the buffer (A0) | Cleared on abort, reset, the clear command and at the next start; and by a new bit "secret read done" only if A0 finds that the present buffer keeps data after read | A rule that keeps the secret until overwritten is weaker than the clear rule of the private key (REQ-SEC-005) |

## 7. Not planned

ML-KEM and the hybrid X25519MLKEM768 (a lattice engine change), a KDF (HKDF stays in software on the existing hash engine), certificate
handling, static-ephemeral protocol logic (TLS or Noise state machines).

## 8. Result of the work (2026-12-02)

| Phase | Result |
|---|---|
| T0 | `verification/docs/DEPTH.md` (yosys `ltp`): the ROM with the key-agreement programs has the same depth as without them (+0 levels, +1162 cells, +4.9 percent); the control block +0 levels, +100 cells |
| A0 | The buffer is a RAM that neither a reset nor the secret clear reaches. D4 became: the clear command wipes the area (scrub run), a reset does not (DEC-055, section 18) |
| A | ECDH on P-256, P-384, P-521, secp256k1; `dsig_op.op` 3; new register `dsig_cap_kex` (CSR regenerated, 42 registers); ROM 6,379 -> 6,947 words. Checks: `tb_ec` ecdh 22, ctkex 18; `tb_top_ec` ecdh 22; phase 1 test T20; no length check of the peer point exists in the control block (no CSR field has its length: the curve fixes it) |
| P | `PARA_PIPE_ROM`: results unchanged, cycles +8,707 (X25519), +15,267 (X448), +24,357 (ECDH P-256), equal to the instructions executed |
| B | X25519 and X448 (algorithm index 0 and 3): RFC 7748 vectors, iterated X25519, non-canonical u, small-order u rejected, masking by a random projective factor; the ladder fits the instruction set with no new opcode (the loop counts a register and shifts the scalar) |
| A2, C | Not built (decisions D2 and D3) |
