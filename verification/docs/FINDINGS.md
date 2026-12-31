# Findings of the phase 1 verification

Record of what the testbench found, how each failure was analysed under R-026 (is the RTL, the test or the
specification at fault), and what is still open. The first RTL (before the testbench) is kept in `archive/pre_testbench_rtl_2026-11-24/`.

## 1. Bugs of the RTL found and fixed (the cause was clear from the specification)

| No. | Test that found it | Specification says | RTL did | Fix |
|---|---|---|---|---|
| F-1 | TEST-033 (numbered example 1, step 2), later every window write | Section 10.5 and example 1: a window write of 32 bits stores the written value at the window address | `m_vlsit_dsig_buf` wrote the data register `i_win_wr_data` in the cycle of the register event. The generated CSR raises `o_reg_wr_en` in the cycle in which the data register loads (the event is combinational on the captured APB transfer), so the old value was stored. The window read of the same address returned the old content | The buffer registers the event and writes one cycle later; the address is added after that write. DEC-039. The 47 failed checks of the buffer test disappeared |
| F-2 | TEST-010 (prehash with a wrong digest length) | Section 9 data table: "Prehash digests must match the selected hash length. Wrong digest length: bad-length error"; `dsig_op.hash` selects the hash "of ECDSA and of every prehash digest" | `m_vlsit_dsig_ctl` checked the length only for ECDSA and for Ed25519ph and Ed448ph | ML-DSA added to the check. DEC-040 |
| F-3 | TEST-028 (clear command) | Section 10.1 table: ENUM_ST_CLEAR is entered "after `dsig_cmd.clr`" and clears the key words; workbook `dsig_cmd.clr`: "Clears ... the secret state"; step S18 | `dsig_cmd.clr` in ENUM_ST_IDLE only cleared the result flags; key words written by software stayed | IDLE goes to ENUM_ST_CLEAR on the clear command. DEC-041 |

## 2. Faults of the testbench found and fixed (the cause was clear: the test broke a clause)

- The check "resvld stays 0 after a failing check" ignored that the result flag of an earlier operation stays until `dsig_cmd.clr` (random runs without a clear).
- The reference model applied the hybrid policy to ML-DSA-44 only; the specification says every ML-DSA verification (DEC-030). The RTL was right.
- The reference model applied the prehash length rule and the buffer rule to every algorithm and to key generation. Where the specification did not say (TBD-015, closed by DEC-072 on 2026-12-26) the stimulus avoided the case.
- A test used a stale counter value (`c0_ops`) and an engine latency shorter than the test itself (the operation had ended before the "while busy" checks).
- Assertions 9 and 38 assumed that the error flag is raised in ENUM_ST_CHECK; the flag is raised in ENUM_ST_ERR (section 10.1: ENUM_ST_ERR holds the error flags).

## 3. Decisions of the designer after the first run

| Item | Question | Decision (2026-11-24) | Change |
|---|---|---|---|
| TBD-013 | Start with `dsig_ctrl.en` 0: through ENUM_ST_CHECK (A) or rejected before the FSM (B) | A (DEC-042) | `m_vlsit_dsig_ctl`: the start is taken in IDLE, the first check fails with `algdis`, then ERR and CLEAR; the immediate error path was removed. Secrets are cleared and `cnt_fail` counts it |
| TBD-014 | `dsig_cmd.clr` and the error flags: hardware clears them (A) or the workbook text changes (B) | A (DEC-043) | New output `o_flags_clr` of the control block; the CSR hardware load writes 0 into `dsig_err`, `irq_raw.done` and `irq_raw.err` (a set of the same cycle wins); alarm and `irq_raw.sec` stay. The wrapper `dsig_p1_wrap.sv` shows the connection for the top |

After these changes all runs pass (see `README.md`).

## 3a. Cases that the specification did not decide

None open. TBD-016 (do Ed25519ctx and Ed25519ph verifications latch `edok`?) is closed by DEC-078: no, only pure Ed25519 does; see section 3h.

## 3b. Bugs found by the review of 2026-12-23 and fixed (`review/vlsit_impl_2026-12-23.md`)

Each defect was first shown on the unchanged RTL with `tests/top/tb_top_rev.sv`; the same test passes on the corrected RTL.

| No. | Specification says | RTL did | Fix | Tests |
|---|---|---|---|---|
| PB-01 | REQ-SEC-003, ERR-010: a signature that fails verify-after-sign is suppressed | The faulty signature stayed readable in the result area, also after the clear command | `m_vlsit_dsig_ctl` writes zeros over the bytes of the result area in ENUM_ST_CLEAR after a mismatch or an abort of the signing; `m_vlsit_dsig_top` gives this write priority. DEC-058 | `tb_top_rev` 1, TEST-026, assertion 40, mutants M50, M51 |
| PB-02 | REQ-FUNC-009, S19: an abort stops the operation and the IP can start the next one | An abort during a Hash_DRBG step left its hash request active, and the hash engine stayed blocked until a reset | `m_vlsit_dsig_rng` uninstantiates the generator on an abort of a step; `m_vlsit_dsig_drbg` returns to idle, clears its feeder and the seed material. DEC-063. The same change removes the cause of PB-10 (a repeated health test that starts from an instantiated state) | `tb_top_rev` 2 (12 abort points; each is followed by a signature that needs the hash engine and one that needs a random nonce) |
| PB-03 | REQ-FUNC-010, section 9: the prehash form takes the digest | The elliptic-curve engine hashed the supplied digest again | `m_vlsit_dsig_ec` gets the form and reads the digest bytes from the message area in place of the hash run; the ROM is unchanged. DEC-062 | `tb_top_rev` 3, set `prehash` (89 vectors) of `tb_ec` and `tb_top_ec` |
| PB-04 | ERR-006: a region that does not fit the buffer gives `bufovf` | Only the message region was checked; other addresses wrapped | `m_vlsit_dsig_ctl` checks every region that the operation uses, with the lengths of the algorithm and parameter set. DEC-060 | `tb_top_rev` 4, TEST-010 (exact limit and one byte more for every algorithm), random test, mutants M52 to M54 |
| PB-05 | REQ-SEC-008: the clear command wipes the shared secret | A second key agreement replaced the saved context, so the first secret was never wiped | A key agreement is refused with `busycmd` while a wipe is pending. DEC-061 | `tb_top_rev` 5, TEST-040, mutant M49 |
| PB-06 | S15 to S17, DMA04: the result can be read when done is set | Done, `resvld` and `o_dma_out_req` came at the start of ENUM_ST_CLEAR, while the buffer still refused reads (about 32,768 cycles with the lattice engine) | The flags and the event are set at the end of ENUM_ST_CLEAR. DEC-059; WF-003 and WF-011 redrawn | `tb_top_rev` 6, assertion 39, mutants M16, M55 |

Changes of the phase 1 testbench for these items: the buffer is 65,536 bytes (a buffer of 1,024 bytes holds no post-quantum signature, so the
region check would reject every such operation), the reference model computes the region lengths from the formulas of the standards, and
assertion 14 does not count the cycles of the erase.

## 3c. Bugs found by the coverage work of 2026-12-23 and fixed on 2026-12-24

The user decided on 2026-12-24 to correct all three. Each test fails on the RTL before the correction (`run_mutants.py` M51 to M53) and passes after it.

| No. | Specification says | RTL did | Fix | Tests |
|---|---|---|---|---|
| PB-16 | REQ-SEC-008, section 10.1, DEC-055: the wipe run of `dsig_cmd.clr` ends in ENUM_ST_CLEAR without a result | After a key agreement and then a signature (build with verify-after-sign) the wipe run went to ENUM_ST_VAS, because the saved operation was still a signature: the clear stayed busy for more than 100,000 cycles, the signature in its own area was destroyed and the next signature failed with `dsig_err` 0xA40 | `m_vlsit_dsig_ctl`, end of ENUM_ST_RUN: `w_vas_en & ~reg_scrub` | `tb_top_rev` 7; phase 1 random test, Verilator build p1a seed 1; M51 |
| PB-17 | Section 11.4, DEC-024: with `i_slverr_en` 0 a write with a PSTRB bit low is written as a whole word | Only the bytes with PSTRB 1 were written | `m_vlsit_dsig_top` sets all strobes of the CSR block to 1 when `i_slverr_en` is 0. The generated CSR file is unchanged: the block alone applies the strobes (`tb_csr` `+SPARSE0` now checks that) | `tb_top_if` part 7 (rw, key and window registers, all strobe values); phase 1 directed test (strobe 0x2, data in byte 0; it used strobe 0x3, which could not show the fault); M52 |
| PB-18 | `models/ec/ec_isa.py`: HGO changes no register; DEC-062 reads the digest from the buffer instead of hashing | In the prehash form HGO with the message as its only tail also wrote register 0 of the curve engine. The code came with the fix of PB-03. No effect on the present programs | `m_vlsit_dsig_ec`, state ENUM_ST_IOW: only RDB stores the data (`w_brd_done & ~reg_dig_buf`) | `tb_isa`, build isa_ec, run pb18; M53 |

Testbench fault found by the same runs: `do_reset` of the phase 1 bench asserted the reset in the time step of a clock edge, so assertion 35
sampled the outputs before or after the reset depending on the simulator. The reset now starts 1 ns after the edge; the check is unchanged.

## 3d. PB-07 and PB-08 of the review (corrected 2026-12-25)

Both tests of `tests/top/tb_top_rev.sv` fail on the RTL before the correction and pass after it; `run_mutants.py` M54 to M57 put single faults back.

| No. | Specification says | RTL did | Fix | Tests |
|---|---|---|---|---|
| PB-07 | REQ-SEC-008: the clear command wipes the shared secret | A clear written while busy was consumed without effect and without an error; the secret stayed in the buffer | `m_vlsit_dsig_ctl` keeps the request in `reg_clr_pend` and takes it when the operation has ended; busy stays 1, the result is discarded without a done event (DEC-067) | test 10, also with the asynchronous CSR |
| PB-08 | ERR-007: SLVERR sets `dsig_err.buserr` and `dsig_irq_raw.err` | Only the flag was set | The AXI4 error pulse goes through the error path of the control block (DEC-068) | test 11 |

The limit noted here on 2026-12-25 (a start and a clear in one write at busy 0 did not wipe a pending shared secret) is corrected, see 3f.

## 3e. PB-11, F-01, F-02 and F-03 of the review (corrected 2026-12-26)

Every test below fails on the RTL before the correction and passes after it; `run_mutants.py` M58 to M65 put single faults back.

| No. | Specification says | RTL did | Fix | Tests |
|---|---|---|---|---|
| F-01 | Section 7.3, DEC-027: release of each reset synchronized to its clock | The reset pins went directly to all flip-flops | `m_vlsit_dsig_rst`: a library synchronizer per domain, and guard flags for the bus accesses that start during the release (DEC-069) | `tb_top_rev` test 12, both clock builds |
| F-02 | REQ-IF-005, section 4: no window with `PARA_EN_WIN` 0 | The CSR could read and write the buffer | `m_vlsit_dsig_buf` has the parameter; events, address and read data are 0 (DEC-070) | `tb_top_rev` test 13 |
| F-03 | REQ-PARAM-001: illegal values stop elaboration | 17 illegal cases elaborated | Ten checks in the top (DEC-071) | `run_params.py` |
| PB-11 | REQ-IF-002: a burst past the window end gets SLVERR | With `PARA_AXI_AW` 32 the end address wrapped at 2^32 and the burst reached the last words of the buffer | End addresses of 33 bits | `tb_axi`, `-DTB_AW=32` |

Test faults found by the same work: `tb_axi` used `d_rd` before its declaration, so this Verilator version did not compile it; `run_params.py`
did not set `VERILATOR_ROOT` and every case failed when the variable was not set by the caller. Both are corrected.

Lint: the synchronizer cell of the library (`000_Common`) brings 8 warnings of its simulation model (blocking assignments, unused parameters)
and, with `VLSIT_SYNTHESIS`, two SYNCASYNCNET notes, which are the nature of a reset synchronizer (the last flip-flop drives asynchronous
resets). The files of this IP have no new warning.

## 3f. PB-12 to PB-15, F-07, F-09 and a start with a clear (corrected 2026-12-26)

Every test below fails on the RTL before the correction and passes after it; `run_mutants.py` M66 to M77 put single faults back.

| No. | Specification says | RTL did | Fix | Tests |
|---|---|---|---|---|
| PB-12 | Section 14.2.2: the `ph` algorithms are the prehash variants | Ed25519, Ed25519ctx and Ed448 with form 1 ran the pure form on the digest | `opuns` for signing and verification (DEC-072, closes TBD-015) | `tb_top_rev` 15; phase 1 |
| PB-13 | REQ-IF-005: a window write is stored | A window write in the cycle of an AXI4 beat was lost and the address moved on (24 of 24 in the sweep) | The window goes first, `WREADY` is 0 for that cycle (DEC-073) | `tb_top_rev` 14; `tb_axi` |
| PB-14 | REQ-IF-002: no byte outside a legal burst | Beats after AWLEN + 1 were written, past the range that was checked; an early WLAST gave OKAY | Beat counter; extra beats dropped, SLVERR (DEC-074) | `tb_axi` |
| PB-15 | REQ-IF-002: a burst inside the window is accepted | An unaligned burst that ends at the window end got SLVERR | End address from the aligned start (DEC-074) | `tb_axi` |
| - | REQ-SEC-008: the clear command wipes the shared secret | A start in the same write as the clear ran and the secret stayed | The clear goes first, the start gives `busycmd` (DEC-075) | `tb_top_rev` 16 |
| F-07 | DEC-012: the hash cores follow from the masks | All three cores in every build | Derived parameters in the top (DEC-076) | `run_params.py`; `tb_top_rev` 17 |
| F-09 | - | The header of `m_vlsit_dsig_ec.sv` said that Ed25519ctx, Ed25519ph and Ed448ph are not implemented | Comment corrected | - |

`tb_axi` and `tb_top_if` counted the end of a burst from the unaligned address, the same mistake as the RTL, so they could not show PB-15; their
rule is corrected (`tb_top_if` passes with both seeds and fails with both on the RTL before the correction). The first form of the late WLAST
test did not catch M67: the late WLAST came after 262 beats, and the fault needs AWLEN + 257 beats, where the 8-bit beat count equals AWLEN
again; a burst of 260 beats is added.
The hash cores of 019 have a new input `i_tst` (test of their parity check). This IP does not build the parity check and ties the input to 0;
`m_vlsit_sha_eng` therefore needs a version of 019 that has the input. These cores also check the parity while the result is offered, and no
longer only while they run; `tb_par` follows this rule and now also flips bits of the chaining state.

Lint: no new warning in four configurations against the RTL before these changes.

## 3g. Standard vectors missing from 2026-12-23 to 2026-12-26 (closed 2026-12-26)

The generators read the test vectors of RFC 8032, RFC 6979 and RFC 8554 from the text of these standards. The texts were not on the machine
of the runs from 2026-12-23 on. Those runs used replacement vectors (random keys, expected values from the formulas of the standards with the
textbook group law) for the Ed25519, Ed448 and ECDSA sets, with 33 vectors in place of 49 for Ed448, and later did not run the set `rfc8554`.

On 2026-12-26 the texts were downloaded from rfc-editor.org, the vectors were made again and run on the RTL with the corrections of section 3f:
21 of 21 jobs pass. They are all nine `tb_ec` sets made from the texts; `ed448`, `det`, `p256` and `ed25519` with blinding; `p256` and
`ed25519` with `PARA_PIPE_ROM` 1; `rfc8554`; `tb_top_ec` with `quick`, `edvar`, `det` (Hash_DRBG, blinding) and 20 vectors of `edvar` (the same);
and `tb_top_sys`. The engine model gives the same values. The code coverage was measured with the replacement vectors.

The generators find the texts in the folder of the environment variable `DSIG_STD_DIR` (files `vlsit_eddsa_rfc8032.md`,
`vlsit_ecdsa_rfc6979.md`, `vlsit_lms_rfc8554.md`: the plain text of each RFC under these names).

## 3h. Protection of the AXI4 port and the hybrid flags (2026-12-26, decisions of the user)

| Item | Requirement | Before | Now | Test |
|---|---|---|---|---|
| F-53 | REQ-IF-006 (new) | `i_protect_en` covered the CSR only; the AXI4 port had no AxPROT, so a non-secure manager that reaches it could read the shared secret of a key agreement | `i_axi_awprot`, `i_axi_arprot`; a non-secure burst gets SLVERR, writes no byte and reads zero data when `i_protect_en` is 1 (DEC-077) | `tb_axi`; `tb_top_if`; `tb_top_rev` 18 |
| TBD-016 | REQ-FUNC-012 | The text did not say which Ed25519 forms write `edok` | No RTL change; pure Ed25519 only, and every ML-DSA set writes `mlok` (DEC-078) | phase 1 T07: Ed25519ctx and Ed25519ph keep `edok`, ML-DSA-65 and ML-DSA-87 write `mlok` |

The RTL before the change has no AxPROT ports, so the new tests cannot be built with it. The faults M78 and M79 remove the check of one channel,
which is the old behavior, and the tests fail; M80 to M82 (wrong channel, check not switched by `i_protect_en`, pin not connected in the top) are
caught too.

Limits of the protection check. The CSR refuses a non-secure access only when `i_slverr_en` is 1 as well: with `i_protect_en` 1 and
`i_slverr_en` 0 a non-secure manager still reaches the registers and the data window. This is the behavior of the generated CSR block (section 11.4)
and is not changed; the specification now says it, and the SoC ties both pins to 1. A refused AXI4 burst sets `dsig_err.buserr`, so a non-secure
manager can raise the error interrupt.

Lint: two new warnings, `UNUSEDSIGNAL` for bits 2 and 0 of `i_axi_awprot` and of `i_axi_arprot`. They are the privilege and instruction bits of the
AXI4 signal; the check needs bit 1 only, and the ports keep the 3 bits of the standard. The generated CSR gives the same warning for `i_apb_pprot`.

## 3i. Abort during the wipe of the shared secret (2027-01-01, decision of the user)

| Item | Requirement | Before | Now | Test |
|---|---|---|---|---|
| DEC-086 | REQ-SEC-008 | A clear command followed by an abort, with the end of the key agreement between them: the abort stopped the wipe, busy fell and the secret stayed in the buffer until the next clear | An abort does not stop the wipe (`w_run_abort` in `m_vlsit_dsig_ctl`, both values of `PARA_PIPE`) | phase 1 `t_kex` steps 7 and 7b (abort at 48 distances); `tb_top_rev` test 10 (abort at 12 distances with the real engine) |

The same tests fail on the RTL before the change: phase 1 with 17 failed checks in the one-clock build, `tb_top_rev` test 10 with the secret still in
the buffer. The fault M56 removes the change. An engine error still ends the wipe and leaves it pending; no input of the wipe run can cause one.

## 4. Not verified in this phase

- Saturation of the counters at 0xFFFFFFFF (about 4 billion operations; needs a force or a formal check).
- The AXI4 protocol (the AXI4 block `m_vlsit_dsig_axi` is not written; the buffer port of the bus side is driven directly) and the DMA handshake.
- Timeouts of the key block and the random block are modelled in the testbench (1024 core clocks per unit); the real blocks are not written.
- Waveforms WF-001, 002, 004, 006, 010, 013, 014, 017, 018 need blocks that are not written (NOT-SIMULATED).
- The DPA parameters (`PARA_EN_DPA_EC`, `PARA_EN_DPA_PQ`) and the ECDSA nonce parameter other than 2, and other build parameters: one build configuration is simulated (the defaults of `dsig_p1_wrap`).
- Code coverage was not requested (R-047: not_requested).
