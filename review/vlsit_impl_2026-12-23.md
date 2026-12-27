# Implementation review of 028_Digital_Signature (m_vlsit_dsig_top) - 2026-12-23

## 1. Summary

**EN.** The RTL covers the specified algorithms, and the arithmetic and format checks read correct. It is not ready for integration: 6 of the 15 potential bugs are High. A signature that fails verify-after-sign stays readable, an abort can lock the hash path until reset, ECDSA prehash hashes the digest twice, three buffer regions are not range checked, a second key agreement leaves the first secret in the buffer, and done comes before the buffer can be read. Directed simulation confirmed all six High bugs. Verdict: Conditional. **Status after the review (2026-12-23):** PB-01 to PB-06 are fixed in the working tree, not committed. The directed test of each bug fails on the reviewed revision and passes on the fixed RTL; see `verification/docs/FINDINGS.md` section 3b and DEC-058 to DEC-063 of the specification. The findings, line numbers and scores below describe the reviewed revision.

**VI.** RTL có đủ các thuật toán trong đặc tả; phần số học và kiểm tra định dạng đọc thấy đúng. Tuy nhiên chưa nên tích hợp: 6 trong 15 bug tiềm tàng ở mức High. Chữ ký không qua verify-after-sign vẫn đọc được, abort có thể làm treo đường hash tới khi reset, ECDSA prehash băm digest hai lần, ba vùng buffer không được kiểm tra biên, key agreement thứ hai để lại bí mật thứ nhất trong buffer, và done báo trước khi đọc được buffer. Mô phỏng đã xác nhận cả sáu bug High. Kết luận: Conditional. **Tình trạng sau review (2026-12-23):** PB-01 đến PB-06 đã sửa trong working tree, chưa commit. Test riêng của từng bug fail trên bản được review và pass trên RTL đã sửa; xem `verification/docs/FINDINGS.md` mục 3b và DEC-058 đến DEC-063 của đặc tả. Các phát hiện, số dòng và điểm bên dưới mô tả bản được review.

| Item | Value |
|---|---|
| Design | `028_Digital_Signature (m_vlsit_dsig_top)` |
| Date | 2026-12-23 |
| Revision | 028 repository commit 3a9bbda (no file changed by this review) |
| Review items | 19 |
| Items with issues | 16 |
| Potential bugs | 15 |
| Findings | 9 |
| Critical | 0 |
| High | 1 |
| Medium | 5 |
| Low | 3 |
| Waivable | 1 |
| Fixable | 7 |
| Engineer confirmed | 24 |
| Pending confirmation | 0 |

The severity rows count the findings only; the potential bugs carry their own severity.

## 2. Review items

| Item | Title | Result | Related |
|---|---|---|---|
| RI-01 | Control FSM and command decode | issue | PB-07 |
| RI-02 | Start checks and error priority | issue | PB-04, PB-12 |
| RI-03 | ECDSA signing and verification | issue | PB-03 |
| RI-04 | EdDSA signing and verification | issue | PB-12 |
| RI-05 | Key agreement and wipe of the shared secret | issue | PB-05, PB-07 |
| RI-06 | ML-DSA engine | issue | PB-06 |
| RI-07 | Hash-based verification | pass | none |
| RI-08 | Verify-after-sign | issue | PB-01 |
| RI-09 | Random source and Hash_DRBG | issue | PB-02, PB-09, PB-10 |
| RI-10 | Hash arbiter, sequencer and feeder | issue | PB-02, F-07 |
| RI-11 | AXI4 subordinate and DMA lines | issue | PB-06, PB-11, PB-14, PB-15 |
| RI-12 | Buffer and data window | issue | PB-13, F-02 |
| RI-13 | CSR block and interrupts | issue | PB-08 |
| RI-14 | Key intake and protection | pass | none |
| RI-15 | Hybrid verification | issue | F-08 |
| RI-16 | Clock, reset and crossings | issue | F-01 |
| RI-17 | Parameters and elaboration checks | issue | F-03 |
| RI-18 | Secret clearing and side channels | not-assessable | none |
| RI-19 | Implementation evidence | issue | F-04, F-05, F-06, F-09 |

### RI-01 Control FSM and command decode

- Scope: Section 10.1, REQ-REG-001, REQ-FUNC-009
- RTL: `rtl/m_vlsit_dsig_ctl.sv:570-650`
- Behaviour: A start in IDLE copies the fields and enters CHECK, then KEY and RNG only when needed, RUN, optionally VAS, RESULT, CLEAR. Abort has priority over done and error in KEY, RNG, RUN and VAS and goes to CLEAR. An unused state code goes to CLEAR and sets the fault alarm. A start while busy sets busycmd. A clear outside IDLE is consumed with no action.
- Expected: Section 10.1 table
- Result: `issue`
- Related: PB-07

### RI-02 Start checks and error priority

- Scope: Sections 10.1 and 12, REQ-ERR-001, REQ-FUNC-010
- RTL: `rtl/m_vlsit_dsig_ctl.sv:462-535`
- Behaviour: The order is algdis, opuns, badlen, bufovf and exactly one flag is given. Reserved codes, unbuilt operations and sets, curve and hash pairing and HSS levels are checked. The overflow check covers message plus context only, with 34-bit arithmetic, so it cannot wrap.
- Expected: ERR-001, 002, 003, 006
- Result: `issue`
- Related: PB-04, PB-12

### RI-03 ECDSA signing and verification

- Scope: REQ-FUNC-004, REQ-FUNC-005, FIPS 186-5
- RTL: `rtl/m_vlsit_dsig_top.sv:1284, rtl/m_vlsit_dsig_ctl.sv:506`
- Behaviour: Read in ec_progs.py: r and s are range checked, the key is checked for range and curve equation, r = 0 and s = 0 are refused, and the random nonce is reduced from 64 extra bits. The program always hashes the message area, and the engine has no form input, so form 1 hashes a digest again.
- Expected: e = H(m) in both forms
- Result: `issue`
- Related: PB-03

### RI-04 EdDSA signing and verification

- Scope: REQ-FUNC-001, 002, 003, RFC 8032
- RTL: `rtl/m_vlsit_dsig_top.sv:1284, rtl/m_vlsit_dsig_ctl.sv:492`
- Behaviour: Read in ec_progs.py: S below the order, y below p and the x = 0 with sign 1 case are checked; the ph and ctx prefixes follow the algorithm code. The ph algorithms need form 1 and 64 bytes. The other three accept form 1 without a check and run as pure.
- Expected: RFC 8032 sections 5.1 and 5.2
- Result: `issue`
- Related: PB-12

### RI-05 Key agreement and wipe of the shared secret

- Scope: REQ-FUNC-013, REQ-SEC-008
- RTL: `rtl/m_vlsit_dsig_ctl.sv:655-659, rtl/m_vlsit_dsig_ctl.sv:720-740`
- Behaviour: The peer point is validated, and X25519 and X448 refuse an all-zero result. A key agreement sets one pending flag with one saved algorithm and offset. A clear in IDLE runs the scrub program on them. Other operations keep the saved values, but a second agreement overwrites them.
- Expected: REQ-SEC-008, OP-010
- Result: `issue`
- Related: PB-05, PB-07

### RI-06 ML-DSA engine

- Scope: REQ-FUNC-006, FIPS 204
- RTL: `rtl/m_vlsit_dsig_lat.sv:529, rtl/m_vlsit_dsig_lat.sv:597`
- Behaviour: Read in lat_prog_*.py: verification checks the norm of z, hint order, counts and zero padding. Signing repeats until a candidate passes. On clear the word RAM is erased one word per cycle; reg_cleared is 0 after reset, so the first clear always takes the full time.
- Expected: FIPS 204 algorithms 1 to 3; REQ-SEC-005
- Result: `issue`
- Related: PB-06

### RI-07 Hash-based verification

- Scope: REQ-FUNC-007, REQ-FUNC-008, RFC 8554, RFC 8391
- RTL: `rtl/m_vlsit_dsig_top.sv:1454`
- Behaviour: Read in hbs_prog_*.py: LMS checks type codes, q below 2^h, level and Nspk. The type codes equal RFC 9858 and RFC 8554. XMSS does not check idx below 2^h, but an oversized index changes the tree address and fails. The LMS and XMSS vectors other than RFC 8554 come from signers written by the project.
- Expected: FIPS 205, SP 800-208
- Result: `pass`
- Related: none

### RI-08 Verify-after-sign

- Scope: REQ-SEC-003, ERR-010
- RTL: `rtl/m_vlsit_dsig_ctl.sv:631-638`
- Behaviour: The engine writes the signature, then VAS verifies it from the result area with the key derived again. An engine error in VAS counts as a mismatch. A mismatch sets vasmis and the fault alarm and keeps resvld at 0, but no state erases the bytes, which are readable after CLEAR.
- Expected: Signature suppressed before release
- Result: `issue`
- Related: PB-01

### RI-09 Random source and Hash_DRBG

- Scope: REQ-SEC-007, SP 800-90A
- RTL: `rtl/m_vlsit_dsig_rng.sv:144-400, rtl/m_vlsit_dsig_drbg.sv:174-366`
- Behaviour: With the internal generator the first use runs a known-answer test, then 24 entropy words, seed and generate. The counter forces a reseed. The time-out covers each word. i_clr returns the outer FSM to IDLE, but neither the DRBG FSM nor its feeder. A reseed request alone starts nothing.
- Expected: OP-007, S06, IN06
- Result: `issue`
- Related: PB-02, PB-09, PB-10

### RI-10 Hash arbiter, sequencer and feeder

- Scope: OP-008, SVA-002, REQ-FUNC-011
- RTL: `rtl/m_vlsit_dsig_hseq.sv:271-330, rtl/m_vlsit_dsig_hfeed.sv:158`
- Behaviour: The owner keeps the grant while it requests, and the streams are isolated. This was proven formally by the project. The sequencer is cleared by w_zero. The engine feeders are cleared with it, but the DRBG feeder is not, and that breaks the common restart. Cores are shared, but all three are always built.
- Expected: Section 10.4
- Result: `issue`
- Related: PB-02, F-07

### RI-11 AXI4 subordinate and DMA lines

- Scope: REQ-IF-002, REQ-IF-004
- RTL: `rtl/m_vlsit_dsig_axi.sv:164-201, rtl/m_vlsit_dsig_axi.sv:205-380`
- Behaviour: One write and one read burst at a time. INCR, size, range and busy are checked at the address handshake, and a refused burst takes its beats and answers SLVERR. valid and data are held until ready. The end address is kept in 32 bits and uses the raw start; the write ends on WLAST only; the output request ignores busy.
- Expected: AXI4 and REQ-IF-002, 004
- Result: `issue`
- Related: PB-06, PB-11, PB-14, PB-15

### RI-12 Buffer and data window

- Scope: REQ-IF-005, section 10.5
- RTL: `rtl/m_vlsit_dsig_buf.sv:141-292`
- Behaviour: Byte lanes with strobes. Engine access wins while busy, then AXI, then the window. The window adds 4 after each accepted access, refuses access while busy and reports range errors. A pending window write that meets an AXI beat is not retried. There is no input to switch the window off.
- Expected: Numbered example 1, REQ-IF-005
- Result: `issue`
- Related: PB-13, F-02

### RI-13 CSR block and interrupts

- Scope: REQ-REG-002, REQ-REG-003, REQ-IF-001, REQ-IF-003, REQ-SEC-006
- RTL: `rtl/m_vlsit_dsig_top.sv:637-940, rtl/m_vlsit_dsig_ctl.sv:855-882`
- Behaviour: 42 registers generated from the workbook. The workbook hash and both file hashes match the record after line-ending normalisation. A hardware set wins over a software clear in the same cycle, so no event is lost. AXI errors set the flag only and miss the error event.
- Expected: ERR-007, section 11
- Result: `issue`
- Related: PB-08

### RI-14 Key intake and protection

- Scope: REQ-SEC-001
- RTL: `rtl/m_vlsit_dsig_key.sv:1, rtl/m_vlsit_dsig_top.sv:906-938`
- Behaviour: Keys come from the port or the write-only registers according to PARA_KEY_SRC. Each word has a time-out. The key store and the 17 key registers are cleared by w_zero at the end of every operation, error and abort. No read path returns key bits.
- Expected: REQ-SEC-001
- Result: `pass`
- Related: none

### RI-15 Hybrid verification

- Scope: REQ-FUNC-012, DEC-030
- RTL: `rtl/m_vlsit_dsig_ctl.sv:790-850`
- Behaviour: Each verification latches its own leg, and sigok follows the policy. Any error clears the pair by HY rules. A start does not clear the two leg bits, which is why step HY01 requires a clear first. The Ed25519 leg is latched by algorithm 0 only (TBD-016 open).
- Expected: Section 11.2.9
- Result: `issue`
- Related: F-08

### RI-16 Clock, reset and crossings

- Scope: REQ-CLK-001, REQ-RESET-001, REQ-RESET-002
- RTL: `rtl/m_vlsit_dsig_top.sv:639-641, rtl/csr/m_vlsit_csr_sync.sv:1`
- Behaviour: One crossing pair inside the CSR, a toggle handshake with bundled data. All state in the engines and in the control block has an asynchronous reset. The reset inputs reach the flops directly; no block synchronizes the release.
- Expected: Section 7.3, DEC-027
- Result: `issue`
- Related: F-01

### RI-17 Parameters and elaboration checks

- Scope: REQ-PARAM-001, REQ-PARAM-002
- RTL: `rtl/m_vlsit_dsig_top.sv:334-400`
- Behaviour: 21 generate checks stop illegal builds by instantiating a module that does not exist. Ports and parameters of the top agree with the specification tables (58 of 58 and 50 of 50 by script). Range checks for the AXI address width, buffer size, key source and the verify-after-sign path are missing.
- Expected: Section 8
- Result: `issue`
- Related: F-03

### RI-18 Secret clearing and side channels

- Scope: REQ-SEC-002, REQ-SEC-004, REQ-SEC-005
- RTL: `rtl/m_vlsit_dsig_ctl.sv:639-643, rtl/m_vlsit_dsig_top.sv:1270`
- Behaviour: CLEAR waits for all blocks to report zero. Secret scalar multiplication always does double and add. The time of ML-DSA signing depends on its rejection loop. Masking parameters exist, but no leakage measurement was found, so the strength of the masking cannot be judged by reading.
- Expected: REQ-SEC-002, 004, 005
- Result: `not-assessable`
- Related: none

### RI-19 Implementation evidence

- Scope: REQ-PPA-001, REQ-RTL-001, REQ-VER-001, REQ-PERF-001, REQ-PERF-002
- RTL: `rtl/m_vlsit_dsig_top.sv:1572-1574`
- Behaviour: Simulated cycle counts in PERF.md meet both performance limits at 100 MHz, but no timing run shows that 100 MHz is reachable. Block synthesis reports no latches. Lint, RDC, library synthesis and STA logs are absent. The regression does not reach the main defects of this review.
- Expected: Sections 13, 15 and 17
- Result: `issue`
- Related: F-04, F-05, F-06, F-09

## 3. Potential bugs

`FACT` means that the code or text itself shows the defect. PB-01 to PB-06 were also confirmed by directed simulation of the unmodified RTL on 2026-12-23; the others were not simulated.

### PB-01 A signature that fails verify-after-sign stays readable in the buffer

*VI: Chữ ký không qua verify-after-sign vẫn đọc được trong buffer*

- Location: `rtl/m_vlsit_dsig_ctl.sv:631 (VAS exits), rtl/m_vlsit_dsig_ctl.sv:655 (scrub only for key agreement)`
- Trigger: PARA_EN_VAS = 1 and a fault (or an abort) while a signature is generated, so that the check fails after the engine wrote the signature at dsig_off_res.
- Behaviour: The engine writes the signature to the result area before ENUM_ST_VAS starts (the check reads it back from AREA_RES, ec_progs.py:176, 281, 423). On a mismatch the FSM goes VAS, ERR, CLEAR, IDLE. No state writes the buffer: the scrub run needs reg_kex_pend, which only a key agreement sets. After IDLE the AXI port and the window return the faulty signature; dsig_cmd.clr does not erase it either.
- Expected: REQ-SEC-003 and section 10.1: the signature is suppressed and verified before it is released.
- Impact: One faulty deterministic EdDSA signature together with a good one of the same message reveals the private scalar. resvld = 0 only advises software; any bus manager that reads the buffer gets the data.
- Severity: `High`
- Confidence: `FACT`
- Confirm: CONFIRMED by simulation on 2026-12-23: one 64-bit write of an Ed25519 signature was replaced. vasmis and the alarm were set and resvld stayed 0, but the 64 faulty bytes were read back through AXI (OKAY), a word was read through the window, and the bytes were still there after dsig_cmd.clr. Keep as a regression test: Top test with PARA_EN_VAS = 1: force one bit of the signature written by the engine, wait for vasmis, then read the result area through AXI and the window; it must be zero.
- Verdict: `fix`
- Fix: On the VAS mismatch and VAS abort exits, run a wipe of the result area (length by algorithm) before IDLE. The EC scrub program can serve the curves; ML-DSA needs its own wipe. Block buffer reads until the wipe ends.
- Why: The faulty bytes no longer exist when the buffer becomes readable, so suppression no longer depends on software reading resvld.

### PB-02 Abort while the Hash_DRBG is hashing locks the hash path until reset

*VI: Abort khi Hash_DRBG đang băm làm treo đường hash tới khi reset*

- Location: `rtl/m_vlsit_dsig_drbg.sv:174, rtl/m_vlsit_dsig_drbg.sv:220, rtl/m_vlsit_dsig_top.sv:1581`
- Trigger: PARA_RNG_SRC = 1; write dsig_cmd.abort in ENUM_ST_RNG while the DRBG is in one of its hash steps.
- Behaviour: CLEAR asserts w_zero, which empties the hash sequencer (top.sv:1581). The DRBG FSM ignores i_clr and its feeder has i_clr tied to 0 (drbg.sv:174), so the feeder waits for i_hs_in_ready or i_hs_out_valid that the idle sequencer never gives. o_hs_req stays 1 (hfeed.sv:158) and the arbiter never takes the grant from an owner that still requests.
- Expected: S19 and OP-006: after an abort the IP is idle and accepts the next operation.
- Impact: Every later operation that hashes or needs random bytes hangs with busy = 1. Only a core reset recovers, which also drops the algorithm lock and the log.
- Severity: `High`
- Confidence: `FACT`
- Confirm: CONFIRMED by simulation on 2026-12-23: 11 of 12 abort points across the 3263 cycles of ENUM_ST_RNG blocked the hash engine for the next operation. In the case followed to the end, an Ed25519 signature was still busy after 1.2 million cycles (normal about 0.18 million), a second abort did not help, and a reset did. An abort during the entropy request, with no hash running, was harmless. Keep as a regression test: Build with PARA_RNG_SRC = 1, abort at each cycle of the RNG state, then run an Ed25519 sign. The existing tb_rng_drbg cannot see this because it ties the sequencer i_clr to 0 (tb_rng_drbg.sv:32).
- Verdict: `fix`
- Fix: Give u_hfeed the DRBG i_clr, return the DRBG FSM to IDLE on i_clr, and clear reg_inst when the clear hits a DRBG that is not idle.
- Why: Feeder, DRBG and sequencer then restart together. Dropping reg_inst discards a half-updated V/C state instead of using it.

### PB-03 ECDSA in prehash form hashes the supplied digest again

*VI: ECDSA dạng prehash băm lại digest được cấp*

- Location: `rtl/m_vlsit_dsig_ctl.sv:506 (length check), rtl/m_vlsit_dsig_top.sv:1284 (engine has no form input)`
- Trigger: dsig_op.alg = 5 to 8, dsig_op.form = 1, message area holds H(m) and dsig_len_msg = digest length. Section 11.2.6 step SG03 offers this form.
- Behaviour: The control block accepts the form and enforces the digest length. u_ec has no form port, and prog_ecdsa always starts the hash over the message area (ec_progs.py:439), so sign and verify use H(H(m)).
- Expected: REQ-FUNC-010 (digest supplied) and FIPS 186-5: e is taken from H(m).
- Impact: Signatures do not verify in any other implementation, and valid external signatures (for example a boot image hashed by the SoC) are rejected. Sign and verify inside the IP agree, so a loop-back test passes.
- Severity: `High`
- Confidence: `FACT`
- Confirm: CONFIRMED by simulation on 2026-12-23: the pure form gave the RFC 6979 A.2.5 signature. With H(m) and form 1 the same valid signature was rejected without an error, and the generated signature equalled an independent model signature over H(H(m)). Keep as a regression test: Known-answer test: verify the P-256/SHA-256 vector of RFC 6979 with form 1 and the digest in the buffer. tb_top_ec sets form 1 only for alg 2 and 4 (tb_top_ec.sv:169).
- Verdict: `fix`
- Fix: Pass i_run_form to the EC engine and, for form 1, load the digest from the message area instead of starting the hash (sign, RFC 6979 nonce, verify and verify-after-sign). If the form is not wanted, reject it with opuns and change SG03.
- Why: e then equals H(m) in both forms, or the unsupported form is reported instead of giving a wrong result.

### PB-04 Signature, public-key and result regions are not range checked

*VI: Vùng chữ ký, khóa công khai và kết quả không được kiểm tra biên*

- Location: `rtl/m_vlsit_dsig_ctl.sv:518`
- Trigger: Program dsig_off_res, dsig_off_sig or dsig_off_pk so that the region ends beyond PARA_BUF_BYTES; the fields are 17 bits wide.
- Behaviour: w_f_bufovf uses only message offset, message length and context length. The engines keep PARA_WA address bits, so an access past the end wraps to the low words of the buffer. No bufovf is given. The operation ends as a success, unless the overwrite damages the message and verify-after-sign is built, which then reports vasmis.
- Expected: ERR-006 and section 9: a region that does not fit the buffer gives dsig_err.bufovf.
- Impact: A result can overwrite the message or a key at the start of the buffer, and a verification can use aliased bytes. A key agreement can leave its secret at an address that software does not expect.
- Severity: `High`
- Confidence: `FACT`
- Confirm: CONFIRMED by simulation on 2026-12-23: a result region 32 bytes past the end overwrote message bytes 0 to 31 with S and gave no bufovf. Without verify-after-sign the operation ended with resvld = 1 and no error; with it, the damaged message caused vasmis and a false fault alarm. A verification with signature offset 1280 in a 1024-byte buffer returned sigok = 1 without an error. Keep as a regression test: For each algorithm and operation set each offset so the region ends at the limit, then 8 bytes past it; expect success, then bufovf with no buffer write.
- Verdict: `fix`
- Fix: Add the region sizes per algorithm, operation and parameter set to the check and OR the three end comparisons into w_f_bufovf, only for regions the operation uses.
- Why: Every region is proven inside the buffer before an engine starts, so address truncation can no longer alias.

### PB-05 A second key agreement loses the pending wipe of the first secret

*VI: Key agreement thứ hai làm mất lệnh xóa bí mật thứ nhất*

- Location: `rtl/m_vlsit_dsig_ctl.sv:732`
- Trigger: Run two key agreements with different dsig_off_res values without dsig_cmd.clr between them, then write dsig_cmd.clr.
- Behaviour: w_kex_set overwrites reg_scr_alg and reg_scr_off with the second operation although reg_kex_pend is already 1. The clear wipes only the second result area; the first secret stays in the buffer with no error.
- Expected: REQ-SEC-008: the clear command overwrites the shared secret, also after other operations that ran in between.
- Impact: A session secret that software believes erased stays readable through AXI and the window until something overwrites it.
- Severity: `High`
- Confidence: `FACT`
- Confirm: CONFIRMED by simulation on 2026-12-23: after two X25519 agreements at offsets 768 and 832 and one clear, offset 832 was zero and offset 768 still held the RFC 7748 secret. Keep as a regression test: Two X25519 agreements at offsets 768 and 832, then clr; read both areas and expect zeros.
- Verdict: `fix`
- Fix: Reject a key agreement in CHECK while reg_kex_pend is 1 (software clears first), or wipe the saved area before starting the new one. The first is one extra term and needs a documented error code.
- Why: At most one secret is outstanding, so the single saved offset is always enough.

### PB-06 Done, resvld and the DMA output request come before the buffer is readable

*VI: Done, resvld và yêu cầu DMA ra xuất hiện trước khi đọc được buffer*

- Location: `rtl/m_vlsit_dsig_ctl.sv:874, rtl/m_vlsit_dsig_axi.sv:201, rtl/m_vlsit_dsig_axi.sv:170, rtl/m_vlsit_dsig_lat.sv:597`
- Trigger: Any build with a lattice engine; software reads the result on the done interrupt, or the DMA serves o_dma_out_req.
- Behaviour: The done event is raised in ENUM_ST_RESULT and resvld is set there, but busy stays 1 through CLEAR. With the lattice engine CLEAR lasts about 32769 cycles. In that time an AXI read gets SLVERR with zero data and a window read returns 0 with no error (buf.sv:289). o_dma_out_req is resvld without a busy term.
- Expected: S15 and S17 allow software to read the result after dsig_irq_sts.done.
- Impact: The documented interrupt and DMA flows fail for ML-DSA signing: the DMA gets a bus error, and window software reads an all-zero signature.
- Severity: `High`
- Confidence: `FACT`
- Confirm: CONFIRMED by simulation on 2026-12-23: ML-DSA-44 key generation and signing: at the done interrupt busy and o_dma_out_req were both 1, 16 of 16 AXI beats got SLVERR, and the window returned 0. busy fell 32735 cycles after those reads, and the same reads then worked. Keep as a regression test: ML-DSA-44 sign at top level, read on o_irq and on o_dma_out_req with no polling of busy. tb_top_ec polls busy, so it misses this.
- Verdict: `fix`
- Fix: Raise done, resvld and o_dma_out_req when CLEAR ends (hold a done-pending flag from RESULT/ERR), or gate them with ~busy.
- Why: The first moment software or the DMA is told about a result is then a moment when the buffer accepts reads.

### PB-07 A clear command written while busy is dropped without notice

*VI: Lệnh clear ghi khi đang bận bị bỏ qua mà không báo*

- Location: `rtl/m_vlsit_dsig_ctl.sv:692, rtl/m_vlsit_dsig_ctl.sv:655`
- Trigger: Write dsig_cmd.clr in any state other than IDLE, typically right after the done interrupt while CLEAR still runs.
- Behaviour: o_cmd_clr_clr = i_cmd_clr in every state, so the command bit self-clears, but its actions (flag clear, CLEAR entry, scrub of the shared secret) need IDLE. No error flag reports the loss.
- Expected: S18, KX05 and REQ-SEC-008: the clear command wipes the secret state and the shared secret.
- Impact: Interrupt-driven software believes the shared secret is erased although it is still in the buffer.
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: P-256 agreement in a build with ML-DSA, write clr on o_irq, wait for busy = 0, read the result area; expect zeros.
- Verdict: `fix`
- Fix: Acknowledge the clear only in IDLE (o_cmd_clr_clr = i_cmd_clr and state IDLE and no start), so the CSR bit stays pending.
- Why: The command is executed at the first idle cycle instead of being consumed with no effect.

### PB-08 A refused AXI burst does not raise the error interrupt

*VI: Burst AXI bị từ chối không tạo ngắt lỗi*

- Location: `rtl/m_vlsit_dsig_top.sv:839, rtl/m_vlsit_dsig_ctl.sv:875`
- Trigger: Send an AXI burst that is answered with SLVERR (WRAP burst, past the window, or while busy) with dsig_irq_en.err = 1.
- Behaviour: w_axi_err sets only dsig_err.buserr in the CSR. The error event is built from w_err_pulse in the control block, which has no AXI input, so irq_raw.err stays 0.
- Expected: ERR-007: AXI SLVERR sets dsig_err.buserr and dsig_irq_raw.err.
- Impact: Interrupt-driven software does not learn that staging failed until it polls dsig_err, and may start on incomplete data.
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: Illegal burst with the error interrupt enabled; check irq_raw.err and o_irq.
- Verdict: `fix`
- Fix: Feed w_axi_err to the control block as a term of w_err_pulse at the buserr bit, and drop the separate OR in the top.
- Why: Flag and interrupt then come from the same pulse, as for all other errors.

### PB-09 Polling dsig_rng.ready after a reseed never ends after reset

*VI: Poll dsig_rng.ready sau reseed không bao giờ xong sau reset*

- Location: `rtl/m_vlsit_dsig_rng.sv:144, rtl/m_vlsit_dsig_rng.sv:225`
- Trigger: PARA_RNG_SRC = 1; after reset write dsig_rng.reseed = 1 and poll ready, exactly as steps S06 and IN06 say.
- Behaviour: The reseed bit only sets reg_rs_pend. Health test and seeding start only on i_start, which comes from an operation that needs random bytes. ready = instantiated and health test passed, so it stays 0.
- Expected: S06 and IN06: the write instantiates or reseeds the generator and ready becomes 1.
- Impact: A driver written from the specification hangs in its initialization.
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: Follow IN01 to IN07 with PARA_RNG_SRC = 1 and a poll time-out.
- Verdict: `fix`
- Fix: Let a reseed request in IDLE start the health test and seeding without a generate step, with busy visible to software; or change S06/IN06 to say that seeding is deferred.
- Why: Either the hardware does what the sequence waits for, or the sequence no longer waits.

### PB-10 An abort in the DRBG health test can latch a false health failure

*VI: Abort trong health test của DRBG có thể chốt lỗi giả*

- Location: `rtl/m_vlsit_dsig_drbg.sv:303, rtl/m_vlsit_dsig_rng.sv:314`
- Trigger: PARA_RNG_SRC = 1; abort after the first health-test seed has completed but before the check. PB-02 hides most of the window today.
- Behaviour: reg_inst is already 1 while reg_kat_done is 0. The next start repeats the health test, but the DRBG treats the first seed as a reseed (reg_reseed <= reg_inst), so the output differs from the known answer and reg_kat_fail is set, which only reset clears.
- Expected: The health test starts from an uninstantiated state each time.
- Impact: All operations that need random bytes fail with an entropy error until reset. Fixing PB-02 alone makes this easier to reach.
- Severity: `Medium`
- Confidence: `INFERENCE`
- Confirm: Abort between KG1 and KCHK, then sign; expect a normal result and ready = 1.
- Verdict: `fix`
- Fix: Assert the DRBG i_zero when the random block leaves a health-test state because of i_clr.
- Why: The repeated test then begins with reg_inst = 0, as the known answer assumes.

### PB-11 AXI range check wraps when PARA_AXI_AW is 32

*VI: Kiểm tra biên AXI bị tràn khi PARA_AXI_AW = 32*

- Location: `rtl/m_vlsit_dsig_axi.sv:166`
- Trigger: PARA_AXI_AW = 32 (legal, section 8), awaddr = 0xFFFFFFF8, awlen = 0, awsize = 3.
- Behaviour: The end address 0xFFFFFFF8 + 8 is 0x100000000 and is stored in the 32-bit w_wend as 0, so w_wend > PARA_BUF_BYTES is false. The beat is accepted and written to the last buffer word. The read side has the same expression.
- Expected: REQ-IF-002: a burst that does not fit the window gets SLVERR and writes nothing.
- Impact: An out-of-range access corrupts the buffer and is answered OKAY. The default width 16 is not affected.
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: Unit test of the AXI block with PARA_AXI_AW = 32 and the address above, for write and read.
- Verdict: `fix`
- Fix: Make w_wend and w_rend 33 bits wide and compare at that width.
- Why: The carry is kept, so every end address beyond the buffer compares as larger.

### PB-12 Prehash form is accepted but run as pure for Ed25519, Ed25519ctx and Ed448

*VI: Dạng prehash được nhận nhưng chạy như pure với Ed25519, Ed25519ctx, Ed448*

- Location: `rtl/m_vlsit_dsig_ctl.sv:492`
- Trigger: dsig_op.form = 1 with algorithm 0, 1 or 3.
- Behaviour: The check rejects only the pure form of the two ph algorithms. The engine then signs the digest bytes as an ordinary message, with no length check and no error.
- Expected: Section 14.2.2: the ph algorithms are the prehash variants. TBD-015 leaves this case open.
- Impact: Software that asks for Ed25519 prehash gets an Ed25519 signature over a digest, which an Ed25519ph verifier rejects.
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: Sign with alg 0 and form 1 and compare with the Ed25519ph vector of RFC 8032.
- Verdict: `fix`
- Fix: Raise opuns for form 1 with algorithms 0, 1 and 3, and close TBD-015 with that rule.
- Why: The user of the wrong algorithm code gets an error instead of a different signature scheme.

### PB-13 A window write that meets an AXI write is lost

*VI: Ghi qua window trùng lúc với ghi AXI bị mất*

- Location: `rtl/m_vlsit_dsig_buf.sv:187`
- Trigger: The window write pends for one cycle and an AXI data beat arrives in that cycle while the IP is idle.
- Behaviour: The write multiplexer gives AXI priority (3'b01?). reg_win_wr_pend lasts one cycle and is not held, but the window address still advances, so the word is skipped with no flag.
- Expected: REQ-IF-005: an accepted window write is stored.
- Impact: One word of the message is silently wrong if software uses the window while a DMA fills the buffer.
- Severity: `Low`
- Confidence: `FACT`
- Confirm: Align an APB window write with an AXI burst and compare the buffer.
- Verdict: `fix`
- Fix: Hold reg_win_wr_pend until the window wins the write port, and use the pending bit to hold the address increment.
- Why: The write is delayed rather than dropped.

### PB-14 A write burst ends on WLAST without checking AWLEN

*VI: Burst ghi kết thúc theo WLAST mà không kiểm tra AWLEN*

- Location: `rtl/m_vlsit_dsig_axi.sv:228`
- Trigger: A faulty manager sends more beats than AWLEN + 1 before WLAST, or fewer.
- Behaviour: The FSM stays in W_DATA until WLAST and advances the address on each beat. Extra beats run past the checked end and wrap in the truncated word address, and the response is OKAY.
- Expected: AXI makes this a manager error, so the subordinate need not detect it; the range check should still hold.
- Impact: A broken or hostile manager can write outside the burst that was range checked, though only inside this buffer.
- Severity: `Low`
- Confidence: `FACT`
- Confirm: Send AWLEN = 0 with three beats and check that only one word changes.
- Verdict: `fix`
- Fix: Count beats against the captured AWLEN; drop beats beyond it and answer SLVERR on a mismatch.
- Why: The checked range then bounds every accepted beat.

### PB-15 A legal unaligned burst that ends at the window limit is refused

*VI: Burst không thẳng hàng nhưng hợp lệ ở cuối window bị từ chối*

- Location: `rtl/m_vlsit_dsig_axi.sv:166`
- Trigger: awsize = 3, awlen = 0, awaddr = PARA_BUF_BYTES - 4.
- Behaviour: The end is computed from the raw address, not the aligned one that the comment names, so it is 4 bytes too high and the burst gets SLVERR although every byte is inside the window.
- Expected: REQ-IF-002 and the comment at axi.sv:165: aligned start plus the burst size.
- Impact: A DMA with an unaligned tail transfer sees an unexpected bus error at the very end of the buffer.
- Severity: `Low`
- Confidence: `FACT`
- Confirm: Unit test with the address above; expect OKAY and four bytes written.
- Verdict: `fix`
- Fix: Align the start address to the transfer size before adding the burst length (together with PB-11).
- Why: The computed end is then the true end of the last beat.

## 4. Findings

**Findings register.** The engineer decided PB-01 to PB-06 (with PB-10, PB-51, PB-52 and PB-53) on 2026-12-23. For the other rows the engineer told the assistant on 2026-12-25 to fill the register; they carry the verdict proposed by the review and are marked "delegated". A decision is not a correction: the column Resolution says what is still open.

| ID | Severity | Title | Evidence | Proposed verdict | Engineer Confirmation | Engineer | Date | Resolution |
|---|---|---|---|---|---|---|---|---|
| PB-01 | High | A signature that fails verify-after-sign stays readable in the buffer | rtl/m_vlsit_dsig_ctl.sv:631 (VAS exits), rtl/m_vlsit_dsig_ctl.sv:655 (scrub only for key agreement) | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-058) |
| PB-02 | High | Abort while the Hash_DRBG is hashing locks the hash path until reset | rtl/m_vlsit_dsig_drbg.sv:174, rtl/m_vlsit_dsig_drbg.sv:220, rtl/m_vlsit_dsig_top.sv:1581 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-063) |
| PB-03 | High | ECDSA in prehash form hashes the supplied digest again | rtl/m_vlsit_dsig_ctl.sv:506 (length check), rtl/m_vlsit_dsig_top.sv:1284 (engine has no form input) | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-062) |
| PB-04 | High | Signature, public-key and result regions are not range checked | rtl/m_vlsit_dsig_ctl.sv:518 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-060) |
| PB-05 | High | A second key agreement loses the pending wipe of the first secret | rtl/m_vlsit_dsig_ctl.sv:732 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-061; use of busycmd confirmed 2026-12-24) |
| PB-06 | High | Done, resvld and the DMA output request come before the buffer is readable | rtl/m_vlsit_dsig_ctl.sv:874, rtl/m_vlsit_dsig_axi.sv:201, rtl/m_vlsit_dsig_axi.sv:170, rtl/m_vlsit_dsig_lat.sv:597 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-059) |
| PB-07 | Medium | A clear command written while busy is dropped without notice | rtl/m_vlsit_dsig_ctl.sv:692, rtl/m_vlsit_dsig_ctl.sv:655 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-25 (DEC-067, clear kept and run, chosen by the engineer); tb_top_rev test 10 |
| PB-08 | Medium | A refused AXI burst does not raise the error interrupt | rtl/m_vlsit_dsig_top.sv:839, rtl/m_vlsit_dsig_ctl.sv:875 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-25 (DEC-068); tb_top_rev test 11 |
| PB-09 | Medium | Polling dsig_rng.ready after a reseed never ends after reset | rtl/m_vlsit_dsig_rng.sv:144, rtl/m_vlsit_dsig_rng.sv:225 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Specification updated 2026-12-25 (DEC-066): seeding is deferred, S06 and IN06 do not wait for ready. The register text of dsig_rng.ready is still to be aligned |
| PB-10 | Medium | An abort in the DRBG health test can latch a false health failure | rtl/m_vlsit_dsig_drbg.sv:303, rtl/m_vlsit_dsig_rng.sv:314 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e with PB-02 (DEC-063) |
| PB-11 | Medium | AXI range check wraps when PARA_AXI_AW is 32 | rtl/m_vlsit_dsig_axi.sv:166 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (33-bit end address); tb_axi with PARA_AXI_AW 32 |
| PB-12 | Medium | Prehash form is accepted but run as pure for Ed25519, Ed25519ctx and Ed448 | rtl/m_vlsit_dsig_ctl.sv:492 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-072, opuns); tb_top_rev test 15, phase 1 |
| PB-13 | Low | A window write that meets an AXI write is lost | rtl/m_vlsit_dsig_buf.sv:187 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-073, AXI4 waits one cycle); shown on the old RTL by tb_top_rev test 14 and tb_axi |
| PB-14 | Low | A write burst ends on WLAST without checking AWLEN | rtl/m_vlsit_dsig_axi.sv:228 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-074); tb_axi |
| PB-15 | Low | A legal unaligned burst that ends at the window limit is refused | rtl/m_vlsit_dsig_axi.sv:166 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-074, aligned start address); tb_axi |
| F-01 | High | Reset synchronizers required by DEC-027 are missing | spec section 7.3 and DEC-027; rtl/m_vlsit_dsig_top.sv:995, rtl/m_vlsit_dsig_top.sv:639 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-069, m_vlsit_dsig_rst); tb_top_rev test 12 |
| F-02 | Medium | PARA_EN_WIN = 0 does not remove the data window | spec section 4, REQ-IF-005; rtl/m_vlsit_dsig_top.sv:746 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-070); tb_top_rev test 13 |
| F-03 | Medium | Several illegal parameter values pass elaboration | spec section 8, REQ-PARAM-001; rtl/m_vlsit_dsig_top.sv:334 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-071); run_params.py, 17 new illegal cases |
| F-04 | Medium | No lint, RDC, library synthesis or STA evidence | lint/, rdc/ and syn/ folders (each holds only .gitkeep); verification/docs/SYNTH.md line 3 | fix | Need more info | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open. Verilator lint was run (no new warning); library synthesis, STA and a CDC/RDC tool run stay with the integrator, because no library is named (DEC-079) |
| F-05 | Medium | The tests pass over the main defects of this review | tb_rng_drbg.sv line 32, tb_top_ec.sv line 169, TEST_REVIEW.md line 59, tb_tests.svh line 682 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Tests added for PB-01 to PB-06 (3aa6c5e), PB-07 and PB-08 (2026-12-25) |
| F-06 | Medium | The 64-bit multiplier is very large and purely generic so far | verification/docs/SYNTH.md table, row mmul64; REQ-PPA-001 | none | Need more info | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open. No change now; the area is judged by the integrator with the chosen library (DEC-079); the multiplier also limits the frequency (TBD-033) |
| F-07 | Low | All three hash cores are always built | rtl/m_vlsit_dsig_top.sv:1572 (line 1572 to 1574) | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-076); run_params.py, tb_top_rev test 17 |
| F-08 | Low | Hybrid result bits survive a start without a clear | rtl/m_vlsit_dsig_ctl.sv:843 (line 843); spec section 11.2.9 step HY01 | waive | Waive | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Waived: the RTL conforms to HY01, which makes the clear before each pair mandatory. Remaining risk: a driver that omits it can combine legs of two messages |
| F-09 | Low | Stale comments in the RTL | rtl/m_vlsit_dsig_ec.sv header; rtl/csr/CSR_GENERATED.md line 7 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed: CSR_GENERATED.md path in 7372fd9; header of m_vlsit_dsig_ec.sv 2026-12-26 |

### F-01 Reset synchronizers required by DEC-027 are missing

*VI: Thiếu bộ đồng bộ reset mà DEC-027 yêu cầu*

- Severity: `High`
- Evidence: spec section 7.3 and DEC-027; rtl/m_vlsit_dsig_top.sv:995, rtl/m_vlsit_dsig_top.sv:639
- Assessment: FACT. Section 7.3 requires asynchronous assertion with synchronized release, and DEC-027 says m_vlsit_rst_sync is reused in the top for each domain. The raw i_rst_n_core and i_rst_n_apb go to all flops, and neither the RTL nor the filelist has a synchronizer. Unless the SoC synchronizes the release, flops can leave reset in different cycles.
- Verdict: `fix`
- Fix: Instantiate m_vlsit_rst_sync per domain in the top and use its outputs; or record that the SoC must supply synchronized resets and correct DEC-027.
- Why: Release is then synchronous to the receiving clock, so recovery and removal can be timed.

### F-02 PARA_EN_WIN = 0 does not remove the data window

*VI: PARA_EN_WIN = 0 không loại bỏ data window*

- Severity: `Medium`
- Evidence: spec section 4, REQ-IF-005; rtl/m_vlsit_dsig_top.sv:746
- Assessment: FACT. The parameter only drives the capability bit and one elaboration check. m_vlsit_dsig_buf has no such parameter, so APB can still read and write the buffer in a build that reports no window.
- Verdict: `fix`
- Fix: Pass PARA_EN_WIN to the buffer and force the window write, read and data-out paths to 0 when it is 0.
- Why: The hardware then matches the capability bit, and the extra access path disappears.

### F-03 Several illegal parameter values pass elaboration

*VI: Một số giá trị tham số không hợp lệ vẫn qua elaboration*

- Severity: `Medium`
- Evidence: spec section 8, REQ-PARAM-001; rtl/m_vlsit_dsig_top.sv:334
- Assessment: FACT. No check exists for the PARA_AXI_AW range (12 to 32), PARA_BUF_BYTES range (64 to 65536) and word multiple, PARA_KEY_SRC above 2, or PARA_EN_VAS without the verification path that section 8 requires.
- Verdict: `fix`
- Fix: Add one generate check for each case in the existing g_chk style.
- Why: An illegal build stops, as REQ-PARAM-001 requires.

### F-04 No lint, RDC, library synthesis or STA evidence

*VI: Không có bằng chứng lint, RDC, tổng hợp thư viện hay STA*

- Severity: `Medium`
- Evidence: lint/, rdc/ and syn/ folders (each holds only .gitkeep); verification/docs/SYNTH.md line 3
- Assessment: FACT. Three evidence folders are empty. The CDC check is a project script, and the project states that no commercial CDC tool and no STA tool was run. REQ-PPA-001, timing closure and lint cleanliness are therefore unproven.
- Verdict: `fix`
- Fix: Run lint on CFG-BOOT, CFG-SIGNER and CFG-FULL, a CDC/RDC tool on the asynchronous build, and synthesis plus STA with a chosen library; store the logs. No RTL change is needed for the finding itself.
- Why: Each claim then has a dated log that can be checked against the RTL revision.

### F-05 The tests pass over the main defects of this review

*VI: Bộ test bỏ sót các lỗi chính của review này*

- Severity: `Medium`
- Evidence: tb_rng_drbg.sv line 32, tb_top_ec.sv line 169, TEST_REVIEW.md line 59, tb_tests.svh line 682
- Assessment: FACT. The DRBG test ties the sequencer clear to 0. ECDSA is never run in prehash form with a real engine. The mismatch test checks only resvld, not the buffer. The top test polls busy and never reads on the interrupt. The 95.7 percent line coverage does not show these holes.
- Verdict: `fix`
- Fix: Add the confirming tests of PB-01 to PB-07 to the regression. No RTL change is needed for the finding itself.
- Why: Each defect gets a test that fails before the fix and passes after it.

### F-06 The 64-bit multiplier is very large and purely generic so far

*VI: Bộ nhân 64 bit rất lớn và mới chỉ có số liệu generic*

- Severity: `Medium`
- Evidence: verification/docs/SYNTH.md table, row mmul64; REQ-PPA-001
- Assessment: INFERENCE. Yosys reports 503398 generic cells for the default multiplier and 256339 for the 32-bit one. The script used a light optimization, so this is not an area, but it is a warning for the area of small configurations and for the 100 MHz target.
- Verdict: `none`

### F-07 All three hash cores are always built

*VI: Cả ba lõi hash luôn được dựng*

- Severity: `Low`
- Evidence: rtl/m_vlsit_dsig_top.sv:1572 (line 1572 to 1574)
- Assessment: FACT. PARA_EN_S256, PARA_EN_S512 and PARA_EN_KECCAK are tied to 1. A build with only Ed25519 still carries SHA-256 and Keccak.
- Verdict: `fix`
- Fix: Derive the three enables from the built algorithms, PARA_RNG_SRC and the hash selections of ECDSA.
- Why: Unused cores are removed at elaboration, which cuts area in small builds.

### F-08 Hybrid result bits survive a start without a clear

*VI: Bit kết quả hybrid còn lại khi start không có clear*

- Severity: `Low`
- Evidence: rtl/m_vlsit_dsig_ctl.sv:843 (line 843); spec section 11.2.9 step HY01
- Assessment: FACT. A new start clears resvld and sigok but not edok and mlok. The specification makes the clear in HY01 mandatory, so the RTL conforms; a driver that forgets it can combine legs of two different messages.
- Verdict: `waive`
- Why: The behaviour is documented in HY01. Consider tying each leg to a hash of the message or clearing on the second use as hardening.

### F-09 Stale comments in the RTL

*VI: Chú thích cũ trong RTL*

- Severity: `Low`
- Evidence: rtl/m_vlsit_dsig_ec.sv header; rtl/csr/CSR_GENERATED.md line 7
- Assessment: FACT. The EC header says Ed25519ctx, Ed25519ph and Ed448ph are not implemented although they are. CSR_GENERATED.md records absolute local paths of the author machine.
- Verdict: `fix`
- Fix: Update the EC header, and let the CSR generation script write repository-relative paths.
- Why: Readers no longer get a wrong feature list, and local paths leave a public repository.

## 5. Actions

| Action | Owner | Blocks sign-off |
|---|---|---|
| Confirm and commit the fixes of PB-01 to PB-06 (in the working tree) | RTL | yes |
| Keep `tests/top/tb_top_rev.sv` (the six directed tests) in the regression | verification | yes |
| Fix PB-07 to PB-12, F-01 to F-03 | RTL | yes |
| Produce lint, CDC/RDC, synthesis and STA evidence (F-04) | implementation | yes |
| Fix PB-13 to PB-15, F-07, F-09 | RTL | no |

## 6. Limits

- Only PB-01 to PB-06 were simulated (Verilator 5.055, nine runs of one directed testbench with RFC 6979, RFC 8032 and RFC 7748 references). No lint, synthesis or formal run was made; the results in verification/docs are claims of the project and were not reproduced.
- The generated CSR body and the program ROMs were checked by hash, port or search, not line by line; the engine programs were read in their Python sources. The hash cores of 019 are outside this review.
- No leakage measurement exists, so the strength of the masking was not assessed.
- The multiple-driver hits of the deep-check script on the CSR are false: the registers sit in separate generate branches.
- The o_alarm direction hit of the cross-check script is a parsing effect: port and table both say output.
