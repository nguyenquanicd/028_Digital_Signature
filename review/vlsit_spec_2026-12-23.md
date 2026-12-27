# Specification review of 028_Digital_Signature (m_vlsit_dsig_top) - 2026-12-23

## 1. Summary

**EN.** The specification is detailed and traceable: all 41 requirements have a test. The defects are gaps at the edges of the behaviour: what suppressing a signature means, how ECDSA prehash hashes, when done may be raised, and what a clear does while busy. Most High bugs in the RTL come from these gaps. Verdict: Conditional.

**VI.** Đặc tả chi tiết và truy vết tốt: cả 41 yêu cầu đều có test. Khuyết điểm nằm ở các trường hợp biên: "suppress" chữ ký nghĩa là gì, ECDSA prehash băm thế nào, khi nào được báo done, và clear làm gì khi đang bận. Phần lớn bug High của RTL bắt nguồn từ các chỗ thiếu này. Kết luận: Conditional.

| Item | Value |
|---|---|
| Design | `028_Digital_Signature (m_vlsit_dsig_top)` |
| Date | 2026-12-23 |
| Revision | 028 repository commit 3a9bbda (no file changed by this review) |
| Review items | 12 |
| Items with issues | 11 |
| Potential bugs | 5 |
| Findings | 9 |
| Critical | 0 |
| High | 2 |
| Medium | 4 |
| Low | 3 |
| Waivable | 0 |
| Fixable | 9 |
| Engineer confirmed | 14 |
| Pending confirmation | 0 |

The severity rows count the findings only; the potential bugs carry their own severity.

## 2. Review items

| Item | Title | Result | Related |
|---|---|---|---|
| RI-51 | Signing and release of a signature | issue | PB-51 |
| RI-52 | Message forms | issue | PB-52 |
| RI-53 | Operation sequence and events | issue | PB-53, F-51 |
| RI-54 | Key agreement and wipe | issue | PB-54 |
| RI-55 | Random generator | issue | PB-55 |
| RI-56 | Interfaces and access protection | issue | F-53, F-58 |
| RI-57 | Clock and reset | issue | F-55 |
| RI-58 | Parameters and configurations | issue | F-52 |
| RI-59 | Algorithms and standards | issue | F-54, F-57 |
| RI-60 | Timing behaviour and side channels | issue | F-56 |
| RI-61 | Physical targets | issue | F-59 |
| RI-62 | Traceability | pass | none |

### RI-51 Signing and release of a signature

- Scope: REQ-SEC-003, sections 10.1, 11.2.6
- Behaviour: Signing writes the signature to the result area; the check then reads it back. On a mismatch the flags are set and the signature is "suppressed". The text gives no action on the bytes, and it does not say what a bus read returns after busy falls. The same gap exists for an abort during the check.
- Expected: A countermeasure whose effect on the data is defined
- Result: `issue`
- Related: PB-51

### RI-52 Message forms

- Scope: REQ-FUNC-010, sections 9, 10.2, 11.2, TBD-015, DEC-044, DEC-046
- Behaviour: Pure and prehash are selected by one field for all algorithms. The ph algorithms, ML-DSA, SLH-DSA, LMS and XMSS have a rule. ECDSA has a length rule and a software step, but no hashing rule. Ed25519, Ed25519ctx and Ed448 with form 1 are open in TBD-015.
- Expected: One defined result for each algorithm and form
- Result: `issue`
- Related: PB-52

### RI-53 Operation sequence and events

- Scope: Sections 6.4, 10.1, 11.2
- Behaviour: Software stages data, starts, waits for done or for busy = 0, reads and clears. Done rises before the clear phase, in which reads are refused. The clear phase is short for the curves and 32769 cycles with the lattice engine, a value given only in a note.
- Expected: Done means that the result can be read
- Result: `issue`
- Related: PB-53, F-51

### RI-54 Key agreement and wipe

- Scope: REQ-SEC-008, OP-009, OP-010, section 11.2.8
- Behaviour: The secret goes to the result area, and a clear in IDLE runs the wipe on the saved offset. Abort and error of the agreement and of the wipe are covered. A clear while busy and a second agreement before the wipe are not covered.
- Expected: No secret is left behind without a report
- Result: `issue`
- Related: PB-54

### RI-55 Random generator

- Scope: REQ-SEC-007, OP-007, steps S06 and IN06
- Behaviour: External entropy or an internal Hash_DRBG with a health test, a seed on first need and a reseed counter. The software steps expect the reseed write to finish by itself. No statement in section 10 gives a block that task.
- Expected: Sequence and block behaviour agree
- Result: `issue`
- Related: PB-55

### RI-56 Interfaces and access protection

- Scope: Section 6, REQ-IF-001 to REQ-IF-005
- Behaviour: APB4 with PPROT, an AXI4 subordinate with INCR bursts, DMA lines, entropy and key ports. Handshake, error response and busy behaviour are stated for each. The protection rule covers the CSR only, although the AXI port reaches a buffer that can hold a shared secret.
- Expected: The same protection on all paths to a secret
- Result: `issue`
- Related: F-53, F-58

### RI-57 Clock and reset

- Scope: Section 7
- Behaviour: Two clocks, one crossing pair and two resets with synchronized release. The scope of each reset is given, but the status registers are assigned to the wrong domain compared with the generated CSR block. No glitch, scan or warm-reset case is left open.
- Expected: A reset table that matches the register bank
- Result: `issue`
- Related: F-55

### RI-58 Parameters and configurations

- Scope: Section 8
- Behaviour: 50 parameters with range, default and dependency, and four named configurations. The largest configuration uses an AXI width that section 14.2.2 excludes. The default buffer of 1024 bytes is too small for ML-DSA and SLH-DSA, and an elaboration check covers that.
- Expected: Every named configuration can be built
- Result: `issue`
- Related: F-52

### RI-59 Algorithms and standards

- Scope: REQ-FUNC-001 to REQ-FUNC-013
- Behaviour: The algorithm set maps to RFC 8032, FIPS 186-5, FIPS 204, FIPS 205, SP 800-208, RFC 7748 and SP 800-56A. The LMS code points were unassigned when the text was written and are now published in RFC 9858. The context length limit can no longer be violated by software.
- Expected: Current references and testable requirements
- Result: `issue`
- Related: F-54, F-57

### RI-60 Timing behaviour and side channels

- Scope: REQ-SEC-002, REQ-SEC-004, section 18
- Behaviour: All operations on secrets shall take a time independent of the secret. The text does not exempt the rejection loop of ML-DSA or the retry of the deterministic nonce. First-order masking is optional, and the leakage threshold is left to a later choice.
- Expected: A requirement that the chosen algorithms can meet
- Result: `issue`
- Related: F-56

### RI-61 Physical targets

- Scope: Sections 13 and 17, TBD-012
- Behaviour: Verification within 50 ms and 100 signatures per second at 100 MHz are firm. Frequency, area and power are goals without a library, a corner or a limit per configuration. The timing exceptions for the crossing are explained and use a bound rather than a false path.
- Expected: A numeric target per configuration
- Result: `issue`
- Related: F-59

### RI-62 Traceability

- Scope: Sections 15 and 20
- Behaviour: All 41 requirements have at least one test, and 57 decisions carry a date and an owner. Open items are listed. The inventory script found no requirement without a test, although several tests check a weaker property than their requirement (see F-05 of the implementation review).
- Expected: Each requirement has a test
- Result: `pass`
- Related: none

## 3. Potential bugs

`FACT` means that the code or text itself shows the defect. These are gaps of the text; the related RTL behaviour of PB-51 to PB-53 was simulated (see the implementation review).

### PB-51 The specification does not define what suppressing a signature means

*VI: Đặc tả không định nghĩa "suppress" chữ ký là gì*

- Location: `REQ-SEC-003, section 10.1 row ENUM_ST_VAS, ERR-010`
- Trigger: A verify-after-sign mismatch or an abort during the check.
- Behaviour: The text says the signature is suppressed but never says that the bytes in the result area are erased or blocked. An implementation that only keeps resvld at 0 can claim compliance, and the RTL does exactly that.
- Expected: The result area reads as zero before the buffer becomes readable.
- Impact: A faulty signature leaks the key although the countermeasure reported success (see PB-01 of the implementation review).
- Severity: `High`
- Confidence: `INFERENCE`
- Confirm: Ask the owner of REQ-SEC-003 whether the bytes must be erased; extend TEST-026 to read the area.
- Verdict: `fix`
- Fix: State in REQ-SEC-003 and ENUM_ST_VAS that the result area is overwritten with zeros before busy falls. RTL change: PB-01.
- Why: The requirement becomes testable and rules out the weak reading.

### PB-52 ECDSA prehash is offered but its hashing rule is not defined

*VI: Có ECDSA prehash nhưng không định nghĩa quy tắc băm*

- Location: `REQ-FUNC-010, section 11.2.6 step SG03, TBD-015`
- Trigger: Software selects form 1 for an ECDSA sign or verify, as step SG03 allows.
- Behaviour: SG03 offers the digest form for P-256, and section 9 gives a length rule. The ECDSA text of section 10.2 only says that the hash is chosen by dsig_op.hash, and TBD-015 does not list ECDSA among the open prehash cases.
- Expected: One sentence: in prehash form e is taken from the supplied digest and no hash is run on it.
- Impact: The RTL took the other reading and computes H(H(m)), which no other implementation accepts.
- Severity: `High`
- Confidence: `FACT`
- Confirm: Check against FIPS 186-5 and add a prehash known-answer vector to TEST-004.
- Verdict: `fix`
- Fix: Define the prehash behaviour of ECDSA, including the deterministic nonce, and add the case to TEST-004. RTL change: PB-03.
- Why: There is then one permitted result, and a published vector proves it.

### PB-53 Done is defined before the buffer can be read

*VI: Done được định nghĩa trước lúc buffer đọc được*

- Location: `section 10.1 rows ENUM_ST_RESULT and ENUM_ST_CLEAR, steps S15 and S17`
- Trigger: Software waits for dsig_irq_sts.done, which S15 allows, and reads the result.
- Behaviour: ENUM_ST_RESULT raises done and ENUM_ST_CLEAR follows with busy still 1; section 6 refuses AXI reads while busy. Section 14.2.2 lets CLEAR last 32769 cycles with the lattice engine.
- Expected: Done and the DMA output request mean that the result can be read.
- Impact: The interrupt and DMA flows of the specification fail for ML-DSA.
- Severity: `High`
- Confidence: `FACT`
- Confirm: Walk the S15 to S17 sequence on a timing diagram with the lattice clear time included.
- Verdict: `fix`
- Fix: Move the done event and the output request to the end of ENUM_ST_CLEAR. RTL change: PB-06.
- Why: The specified sequence then works for every configuration.

### PB-54 The clear command is undefined while busy and with two secrets

*VI: Lệnh clear không được định nghĩa khi bận và khi có hai bí mật*

- Location: `OP-010, REQ-SEC-008, step KX05`
- Trigger: A clear written while busy, or two key agreements with different offsets before one clear.
- Behaviour: OP-010 defines the wipe only in ENUM_ST_IDLE with one saved offset. Nothing says whether a clear while busy waits, is refused or is lost, nor what happens to an earlier secret, although REQ-SEC-008 demands the wipe after other operations.
- Expected: A clear is never lost silently, and every secret written is wiped.
- Impact: A shared secret can remain in the buffer unnoticed (PB-05 and PB-07 of the implementation review).
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: Ask for the intended rule in both cases and add them to TEST-041.
- Verdict: `fix`
- Fix: Define that a clear while busy stays pending, and that a second agreement is refused until the first is wiped. RTL changes: PB-05 and PB-07.
- Why: Both corner cases get one defined, testable result.

### PB-55 The reseed sequence waits for something no block is told to do

*VI: Chuỗi reseed chờ một việc không khối nào được giao*

- Location: `steps S06 and IN06, OP-007`
- Trigger: Internal generator, first use after reset.
- Behaviour: The steps poll dsig_rng.ready after a reseed write, but OP-007 describes random generation only when an operation needs it. No section says that the reseed write starts the seeding.
- Expected: The reseed write starts instantiation, or the step does not poll.
- Impact: A driver written from the text hangs at initialization.
- Severity: `Medium`
- Confidence: `FACT`
- Confirm: Ask whether seeding is eager or deferred and simulate IN01 to IN07.
- Verdict: `fix`
- Fix: Choose one rule and align OP-007, S06, IN06 and the register text. RTL change: PB-09 if eager.
- Why: Sequence and hardware then describe the same event.

## 4. Findings

**Findings register.** The engineer decided PB-01 to PB-06 (with PB-10, PB-51, PB-52 and PB-53) on 2026-12-23. For the other rows the engineer told the assistant on 2026-12-25 to fill the register; they carry the verdict proposed by the review and are marked "delegated". A decision is not a correction: the column Resolution says what is still open.

| ID | Severity | Title | Evidence | Proposed verdict | Engineer Confirmation | Engineer | Date | Resolution |
|---|---|---|---|---|---|---|---|---|
| PB-51 | High | The specification does not define what suppressing a signature means | REQ-SEC-003, section 10.1 row ENUM_ST_VAS, ERR-010 | fix | Update specification | Nguyen Quan | 2026-12-23 | Specification updated in 3aa6c5e (DEC-058) |
| PB-52 | High | ECDSA prehash is offered but its hashing rule is not defined | REQ-FUNC-010, section 11.2.6 step SG03, TBD-015 | fix | Update specification | Nguyen Quan | 2026-12-23 | Specification updated in 3aa6c5e (DEC-062) |
| PB-53 | High | Done is defined before the buffer can be read | section 10.1 rows ENUM_ST_RESULT and ENUM_ST_CLEAR, steps S15 and S17 | fix | Update specification | Nguyen Quan | 2026-12-23 | Specification updated in 3aa6c5e (DEC-059) |
| PB-54 | Medium | The clear command is undefined while busy and with two secrets | OP-010, REQ-SEC-008, step KX05 | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Specification updated 2026-12-25 (DEC-061, DEC-067); the RTL part, PB-07, is fixed |
| PB-55 | Medium | The reseed sequence waits for something no block is told to do | steps S06 and IN06, OP-007 | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Specification updated 2026-12-25 (DEC-066): seeding is deferred. The register text of dsig_rng.ready is still to be aligned |
| F-51 | High | The 100-cycle clearing requirement contradicts the lattice engine | REQ-SEC-005 (line 215) against section 14.2.2 (line 3019) | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27 (DEC-080): limit per storage, 100 cycles for the registers and 33,000 for the word memory of the lattice engine |
| F-52 | Medium | PARA_AXI_DW allows 32 and 128, but only 64 can be built | section 8 (line 931), CFG-FULL (line 232), section 14.2.2 (line 3018) | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27 (DEC-081): 64 only, CFG-FULL uses 64 |
| F-53 | High | Buffer secrets are outside the access protection | section 6.2 port table (line 801) and section 18 (line 3222) | fix | Fix RTL | Nguyen Quan (decision in the chat, entered by the assistant) | 2026-12-26 | Fixed in the RTL 2026-12-26, AxPROT ports chosen by the user (DEC-077); tb_axi, tb_top_if, tb_top_rev test 18 |
| F-54 | Low | LMS and LM-OTS codes are now assigned, so TBD-009 can close | section 10.2.2 (line 1218), TBD-009 (line 3332) | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27: RFC 9858 cited, TBD-009 closed; the test with the vectors of its Appendix A is not done |
| F-55 | Medium | The reset of the CSR status is described differently from the RTL | section 7.3 (line 891); rtl/m_vlsit_dsig_top.sv:641 | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27. The finding holds for PARA_CSR_ASYNC 1 only: with 0 the register bank is reset by RST-APB (m_vlsit_csr_dsig.sv line 795); section 7.3 now gives both cases |
| F-56 | Medium | Constant-time requirement does not exclude the rejection loops | REQ-SEC-002 (line 212) | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27 (DEC-082): rejection loops of the standards named as the exception |
| F-57 | Low | Requirement for a context above 255 bytes cannot be tested | REQ-FUNC-002 against DEC-044 (line 3359) | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27: a longer context cannot be programmed |
| F-58 | Low | Port existence and stale statements | section 8 (line 960), section 14.2.2 (line 3018), section 13 (line 2918), DEC-018 (line 3309), section 10.4 (line 2646) | fix | Update specification | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Text corrected 2026-12-27: ports of an absent interface, section 13, DEC-018, arbiter order |
| F-59 | Medium | No area, power or frequency target is fixed | section 13 table PPA-001 to PPA-003, TBD-012 | fix | Need more info | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Closed 2026-12-27 (DEC-079): 800 MHz stated by the user, no library named, no area or power limit; the gap of the RTL is TBD-033 |

### F-51 The 100-cycle clearing requirement contradicts the lattice engine

*VI: Yêu cầu xóa trong 100 chu kỳ mâu thuẫn với engine lattice*

- Severity: `High`
- Evidence: REQ-SEC-005 (line 215) against section 14.2.2 (line 3019)
- Assessment: FACT. The requirement applies to all configurations; the note says that the lattice engine needs 32769 cycles. A hard requirement cannot be overruled by a note, and the coverage matrix still reports PASS.
- Verdict: `fix`
- Fix: Change REQ-SEC-005 and OP-006 to a limit per engine, or clear the lattice RAM faster. The RTL change is optional.
- Why: Requirement, implementation and test then use the same number.

### F-52 PARA_AXI_DW allows 32 and 128, but only 64 can be built

*VI: PARA_AXI_DW cho phép 32 và 128 nhưng chỉ dựng được 64*

- Severity: `Medium`
- Evidence: section 8 (line 931), CFG-FULL (line 232), section 14.2.2 (line 3018)
- Assessment: FACT. CFG-FULL uses 128 bits, which the RTL rejects at elaboration. The full configuration as specified cannot be built or verified.
- Verdict: `fix`
- Fix: Restrict the parameter to 64 and correct CFG-FULL, or plan the width adapter as an RTL feature.
- Why: Every named configuration then elaborates.

### F-53 Buffer secrets are outside the access protection

*VI: Bí mật trong buffer nằm ngoài cơ chế bảo vệ truy cập*

- Severity: `High`
- Evidence: section 6.2 port table (line 801) and section 18 (line 3222)
- Assessment: FACT. i_protect_en covers only the CSR. The AXI port has no AxPROT input, yet the buffer holds the shared secret of a key agreement. A non-secure manager that reaches the port can read it.
- Verdict: `fix`
- Fix: Add i_axi_awprot and i_axi_arprot with the same rule as the CSR, or state as an integration requirement that the interconnect must restrict the port.
- Why: The secret gets the same protection on both paths.

### F-54 LMS and LM-OTS codes are now assigned, so TBD-009 can close

*VI: Mã LMS và LM-OTS đã được cấp, có thể đóng TBD-009*

- Severity: `Low`
- Evidence: section 10.2.2 (line 1218), TBD-009 (line 3332)
- Assessment: FACT. RFC 9858 (October 2025) assigns the codes the text calls unassigned. All 15 LMS and 12 LM-OTS codes equal the RTL tables (5 + type and 1 + type), read on 2026-12-23. The text also promises build parameters for the codes that do not exist.
- Verdict: `fix`
- Fix: Cite RFC 9858, delete the parameter sentence and close TBD-009. Add the RFC 9858 Appendix A vectors as an independent test. No RTL change.
- Why: An open item closes, and the LMS test gets vectors that the project did not write itself.

### F-55 The reset of the CSR status is described differently from the RTL

*VI: Reset của trạng thái CSR được mô tả khác RTL*

- Severity: `Medium`
- Evidence: section 7.3 (line 891); rtl/m_vlsit_dsig_top.sv:641
- Assessment: FACT. Section 7.3 says that RST-APB resets the CSR status. The register bank uses i_rst_n_core.
- Verdict: `fix`
- Fix: Correct section 7.3 to say RST-CORE resets the register bank and RST-APB only the bus side.
- Why: CDC and RDC constraints are then written for the real domains.

### F-56 Constant-time requirement does not exclude the rejection loops

*VI: Yêu cầu thời gian hằng chưa loại trừ vòng lặp rejection*

- Severity: `Medium`
- Evidence: REQ-SEC-002 (line 212)
- Assessment: FACT. ML-DSA signing repeats until a candidate passes, and the deterministic ECDSA nonce can retry, so the cycle count cannot be independent of the key as written. PERF.md shows signing times that vary.
- Verdict: `fix`
- Fix: Limit the requirement to steps that handle secret values and name the permitted public rejection count. No RTL change.
- Why: The requirement becomes true and testable.

### F-57 Requirement for a context above 255 bytes cannot be tested

*VI: Yêu cầu context trên 255 byte không thể kiểm thử*

- Severity: `Low`
- Evidence: REQ-FUNC-002 against DEC-044 (line 3359)
- Assessment: FACT. The length field has 8 bits, so the error can never occur.
- Verdict: `fix`
- Fix: Reword the requirement: a context above 255 bytes cannot be programmed. No RTL change.
- Why: Requirement and decision agree.

### F-58 Port existence and stale statements

*VI: Sự tồn tại của port và các câu đã cũ*

- Severity: `Low`
- Evidence: section 8 (line 960), section 14.2.2 (line 3018), section 13 (line 2918), DEC-018 (line 3309), section 10.4 (line 2646)
- Assessment: FACT. Section 8 says a port exists only when built; section 14.2.2 says it is always present. Section 13 still says the IP has no RTL. DEC-018 counts 41 registers against 42 generated. Section 10.4 gives the arbiter order random, lattice, hash-based, elliptic; the RTL and section 14.2.2 start with the elliptic engine.
- Verdict: `fix`
- Fix: Correct the five statements. No RTL change: only one requester is active per operation phase, so the order has no functional effect.
- Why: The document agrees with itself and with the RTL.

### F-59 No area, power or frequency target is fixed

*VI: Chưa chốt mục tiêu diện tích, công suất hay tần số*

- Severity: `Medium`
- Evidence: section 13 table PPA-001 to PPA-003, TBD-012
- Assessment: FACT. All values are goals or to be measured, and no technology is named. Whether the IP suits the small microcontroller named as an application cannot be judged.
- Verdict: `fix`
- Fix: Name a reference library and corner, and set an area limit per configuration. No RTL change.
- Why: Feasibility can then be measured against a number.

## 5. Actions

| Action | Owner | Blocks sign-off |
|---|---|---|
| Settle PB-51 to PB-54 before the RTL fixes, because they define the expected result | specification | yes |
| Settle PB-55: done 2026-12-25, DEC-066 (F-51, F-52 and F-55 are corrected 2026-12-27; F-53 is fixed in the RTL, DEC-077) | specification | yes |
| Carry out the plan for TBD-033 (DEC-083), the gap between the RTL and the 800 MHz target (TBD-009, TBD-012, TBD-015 and TBD-016 are closed) | specification and RTL | TBD-033 |
| Correct F-56 to F-58: done 2026-12-27 | specification | no |

## 6. Limits

- Waveform source blocks (lines 1365 to 2629) and the block diagram source were not reviewed.
- Standards were compared from knowledge of their content, except RFC 9858, which was read online on 2026-12-23. Clause numbers are those the specification cites.
- The market comparison is a single short search (see REVIEW_DSIG_IMPL.md chapter 19).
