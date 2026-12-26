# Review of specification and RTL - 028_Digital_Signature (m_vlsit_dsig_top)

| Field | Value |
|---|---|
| Date | 2026-12-23 |
| Verdict | Conditional |
| Severity scale | Major = High, Minor = Medium, Observation = Low in the dated reports |

Details, triggers and fixes are in `vlsit_impl_2026-12-23.md` and `vlsit_spec_2026-12-23.md`.

## 1. Executive summary / Tóm tắt điều hành

**EN.** The RTL covers the specified algorithms, and the arithmetic and format checks read correct. It is not ready for integration: 6 of the 15 potential bugs are High. A signature that fails verify-after-sign stays readable, an abort can lock the hash path until reset, ECDSA prehash hashes the digest twice, three buffer regions are not range checked, a second key agreement leaves the first secret in the buffer, and done comes before the buffer can be read. Directed simulation confirmed all six High bugs. Verdict: Conditional. **Status after the review (2026-12-23):** PB-01 to PB-06 are fixed in the working tree, not committed. The directed test of each bug fails on the reviewed revision and passes on the fixed RTL; see `verification/docs/FINDINGS.md` section 3b and DEC-058 to DEC-063 of the specification. The findings, line numbers and scores below describe the reviewed revision. The specification is detailed and traceable: all 41 requirements have a test. The defects are gaps at the edges of the behaviour: what suppressing a signature means, how ECDSA prehash hashes, when done may be raised, and what a clear does while busy. Most High bugs in the RTL come from these gaps. Verdict: Conditional.

**VI.** RTL có đủ các thuật toán trong đặc tả; phần số học và kiểm tra định dạng đọc thấy đúng. Tuy nhiên chưa nên tích hợp: 6 trong 15 bug tiềm tàng ở mức High. Chữ ký không qua verify-after-sign vẫn đọc được, abort có thể làm treo đường hash tới khi reset, ECDSA prehash băm digest hai lần, ba vùng buffer không được kiểm tra biên, key agreement thứ hai để lại bí mật thứ nhất trong buffer, và done báo trước khi đọc được buffer. Mô phỏng đã xác nhận cả sáu bug High. Kết luận: Conditional. **Tình trạng sau review (2026-12-23):** PB-01 đến PB-06 đã sửa trong working tree, chưa commit. Test riêng của từng bug fail trên bản được review và pass trên RTL đã sửa; xem `verification/docs/FINDINGS.md` mục 3b và DEC-058 đến DEC-063 của đặc tả. Các phát hiện, số dòng và điểm bên dưới mô tả bản được review. Đặc tả chi tiết và truy vết tốt: cả 41 yêu cầu đều có test. Khuyết điểm nằm ở các trường hợp biên: "suppress" chữ ký nghĩa là gì, ECDSA prehash băm thế nào, khi nào được báo done, và clear làm gì khi đang bận. Phần lớn bug High của RTL bắt nguồn từ các chỗ thiếu này. Kết luận: Conditional.

### 1.2 Findings register / Sổ xác nhận phát hiện

**EN.** The engineer decided PB-01 to PB-06 (with PB-10, PB-51, PB-52 and PB-53) on 2026-12-23. For the other rows the engineer told the assistant on 2026-12-25 to fill the register; they carry the verdict proposed by the review and are marked "delegated". A decision is not a correction: the column Resolution says what is still open.

**VI.** Kỹ sư đã quyết định PB-01 đến PB-06 (cùng PB-10, PB-51, PB-52, PB-53) ngày 2026-12-23. Các dòng còn lại do trợ lý điền theo yêu cầu của kỹ sư ngày 2026-12-25, theo đề xuất của bản review, và được ghi "delegated". Quyết định không có nghĩa là đã sửa: cột Resolution ghi rõ phần còn mở.

| ID | Severity | Title | Evidence | Proposed verdict | Engineer Confirmation | Engineer | Date | Resolution |
|---|---|---|---|---|---|---|---|---|
| PB-01 | Major | A signature that fails verify-after-sign stays readable in the buffer | rtl/m_vlsit_dsig_ctl.sv:631 (VAS exits), rtl/m_vlsit_dsig_ctl.sv:655 (scrub only for key agreement) | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-058) |
| PB-02 | Major | Abort while the Hash_DRBG is hashing locks the hash path until reset | rtl/m_vlsit_dsig_drbg.sv:174, rtl/m_vlsit_dsig_drbg.sv:220, rtl/m_vlsit_dsig_top.sv:1581 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-063) |
| PB-03 | Major | ECDSA in prehash form hashes the supplied digest again | rtl/m_vlsit_dsig_ctl.sv:506 (length check), rtl/m_vlsit_dsig_top.sv:1284 (engine has no form input) | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-062) |
| PB-04 | Major | Signature, public-key and result regions are not range checked | rtl/m_vlsit_dsig_ctl.sv:518 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-060) |
| PB-05 | Major | A second key agreement loses the pending wipe of the first secret | rtl/m_vlsit_dsig_ctl.sv:732 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-061; use of busycmd confirmed 2026-12-24) |
| PB-06 | Major | Done, resvld and the DMA output request come before the buffer is readable | rtl/m_vlsit_dsig_ctl.sv:874, rtl/m_vlsit_dsig_axi.sv:201, rtl/m_vlsit_dsig_axi.sv:170, rtl/m_vlsit_dsig_lat.sv:597 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e (DEC-059) |
| PB-07 | Minor | A clear command written while busy is dropped without notice | rtl/m_vlsit_dsig_ctl.sv:692, rtl/m_vlsit_dsig_ctl.sv:655 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-25 (DEC-067, clear kept and run, chosen by the engineer); tb_top_rev test 10 |
| PB-08 | Minor | A refused AXI burst does not raise the error interrupt | rtl/m_vlsit_dsig_top.sv:839, rtl/m_vlsit_dsig_ctl.sv:875 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-25 (DEC-068); tb_top_rev test 11 |
| PB-09 | Minor | Polling dsig_rng.ready after a reseed never ends after reset | rtl/m_vlsit_dsig_rng.sv:144, rtl/m_vlsit_dsig_rng.sv:225 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Specification updated 2026-12-25 (DEC-066): seeding is deferred, S06 and IN06 do not wait for ready. The register text of dsig_rng.ready is still to be aligned |
| PB-10 | Minor | An abort in the DRBG health test can latch a false health failure | rtl/m_vlsit_dsig_drbg.sv:303, rtl/m_vlsit_dsig_rng.sv:314 | fix | Fix RTL | Nguyen Quan | 2026-12-23 | Fixed in 3aa6c5e with PB-02 (DEC-063) |
| PB-11 | Minor | AXI range check wraps when PARA_AXI_AW is 32 | rtl/m_vlsit_dsig_axi.sv:166 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (33-bit end address); tb_axi with PARA_AXI_AW 32 |
| PB-12 | Minor | Prehash form is accepted but run as pure for Ed25519, Ed25519ctx and Ed448 | rtl/m_vlsit_dsig_ctl.sv:492 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-072, opuns); tb_top_rev test 15, phase 1 |
| PB-13 | Observation | A window write that meets an AXI write is lost | rtl/m_vlsit_dsig_buf.sv:187 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-073, AXI4 waits one cycle); shown on the old RTL by tb_top_rev test 14 and tb_axi |
| PB-14 | Observation | A write burst ends on WLAST without checking AWLEN | rtl/m_vlsit_dsig_axi.sv:228 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-074); tb_axi |
| PB-15 | Observation | A legal unaligned burst that ends at the window limit is refused | rtl/m_vlsit_dsig_axi.sv:166 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-074, aligned start address); tb_axi |
| PB-51 | Major | The specification does not define what suppressing a signature means | REQ-SEC-003, section 10.1 row ENUM_ST_VAS, ERR-010 | fix | Update document | Nguyen Quan | 2026-12-23 | Specification updated in 3aa6c5e (DEC-058) |
| PB-52 | Major | ECDSA prehash is offered but its hashing rule is not defined | REQ-FUNC-010, section 11.2.6 step SG03, TBD-015 | fix | Update document | Nguyen Quan | 2026-12-23 | Specification updated in 3aa6c5e (DEC-062) |
| PB-53 | Major | Done is defined before the buffer can be read | section 10.1 rows ENUM_ST_RESULT and ENUM_ST_CLEAR, steps S15 and S17 | fix | Update document | Nguyen Quan | 2026-12-23 | Specification updated in 3aa6c5e (DEC-059) |
| PB-54 | Minor | The clear command is undefined while busy and with two secrets | OP-010, REQ-SEC-008, step KX05 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Specification updated 2026-12-25 (DEC-061, DEC-067); the RTL part, PB-07, is fixed |
| PB-55 | Minor | The reseed sequence waits for something no block is told to do | steps S06 and IN06, OP-007 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Specification updated 2026-12-25 (DEC-066): seeding is deferred. The register text of dsig_rng.ready is still to be aligned |
| F-01 | Major | Reset synchronizers required by DEC-027 are missing | spec section 7.3 and DEC-027; rtl/m_vlsit_dsig_top.sv:995, rtl/m_vlsit_dsig_top.sv:639 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-069, m_vlsit_dsig_rst); tb_top_rev test 12 |
| F-02 | Minor | PARA_EN_WIN = 0 does not remove the data window | spec section 4, REQ-IF-005; rtl/m_vlsit_dsig_top.sv:746 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-070); tb_top_rev test 13 |
| F-03 | Minor | Several illegal parameter values pass elaboration | spec section 8, REQ-PARAM-001; rtl/m_vlsit_dsig_top.sv:334 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-071); run_params.py, 17 new illegal cases |
| F-04 | Minor | No lint, RDC, library synthesis or STA evidence | lint/, rdc/ and syn/ folders (each holds only .gitkeep); verification/docs/SYNTH.md line 3 | fix | Need more info | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open. Verilator lint was run (no new warning); a library, STA and a CDC/RDC tool are missing (TBD-012) |
| F-05 | Minor | The tests pass over the main defects of this review | tb_rng_drbg.sv line 32, tb_top_ec.sv line 169, TEST_REVIEW.md line 59, tb_tests.svh line 682 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Tests added for PB-01 to PB-06 (3aa6c5e), PB-07 and PB-08 (2026-12-25) |
| F-06 | Minor | The 64-bit multiplier is very large and purely generic so far | verification/docs/SYNTH.md table, row mmul64; REQ-PPA-001 | none | Need more info | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open. No change now; the area must be judged with a library synthesis (TBD-012) |
| F-07 | Observation | All three hash cores are always built | rtl/m_vlsit_dsig_top.sv:1572 (line 1572 to 1574) | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed in the RTL 2026-12-26 (DEC-076); run_params.py, tb_top_rev test 17 |
| F-08 | Observation | Hybrid result bits survive a start without a clear | rtl/m_vlsit_dsig_ctl.sv:843 (line 843); spec section 11.2.9 step HY01 | waive | Waive | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Waived: the RTL conforms to HY01, which makes the clear before each pair mandatory. Remaining risk: a driver that omits it can combine legs of two messages |
| F-09 | Observation | Stale comments in the RTL | rtl/m_vlsit_dsig_ec.sv header; rtl/csr/CSR_GENERATED.md line 7 | fix | Fix RTL | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Fixed: CSR_GENERATED.md path in 7372fd9; header of m_vlsit_dsig_ec.sv 2026-12-26 |
| F-51 | Major | The 100-cycle clearing requirement contradicts the lattice engine | REQ-SEC-005 (line 215) against section 14.2.2 (line 3019) | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet |
| F-52 | Minor | PARA_AXI_DW allows 32 and 128, but only 64 can be built | section 8 (line 931), CFG-FULL (line 232), section 14.2.2 (line 3018) | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet: limit the parameter to 64 and correct CFG-FULL |
| F-53 | Major | Buffer secrets are outside the access protection | section 6.2 port table (line 801) and section 18 (line 3222) | fix | Fix RTL | Nguyen Quan (decision in the chat, entered by the assistant) | 2026-12-26 | Fixed in the RTL 2026-12-26, AxPROT ports chosen by the user (DEC-077); tb_axi, tb_top_if, tb_top_rev test 18 |
| F-54 | Observation | LMS and LM-OTS codes are now assigned, so TBD-009 can close | section 10.2.2 (line 1218), TBD-009 (line 3332) | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet |
| F-55 | Minor | The reset of the CSR status is described differently from the RTL | section 7.3 (line 891); rtl/m_vlsit_dsig_top.sv:641 | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet |
| F-56 | Minor | Constant-time requirement does not exclude the rejection loops | REQ-SEC-002 (line 212) | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet |
| F-57 | Observation | Requirement for a context above 255 bytes cannot be tested | REQ-FUNC-002 against DEC-044 (line 3359) | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet |
| F-58 | Observation | Port existence and stale statements | section 8 (line 960), section 14.2.2 (line 3018), section 13 (line 2918), DEC-018 (line 3309), section 10.4 (line 2646) | fix | Update document | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open, text not changed yet |
| F-59 | Minor | No area, power or frequency target is fixed | section 13 table PPA-001 to PPA-003, TBD-012 | fix | Need more info | Nguyen Quan (delegated, entered by the assistant) | 2026-12-25 | Open. A reference library and targets must be chosen (TBD-012) |

### 1.3 Potential bugs / Bug tiềm tàng

| ID | Severity | Confidence | Title (EN) | Tiêu đề (VI) |
|---|---|---|---|---|
| PB-01 | Major | FACT | A signature that fails verify-after-sign stays readable in the buffer | Chữ ký không qua verify-after-sign vẫn đọc được trong buffer |
| PB-02 | Major | FACT | Abort while the Hash_DRBG is hashing locks the hash path until reset | Abort khi Hash_DRBG đang băm làm treo đường hash tới khi reset |
| PB-03 | Major | FACT | ECDSA in prehash form hashes the supplied digest again | ECDSA dạng prehash băm lại digest được cấp |
| PB-04 | Major | FACT | Signature, public-key and result regions are not range checked | Vùng chữ ký, khóa công khai và kết quả không được kiểm tra biên |
| PB-05 | Major | FACT | A second key agreement loses the pending wipe of the first secret | Key agreement thứ hai làm mất lệnh xóa bí mật thứ nhất |
| PB-06 | Major | FACT | Done, resvld and the DMA output request come before the buffer is readable | Done, resvld và yêu cầu DMA ra xuất hiện trước khi đọc được buffer |
| PB-07 | Minor | FACT | A clear command written while busy is dropped without notice | Lệnh clear ghi khi đang bận bị bỏ qua mà không báo |
| PB-08 | Minor | FACT | A refused AXI burst does not raise the error interrupt | Burst AXI bị từ chối không tạo ngắt lỗi |
| PB-09 | Minor | FACT | Polling dsig_rng.ready after a reseed never ends after reset | Poll dsig_rng.ready sau reseed không bao giờ xong sau reset |
| PB-10 | Minor | INFERENCE | An abort in the DRBG health test can latch a false health failure | Abort trong health test của DRBG có thể chốt lỗi giả |
| PB-11 | Minor | FACT | AXI range check wraps when PARA_AXI_AW is 32 | Kiểm tra biên AXI bị tràn khi PARA_AXI_AW = 32 |
| PB-12 | Minor | FACT | Prehash form is accepted but run as pure for Ed25519, Ed25519ctx and Ed448 | Dạng prehash được nhận nhưng chạy như pure với Ed25519, Ed25519ctx, Ed448 |
| PB-13 | Observation | FACT | A window write that meets an AXI write is lost | Ghi qua window trùng lúc với ghi AXI bị mất |
| PB-14 | Observation | FACT | A write burst ends on WLAST without checking AWLEN | Burst ghi kết thúc theo WLAST mà không kiểm tra AWLEN |
| PB-15 | Observation | FACT | A legal unaligned burst that ends at the window limit is refused | Burst không thẳng hàng nhưng hợp lệ ở cuối window bị từ chối |
| PB-51 | Major | INFERENCE | The specification does not define what suppressing a signature means | Đặc tả không định nghĩa "suppress" chữ ký là gì |
| PB-52 | Major | FACT | ECDSA prehash is offered but its hashing rule is not defined | Có ECDSA prehash nhưng không định nghĩa quy tắc băm |
| PB-53 | Major | FACT | Done is defined before the buffer can be read | Done được định nghĩa trước lúc buffer đọc được |
| PB-54 | Minor | FACT | The clear command is undefined while busy and with two secrets | Lệnh clear không được định nghĩa khi bận và khi có hai bí mật |
| PB-55 | Minor | FACT | The reseed sequence waits for something no block is told to do | Chuỗi reseed chờ một việc không khối nào được giao |

## 2. Scorecard / Bảng điểm

**EN.** The lowest scores come from missing implementation data and from data left readable in the buffer.

**VI.** Điểm thấp nhất đến từ việc thiếu số liệu hiện thực và dữ liệu còn đọc được trong buffer.

| Area | Weight | Score | Justification |
|---|---:|---:|---|
| application_fit | 1.0 | 4 | Uses, exclusions and neighbours are explicit; the small-controller case lacks an area limit. |
| features | 1.0 | 4 | Broad and parameterized; the window cannot be removed. |
| functions | 1.5 | 2 | ECDSA prehash is wrong; clear and abort corner cases fail. |
| interfaces | 1.5 | 3 | Ports match by script; AXI range, DMA timing and error interrupt have defects. |
| clock_reset_cdc | 1.5 | 3 | One simple crossing; reset synchronizers missing, no tool run. |
| parameters | 1.0 | 3 | 50 parameters match; some illegal values pass. |
| data_representation | 0.5 | 3 | Byte orders are defined; region ends are not checked. |
| asic_feasibility | 1.5 | 2 | No library, target or full synthesis. |
| sdc_timing | 1.5 | 3 | Constraints are reasoned but were never run in STA. |
| area_power | 1.0 | 2 | Generic cell counts only; the multiplier is large. |
| performance | 1.5 | 4 | Cycle counts meet both limits at an unproven 100 MHz. |
| software_ease | 1.0 | 3 | Good sequences, but two of them fail on the RTL. |
| dft | 1.0 | 3 | Rules are stated; no scan evidence exists. |
| security_ras | 1.0 | 2 | Two ways to leave secret-related data readable; no AxPROT. |
| verification_quality | 1.5 | 3 | Independent vectors and mutants, but the main defects are missed. |
| documentation | 0.5 | 4 | Decisions and open items are tracked; some text is stale. |
| integration_effort | 1.0 | 3 | Steps are clear; reset and port protection fall on the integrator without a statement. |
| market_position | 1.0 | 3 | Wide algorithm mix; thin market data and no measured leakage. |
| **Weighted** | **20.5** | **2.95** | **Verdict: Conditional** |

## 3. Application fit / Phù hợp ứng dụng

**EN.** The IP serves secure boot, drone controllers and secure elements, with a clear list of what is excluded.

**VI.** IP phục vụ secure boot, bộ điều khiển drone và secure element, có danh sách loại trừ rõ ràng.

## 4. Features / Tính năng

**EN.** The feature set is wide, and each feature has a requirement. PARA_EN_WIN does not remove its feature.

**VI.** Bộ tính năng rộng, mỗi tính năng có yêu cầu. PARA_EN_WIN không loại bỏ được tính năng của nó.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-02 | Minor | spec section 4, REQ-IF-005; rtl/m_vlsit_dsig_top.sv:746 | FACT: PARA_EN_WIN = 0 does not remove the data window | PARA_EN_WIN = 0 không loại bỏ data window | fix |

## 5. Functions and cycle behaviour / Chức năng và hành vi theo chu kỳ

**EN.** Main flows read correct. PB-02, PB-03, PB-05, PB-07 and PB-12 are in the corner cases.

**VI.** Luồng chính đọc thấy đúng. PB-02, PB-03, PB-05, PB-07 và PB-12 nằm ở các trường hợp biên.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-51 | Major | REQ-SEC-005 (line 215) against section 14.2.2 (line 3019) | FACT: The 100-cycle clearing requirement contradicts the lattice engine | Yêu cầu xóa trong 100 chu kỳ mâu thuẫn với engine lattice | fix |
| F-57 | Observation | REQ-FUNC-002 against DEC-044 (line 3359) | FACT: Requirement for a context above 255 bytes cannot be tested | Yêu cầu context trên 255 byte không thể kiểm thử | fix |

## 6. Interfaces and protocol / Giao diện và giao thức

**EN.** All 58 ports match. PB-06, PB-08, PB-11, PB-13, PB-14 and PB-15 concern AXI, DMA and window behaviour.

**VI.** Cả 58 port khớp. PB-06, PB-08, PB-11, PB-13, PB-14 và PB-15 liên quan AXI, DMA và window.

## 7. Clock, reset and CDC / Clock, reset và CDC

**EN.** One crossing pair with a toggle handshake. The release of reset is not synchronized inside the IP.

**VI.** Có một cặp crossing dùng toggle handshake. Việc nhả reset chưa được đồng bộ trong IP.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-01 | Major | spec section 7.3 and DEC-027; rtl/m_vlsit_dsig_top.sv:995, rtl/m_vlsit_dsig_top.sv:639 | FACT: Reset synchronizers required by DEC-027 are missing | Thiếu bộ đồng bộ reset mà DEC-027 yêu cầu | fix |
| F-55 | Minor | section 7.3 (line 891); rtl/m_vlsit_dsig_top.sv:641 | FACT: The reset of the CSR status is described differently from the RTL | Reset của trạng thái CSR được mô tả khác RTL | fix |

## 8. Parameters and data / Tham số và biểu diễn dữ liệu

**EN.** All 50 parameters match the table, but four kinds of illegal value reach the logic.

**VI.** Cả 50 tham số khớp bảng, nhưng bốn loại giá trị không hợp lệ vẫn lọt vào logic.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-03 | Minor | spec section 8, REQ-PARAM-001; rtl/m_vlsit_dsig_top.sv:334 | FACT: Several illegal parameter values pass elaboration | Một số giá trị tham số không hợp lệ vẫn qua elaboration | fix |
| F-52 | Minor | section 8 (line 931), CFG-FULL (line 232), section 14.2.2 (line 3018) | FACT: PARA_AXI_DW allows 32 and 128, but only 64 can be built | PARA_AXI_DW cho phép 32 và 128 nhưng chỉ dựng được 64 | fix |

## 9. ASIC feasibility / Khả thi ASIC

**EN.** No latch is reported by the block synthesis of the project. The full IP has no mapped result.

**VI.** Tổng hợp từng khối của dự án không báo latch. Toàn IP chưa có kết quả mapping.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-04 | Minor | lint/, rdc/ and syn/ folders (each holds only .gitkeep); verification/docs/SYNTH.md line 3 | FACT: No lint, RDC, library synthesis or STA evidence | Không có bằng chứng lint, RDC, tổng hợp thư viện hay STA | fix |
| F-59 | Minor | section 13 table PPA-001 to PPA-003, TBD-012 | FACT: No area, power or frequency target is fixed | Chưa chốt mục tiêu diện tích, công suất hay tần số | fix |

## 10. SDC and timing / SDC và timing

**EN.** The SDC bounds the crossing instead of cutting it, which is sound. No STA run exists.

**VI.** SDC giới hạn trễ của crossing thay vì cắt bỏ, cách này hợp lý. Chưa chạy STA.

## 11. Area and power / Diện tích và công suất

**EN.** Only generic cell counts exist: 503398 for the 64-bit multiplier.

**VI.** Chỉ có số cell generic: 503398 cho bộ nhân 64 bit.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-06 | Minor | verification/docs/SYNTH.md table, row mmul64; REQ-PPA-001 | INFERENCE: The 64-bit multiplier is very large and purely generic so far | Bộ nhân 64 bit rất lớn và mới chỉ có số liệu generic | none |
| F-07 | Observation | rtl/m_vlsit_dsig_top.sv:1572 (line 1572 to 1574) | FACT: All three hash cores are always built | Cả ba lõi hash luôn được dựng | fix |

## 12. Performance and throughput / Hiệu năng và thông lượng

**EN.** Project cycle counts meet both limits, if 100 MHz is reached. ML-DSA signs 7 to 25 times per second.

**VI.** Số chu kỳ của dự án đạt cả hai giới hạn nếu chạy được 100 MHz. ML-DSA ký 7 đến 25 lần mỗi giây.

## 13. Software and application ease / Dễ lập trình và ứng dụng

**EN.** The sequences are complete, but reseed polling and reading on done do not work as written.

**VI.** Các chuỗi thao tác đầy đủ, nhưng poll sau reseed và đọc khi có done không chạy đúng như mô tả.

## 14. DFT / DFT

**EN.** Scan rules for key bits are stated in section 16. No scan insertion was tried.

**VI.** Mục 16 nêu quy tắc scan cho bit khóa. Chưa thử chèn scan.

## 15. Security and RAS / An toàn và độ tin cậy

**EN.** Key handling is sound. The result buffer is the weak point: PB-01, PB-05 and F-53.

**VI.** Xử lý khóa tốt. Điểm yếu là buffer kết quả: PB-01, PB-05 và F-53.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-08 | Observation | rtl/m_vlsit_dsig_ctl.sv:843 (line 843); spec section 11.2.9 step HY01 | FACT: Hybrid result bits survive a start without a clear | Bit kết quả hybrid còn lại khi start không có clear | waive |
| F-53 | Major | section 6.2 port table (line 801) and section 18 (line 3222) | FACT: Buffer secrets are outside the access protection | Bí mật trong buffer nằm ngoài cơ chế bảo vệ truy cập | fix |
| F-56 | Minor | REQ-SEC-002 (line 212) | FACT: Constant-time requirement does not exclude the rejection loops | Yêu cầu thời gian hằng chưa loại trừ vòng lặp rejection | fix |

## 16. Verification quality / Chất lượng kiểm chứng

**EN.** Known-answer tests use mostly independent vectors. The tests pass over the defects listed in F-05.

**VI.** Known-answer test phần lớn dùng vector độc lập. Bộ test bỏ sót các lỗi nêu ở F-05.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-05 | Minor | tb_rng_drbg.sv line 32, tb_top_ec.sv line 169, TEST_REVIEW.md line 59, tb_tests.svh line 682 | FACT: The tests pass over the main defects of this review | Bộ test bỏ sót các lỗi chính của review này | fix |

## 17. Documentation and traceability / Tài liệu và truy vết

**EN.** 57 decisions and 47 open-item entries are tracked by ID. A few statements are out of date.

**VI.** 57 quyết định và 47 mục mở được theo dõi bằng mã. Một số câu đã cũ.

| ID | Severity | Locator | Statement (EN) | Phát hiện (VI) | Action |
|---|---|---|---|---|---|
| F-09 | Observation | rtl/m_vlsit_dsig_ec.sv header; rtl/csr/CSR_GENERATED.md line 7 | FACT: Stale comments in the RTL | Chú thích cũ trong RTL | fix |
| F-54 | Observation | section 10.2.2 (line 1218), TBD-009 (line 3332) | FACT: LMS and LM-OTS codes are now assigned, so TBD-009 can close | Mã LMS và LM-OTS đã được cấp, có thể đóng TBD-009 | fix |
| F-58 | Observation | section 8 (line 960), section 14.2.2 (line 3018), section 13 (line 2918), DEC-018 (line 3309), section 10.4 (line 2646) | FACT: Port existence and stale statements | Sự tồn tại của port và các câu đã cũ | fix |

## 18. Integration effort and bring-up / Công sức tích hợp và bring-up

**EN.** F-01 is fixed (2026-12-26): the resets are synchronized inside the IP. F-53 is fixed (2026-12-26): the SoC connects AWPROT and ARPROT and ties `i_protect_en` and `i_slverr_en` to 1.

**VI.** F-01 đã sửa (2026-12-26): reset được đồng bộ bên trong IP. F-53 đã sửa (2026-12-26): SoC nối AWPROT, ARPROT và đặt `i_protect_en`, `i_slverr_en` bằng 1.

## 19. Market position / Vị thế thị trường

**EN.** FACT: KiviPQC-DSA, listed by [Lattice](https://www.latticesemi.com/products/designsoftwareandip/intellectualproperty/ipcore/ipcores06/kivipqc-dsa-tiny) and [Microchip](https://www.microchip.com/en-us/products/fpgas-and-plds/ip-core-tools/kivipqc-dsa), covers ML-DSA only and claims timing protection. [ePrint 2025/009](https://eprint.iacr.org/2025/009.pdf) reports a power attack on Adams Bridge, the ML-DSA block of Caliptra (search summaries, 2026-12-23). INFERENCE: this IP is broader, but buyers will ask for leakage results.

**VI.** FACT: KiviPQC-DSA (Lattice, Microchip) chỉ có ML-DSA và công bố chống tấn công thời gian; ePrint 2025/009 nêu một tấn công công suất lên Adams Bridge của Caliptra (tóm tắt tìm kiếm, 2026-12-23). INFERENCE: IP này rộng hơn, nhưng khách hàng sẽ hỏi kết quả đo rò rỉ.

## 20. Actions / Hành động

**EN.** Settle the specification questions first, then fix the RTL with a failing test for each bug.

**VI.** Chốt các câu hỏi về đặc tả trước, sau đó sửa RTL, mỗi bug có một test fail trước khi sửa.

| Priority | Action | Owner |
|---|---|---|
| P0 | Settle PB-51 to PB-54 before the RTL fixes, because they define the expected result | specification |
| P0 | Settle PB-55, F-51, F-52 and F-55 (F-53 is fixed in the RTL, DEC-077) | specification |
| P1 | Close TBD-009 with RFC 9858; decide TBD-012 (TBD-015 and TBD-016 are closed, DEC-072 and DEC-078) | specification |
| P1 | Correct F-56 to F-58 | specification |
| P0 | Confirm and commit the fixes of PB-01 to PB-06 (in the working tree) | RTL |
| P0 | Keep `tests/top/tb_top_rev.sv` (the six directed tests) in the regression | verification |
| P0 | Fix PB-07 to PB-12, F-01 to F-03 | RTL |
| P0 | Produce lint, CDC/RDC, synthesis and STA evidence (F-04) | implementation |
| P1 | Fix PB-13 to PB-15, F-07, F-09 | RTL |

## 21. Consistency matrix / Ma trận nhất quán

**EN.** One row per requirement; the file is `matrix.csv`.

**VI.** Mỗi yêu cầu một dòng; dữ liệu nằm trong `matrix.csv`.

| Requirement | RTL module | RTL location | Test | Status | Finding |
|---|---|---|---|---|---|
| REQ-FUNC-001 | m_vlsit_dsig_ec | rtl/m_vlsit_dsig_top.sv:1284 | TEST-001 | match | - |
| REQ-FUNC-002 | m_vlsit_dsig_ec;m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:492 | TEST-002 | mismatch | PB-12, F-57: form 1 on Ed25519ctx runs as pure |
| REQ-FUNC-003 | m_vlsit_dsig_ec;m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:492 | TEST-003 | mismatch | PB-12: form 1 on Ed448 runs as pure |
| REQ-FUNC-004 | m_vlsit_dsig_ec | rtl/m_vlsit_dsig_top.sv:1284 | TEST-004 | mismatch | PB-03: prehash form |
| REQ-FUNC-005 | m_vlsit_dsig_ec | rtl/m_vlsit_dsig_top.sv:1284 | TEST-005 | mismatch | PB-03: prehash form |
| REQ-FUNC-006 | m_vlsit_dsig_lat | rtl/m_vlsit_dsig_top.sv:1370 | TEST-006 | match | - |
| REQ-FUNC-007 | m_vlsit_dsig_hbs | rtl/m_vlsit_dsig_top.sv:1454 | TEST-007 | match | - |
| REQ-FUNC-008 | m_vlsit_dsig_hbs | rtl/m_vlsit_dsig_top.sv:1454 | TEST-008 | match | vectors partly not independent, see F-54 |
| REQ-FUNC-009 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:462 | TEST-009 | match | - |
| REQ-FUNC-010 | m_vlsit_dsig_ctl;m_vlsit_dsig_ec | rtl/m_vlsit_dsig_ctl.sv:506 | TEST-010 | mismatch | PB-03, PB-12 |
| REQ-FUNC-011 | m_vlsit_sha_eng;m_vlsit_dsig_harb | rtl/m_vlsit_dsig_top.sv:1572 | TEST-011 | match | - |
| REQ-FUNC-012 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:843 | TEST-012 | match | F-08 is hardening |
| REQ-FUNC-013 | m_vlsit_dsig_ec | rtl/m_vlsit_dsig_top.sv:1284 | TEST-040 | match | - |
| REQ-REG-001 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:462 | TEST-013 | match | - |
| REQ-REG-002 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:870 | TEST-014 | match | - |
| REQ-REG-003 | m_vlsit_csr_dsig | rtl/m_vlsit_dsig_top.sv:637 | TEST-015 | match | - |
| REQ-IF-001 | m_vlsit_csr_dsig | rtl/m_vlsit_dsig_top.sv:637 | TEST-016 | match | - |
| REQ-IF-002 | m_vlsit_dsig_axi | rtl/m_vlsit_dsig_axi.sv:166 | TEST-017;TEST-033 | mismatch | PB-11, PB-14, PB-15 |
| REQ-IF-003 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:882 | TEST-018 | mismatch | PB-08 |
| REQ-IF-004 | m_vlsit_dsig_axi | rtl/m_vlsit_dsig_axi.sv:201 | TEST-019 | mismatch | PB-06: request before the buffer is readable |
| REQ-IF-005 | m_vlsit_dsig_buf | rtl/m_vlsit_dsig_buf.sv:187 | TEST-020;TEST-033 | mismatch | PB-13, F-02 |
| REQ-CLK-001 | m_vlsit_csr_sync | rtl/m_vlsit_dsig_top.sv:639 | TEST-021 | not verified | F-04: no CDC tool run |
| REQ-RESET-001 | all | rtl/m_vlsit_dsig_top.sv:995 | TEST-021 | mismatch | F-01 |
| REQ-RESET-002 | all | rtl/m_vlsit_dsig_top.sv:995 | TEST-021 | match | - |
| REQ-PARAM-001 | m_vlsit_dsig_top | rtl/m_vlsit_dsig_top.sv:334 | TEST-022 | mismatch | F-03 |
| REQ-PARAM-002 | m_vlsit_dsig_top | rtl/m_vlsit_dsig_top.sv:391 | TEST-022 | match | - |
| REQ-ERR-001 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:518 | TEST-023 | mismatch | PB-04 |
| REQ-ERR-002 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:790 | TEST-023 | match | - |
| REQ-SEC-001 | m_vlsit_dsig_key | rtl/m_vlsit_dsig_top.sv:906 | TEST-024 | match | - |
| REQ-SEC-002 | m_vlsit_dsig_ec;m_vlsit_dsig_lat | rtl/m_vlsit_dsig_top.sv:1284 | TEST-025 | mismatch | F-56: rejection loop |
| REQ-SEC-003 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:631 | TEST-026 | mismatch | PB-01 |
| REQ-SEC-004 | m_vlsit_dsig_ec;m_vlsit_dsig_lat | rtl/m_vlsit_dsig_top.sv:1286 | TEST-027 | not verified | F-04: no leakage assessment found |
| REQ-SEC-005 | m_vlsit_dsig_lat | rtl/m_vlsit_dsig_lat.sv:597 | TEST-028 | mismatch | F-51: 32769 cycles |
| REQ-SEC-006 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:891 | TEST-029 | match | - |
| REQ-SEC-007 | m_vlsit_dsig_rng;m_vlsit_dsig_drbg | rtl/m_vlsit_dsig_drbg.sv:174 | TEST-030 | mismatch | PB-02, PB-09, PB-10 |
| REQ-SEC-008 | m_vlsit_dsig_ctl | rtl/m_vlsit_dsig_ctl.sv:732 | TEST-041 | mismatch | PB-05, PB-07 |
| REQ-PERF-001 | engines | rtl/m_vlsit_dsig_top.sv:1284 | TEST-031 | match | cycle counts only; 100 MHz unproven, F-04 |
| REQ-PERF-002 | engines | rtl/m_vlsit_dsig_top.sv:1284 | TEST-031 | match | cycle counts only; 100 MHz unproven, F-04 |
| REQ-PPA-001 | m_vlsit_dsig_top | rtl/m_vlsit_dsig_top.sv:1572 | TEST-032 | not verified | F-04, F-59 |
| REQ-RTL-001 | all | rtl/m_vlsit_dsig_top.sv:334 | TEST-032 | not verified | F-04: no lint log |
| REQ-VER-001 | all | rtl/m_vlsit_dsig_top.sv:334 | TEST-032 | not verified | F-05: regression not rerun in this review |

## 22. Evidence appendix / Phụ lục bằng chứng

**EN.** What was not checked:

- Only PB-01 to PB-06 were simulated (Verilator 5.055, nine runs of one directed testbench with RFC 6979, RFC 8032 and RFC 7748 references). No lint, synthesis or formal run was made; the results in verification/docs are claims of the project and were not reproduced.
- The generated CSR body and the program ROMs were checked by hash, port or search, not line by line; the engine programs were read in their Python sources. The hash cores of 019 are outside this review.
- No leakage measurement exists, so the strength of the masking was not assessed.
- The multiple-driver hits of the deep-check script on the CSR are false: the registers sit in separate generate branches.
- The o_alarm direction hit of the cross-check script is a parsing effect: port and table both say output.
- Waveform source blocks (lines 1365 to 2629) and the block diagram source were not reviewed.
- Standards were compared from knowledge of their content, except RFC 9858, which was read online on 2026-12-23. Clause numbers are those the specification cites.
- The market comparison is a single short search (see REVIEW_DSIG_IMPL.md chapter 19).

**VI.** Chỉ mô phỏng PB-01 đến PB-06 và cả sáu đều được xác nhận; chưa chạy lint, tổng hợp hay formal; các kết quả trong verification/docs là số liệu của dự án, chưa được kiểm chứng lại.
