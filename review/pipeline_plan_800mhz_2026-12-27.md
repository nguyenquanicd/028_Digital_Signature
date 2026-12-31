# Plan: digital signature IP at an 800 MHz core clock

Status: **D1 to D4 and the parameter approved by the user on 2026-12-27.** Progress: section 9. Date: 2026-12-27. Related: DEC-079 (800 MHz, no named library), DEC-083 (parameter), TBD-033.

## 1. Summary

- The RTL does too much work in one cycle for 800 MHz (1.25 ns): 9 of the 12 measured blocks have more than 20 gate levels in one path.
- Recommended method: **multi-cycle execution**. Each engine still runs one instruction at a time, but an instruction takes several short cycles. No forwarding, no hazards, and the engine programs in the ROMs do not change.
- The operations take about 2 to 7 times as many cycles, but the clock is 8 times faster. By estimate every operation stays inside its time limit and is faster in milliseconds than today at 100 MHz. (Measured after step 2: the elliptic-curve operations take about the same milliseconds as today, and P-521 up to 6 percent more; section 9.2.)
- A parameter `PARA_PIPE` selects the behavior: 0 is the RTL of today, 1 is the 800 MHz version (section 2.1).
- No library is named, so nothing here proves 800 MHz. The plan reduces every path to a gate-level budget; timing analysis by the integrator is the proof.

## 2. Decisions

| ID | Question | Decision | State |
|---|---|---|---|
| D1 | What must run at 800 MHz? | The whole core | Decided by the user, 2026-12-27 |
| D4 | Keep today's single-cycle RTL? | Yes: a parameter configures the pipeline | Decided by the user, 2026-12-27 |
| D2 | Reference of the performance limits | One set per value of the parameter. `PARA_PIPE` 0: the limits of today (100 MHz, 5,000,000 cycles for verification, 1,000,000 for elliptic-curve signing and key agreement). `PARA_PIPE` 1: the same milliseconds at 800 MHz (40,000,000 and 8,000,000 cycles) | Approved by the user, 2026-12-27 |
| D3 | The SHA-2 round needs two cycles, and the cores belong to 019 | SHA-2 cores of this IP's own inside 028, used only when `PARA_PIPE` is 1. With 0 the cores of 019 stay in use. 019 is not changed. Keccak of 019 serves both values | Approved by the user, 2026-12-27 |

### 2.1 The parameter

| Item | Definition |
|---|---|
| Name | `PARA_PIPE`, on `m_vlsit_dsig_top`, passed to every block that has a long path |
| Legal values | 0 or 1; any other value stops elaboration, as for the other options |
| 0 (default) | Today's RTL, cycle for cycle. For low clock frequencies, smallest number of cycles |
| 1 | Multi-cycle execution of section 4, for the 800 MHz target |
| Results | The same signatures, verdicts, error flags and register map for both values |
| `PARA_PIPE_ROM` | Stays for `PARA_PIPE` 0. With `PARA_PIPE` 1 the fetch cycle is always present, so `PARA_PIPE_ROM` 1 together with `PARA_PIPE` 1 stops elaboration |

One switch for the whole IP is used instead of one per block. The clock is common, so one block left at 0 would hold back the whole core, and five separate switches would make 32 combinations to verify.

The default stays 0 so that existing users and the existing regression see no change. **The 800 MHz build must set `PARA_PIPE` to 1.**

How 0 stays unchanged: each block selects the two versions with generate blocks. After every step the build with 0 must give the same cycle counts as today, and an equivalence check of the changed blocks against the present RTL is tried with yosys where it can read them.

## 3. Where the time goes

Gate levels of the longest path between flip-flops or ports. Two synthesis recipes were run; each value is the lower of the two. Details and limits: `../verification/docs/DEPTH_BLOCKS.md`.

| Block | Levels | Path | Location |
|---|---:|---|---|
| Lattice engine | 157 | ROM, register read, 32 x 32 product, three folds and two subtractions modulo q, register write | `rtl/m_vlsit_dsig_lat.sv` 293-309, 334-344 |
| Hash-based engine | 113 (one recipe only) | register read to register write; the 32 x 32 product, the table read and the byte alignment are candidates | `rtl/m_vlsit_dsig_hbs.sv` 303, 667, 808 |
| Control block | 69 | length and end-address checks to the error flags | `rtl/m_vlsit_dsig_ctl.sv` 703-728 |
| SHA-512 core (019) | 49 | one round: constant, five-input sum, working registers | `m_vlsit_sha_core512.sv` |
| Hash feeder | 42 | digest counter to the digest register (byte alignment) | `rtl/m_vlsit_dsig_hfeed.sv` |
| SHA-256 core (019) | 41 | one round | `m_vlsit_sha_core256.sv` |
| AXI4 port | 33 | end address of a burst to the state register | `rtl/m_vlsit_dsig_axi.sv` 190-197 |
| Key block | 22 | time-out counter to the state register | `rtl/m_vlsit_dsig_key.sv` |
| Random block | 21 | next state | `rtl/m_vlsit_dsig_rng.sv` |
| Buffer | 10 | without the memory itself | `rtl/m_vlsit_dsig_buf.sv` |
| Keccak core (019) | 10 | one round | `m_vlsit_sha_keccak.sv` |
| Hash arbiter | 4 | multiplexer; in series with the feeder and the hash sequencer | `rtl/m_vlsit_dsig_harb.sv` |
| Multiplier, elliptic-curve engine, hash sequencer, CSR | not measured | The tool did not finish or could not read them | `rtl/m_vlsit_dsig_mmul.sv` 61-67, `rtl/m_vlsit_dsig_ec.sv` 471-502 |

Building blocks measured alone: 32-bit adder 18, 64-bit adder 22, 145-bit adder 28, 24 x 24 product 39, 32 x 32 product 42, 64 x 64 low product 45, 32-entry register read 5.

The numbers are per block. A path that crosses blocks is the sum: hash feeder, arbiter and hash sequencer are connected without a register between them.

**Stage budget:** at most 20 levels per cycle including the register read and write multiplexers; a 64-bit adder alone in its cycle (22) is the one exception. This is a working limit, not a timing guarantee.

## 4. Changes per block with `PARA_PIPE` 1

### 4.1 Lattice engine (`m_vlsit_dsig_lat`)

1. Split execution into fetch, read, execute and write: 4 cycles per instruction instead of 1. ROM output and operands get registers (`reg_ins` exists already).
2. `MULQ`: the operands are smaller than q, so a 23 x 23 product is enough. Two cycles for the product, three for the folds and one for the last subtractions: 6 cycles, 5 extra.
3. `ADDQ`, `SUBQ`: one extra cycle for the correction.
4. Word memory: registered address and registered data, 2 extra cycles per `LW`. At 128 KiB it needs a compiled memory, probably in banks.
5. Divider: compute the subtraction once and use it for both the test and the result (it is written twice today).
6. Clearing stays at one word per cycle, inside the 33,000-cycle limit of REQ-SEC-005.

### 4.2 Elliptic-curve engine (`m_vlsit_dsig_ec`, `m_vlsit_dsig_mmul`)

1. Same four-phase execution. The fetch cycle exists as `PARA_PIPE_ROM` and is always present with `PARA_PIPE` 1.
2. Modular add and subtract on 576 bits: 72-bit segments with both carry cases, then carry selection, then the same for the correction: 5 extra cycles.
3. Montgomery multiplier: about 8 cycles per 64-bit digit instead of 1. One digit needs a x b, then the quotient digit, then quotient x m, each depending on the previous one.
4. The two 64 x 576 multiplier arrays are then never busy in the same cycle, so with `PARA_PIPE` 1 one array can serve both. The multiplier is 504,247 generic cells today, so this is the largest area saving of the plan; the size of the saving is to be measured.
5. Byte alignment (`f_conv`), the 72-byte shifts and the most-significant-bit search (`f_msb`) get their own cycle.
6. Every added cycle is fixed and does not depend on data (REQ-SEC-002).

### 4.3 Hash path (`m_vlsit_dsig_hbs`, `m_vlsit_dsig_hfeed`, `m_vlsit_dsig_harb`, `m_vlsit_dsig_hseq`)

1. Hash-based engine: four-phase execution; the product takes 3 cycles; `HREG` and the table read one more.
2. Feeder: register the aligned word before it is sent, and the digest byte position before the write.
3. Register stage with valid and ready in both directions between arbiter and sequencer. The interface already has this handshake.
4. Sequencer: byte insertion into the 1344-bit block, padding and output selection each get their own cycle.
5. SHA-2 cores of 028 (D3): constant plus message word computed one cycle ahead, and a round in two cycles. Keccak stays as it is.

### 4.4 Control, buses and memories

1. Control block: the checks run over 3 cycles (lengths, end addresses, decision). The inputs are already held in registers. `ENUM_ST_CHECK` lasts 3 cycles; no state is added. Wipe comparisons are computed one cycle ahead.
2. AXI4 port: end address and the range check in two cycles; one more cycle of latency for each burst, no loss of data rate.
3. Buffer: registered address and data. The engines wait for the valid signal of the buffer; the AXI4 path and the register window must be checked for a fixed-latency assumption.
4. Key block: time-out compare registered, one cycle later.
5. CSR: generated code, not edited by hand. Measure first; if it is too slow, the change goes to the generator. Use the asynchronous build (`PARA_CSR_ASYNC` 1).

## 5. Estimated performance with `PARA_PIPE` 1

Method: executed instructions were counted with the instruction-level models of this project, then the extra cycles of section 4 were added to the measured cycles. For the elliptic-curve engine the same method without extra cycles matches the measured cycles within 4 percent. These are estimates until the RTL is simulated.

| Operation | Cycles today | At 100 MHz | Cycles planned | At 800 MHz | Limit |
|---|---:|---:|---:|---:|---:|
| Ed25519 verify | 173,650 | 1.7 ms | 1.08 M | 1.4 ms | 50 ms |
| Ed448 sign | 436,818 | 4.4 ms | 2.94 M | 3.7 ms | 10 ms |
| P-256 sign | 143,256 | 1.4 ms | 0.90 M | 1.1 ms | 10 ms |
| P-521 sign | 489,795 | 4.9 ms | 3.43 M | 4.3 ms | 10 ms |
| P-521 verify | 929,469 | 9.3 ms | 6.55 M | 8.2 ms | 50 ms |
| ML-DSA-87 verify | 1,414,030 | 14.1 ms | 5.28 M | 6.6 ms | 50 ms |
| ML-DSA-87 sign (one vector) | 7,172,254 | 71.7 ms | 31.3 M | 39 ms | reported only |
| SLH-DSA-SHA2-256f verify | 4,632,591 | 46.3 ms | 9.9 M to 14.2 M | 12 to 18 ms | 50 ms |

The SLH-DSA row assumes that everything except the instructions becomes 2 to 3 times slower. ML-DSA instruction counts come from a different message than the measured vector, so these two rows are less exact.

## 6. Order of work

Each step ends with its own tests before the next one starts. In every step the tests run with `PARA_PIPE` 1, and with 0 to show that nothing changed.

| Step | Work | Done when |
|---|---|---|
| 0 | Specification text for `PARA_PIPE` (REQ-PERF, sections 7, 8, 10, 13, 14), the parameter and its elaboration checks in the top | You approve the text; elaboration tests pass |
| 1 | Lattice engine | All lattice vectors pass with unchanged results; every path within the budget; cycles near section 5 |
| 2 | Multiplier, then elliptic-curve engine | Multiplier vectors, all curve vectors, key agreement and blinding tests pass; cycle count independent of the key |
| 3 | Hash path in 028 | Hash, hash-based and random-block vectors pass, with stalls on the new register stage |
| 4 | Control block, AXI4, buffer, key block | Phase 1 tests, abort and clear in every phase, AXI4 protocol checks pass |
| 5 | SHA-2 cores of 028 (D3) | Hash vectors pass with both values |
| 6 | Full regression with both values, coverage, faults, documents | Coverage not below today: line 99.65 %, expression 99.49 %, toggle 95.04 %, FSM 100 %; all listed faults caught; your G5 approval for the new RTL |

Step 1 comes first because it has the longest path and the smallest change, so it shows early whether the budget works.

## 7. Risks

| Risk | Handling |
|---|---|
| Two versions nearly double the regression time and the number of states to cover | Shared logic stays common; only the execution phases are generated twice; tests run in parallel parts |
| Gate levels are not time; the library may be slower than assumed | Ask for a trial synthesis of step 1 with the real library before step 2 |
| Abort, clear or an error arrives in the middle of a longer instruction | New directed tests for each new phase; the clearing limits stay as they are |
| Data-dependent timing slips in | Compare cycle counts over different keys for every engine |
| Large memories do not reach 800 MHz | Registered address and data, banks; the memory macro is the integrator's choice |
| More switching at 800 MHz raises power | Not estimated, because no library is named |
| Coverage falls because of the new states | Add tests in the step that adds the logic |

## 8. Not covered

No timing analysis, no area estimate for the new registers, no RTL trial. The multiplier, the elliptic-curve engine, the hash sequencer and the CSR have no measured depth; step 0 or the step of each block must measure them first.

## 9. Progress

| Step | State | Evidence |
|---|---|---|
| 0 | Done 2026-12-27 | Text approved by the user (DEC-083); 14 legal and 45 illegal parameter sets behave as specified (`run_params.py`) |
| 1 | Done 2026-12-27 | Section 9.1 |
| 2 | Done 2026-12-28 | Section 9.2 |
| 3 | Done 2026-12-28 | Section 9.3 |
| 4 | Done 2026-12-30 | Section 9.4 |
| 5 and 6 | Not started | |

### 9.1 Lattice engine

| Check | `PARA_PIPE` 1 | `PARA_PIPE` 0 |
|---|---|---|
| Gate levels (`run_depth_blocks.py`, lower of two recipes) | 20 | 157 on the RTL before the change; not measured again |
| Lattice vectors (`tb_lat`: 25, 16 pre-hash, 5 hedged) | 46 of 46 pass, 3.3 to 3.9 times the cycles | 46 of 46 pass, every cycle count as before |
| Abort at points spread over an operation (`tb_lat`) | Pass, 135 aborts | Pass |
| Random instruction programs (`tb_isa`, 40 programs, 520 stops) | 3,449 checks, 0 failed | 3,449 checks, 0 failed, 425,398 cycles as before |
| Multiplier alone (`tb_mul32`) | 201,600 checks, 0 failed | Not used |
| Equivalence with the RTL of commit 6002d1f | Not applicable | Proved (abc `cec`), see below |
| Masked build (`tb_lat` with `TB_DPA`: 25, 16 pre-hash) | 41 of 41 pass | Not run again; equivalence proved for this build too |
| Whole IP (`tb_top_pq`, 25 vectors) | 25 of 25 pass | 25 of 25 pass |

Equivalence of `PARA_PIPE` 0: every flip-flop input and every output of the engine was compared, with the flip-flops matched by name and the word memory cut to 64 words. One difference exists in a state that cannot occur (the divider state with a step count of 0: the old counter wraps, the new one stays). The same proof shows that no state of the engine leads to it.

Differences from section 4.1:

- `MULQ` takes 10 cycles instead of the planned 9, and `MULL` 6. The 32 x 32-bit product needs three register stages, and the reduction three folds and a last correction, to stay at 20 levels.
- The divider takes 2 cycles for each bit, because one 32-bit subtraction and the selection of the remainder do not fit in 20 levels together. An instruction-level test with many divisions needs about 21 percent more cycles than with 1 cycle for each bit; an ML-DSA-87 verification needs 1.3 percent more.
- The estimate of section 5 for ML-DSA-87 verification was 5.28 million cycles; the measured value is 5.29 million.

What this does not show: 20 levels is the lower of two recipes (the other one gives 91, because it builds slow adders), and no library or wire delay is included. A trial synthesis of this engine with the real library before step 2 (section 7) would show whether 20 levels is the right budget.

### 9.2 Elliptic-curve engine and multiplier

| Check | `PARA_PIPE` 1 | `PARA_PIPE` 0 |
|---|---|---|
| Gate levels, engine | 20, measured without the multiplier and the hash feeder | No number (yosys does not finish) |
| Gate levels, multiplier with 32, 64 and 128 bits | 20 for each width | No number |
| Curve vectors (`tb_ec`, 16 sets) | 509 of 509 pass | 509 of 509 pass, every total cycle count as before |
| Vectors of the RFC texts (7 sets) | 236 of 236 pass | 236 of 236 pass |
| Blinded build (`EC_DPA`, 9 sets) | 227 of 227 pass | Not run again; the RTL files of this engine are not changed |
| Cycle count independent of the key (sets ct and ctkex) | Pass, 30 and 18 vectors | Pass, 30 and 18 vectors |
| Multiplier alone (`tb_mmul`, 32, 64 and 128 bits) | 252 of 252 pass for each width | Not run again |
| Engine with the real multiplier array (set quick, 32, 64 and 128 bits) | 10 of 10 pass for each width | Not run again |
| Random instruction programs (`tb_isa`, 63 programs, with stops) | 3,521 checks, 0 failed | Not run again |
| Abort at points spread over an operation | 540 aborts, 0 failed | Not run again |
| Whole IP (`tb_top_ec`, sets quick and ecdh) | 10 of 10 and 22 of 22 without a failure; 4 of the 22 are engine-only clearing vectors that this test skips | Not run again |

The curve, RFC and blinded sets use a fast simulation model of the multiplier array (`tests/ec/ppa_model.sv`); the set quick, `tb_mmul` and the whole-IP test check the array itself.

Differences from the plan:

- The cycle counts are 7 to 8.5 times those of `PARA_PIPE` 0, more than the estimate of section 5: Ed25519 verification 1.28 instead of 1.08 million cycles, Ed448 signature 3.55 instead of 2.94, P-256 signature 1.05 instead of 0.90, P-521 signature 4.13 instead of 3.43, P-521 verification 7.84 instead of 6.55. Every operation stays inside its limit. The time at 800 MHz is about the same as today at 100 MHz; P-521 takes up to 6 percent longer.
- A signature with verify-after-sign takes 8.86 million cycles for Ed448 (11.1 ms) and 15.9 million for P-521 (19.9 ms). It contains a verification. With `PARA_PIPE` 0 the same operations take 10.9 ms and 18.8 ms, so this is not new, but it is more than the 10 ms of one signature.
- The multiplier takes 10 nd + 7 cycles for 32 and 64 bits and 12 nd + 8 for 128 bits (nd is the number of digits).

What this does not show: 20 levels is the lower of two recipes and contains no library or wire delay. The hash feeder inside the engine is part of step 3 (section 9.3).

### 9.3 Hash path

| Check | `PARA_PIPE` 1 | `PARA_PIPE` 0 |
|---|---|---|
| Gate levels: sequencer, feeder, Hash_DRBG, random block, hash-based engine | 18, 18, 19, 20, 20 | Not measured, 42, not measured alone, 21, 113 (before the change) |
| Sequencer (`tb_hseq`) and extended hash test (`tb_hash_ext`) | 493 of 493 vectors, 155 jobs pass | The same |
| Feeder (`tb_hfeed`) | 500 of 500 pass with 34,628 stops; wide build 400 of 400 with 599,614 stops | 500 of 500 pass |
| Hash_DRBG (`tb_rng_drbg`), health test forced to fail, aborts | 38, 6 and 1,164 checks, 0 failed | 38 and 6 checks, 0 failed |
| Hash-based vectors (`tb_hbs`: SLH-DSA 56, LMS 50, XMSS 32, pre-hash 12, RFC 8554 3) | 153 of 153 pass, 1.24 to 1.53 times the cycles for valid signatures | 153 of 153 pass |
| Aborts in hash-based operations | 19 vectors pass | Not run again; the RTL file is not changed |
| Random instruction programs (`tb_isa`, hash-based engine) | Pass, with stops | Not run again |
| Engines on the new hash path | Lattice 46 of 46, 16 curve sets 509 of 509 | Not run again; the RTL files are not changed |
| Elliptic-curve engine, 10 sets with the values taken from the RFC texts | 310 of 310 pass | Not run again; the RTL file is not changed |
| Elliptic-curve engine with blinding (`run_ec.py` with `EC_DPA=1`), 9 sets | 227 of 227 pass | Not run again; the RTL file is not changed |
| Whole IP | Hash-based 19 of 19, lattice 25 of 25, deterministic ECDSA with Hash_DRBG and blinding 26 of 26, quick curve set 10 of 10 | Hash-based 19 of 19, review tests 1 and 9 pass |

Differences from section 4.3:

- The padding is built inside the sequencer instead of using the padder of 019, which has 33 levels with its inputs. The padder is still used with `PARA_PIPE` 0.
- The register stage between arbiter and sequencer became an output register in each feeder and an input register in the sequencer. The arbiter itself is not changed.
- The 888-bit additions of the Hash_DRBG take 12 bits per cycle.
- SLH-DSA-SHA2-256f verification takes 5.9 million cycles, less than the 9.9 to 14.2 million of section 5. The two-cycle SHA-2 cores of step 5 are not included yet.

After the tests of the engines, the sequencer, the feeder and the Hash_DRBG were edited once more to follow the RTL rules (comments, defaults, order of statements). yosys proved that each of the three edited files is equivalent to the tested one. The Hash_DRBG was then changed again, because the measurement of the whole random block found paths of 22 and 21 levels (counter minus 1, last-segment compare). Its own tests (38, 6 and 1,164 checks) and two deterministic ECDSA vectors on the whole IP were run on the final file; the 26 vectors on the whole IP in the table ran before this last change.

What this does not show: the SHA-2 cores of 019 (41 and 49 levels) still set the longest path of every SHA-2 hash; they are replaced in step 5. The limits of the measurement are those of section 9.1.

### 9.4 Control block, buses, buffer and key block

| Check | `PARA_PIPE` 1 | `PARA_PIPE` 0 |
|---|---|---|
| Gate levels: control block, AXI4 port, buffer, key block (`run_depth_blocks.py`, lower of two recipes) | 20, 17, 10, 19 (control block 19 before DEC-086) | 69, 33, 10, 22 (before the change) |
| Gate levels of the CSR, asynchronous build (generated RTL, not changed) | 14 for CLK-CORE, 9 for CLK-APB | The same RTL |
| Equivalence of ctl, axi, buf and key with the RTL before the step (yosys) | Not applicable, new structure | Proven for the four blocks |
| Phase 1 (`run_regress.py`, 200 random operations, seeds 1 to 3) | 9 of 9 runs pass, 28,100 to 36,186 checks | 9 of 9 runs pass, 28,013 to 34,377 checks |
| `tb_axi`, `tb_key_rng` | 10,562 and 2,232 checks pass | 10,562 and 2,232 checks pass |
| `tb_top_if`; `tb_top_cfg` with 2 seeds; `tb_top_sys`; `tb_top_err` | 490,883; 2,785 and 2,794; 57; 27 checks pass | 329,744; 2,785 and 2,794; 57; 27 checks pass |
| `tb_top_rev`, one clock | Tests 1, 7, 9 to 12, 14, 18 and 19 pass | Tests 10 and 19 pass |
| `tb_top_rev`, asynchronous APB port | Clock ratio 600/800: tests 9, 10, 16 and 19 pass | Test 10 passes |
| Whole IP with vectors | Curves 10 of 10, ECDH 22 of 22, lattice 25 of 25, hash-based 19 of 19 | Not run again; the changed blocks are equivalent |
| Faults put into the changed statements | Not run | 11 of 11 found (M02, M05, M08, M09, M51 to M54 in phase 1; M36, M66, M77) |
| Legal and illegal parameter sets (`run_params.py`) | 14 legal, 45 illegal, 46 hash core sets, 0 failed | The same run |
| Lint (Verilator, three builds) | 0 errors; 87, 80 and 143 warnings, as before the step | 0 errors; 159, 152 and 236 warnings, as before the step |

The phase 1 runs were made before the last edits of the RTL. In the control block, the buffer and the key block these edits changed only comments.

Two findings of the runs:

- With the asynchronous APB port a second command never reaches the control block within the 10 cycles of `ENUM_ST_CHECK`, because the next write waits for the acknowledge of the first. The abort in that state is therefore tested with one clock only.
- A clear followed at once by an abort can meet the end of a key agreement. The abort then stopped the wipe run: busy fell while the secret was still in the buffer, and only the next clear wiped it. The RTL behaved so before this step, and the specification allowed it. The user chose on 2027-01-01 to change it for both values (DEC-086): an abort does not stop the wipe. This is the only difference of `PARA_PIPE` 0 from the RTL before the step; the equivalence in the table was proven before this change. Without key agreement (`PARA_KEX_WIPE` 0) the control block is still proven equivalent to it. The counts of phase 1 and the depth of the control block in the table are those after the change.

Differences from section 4.4:

- `ENUM_ST_CHECK` lasts 10 cycles, not 3. The length of an HSS signature is a sum of products of values from tables, and every length then goes into an addition and a compare. With fewer stages the block had 23 to 29 levels.
- An abort during these 10 cycles is taken in `ENUM_ST_CHECK` and goes to `ENUM_ST_CLEAR`; no key is requested and no engine starts.
- The range check of an AXI4 burst takes 3 more cycles, not 1. The data rate of a write burst is the same; every beat of a read takes one more cycle, because the read request of the buffer has a register.
- The read of the register window has no extra register, because a CSR read with one clock depends on its fixed latency.
- The CSR did not need a change of the generator.

The target of the APB clock is 600 MHz since 2026-12-29 (DEC-085). The XMSS^MT sets with 6 or more layers have a limit of 120 ms with `PARA_PIPE` 0 (DEC-084); all 12 sets were measured with both values.

What this does not show: the SHA-2 cores (41 and 49 levels) are the work of step 5. The memory macro of the buffer has no delay in this measurement, and there is no result with a cell library.
