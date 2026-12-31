# Mutation run of the phase 1 testbench

Bugs injected into copies of the RTL (the delivered RTL is unchanged). CAUGHT = a failed check or assertion other than an
OPEN-n check (decision of the designer pending) or a run that did not finish.

Caught 56 of 56. M12, M14, M16, M18, M45, M48, M49, M55 were run again on 2026-12-26 after the corrections of PB-07 and PB-08 (patterns of M12, M16, M45 and M55 adapted to the RTL) (pattern corrected or test added); B01 to B10 were run again on 2026-12-26 after the correction of F-02 (pattern of B10 adapted); B05 and M45 were run again on 2026-12-26 after the corrections of PB-13 and DEC-075 (patterns adapted); M02, M05, M08, M09 and M51 to M54 were run again on 2026-12-29 after step 4 of the pipeline plan (patterns adapted); M12, M44, M45, M48, M50 and the new M56 were run on 2027-01-01 with the change of DEC-086 (pattern of M12 adapted); the others come from the previous full run.

| ID | Requirement broken | Result | Failed checks | Assertion failures | First failure |
|---|---|---|---:|---:|---|
| M01 | REQ-REG-001 effective enable bit ignored | CAUGHT | 29 | 4 | ASSERT FAIL @38285000: REQ-REG-001 SVA-004 an engine starts only for an enabled algorithm |
| M02 | DEC-038 priority of the checks | CAUGHT | 8 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: err flags of a failing check (ERR table, DEC-038) got=0x00000004 expecte |
| M03 | DEC-032 curve and hash pairing | CAUGHT | 252 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: no error flag on a passing operation got=0x00000004 expected=0x00000000 |
| M04 | ERR-003 HSS level count 1 to 8 | CAUGHT | 8 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: no error flag on a passing operation got=0x00000004 expected=0x00000000 |
| M05 | ERR-006 region fits the buffer | CAUGHT | 33 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: no error flag on a passing operation got=0x00000020 expected=0x00000000 |
| M06 | DEC-031 random nonce only when selected | CAUGHT | 6 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: random block start count (DEC-031) got=0x00000001 expected=0x00000000 |
| M07 | ERR-010 mismatch sets the fault alarm | CAUGHT | 7 | 2 | ASSERT FAIL @780415000: ERR-010 verify-after-sign mismatch sets the fault alarm |
| M08 | DEC-033 cnt_ops counts accepted starts | CAUGHT | 173 | 0 | [TEST-013 REQ-REG-001 ERR-001 start with IP and algorithm enable bits]: cnt_ops unchanged by a failing check (DEC-033) got=0x00000001 expected=0x00000000 |
| M09 | REQ-SEC-006 log lock freezes the counters | CAUGHT | 2 | 3 | ASSERT FAIL @1629325000: DEC-033 REQ-SEC-006 counters stop after the log lock |
| M10 | ERR-011 lock violation sets the alarm | CAUGHT | 3 | 1 | ASSERT FAIL @947285000: ERR-011 lock violation sets the error and the alarm together |
| M11 | DEC-030 hybrid policy Ed25519 valid | CAUGHT | 24 | 0 | [TEST-013 REQ-REG-001 ERR-001 start with IP and algorithm enable bits]: sts.sigok of a verification (OP-004, DEC-030) got=0x00000000 expected=0x00000001 |
| M12 | REQ-SEC-005 abort clears the secrets | CAUGHT | 2 | 1 | ASSERT FAIL @1511235000: FSM-01 state transitions follow the table of section 10.1 |
| M13 | section 14.2 engine group of ML-DSA | CAUGHT | 142 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: engine group 0 start count got=0x00000001 expected=0x00000000 |
| M14 | REQ-SEC-005 CLEAR waits for the cleared level | CAUGHT | 387 | 5 | ASSERT FAIL @22775000: REQ-SEC-005 SVA-005 secrets are zero when ENUM_ST_CLEAR ends |
| M15 | ERR-009 key timeout ends the operation | CAUGHT | 4 | 0 | [TEST-030 REQ-SEC-007 ERR-008 ERR-009 key and entropy timeouts]: only keytmo is set (ERR-009) got=0x00000000 expected=0x00000100 |
| M16 | a result raises the done event | CAUGHT | 152 | 0 | [TEST-013 REQ-REG-001 ERR-001 start with IP and algorithm enable bits]: operation did not complete (timeout) |
| M17 | OP-004 sigok is the verification result | CAUGHT | 147 | 0 | [TEST-013 REQ-REG-001 ERR-001 start with IP and algorithm enable bits]: sts.sigok of a verification (OP-004, DEC-030) got=0x00000000 expected=0x00000001 |
| M18 | section 10.1 clear command enters ENUM_ST_CLEAR | CAUGHT | 1 | 0 | [TEST-028 REQ-SEC-005 OP-006 clearing of the secret state]: dsig_cmd.clr clears the key words within 100 clocks (S18, OP-006) |
| M19 | DEC-035 unused encoding sets the fault alarm | CAUGHT | 9 | 0 | [TEST-023 DEC-035 recovery of an unused state encoding]: alarm.fault set by an unused state encoding (DEC-035) got=0x00000000 expected=0x00000001 |
| M20 | ERR-008 entropy timeout sets rngfail | CAUGHT | 2 | 1 | ASSERT FAIL @824195000: ERR-008 entropy timeout sets the random-source alarm |
| M21 | DEC-031 random only for hedged ML-DSA | CAUGHT | 4 | 0 | [TEST-023 REQ-FUNC-001 to 008 OP-002 OP-003 OP-004 flows of the control block]: random block start count (DEC-031) got=0x00000001 expected=0x00000000 |
| M22 | ENUM_ST_VAS after signing | CAUGHT | 76 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: verify-after-sign start count (ENUM_ST_VAS) got=0x00000000 expected=0x00 |
| M23 | REQ-REG-002 lock request latches the lock | CAUGHT | 13 | 0 | [TEST-014 REQ-REG-002 ERR-011 DEC-034 lock of the algorithm enables]: dsig_lock.locked is 1 and req reads 0 got=0x00000000 expected=0x00000100 |
| M24 | section 6.4 injection acts on the rising edge | CAUGHT | 2 | 0 | [TEST-018 REQ-IF-003 interrupt mask, injection, clear, alarm]: the injection bit held at 1 does not raise the event again got=0x00000004 expected=0x00000000 |
| M25 | section 6.4 the mask of the events | CAUGHT | 3 | 5 | ASSERT FAIL @31725000: 6.4 irq_sts is the raw event masked by the enable |
| M26 | section 6.4 the alarm is not maskable | CAUGHT | 5 | 5 | ASSERT FAIL @780425000: 6.4 o_alarm high for fault or lock violation |
| M27 | ERR-002 signing not built | CAUGHT | 50 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: err flags of a failing check (ERR table, DEC-038) got=0x00000000 expecte |
| M28 | ERR-003 prehash digest length of ML-DSA | CAUGHT | 23 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: err flags of a failing check (ERR table, DEC-038) got=0x00000000 expecte |
| M29 | REQ-SEC-005 abort in ENUM_ST_RNG | CAUGHT | 7 | 0 | [TEST-028 REQ-SEC-005 S19 abort and reset during an operation]: abort in RNG: busy 0 and no result got=0x00000001 expected=0x00000000 |
| M30 | REQ-SEC-005 abort in ENUM_ST_VAS | CAUGHT | 2 | 0 | [TEST-028 REQ-SEC-005 S19 abort and reset during an operation]: abort in VAS: busy 0 and no result (signature suppressed) got=0x00000001 expected=0x00000000 |
| B01 | REQ-IF-002 byte strobes | CAUGHT | 300 | 0 | [TEST-033 TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 buffer, numbered example 1]: bus read equals the reference content |
| B02 | section 10.5 window address adds 4 | CAUGHT | 181 | 5 | ASSERT FAIL @550305000: 10.5 the window address advances by 4 after a window access |
| B03 | section 10.5 window read data are 0 while busy | CAUGHT | 1 | 0 | [TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 ERR-012 commands and writes while busy]: the window read data are 0 while busy (section 10.5) got=0x77778888 expected=0 |
| B04 | REQ-IF-002 no bus write while busy | CAUGHT | 1 | 0 | [TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 ERR-012 commands and writes while busy]: bus write while busy changed nothing |
| B05 | DEC-039 window write one cycle after the event | CAUGHT | 79 | 0 | [TEST-033 TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 buffer, numbered example 1]: example 1 step 2: bytes 28 to 31 are DD CC BB AA |
| B06 | section 10.5 window range | CAUGHT | 5 | 0 | [TEST-033 TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 buffer, numbered example 1]: example 1 step 5: window read at 0x400 returns 0 got=0x1e2d4b78 expected=0x000000 |
| B07 | section 10.5 the engines write while busy | CAUGHT | 294 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: result word in the buffer at dsig_off_res (OP-002, OP-003) |
| B08 | ERR-012 window write while busy | CAUGHT | 1 | 0 | [TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 ERR-012 commands and writes while busy]: a window write while busy sets busycmd (ERR-012) got=0x00000000 expected=0x000 |
| B09 | ERR-006 window read outside the buffer | CAUGHT | 3 | 0 | [TEST-033 TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 buffer, numbered example 1]: example 1 step 5: bufovf set got=0x00000000 expected=0x00000020 |
| B10 | section 10.5 the address advances after a read | CAUGHT | 70 | 0 | [TEST-033 TEST-017 TEST-020 REQ-IF-002 REQ-IF-005 buffer, numbered example 1]: example 1 step 3: window address becomes 0x1C got=0x00000018 expected=0x0000001c |
| M41 | REQ-FUNC-013 key agreement refused although built | CAUGHT | 67 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: no error flag on a passing operation got=0x00000002 expected=0x00000000 |
| M42 | REQ-FUNC-013 key agreement runs without the key | CAUGHT | 5 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: key block start count (ENUM_ST_KEY for sign and key generation) got=0x00000000 |
| M43 | REQ-SEC-005 the wipe uses the current offset, not the saved one | CAUGHT | 2 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: scrub: the saved result offset, not the current snapshot |
| M44 | REQ-SEC-005 the wipe stays pending after it ran | CAUGHT | 590 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: no error flag on a passing operation got=0x00000800 expected=0x00000000 |
| M45 | REQ-SEC-005 the clear command wipes also when nothing is pending | CAUGHT | 51 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: second clear: no engine start (nothing to wipe) got=0x00000001 expected=0x00000 |
| M46 | DEC-032 applied to key agreement, which has no digest | CAUGHT | 10 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: no error flag on a passing operation got=0x00000004 expected=0x00000000 |
| M47 | REQ-SEC-005 the wipe offset is not saved | CAUGHT | 6 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: scrub: the saved result offset, not the current snapshot |
| M48 | REQ-SEC-005 the wipe flag stays set after the wipe | CAUGHT | 333 | 6 | ASSERT FAIL @2987105000: ENUM_ST_KEY only for signing or key generation (10.1) |
| M49 | DEC-061 second key agreement before the clear | CAUGHT | 4 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: second key agreement before the clear: busycmd (DEC-061) got=0x00000000 expecte |
| M50 | DEC-058 the unverified signature is erased | CAUGHT | 8 | 0 | [TEST-026 REQ-SEC-003 ERR-010 verify-after-sign mismatch]: result area erased after a mismatch, neighbors unchanged (DEC-058) |
| M51 | DEC-058 every word of the signature is erased | CAUGHT | 7 | 0 | [TEST-026 REQ-SEC-003 ERR-010 verify-after-sign mismatch]: result area erased after a mismatch, neighbors unchanged (DEC-058) |
| M52 | DEC-060 signature region | CAUGHT | 108 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: err flags of a failing check (ERR table, DEC-038) got=0x00000000 expecte |
| M53 | DEC-060 public-key region, exact limit | CAUGHT | 123 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: no error flag on a passing operation got=0x00000020 expected=0x00000000 |
| M54 | DEC-060 result region of the key generation | CAUGHT | 84 | 0 | [TEST-009 TEST-010 TEST-023 REQ-FUNC-009 REQ-FUNC-010 REQ-ERR-001 errors of the check]: err flags of a failing check (ERR table, DEC-038) got=0x00000000 expecte |
| M55 | DEC-059 the result flags rise with the fall of busy | CAUGHT | 0 | 10 | ASSERT FAIL @49675000: DEC-030 edok and mlok change only at a result or clear |
| M56 | DEC-086 an abort does not stop the wipe | CAUGHT | 26 | 0 | [TEST-040 REQ-FUNC-013 REQ-SEC-005 key agreement and wipe of the shared secret]: abort during the scrub: still busy, the scrub goes on |
