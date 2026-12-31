"""Requirement coverage matrix of the digital signature IP, with the status read from the simulation logs.

Every row names the requirement or function of the specification, the tests that cover it, the checker (what is compared),
the source of the expected values and the logs that give the status. A row is PASS only when every listed log exists and
contains its pass pattern; a missing log is MISSING and a log without the pattern is FAIL. Rows with no simulation evidence
are listed with their method (inspection, not run) so that nothing is reported as passed without a log.
Usage: python coverage_matrix.py [out.md]   (default: verification/docs/COVERAGE_MATRIX.md)"""
import os
import re
import sys

V = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')).replace(chr(92), '/')
S = V + '/sim/'

# log file -> regular expression that a passing run prints (with the number of vectors or checks, so that a run that stopped
# early is not a pass)
P1 = (S + 'regress/syn_async1.log', r'SUMMARY: tests=19 failed tests=0 checks=\d+ failed checks=0\s+assertion failures: 0, assertions never exercised: 0\s+RESULT: PASS')
P1A = (S + 'regress/sim_async1_seed1.log', P1[1])
P1S = (S + 'regress/syn_async0.log', P1[1])
EC_N = {'p384full': 32, 'p521full': 32, 'ed25519': 33, 'ed448': 49, 'edvar': 68, 'det': 26, 'ct': 30, 'p256': 32, 'p384': 16, 'p521': 12, 'k256': 12, 'sha3': 33, 'ecdh': 22, 'xdh': 21, 'ctkex': 18}


def ec(s, tag='ec_final'):
    pat = r'tb_ec: %d vectors, 0 failed, 0 protocol failures\s+RESULT: PASS' % EC_N[s]
    if s == 'ct':
        pat = r'constant-time check: 30 vectors compared by algorithm and operation\s+' + pat
    if s == 'ctkex':
        pat = r'constant-time check: 18 vectors compared by algorithm and operation\s+' + pat
    return (S + '%s/%s.log' % (tag, s), pat)


def unit(u, tag, pat):
    return (S + '%s%s/run.log' % (u, tag), pat + r'\s+RESULT: PASS')


def lat(s, n):
    return (S + 'lat_%s/run.log' % s, r'tb_lat: %d vectors, 0 failed, 0 protocol failures\s+RESULT: PASS' % n)


def hbs(s, n):
    return (S + 'hbs_%s/run.log' % s, r'tb_hbs: %d vectors, 0 failed, 0 protocol failures\s+RESULT: PASS' % n)


def top(u, tag, n, what='vectors'):
    name = {'top_ec': 'tb_top_ec', 'top_pq': 'tb_top_pq', 'top_err': 'tb_top_err', 'top_sys': 'tb_top_sys'}[u]
    return unit(u, tag, r'%s: %s %s, 0 failed' % (name, n, what))


TOP_EC_Q, TOP_EC_E, TOP_EC_D, TOP_EC_DE = top('top_ec', '_fq', 10), top('top_ec', '_fe', 68), top('top_ec', '_fd', 26), \
    top('top_ec', '_fde', 20)
TOP_LAT, TOP_LATP = top('top_pq', '_fl', 25), top('top_pq', '_flp', 16)
TOP_HBS, TOP_HBSP = top('top_pq', '_fh', 19), top('top_pq', '_fhp', 12)
TOP_ERR, TOP_SYS = top('top_err', '_fr', 27, 'checks'), top('top_sys', '_fs', 57, 'checks')
KEX_P1 = (S + 'regress/kex_syn_async1.log', r'SUMMARY: tests=20 failed tests=0 checks=\d+ failed checks=0\s+assertion failures: 0, assertions never exercised: 0\s+RESULT: PASS')
KEX_P1A = (S + 'regress/kex_sim_async1_seed1.log', KEX_P1[1])
KEX_P1S = (S + 'regress/kex_syn_async0.log', KEX_P1[1])
TOP_KC, TOP_KX = top('top_ec', '_fkc', 22), top('top_ec', '_fkx', 21)
TOP_KCD, TOP_KXD = top('top_ec', '_fkcd', 22), top('top_ec', '_fkxd', 21)
AXI = unit('axi', '_final', r'tb_axi: 10562 checks, 0 failed')
REV18 = (S + 'top_rev_fr18/run.log', r'check off: AxPROT has no effect\s+status 00000000 err 00000000[^\n]*\s+RESULT: PASS')
REV18A = (S + 'top_rev_fr18a/run.log', r'check off: AxPROT has no effect\s+status 00000000 err 00000000[^\n]*\s+RESULT: PASS')
KEY = unit('key_rng', '_final', r'tb_key_rng: 2232 checks, 0 failed')
DRBG = unit('rng_drbg', '_final', r'tb_rng_drbg: 38 checks, 0 failed')
KATF = unit('rng_drbg', '_katfail', r'tb_rng_drbg: 6 checks, 0 failed')
HFEED = unit('hfeed', '_final', r'hfeed: 500 vectors, 0 failed, \d+ stops')
HSEQ = unit('hseq', '_final', r'hseq: \d+ vectors, 0 failed')
PARAMS = (S + 'final_params.txt', r'run_params: 14 legal, 45 illegal, 46 hash core sets, 0 failed\s+RESULT: PASS')


ROWS = [
    # (id, function, tests, checker, reference, [logs])
    ('REQ-FUNC-001', 'Ed25519 keygen, sign, verify, verify-after-sign', 'tb_ec ed25519 (33), tb_top_ec quick (10)',
     'result bytes, sigok, rejection of corrupted message, R, S, S = L, non-canonical A', 'RFC 8032 section 7.1',
     [ec('ed25519'), TOP_EC_Q]),
    ('REQ-FUNC-002/003', 'Ed25519ctx, Ed25519ph, Ed448 (context), Ed448ph (digest from software, ASM-023)',
     'tb_ec ed448 (49), edvar (68), tb_top_ec edvar (68, 60 run), tb_top_err', 'signature and key bytes, verify incl. bad context '
     'and dropped context, pure form -> opuns, 63-byte digest -> badlen', 'RFC 8032 sections 7.2 to 7.5',
     [ec('ed448'), ec('edvar'), TOP_EC_E, TOP_ERR]),
    ('REQ-FUNC-004/005', 'ECDSA P-256, P-384, P-521, secp256k1, hash of dsig_op.hash', 'tb_ec p256 (32), p384 (16), p521 (12), k256 (12), p384full (32), p521full (32)',
     'r and s bytes, verify, r = 0, s = n, point not on curve, BADKEY', 'RFC 6979 A.2.5 to A.2.7; textbook group law (secp256k1)',
     [ec('p256'), ec('p384'), ec('p521'), ec('k256'), ec('p384full'), ec('p521full')]),
    ('REQ-FUNC-004/005, DEC-018', 'ECDSA with SHA3-256, SHA3-384, SHA3-512 (dsig_op.hash 3 to 5), given nonce', 'tb_ec sha3 (33)',
     'verify ok, changed message rejected, r and s bytes of the signature', 'textbook group law, every signature verified by OpenSSL 3.6 when generated',
     [ec('sha3')]),
    ('REQ-FUNC-004/005', 'Deterministic ECDSA nonce RFC 6979 (ASM-024)', 'tb_ec det (26); tb_top_ec det with Hash_DRBG and blinding (26)',
     'r and s equal to RFC 6979 with no random pool; DEC-032 rejections expected at the top', 'RFC 6979 A.2.5 to A.2.7',
     [ec('det'), TOP_EC_D]),
    ('REQ-FUNC-013', 'Key agreement ECDH on P-256, P-384, P-521, secp256k1 (peer point validation, key range, shared secret x of d Q)',
     'tb_ec ecdh (22), tb_top_ec ecdh (22: shared secret through the buffer and the AXI4 port)',
     'shared secret bytes; BADPT for a point off the curve and for x + p; BADKEY for d = 0 and d = n; d = 1 and n - 1',
     'OpenSSL 3.6 (pkeyutl -derive), group law of ec_curves.py', [ec('ecdh'), TOP_KC]),
    ('REQ-FUNC-013', 'Key agreement X25519 and X448 (RFC 7748), public key from the base point, non-canonical u, bit 255, values of small order',
     'tb_ec xdh (21), tb_top_ec xdh (21)', 'result bytes of the RFC vectors (sections 5.2, 6.1, 6.2, iterated 1), random pairs, BADPT for u of small order',
     'RFC 7748, OpenSSL 3.6', [ec('xdh'), TOP_KX]),
    ('REQ-SEC-002', 'Key agreement in a time independent of the key and of the valid peer value', 'tb_ec ctkex (18) with +CT, ECDH P-256 and P-521, X25519, X448',
     'equal cycle count for 5 (ECDH) or 4 (X) very different keys per curve', 'OpenSSL 3.6', [ec('ctkex'), ec('ctkex', 'ec_final_dpa')]),
    ('REQ-SEC-004', 'Key agreement with the masking (blinded scalar of ECDH, random projective factor of X25519 and X448)',
     'tb_ec ecdh, xdh, ctkex with PARA_EN_DPA_EC; tb_top_ec ecdh and xdh with Hash_DRBG', 'results unchanged with the random pool',
     'OpenSSL 3.6, RFC 7748', [ec('ecdh', 'ec_final_dpa'), ec('xdh', 'ec_final_dpa'), TOP_KCD, TOP_KXD]),
    ('REQ-SEC-008, DEC-055', 'Wipe of the shared secret by the clear command (saved algorithm and offset; after abort, error, another operation; an abort does not stop the wipe, DEC-086)',
     'phase 1 T20 (kex build, three builds); tb_ec scrub vectors (6); tb_top_ec: after every key agreement the result area read through the AXI4 port is zero',
     'wipe run starts only when a secret is pending, with operation 5, the saved algorithm and result offset; area zero and the bytes after it unchanged',
     'section 10.2, DEC-055', [KEX_P1, KEX_P1A, KEX_P1S, ec('ecdh'), ec('xdh'), TOP_KC, TOP_KX]),
    ('DEC-057 (timing option)', 'PARA_PIPE_ROM 1: ROM output registered, results unchanged, +1 cycle per instruction',
     'tb_ec ecdh, xdh, p256, ed25519 with the option', 'same pass lines as without the option; delta of the cycle count equals the instruction count of the model (X25519 8,707, X448 15,267, ECDH P-256 24,357)',
     'model ec_isa.py', [(S + 'ec_final_pipe/ecdh.log', r'tb_ec: 22 vectors, 0 failed, 0 protocol failures\s+RESULT: PASS'),
      (S + 'ec_final_pipe/xdh.log', r'tb_ec: 21 vectors, 0 failed, 0 protocol failures\s+RESULT: PASS'),
      (S + 'ec_final_pipe/p256.log', r'tb_ec: 32 vectors, 0 failed, 0 protocol failures\s+RESULT: PASS'),
      (S + 'ec_final_pipe/ed25519.log', r'tb_ec: 33 vectors, 0 failed, 0 protocol failures\s+RESULT: PASS'),
      (S + 'pipe_delta.txt', r'pipe delta: X25519 8707 X448 15267 ECDH 24357\s+model instructions: .*\s+RESULT: PASS')]),
    ('REQ-FUNC-006', 'ML-DSA-44/65/87 keygen, deterministic and hedged signing, verify, context', 'tb_lat all (25), tb_top_pq (25), both also with PARA_PIPE 1',
     'public key and signature bytes, verify with 4 corrupted forms, verify-after-sign, word RAM zero after clear', 'OpenSSL 3.6',
     [lat('all', 25), TOP_LAT]),
    ('REQ-FUNC-006', 'HashML-DSA (pre-hash form)', 'tb_lat prehash (16), tb_top_pq (16)',
     'signature bytes, verify, other hash code of equal length -> invalid, pure form -> invalid, other length -> badlen (top)',
     "OpenSSL message-encoding 0 over M' of FIPS 204 algorithm 4", [lat('prehash', 16), TOP_LATP]),
    ('REQ-FUNC-007', 'SLH-DSA verification of the 12 sets, context; HashSLH-DSA', 'tb_hbs slh (56), prehash (12), tb_top_pq (19, 12)',
     'sigok; corrupted signature, wrong message, wrong root, context missing, other hash code, pure form', 'OpenSSL 3.6',
     [hbs('slh', 56), hbs('prehash', 12), TOP_HBS, TOP_HBSP]),
    ('REQ-FUNC-008', 'LMS/HSS and XMSS/XMSS^MT verification', 'tb_hbs lms (50), xmss (32)', 'sigok and corrupted forms',
     'signers written for the test: NOT independent (ASM-022)', [hbs('lms', 50), hbs('xmss', 32)]),
    ('REQ-FUNC-009', 'Operation masks and capability words', 'phase 1 T01 and T05, tb_top_err', 'capability registers, opuns of the '
     'operations that are not built', 'section 8 and 11', [P1, TOP_ERR]),
    ('REQ-FUNC-010, REQ-ERR-001', 'Forms, lengths, region in the buffer, error priority', 'phase 1 T05 and T18 (constrained random)',
     'dsig_err against the reference model of the check (incl. ASM-020, 023, 024, 025, DEC-032)', 'section 10.1 and 12', [P1, P1A, P1S]),
    ('REQ-FUNC-011', 'One shared hash engine', 'check_hash_share.py (Verilator elaboration with every algorithm group built); tb_top_sys monitor',
     'one instance of each hash core, all inside the one m_vlsit_sha_eng; one-hot arbiter grant; EC and lattice engines both served', 'section 10.4, DEC-003',
     [(S + 'final_hash_share.txt', r'm_vlsit_sha_core256 +1: .*\s+m_vlsit_sha_core512 +1: .*\s+m_vlsit_sha_keccak +1: .*\s+m_vlsit_sha_eng +1: .*\s+check_hash_share: one instance.*\s+RESULT: PASS'), TOP_SYS]),
    ('REQ-FUNC-012', 'Hybrid verification', 'phase 1 T07 (engine models), tb_top_sys (real Ed25519 and ML-DSA-44)',
     'edok, mlok, sigok of numbered example 2, policies 1 and 2', 'DEC-030', [P1, TOP_SYS]),
    ('REQ-ERR-002', 'Invalid signature is not an error', 'every corrupted-signature vector of the engine and top tests', 'sigok 0 and '
     'dsig_err 0', 'REQ-ERR-002', [ec('p256'), TOP_SYS]),
    ('REQ-IF-001, REQ-CLK-001', 'APB4 CSR, synchronous and asynchronous', 'phase 1 T02/T03 with 29 APB4 assertions, three builds; tb_top_err '
     '(asynchronous, 14 ns against 10 ns)', 'register values, pready, pslverr, assertions', 'IHI 0024D, workbook', [P1, P1A, P1S, TOP_ERR]),
    ('REQ-IF-002', 'AXI4 subordinate', 'tb_axi; every top test loads through AXI4', 'shadow memory, responses, SLVERR while busy (also from the middle of a burst, DEC-050)',
     'IHI 0022 rules', [AXI]),
    ('REQ-IF-003', 'o_irq and o_alarm', 'phase 1 T14, tb_top_sys', 'mask, injection, write-1 clear, alarm', 'section 6.4', [P1, TOP_SYS]),
    ('REQ-IF-004', 'DMA request lines', 'tb_top_sys', 'input and output request rise and drop with the acknowledge', 'ASM-019', [TOP_SYS]),
    ('REQ-IF-005', 'CSR data window', 'phase 1 T15 (numbered example 1), tb_top_sys', 'window read and write equal to the AXI4 view',
     'section 10.5', [P1, TOP_SYS]),
    ('REQ-IF-006', 'Protection check of the AXI4 port', 'tb_axi (all AxPROT values, both channels), tb_top_if, tb_top_rev 18', 'SLVERR, no byte written, zero data; secret equal to RFC 7748',
     'DEC-077', [AXI, REV18, REV18A]),
    ('REQ-PARAM-001/002', 'Illegal parameter combinations stop elaboration; PARA_MUL_W values', 'run_params.py (45 illegal, 14 legal, 46 hash core sets)',
     'the error module of each rule; no error for the legal builds', 'section 8', [PARAMS]),
    ('REQ-REG-001..003', 'Enable bits, lock, version', 'phase 1 T01, T04, T12; tb_top_err', 'register values, algdis, lockv',
     'section 11, DEC-034', [P1, TOP_ERR]),
    ('REQ-RESET-001/002', 'Reset values; reset during an operation', 'phase 1 T10 (models), tb_top_sys (real Ed25519 signing)',
     'idle, no result, key store and engine registers zero, counters 0', 'section 10.1', [P1, TOP_SYS]),
    ('REQ-SEC-001', 'Key port and write-only key registers', 'tb_key_rng (2232, with PARA_KEY_SRC 0, 1 and 2), tb_top_ec (key port and registers in turn)',
     'key words, time-out, registers read 0', 'section 10.2, ASM-017', [KEY, TOP_EC_Q]),
    ('REQ-SEC-002', 'Time independent of secrets; invalid points rejected', 'tb_ec ct (30, +CT) plain and blinded; rejection vectors',
     'equal cycle count per curve and operation for d = 1, n - 1, random and k = 1, n - 1, random; results by textbook group law',
     'REQ-SEC-002', [ec('ct'), ec('ct', 'ec_final_dpa')]),
    ('REQ-SEC-003', 'Verify-after-sign', 'tb_ec sign+vas and sign+corrupt+vas; phase 1 T08', 'vas ok, vasmis', 'section 10.2',
     [ec('ed25519'), P1]),
    ('REQ-SEC-004', 'Scalar blinding (PARA_EN_DPA_EC, ASM-026)', 'tb_ec blinded build (ct, det, ed25519, ed448, p256, k256); tb_top_ec '
     'with Hash_DRBG', 'results unchanged with a random r; monitor: blinded SMUL count > 0, r changes between operations',
     'RFC 8032, RFC 6979', [ec('ct', 'ec_final_dpa'), ec('det', 'ec_final_dpa'), ec('ed25519', 'ec_final_dpa'), ec('ed448', 'ec_final_dpa'),
      ec('p256', 'ec_final_dpa'), ec('k256', 'ec_final_dpa'), TOP_EC_D, TOP_EC_DE]),
    ('REQ-SEC-004', 'Masking of the ML-DSA signing products (PARA_EN_DPA_PQ, DEC-049)', 'tb_lat masked build (25 + 16), tb_top_pq masked (25)',
     'signatures unchanged with a random mask seed; monitor: every signing vector writes the mask polynomial, none without the parameter',
     'OpenSSL 3.6', [(S + 'lat_all_dpa/run.log', r'masking monitor: 5 signing vectors wrote the mask polynomial\s+tb_lat: 25 vectors, 0 failed'),
      (S + 'lat_prehash_dpa/run.log', r'masking monitor: 5 signing vectors wrote the mask polynomial\s+tb_lat: 16 vectors, 0 failed'),
      (S + 'lat_all/run.log', r'masking monitor: 0 signing vectors wrote the mask polynomial\s+tb_lat: 25 vectors, 0 failed'),
      top('top_pq', '_fld', 25)]),
    ('REQ-FUNC-008 (RFC 8554)', 'LMS/HSS against the RFC 8554 test case 1', 'tb_hbs rfc8554 (3)', 'valid, corrupted, wrong message',
     'RFC 8554 Appendix F (independent)', [hbs('rfc8554', 3)]),
    ('REQ-SEC-005', 'Clearing of the secrets', 'tb_ec and tb_lat (hierarchical checks after clr), phase 1 T16 and T10 (abort in ENUM_ST_RUN, ENUM_ST_RNG, ENUM_ST_VAS)', 'registers and word RAM '
     'zero; the word memory of the lattice engine takes 32769 cycles (limit 33,000, DEC-080)', 'OP-006', [ec('ed25519'), lat('all', 25), P1]),
    ('REQ-SEC-006', 'Counters and log lock', 'phase 1 T13, tb_top_sys', 'cnt_ops, cnt_fail, log lock', 'DEC-033', [P1, TOP_SYS]),
    ('REQ-SEC-007', 'Entropy port; Hash_DRBG (PARA_RNG_SRC 1) with its known-answer health test', 'tb_key_rng, tb_rng_drbg (38, incl. reseed with a clear) and +KATFAIL (6), tb_top_err, tb_top_ec det',
     'pool bytes, seed and reseed decisions, health test before first use and its error state, time-outs, one seed for the whole run', 'SP 800-90A model written from the text (sections 10.1.1, 10.3.1, 11.3)',
     [KEY, DRBG, KATF, TOP_ERR, TOP_EC_D]),
    ('REQ-PARAM-002, REQ-PERF', 'Montgomery multiplier of PARA_MUL_W 32, 64, 128', 'tb_mmul (252 vectors per width)',
     'result a b R^-1 mod m and nd + 1 cycles for the moduli p and n of every curve, edge operands', 'Python integers',
     [unit('mmul', '_w32', r'tb_mmul: w 32, 252 vectors, 0 failed'), unit('mmul', '_w64', r'tb_mmul: w 64, 252 vectors, 0 failed'),
      unit('mmul', '_w128', r'tb_mmul: w 128, 252 vectors, 0 failed')]),
    ('DEC-083 (PARA_PIPE 1), REQ-SEC-002, REQ-SEC-004', 'Elliptic-curve engine and Montgomery multiplier in several short cycles', 'tb_ec all sets (16) with EC_PIPE=2, nine sets blinded, quick with PARA_MUL_W 32, 64, 128; '
     'tb_mmul (252 vectors per width); tb_top_ec quick (10) and ecdh (22)', 'the same results as with 0; equal cycles for every key (ct, ctkex); fixed cycle count of the multiplier; registers zero after clear', 'as for PARA_PIPE 0',
     [ec(s, 'ec_final_mc') for s in ('ed25519', 'ed448', 'edvar', 'det', 'ct', 'p256', 'p384', 'p521', 'k256', 'sha3', 'p384full', 'p521full', 'ecdh', 'xdh', 'ctkex')] +
     [ec(s, 'ec_final_mc_dpa') for s in ('ct', 'det', 'ed25519', 'ed448', 'p256', 'k256', 'ecdh', 'xdh', 'ctkex')] +
     [(S + 'ec_final_mc_w%d/quick.log' % w, r'tb_ec: 10 vectors, 0 failed, 0 protocol failures\s+RESULT: PASS') for w in (32, 64, 128)] +
     [unit('mmul', '_pw%d' % w, r'tb_mmul: w %d, 252 vectors, 0 failed' % w) for w in (32, 64, 128)] + [top('top_ec', '_fqp', 10), top('top_ec', '_fkcp', 22)]),
    ('DEC-083 (PARA_PIPE 1)', 'Hash path in several short cycles: sequencer, feeder, hash-based engine, Hash_DRBG', 'tb_hseq (493), tb_hfeed with stops (500), tb_rng_drbg (38) and +KATFAIL (6), '
     'tb_hbs slh (56), lms (50), xmss (32), prehash (12), rfc8554 (3); tb_top_pq hbs (19); tb_top_ec det with Hash_DRBG (26)', 'the same results as with 0; no word changes while it waits; aborts in the middle of an operation', 'as for PARA_PIPE 0',
     [unit('hseq', '_pipe', r'hseq: 493 vectors, 0 failed'), unit('hfeed', '_pipe', r'hfeed: 500 vectors, 0 failed, [1-9]\d* stops'), unit('rng_drbg', '_pipe', r'tb_rng_drbg: 38 checks, 0 failed'),
      unit('rng_drbg', '_katfailp', r'tb_rng_drbg: 6 checks, 0 failed')] +
     [(hbs(s, n)[0].replace('run.log', 'run_pipe.log'), hbs(s, n)[1]) for s, n in (('slh', 56), ('lms', 50), ('xmss', 32), ('prehash', 12), ('rfc8554', 3))] + [top('top_pq', '_fhq', 19), top('top_ec', '_fdp', 26)]),
    ('DEC-083 (PARA_PIPE 1), DEC-085', 'Control block, buffer, AXI4 port and key block with registered checks and accesses', 'phase 1 (dsig_p1) in 9 runs; tb_axi (10562), tb_key_rng (2232); '
     'tb_top_sys, tb_top_err; tb_top_rev tests 9, 10, 18 and 19, also with the APB clock at 600/800 of the core clock', 'as with 0; an abort or a clear 0 to 23 cycles after a start leaves no result, no secret and an IP that works', 'as for PARA_PIPE 0',
     [(S + 'regress/pipe_%s.log' % n, (KEX_P1 if n.startswith('kex') else P1)[1]) for n in ('syn_async1', 'sim_async1_seed1', 'sim_async1_seed2', 'sim_async1_seed3', 'syn_async0',
      'kex_syn_async1', 'kex_sim_async1_seed1', 'kex_sim_async1_seed2', 'kex_syn_async0')] +
     [unit('axi', '_pipe', r'tb_axi: 10562 checks, 0 failed'), unit('key_rng', '_pipe', r'tb_key_rng: 2232 checks, 0 failed'), top('top_err', '_frp', 27, 'checks'), top('top_sys', '_fsp', 57, 'checks')] +
     [(S + 'top_rev_%s/run.log' % n, r'RESULT: PASS') for n in ('fr9pa', 'fr10pa', 'fr18p', 'fr19', 'fr19p', 'fr19pa')]),
    ('Hash stack', 'hseq, hfeed (head, tails, mid)', 'tb_hseq (493 vectors and a SHAKE job of length 0), tb_hfeed (500)', 'digest bytes', 'Python hashlib', [HSEQ, HFEED]),
    ('Checker strength', 'Defects put back into RTL copies and into the programs of the engine', 'run_mutants.py (24 mutants: M1-M11, M12-M15, M16-M24 in three runs); phase 1 run_mutation.py (56 faults of the control block and buffer)', 'each mutant makes its test fail',
     'the defects found during the work', [(S + 'mutants.txt', r'run_mutants: 11 of 11 mutants killed\s+RESULT: PASS'),
      (S + 'mutants_extra.txt', r'run_mutants: 4 of 4 mutants killed\s+RESULT: PASS'),
      (S + 'mutants_kex.txt', r'run_mutants: 9 of 9 mutants killed\s+RESULT: PASS'),
      (V + '/docs/mutation_report.md', r'Caught 56 of 56\.')]),
    ('SVA-002, OP-008 (formal)', 'Hash arbiter: one owner, grant to a requester only, owner keeps the grant, fixed priority, stream isolation',
     'formal/harb.sby (SymbiYosys, k-induction) and a mutant', '28 assertions proven; the re-arbitrating mutant fails',
     'section 10.4', [(S + 'final_formal.txt', r'harb proof: PASS \(k-induction\); mutant: FAIL as required\s+RESULT: PASS')]),
    ('REQ-PERF-001/002', 'Verification time, signature rate', 'cycle counts of the engine logs (perf.py)', 'limits of REQ-PERF-001: 50 ms, 120 ms for the XMSS^MT sets with 6 or more layers (DEC-084), and of REQ-PERF-002; ML-DSA signing reported, not limited (DEC-048)', 'section 13, DEC-048, DEC-084',
     [(V + '/docs/PERF.md', r'Every measured operation meets its limit\.'), hbs('xmss', 32), hbs('xmssmt', 8), hbs('xmssmk', 12)]),
    ('Functional coverage', 'Operation space of the specification: algorithm x operation x outcome, ECDSA curve x hash (DEC-032 pairs), nonce mode, ML-DSA set x form x mode, SLH-DSA set x form, verify-after-sign',
     'func_cover.py over the vectors of the passing engine sets (docs/FUNC_COVERAGE.md)', '187 bins (156 + 31 of the key agreement), every bin hit by at least one vector of a passing set',
     'section 10, DEC-018, DEC-032', [(S + 'func_cover_out.txt', r'func_cover: 187 bins, 0 not hit'), ec('ecdh'), ec('xdh'), ec('sha3'), ec('k256'), ec('p256'), ec('p384'), ec('p521'),
      ec('ed25519'), ec('ed448'), ec('edvar'), ec('det'), ec('p384full'), ec('p521full'), lat('all', 25), lat('prehash', 16), lat('hedged', 5),
      hbs('slh', 56), hbs('prehash', 12), hbs('lms', 50), hbs('xmss', 32), hbs('rfc8554', 3)]),
    ('Section 17 (SDC)', 'Timing constraints of the IP', 'sdc/m_vlsit_dsig_top.sdc, check_sdc.py', 'every port constrained, patterns match ports, no clock group over the bundled CSR data',
     'section 17.1', [(S + 'final_sdc.txt', r'check_sdc: 60 ports, 60 constrained, 0 failures\s+RESULT: PASS')]),
    ('Section 7.2, 7.3 (CDC, RDC)', 'CSR crossing and RST-APB alone', 'check_cdc.py (yosys netlist walk: no CDC tool is available), 3 mutants; cdc/CDC_RDC_NOTES.md; tb_top_err (asynchronous CSR, RST-APB in a write)',
     'every crossing is a synchronizer fed by one flip-flop or bundled data qualified by a synchronized handshake; every flip-flop reset by the reset of its clock; old or new value after RST-APB in a write', 'section 7.2, 7.3',
     [(S + 'final_cdc.txt', r'check_cdc: 98 flip-flop cells, 4 synchronizer cells, 7 crossing groups, 0 violations\s+mutant C1.*CAUGHT.*\s+mutant C2.*CAUGHT.*\s+mutant C3.*CAUGHT.*\s+check_cdc mutants: 3 of 3 caught\s+RESULT: PASS'), TOP_ERR, P1A]),
    ('DEC-057, section 13 (depth)', 'The key-agreement option adds no gate level to the ROM and the control block', 'run_depth.py (yosys ltp, no STA)', 'depth of ec_rom and ctl with and without the option',
     'section 13', [(S + 'depth_out.txt', r'ec_rom: key agreement adds \+0 gate levels.*\s+ctl: key agreement adds [-+]?\d+ gate levels.*\s+RESULT: PASS')]),
    ('REQ-PPA-001 (generic synthesis)', 'Blocks synthesize without latches', 'run_synth.py (yosys, no library)', 'cells and flip-flops per block, 0 latches',
     'section 13', [(S + 'synth_out.txt', r'RESULT: PASS')]),
    ('Not run', 'Commercial CDC/RDC tool, STA, synthesis with a technology library', 'not available in this environment', '-', '-', []),
]


def status(logs):
    # a text instead of a list of logs is a status set by hand (open item of the specification)
    if isinstance(logs, str):
        return logs
    if not logs:
        return 'no simulation evidence'
    res = []
    for path, pat in logs:
        if not os.path.exists(path):
            res.append('MISSING ' + os.path.relpath(path, V))
        elif not re.search(pat, open(path, errors='replace').read()):
            res.append('FAIL ' + os.path.relpath(path, V))
    return 'PASS' if not res else '; '.join(res)


def main(out):
    lines = ['# Requirement coverage matrix', '',
             'Generated by `verification/env/misc/coverage_matrix.py` from the logs in `verification/sim/`; a row is PASS only '
             'when every listed log exists and prints its pass pattern. Rows without logs carry their method.', '',
             '| Requirement | Function | Tests | Checker | Expected values from | Status |', '|---|---|---|---|---|---|']
    npass = 0
    for rid, fn, tests, chk, ref, logs in ROWS:
        st = status(logs)
        npass += st == 'PASS'
        lines.append('| %s | %s | %s | %s | %s | %s |' % (rid, fn, tests, chk, ref, st))
    open(out, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
    print('%d rows, %d PASS; written to %s' % (len(ROWS), npass, out))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else V + '/docs/COVERAGE_MATRIX.md')
