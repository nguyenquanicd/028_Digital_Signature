"""REQ-PARAM-001 and REQ-PARAM-002: elaboration of m_vlsit_dsig_top with legal and illegal parameter combinations.

Every illegal combination of section 8 must stop elaboration with the module m_vlsit_dsig_top_error_<reason> of that rule
(the RTL rule set forbids system tasks, so the top instantiates a module that does not exist); the check passes only when
Verilator reports exactly that missing module. Every legal combination (the defaults, the configurations of the top test
benches, PARA_MUL_W 32/64/128, the RNG and nonce options) must elaborate without error.
Usage: python run_params.py"""
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

IP = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..')).replace(chr(92), '/')
VBIN = 'C:/Tools/oss-cad-suite/bin/verilator_bin.exe'
ENV = dict(os.environ, VERILATOR_ROOT=os.environ.get('VERILATOR_ROOT') or 'C:/Tools/oss-cad-suite/share/verilator')

EC = dict(PARA_EN_ECDSA_P256=1, PARA_OP_SIGN=0x20, PARA_OP_VRFY=0x20, PARA_EN_KEYREG=1)
LEGAL = [
    ('defaults', {}),
    ('tb_top_ec configuration', dict(PARA_EN_ED25519=1, PARA_EN_ED25519CTX=1, PARA_EN_ED25519PH=1, PARA_EN_ED448=1, PARA_EN_ED448PH=1,
                                     PARA_EN_ECDSA_P256=1, PARA_EN_ECDSA_P384=1, PARA_EN_ECDSA_P521=1, PARA_EN_ECDSA_K256=1,
                                     PARA_OP_KGEN=0x1FF, PARA_OP_SIGN=0x1FF, PARA_OP_VRFY=0x1FF, PARA_EN_AXI=1, PARA_EN_DMA=1,
                                     PARA_EN_KEYIF=1, PARA_EN_KEYREG=1, PARA_ECDSA_NONCE=2, PARA_EN_VAS=1, PARA_EN_LOG=1)),
    ('tb_top_pq configuration', dict(PARA_EN_MLDSA44=1, PARA_EN_MLDSA65=1, PARA_EN_MLDSA87=1, PARA_EN_SLHDSA=1, PARA_SLHDSA_SETS=0xFFF,
                                     PARA_EN_LMS=1, PARA_LMS_SETS=0xFFFFF, PARA_LMOTS_SETS=0xFFFF, PARA_EN_XMSS=1,
                                     PARA_XMSS_SETS_LO=0xFFFFFFFF, PARA_XMSS_SETS_HI=0xFFF, PARA_OP_KGEN=0xE00, PARA_OP_SIGN=0xE00,
                                     PARA_OP_VRFY=0x7E00, PARA_BUF_BYTES=65536, PARA_EN_AXI=1, PARA_EN_KEYREG=1, PARA_EN_VAS=1)),
    ('hybrid, RNG_SRC 1, DPA_EC, nonce 1', dict(PARA_EN_ED25519=1, PARA_EN_MLDSA44=1, PARA_OP_VRFY=0x201, PARA_OP_SIGN=0x001,
                                                PARA_EN_KEYREG=1, PARA_EN_HYBRID=1, PARA_RNG_SRC=1, PARA_EN_DPA_EC=1,
                                                PARA_BUF_BYTES=4096, PARA_EN_VAS=1)),
    ('nonce 1 with P-256', dict(EC, PARA_ECDSA_NONCE=1)),
    ('DPA_PQ with ML-DSA-44', dict(PARA_EN_MLDSA44=1, PARA_OP_VRFY=0x200, PARA_OP_SIGN=0x200, PARA_EN_KEYREG=1, PARA_BUF_BYTES=4096,
                                   PARA_EN_DPA_PQ=1)),
    ('no window, 32-bit AXI4 address', dict(EC, PARA_EN_AXI=1, PARA_EN_WIN=0, PARA_AXI_AW=32)),
    ('PARA_AXI_AW 12 with a buffer of 4096 bytes', dict(EC, PARA_EN_AXI=1, PARA_AXI_AW=12, PARA_BUF_BYTES=4096)),
    ('smallest buffer', dict(PARA_BUF_BYTES=64)),
    ('PARA_MUL_W 32', dict(EC, PARA_MUL_W=32)),
    ('PARA_MUL_W 128', dict(EC, PARA_MUL_W=128)),
    ('CFG-KEX: key agreement X25519 and P-256 with the key interface', dict(PARA_EN_ED25519=1, PARA_EN_ECDSA_P256=1, PARA_OP_SIGN=0x21, PARA_OP_VRFY=0x21,
                                                                            PARA_OP_KEX=0x21, PARA_EN_KEYIF=1, PARA_EN_AXI=1, PARA_EN_VAS=1, PARA_EN_DPA_EC=1)),
    ('PARA_PIPE_ROM 1 with key agreement of every curve', dict(PARA_EN_ED25519=1, PARA_EN_ED448=1, PARA_EN_ECDSA_P256=1, PARA_EN_ECDSA_P384=1,
                                                                 PARA_EN_ECDSA_P521=1, PARA_EN_ECDSA_K256=1, PARA_OP_VRFY=0x1E9, PARA_OP_KEX=0x1E9,
                                                                 PARA_EN_KEYREG=1, PARA_PIPE_ROM=1)),
    ('PARA_PIPE 1 with ML-DSA', dict(PARA_EN_MLDSA44=1, PARA_EN_MLDSA65=1, PARA_EN_MLDSA87=1, PARA_OP_KGEN=0xE00, PARA_OP_SIGN=0xE00,
                                     PARA_OP_VRFY=0xE00, PARA_EN_KEYREG=1, PARA_BUF_BYTES=65536, PARA_EN_VAS=1, PARA_PIPE=1)),
]
ILLEGAL = [
    ('PARA_AXI_DW 32', dict(PARA_EN_AXI=1, PARA_AXI_DW=32), 'PARA_AXI_DW_shall_be_64'),
    ('no message form', dict(PARA_EN_PURE=0, PARA_EN_PREHASH=0), 'one_of_PARA_EN_PURE_and_PARA_EN_PREHASH_shall_be_1'),
    ('DMA without AXI4', dict(PARA_EN_DMA=1), 'PARA_EN_DMA_needs_PARA_EN_AXI'),
    ('SLH-DSA without sets', dict(PARA_EN_SLHDSA=1, PARA_OP_VRFY=0x1000), 'PARA_EN_SLHDSA_needs_a_nonzero_PARA_SLHDSA_SETS'),
    ('LMS without LM-OTS sets', dict(PARA_EN_LMS=1, PARA_LMS_SETS=1, PARA_OP_VRFY=0x2000), 'PARA_EN_LMS_needs_nonzero'),
    ('XMSS without sets', dict(PARA_EN_XMSS=1, PARA_OP_VRFY=0x4000), 'PARA_EN_XMSS_needs_nonzero_PARA_XMSS_SETS'),
    ('Ed25519ph without Ed25519', dict(PARA_EN_ED25519PH=1, PARA_OP_VRFY=0x4), 'Ed25519ctx_and_Ed25519ph_need_PARA_EN_ED25519'),
    ('Ed448ph without Ed448', dict(PARA_EN_ED448PH=1, PARA_OP_VRFY=0x10), 'Ed448ph_needs_PARA_EN_ED448'),
    ('DPA_PQ without ML-DSA', dict(PARA_EN_SLHDSA=1, PARA_SLHDSA_SETS=1, PARA_OP_VRFY=0x1000, PARA_BUF_BYTES=8192, PARA_EN_DPA_PQ=1),
     'PARA_EN_DPA_PQ_needs_ML_DSA'),
    ('nonce code 3', dict(EC, PARA_ECDSA_NONCE=3), 'PARA_ECDSA_NONCE_must_be_0_1_or_2'),
    ('RNG_SRC 2', dict(EC, PARA_RNG_SRC=2), 'PARA_RNG_SRC_shall_be_0_or_1'),
    ('no AXI4 and no window', dict(PARA_EN_WIN=0), 'one_of_PARA_EN_AXI_and_PARA_EN_WIN_shall_be_1'),
    ('nonce without ECDSA', dict(PARA_EN_ED25519=1, PARA_OP_VRFY=1, PARA_ECDSA_NONCE=2), 'PARA_ECDSA_NONCE_needs_an_ECDSA_curve'),
    ('DPA_EC without curve', dict(PARA_EN_MLDSA44=1, PARA_OP_VRFY=0x200, PARA_BUF_BYTES=4096, PARA_EN_DPA_EC=1),
     'PARA_EN_DPA_EC_needs_an_elliptic_curve_algorithm'),
    ('hybrid without ML-DSA', dict(PARA_EN_ED25519=1, PARA_OP_VRFY=1, PARA_EN_HYBRID=1), 'PARA_EN_HYBRID_needs_Ed25519_and_ML_DSA'),
    ('VAS without signing', dict(PARA_EN_ED25519=1, PARA_OP_VRFY=1, PARA_EN_VAS=1), 'PARA_EN_VAS_needs_a_signing_path'),
    ('operation mask of an algorithm not built', dict(PARA_EN_ED25519=1, PARA_OP_VRFY=0x3), 'PARA_OP_masks_name_an_algorithm'),
    ('signing of SLH-DSA', dict(PARA_EN_SLHDSA=1, PARA_SLHDSA_SETS=1, PARA_OP_VRFY=0x1000, PARA_OP_SIGN=0x1000, PARA_EN_KEYREG=1,
                                 PARA_BUF_BYTES=8192),
     'PARA_OP_masks_name_an_algorithm'),
    ('PARA_MUL_W 48', dict(EC, PARA_MUL_W=48), 'PARA_MUL_W_shall_be_32_64_or_128'),
    ('buffer too small for ML-DSA-87', dict(PARA_EN_MLDSA87=1, PARA_OP_VRFY=0x800, PARA_BUF_BYTES=4096),
     'PARA_BUF_BYTES_smaller_than_signature_and_public_key'),
    ('buffer too small for SLH-DSA-SHA2-256f', dict(PARA_EN_SLHDSA=1, PARA_SLHDSA_SETS=0x20, PARA_OP_VRFY=0x1000, PARA_BUF_BYTES=32768),
     'PARA_BUF_BYTES_smaller_than_signature_and_public_key'),
    ('key agreement of an algorithm not built', dict(EC, PARA_OP_KEX=0x1), 'PARA_OP_masks_name_an_algorithm'),
    ('key agreement of Ed25519ctx (no such operation)', dict(PARA_EN_ED25519=1, PARA_EN_ED25519CTX=1, PARA_OP_VRFY=0x3, PARA_OP_KEX=0x2, PARA_EN_KEYREG=1),
     'PARA_OP_masks_name_an_algorithm'),
    ('key agreement without key source', dict(PARA_EN_ECDSA_P256=1, PARA_OP_VRFY=0x20, PARA_OP_KEX=0x20),
     'signing_or_key_generation_needs_PARA_EN_KEYIF_or_PARA_EN_KEYREG'),
    ('PARA_PIPE_ROM 2', dict(EC, PARA_PIPE_ROM=2), 'PARA_PIPE_ROM_shall_be_0_or_1'),
    ('PARA_PIPE 2', dict(EC, PARA_PIPE=2), 'PARA_PIPE_shall_be_0_or_1'),
    ('PARA_PIPE with PARA_PIPE_ROM', dict(EC, PARA_PIPE=1, PARA_PIPE_ROM=1), 'PARA_PIPE_includes_the_fetch_cycle_of_PARA_PIPE_ROM'),
    # F-03 of the review of 2026-12-23 (DEC-071)
    ('PARA_AXI_AW 11', dict(EC, PARA_EN_AXI=1, PARA_AXI_AW=11), 'PARA_AXI_AW_shall_be_12_to_32'),
    ('PARA_AXI_AW 33', dict(EC, PARA_EN_AXI=1, PARA_AXI_AW=33), 'PARA_AXI_AW_shall_be_12_to_32'),
    ('PARA_AXI_AW 12 with a buffer of 8192 bytes', dict(EC, PARA_EN_AXI=1, PARA_AXI_AW=12, PARA_BUF_BYTES=8192), 'PARA_AXI_AW_does_not_reach_the_whole_buffer'),
    ('PARA_AXI_IDW 0', dict(EC, PARA_EN_AXI=1, PARA_AXI_IDW=0), 'PARA_AXI_IDW_shall_be_1_to_16'),
    ('PARA_AXI_IDW 17', dict(EC, PARA_EN_AXI=1, PARA_AXI_IDW=17), 'PARA_AXI_IDW_shall_be_1_to_16'),
    ('PARA_BUF_BYTES 56', dict(PARA_BUF_BYTES=56), 'PARA_BUF_BYTES_shall_be_64_to_65536_and_a_multiple_of_8'),
    ('PARA_BUF_BYTES 1028', dict(EC, PARA_BUF_BYTES=1028), 'PARA_BUF_BYTES_shall_be_64_to_65536_and_a_multiple_of_8'),
    ('PARA_BUF_BYTES 65544', dict(EC, PARA_BUF_BYTES=65544), 'PARA_BUF_BYTES_shall_be_64_to_65536_and_a_multiple_of_8'),
    ('PARA_KEY_SRC 3', dict(EC, PARA_EN_KEYIF=1, PARA_KEY_SRC=3), 'PARA_KEY_SRC_shall_be_0_1_or_2'),
    ('VAS without the verification of the signing algorithm', dict(EC, PARA_EN_ED25519=1, PARA_OP_VRFY=0x1, PARA_EN_VAS=1),
     'PARA_EN_VAS_needs_the_verification_of_every_signing_algorithm'),
    ('PARA_EN_WIN 2', dict(EC, PARA_EN_AXI=1, PARA_EN_WIN=2), 'PARA_EN_options_and_PARA_CSR_ASYNC_shall_be_0_or_1'),
    ('PARA_CSR_ASYNC 2', dict(EC, PARA_CSR_ASYNC=2), 'PARA_EN_options_and_PARA_CSR_ASYNC_shall_be_0_or_1'),
    ('SLH-DSA set 12', dict(PARA_EN_SLHDSA=1, PARA_SLHDSA_SETS=0x1001, PARA_OP_VRFY=0x1000, PARA_BUF_BYTES=8192), 'set_masks_name_a_set_that_does_not_exist'),
    ('PARA_PIPE_ROM without curve', dict(PARA_EN_MLDSA44=1, PARA_OP_VRFY=0x200, PARA_BUF_BYTES=4096, PARA_PIPE_ROM=1),
     'PARA_PIPE_ROM_needs_an_elliptic_curve_algorithm'),
    ('PARA_S256_UNR 3', dict(EC, PARA_S256_UNR=3), 'PARA_UNR_values_shall_divide_the_round_count'),
    ('PARA_S512_UNR 3', dict(EC, PARA_S512_UNR=3), 'PARA_UNR_values_shall_divide_the_round_count'),
    ('PARA_KEC_UNR 5', dict(EC, PARA_KEC_UNR=5), 'PARA_UNR_values_shall_divide_the_round_count'),
    ('signing without key source', dict(EC, PARA_EN_KEYREG=0), 'signing_or_key_generation_needs_PARA_EN_KEYIF_or_PARA_EN_KEYREG'),
]


# F-07 (DEC-073): which hash cores a build has. The expected cores come from the standards: the parameter-set tables of the reference
# models of SLH-DSA (FIPS 205), LMS (SP 800-208) and XMSS, FIPS 204 (SHAKE), RFC 8032 (SHA-512, SHAKE256), the hash codes of dsig_op.hash.
sys.path.insert(0, IP + '/verification/models/hbs')
import slh_ref
import xmss_ref

A, B, K = 'core256', 'core512', 'keccak'


def hbs(alg, **prm):
    return dict(prm, PARA_OP_VRFY=1 << alg, PARA_BUF_BYTES=65536)


def ecdsa(curve, bit, **prm):
    return dict({'PARA_EN_ECDSA_' + curve: 1, 'PARA_EN_KEYREG': 1}, **{k: v << bit for k, v in prm.items()})


CORES = [('no algorithm', {}, ''), ('no algorithm, Hash_DRBG', dict(PARA_RNG_SRC=1), B),
         ('Ed25519 verification', dict(PARA_EN_ED25519=1, PARA_OP_VRFY=1), B),
         ('Ed25519 key generation', dict(PARA_EN_ED25519=1, PARA_OP_KGEN=1, PARA_EN_KEYREG=1), B),
         ('X25519 only', dict(PARA_EN_ED25519=1, PARA_OP_KEX=1, PARA_EN_KEYREG=1), ''),
         ('X25519 only, Hash_DRBG', dict(PARA_EN_ED25519=1, PARA_OP_KEX=1, PARA_EN_KEYREG=1, PARA_RNG_SRC=1, PARA_EN_DPA_EC=1), B),
         ('Ed25519ph signing', dict(PARA_EN_ED25519=1, PARA_EN_ED25519PH=1, PARA_OP_SIGN=4, PARA_EN_KEYREG=1), B),
         ('Ed448 verification', dict(PARA_EN_ED448=1, PARA_OP_VRFY=8), K), ('Ed448ph verification', dict(PARA_EN_ED448=1, PARA_EN_ED448PH=1, PARA_OP_VRFY=16), K),
         ('P-256 verification', ecdsa('P256', 5, PARA_OP_VRFY=1), (A, B, K)), ('secp256k1 signing', ecdsa('K256', 8, PARA_OP_SIGN=1), (A, B, K)),
         ('P-384 signing', ecdsa('P384', 6, PARA_OP_SIGN=1), (B, K)), ('P-521 verification', ecdsa('P521', 7, PARA_OP_VRFY=1), (B, K)),
         ('P-256 key generation and agreement', ecdsa('P256', 5, PARA_OP_KGEN=1, PARA_OP_KEX=1), ''),
         ('ML-DSA-65 verification', dict(PARA_EN_MLDSA65=1, PARA_OP_VRFY=0x400, PARA_BUF_BYTES=8192), K),
         ('CFG-BOOT', dict(PARA_EN_ED25519=1, PARA_EN_ECDSA_P256=1, PARA_EN_MLDSA65=1, PARA_OP_VRFY=0x421, PARA_BUF_BYTES=8192), (A, B, K))]
for _i, _p in enumerate(slh_ref.SETS):
    CORES.append((_p['name'], hbs(12, PARA_EN_SLHDSA=1, PARA_SLHDSA_SETS=1 << _i), K if _p['fam'] == 'SHAKE' else ((A, B) if _p['n'] > 16 else A)))
for _i in (0, 4, 5, 9, 10, 14, 15, 19):     # types 0 to 9 are SHA-256, 10 to 19 SHAKE256; LM-OTS types 0 to 7 and 8 to 15
    CORES.append(('LMS type %d' % _i, hbs(13, PARA_EN_LMS=1, PARA_LMS_SETS=1 << _i, PARA_LMOTS_SETS=0xFF00 if _i > 9 else 0xFF), K if _i > 9 else A))
for _i in (0, 5, 6, 11, 12, 27, 28, 31, 32, 43):
    _p = xmss_ref.SETS[_i]
    CORES.append((_p['name'], hbs(14, PARA_EN_XMSS=1, PARA_XMSS_SETS_LO=(1 << _i) & 0xFFFFFFFF, PARA_XMSS_SETS_HI=(1 << _i) >> 32), A if _p['fam'] == 'SHA2' else K))


def cores(params):
    """The hash cores that the top instantiates: elaboration with a file list without the three core files names them as missing."""
    fl = [x for x in open(IP + '/rtl/filelist.f', encoding='utf-8').read().split() if x.endswith('.sv') and not re.search(r'sha_(core256|core512|keccak)', x)]
    cmd = [VBIN, '--lint-only', '-Wno-fatal', '-Wno-lint', '-Wno-style', '--top-module', 'm_vlsit_dsig_top'] + ["-G%s=32'h%x" % x for x in params.items()] + fl
    r = subprocess.run(cmd, cwd=IP + '/rtl', env=ENV, capture_output=True, text=True)
    out = r.stdout + r.stderr
    return sorted(set(re.findall(r"module: '?m_vlsit_sha_(core256|core512|keccak)", out))), [l for l in out.splitlines() if l.startswith('%Error') and 'm_vlsit_sha_' not in l and 'Exiting' not in l]


def elab(params):
    cmd = [VBIN, '--lint-only', '-Wno-fatal', '-Wno-lint', '-Wno-style', '-f', 'filelist.f', '--top-module', 'm_vlsit_dsig_top']
    cmd += ['-G%s=%d' % (k, v) for k, v in params.items()]
    r = subprocess.run(cmd, cwd=IP + '/rtl', env=ENV, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main():
    nfail = 0
    with ThreadPoolExecutor(4) as ex:                           # the elaborations are independent of each other
        res = list(ex.map(elab, [x[1] for x in LEGAL + ILLEGAL]))
        got = list(ex.map(cores, [x[1] for x in CORES]))
    for (name, prm), (rc, out) in zip(LEGAL, res):
        errs = [l for l in out.splitlines() if l.startswith('%Error')]
        ok = rc == 0 and not errs
        nfail += not ok
        print('%-5s legal   %-45s %s' % ('PASS' if ok else 'FAIL', name, '' if ok else errs[:2]))
    for (name, prm, reason), (rc, out) in zip(ILLEGAL, res[len(LEGAL):]):
        errs = [l for l in out.splitlines() if l.startswith('%Error')]
        missing = re.findall(r"m_vlsit_dsig_top_error_\w+", out)
        ok = rc != 0 and missing and all(reason in m for m in missing)
        nfail += not ok
        print('%-5s illegal %-45s %s' % ('PASS' if ok else 'FAIL', name, sorted(set(missing)) if not ok else reason))
    for (name, prm, exp), (have, errs) in zip(CORES, got):
        exp = sorted([exp] if isinstance(exp, str) and exp else exp)
        ok = have == exp and not errs
        nfail += not ok
        print('%-5s cores   %-45s %s%s' % ('PASS' if ok else 'FAIL', name, ' '.join(have) or 'none', '' if ok else ', expected %s %s' % (' '.join(exp) or 'none', errs[:1])))
    print('run_params: %d legal, %d illegal, %d hash core sets, %d failed' % (len(LEGAL), len(ILLEGAL), len(CORES), nfail))
    print('RESULT: %s' % ('PASS' if nfail == 0 else 'FAIL'))
    return nfail


if __name__ == '__main__':
    sys.exit(1 if main() else 0)
