"""Vector files of the RTL test of the elliptic-curve engine (verification/tests/ec/tb_ec.sv).

Every vector is a block of 1024 bytes, one byte per line in a $readmemh file:
  0 alg, 1 op (0 key generation, 1 sign, 2 verify, 3 sign then verify-after-sign, 4 sign, corrupt, then
  verify-after-sign, 5 key agreement, 6 scrub of the result area), 2 hash of dsig_op.hash, 4..7 len_msg, 8..9 expected dsig_err flags, 10 expected
  result of the check (sigok or vas ok), 11 number of result bytes to compare, 12 deterministic ECDSA nonce (1: RFC 6979, no pool),
  13 form (1: prehash form of ECDSA, the message is the digest),
  16..83 key (68 bytes), 84..179 random pool (96 bytes), 192..391 message, 400..539 signature area,
  544..683 public key area, 688..827 expected result area.
The expected values are independent of the RTL: the RFC 8032 and RFC 6979 vectors, the verdict that a
corrupted input must be rejected, and the textbook group law of ec_curves.py (secp256k1).
Usage: python gen_ec_vec.py <set> <out.hex> <manifest.txt>   (sets: ed25519 ed448 edvar det ct p256 p384 p521 k256 sha3 prehash ecdh xdh ctkex quick)"""
import hashlib
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ec_curves import CURVES, mul
import kex_ref as K

T = None          # test_ec_model (the RFC 8032 and RFC 6979 vectors), loaded when a set needs it


def _t():
    global T
    if T is None:
        import test_ec_model
        T = test_ec_model
    return T

BLK = 1024
ALG = {'Ed25519': 0, 'Ed25519ctx': 1, 'Ed25519ph': 2, 'Ed448': 3, 'Ed448ph': 4, 'P-256': 5, 'P-384': 6, 'P-521': 7, 'secp256k1': 8,
       'X25519': 0, 'X448': 3}              # key agreement uses the algorithm index of the curve (op 3 of dsig_op)
HASHF = [hashlib.sha256, hashlib.sha384, hashlib.sha512]


class Vec:
    def __init__(self, name, curve, op, hash_=0, msg=b'', sig=b'', pk=b'', key=b'', pool=b'', exp_ok=0, exp_err=0, exp_res=b'', ctx=b'', det=0, form=0):
        self.name, self.curve, self.op, self.hash = name, curve, op, hash_
        self.msg, self.sig, self.pk, self.key, self.pool = msg, sig, pk, key, pool
        self.exp_ok, self.exp_err, self.exp_res = exp_ok, exp_err, exp_res
        self.ctx = ctx
        self.det = det
        self.form = form

    def block(self):
        b = bytearray(BLK)
        b[0], b[1], b[2] = ALG[self.curve], self.op, self.hash
        b[3] = len(self.ctx)
        b[4:8] = len(self.msg).to_bytes(4, 'little')
        b[8:10] = self.exp_err.to_bytes(2, 'little')
        b[10], b[11] = self.exp_ok, len(self.exp_res)
        b[12] = self.det
        b[13] = self.form
        assert len(self.key) <= 68 and len(self.pool) <= 96 and len(self.msg) + len(self.ctx) <= 200 and len(self.sig) <= 140
        assert len(self.pk) <= 140 and len(self.exp_res) <= 140
        b[16:16 + len(self.key)] = self.key
        b[84:84 + len(self.pool)] = self.pool
        b[192:192 + len(self.msg) + len(self.ctx)] = self.msg + self.ctx
        b[400:400 + len(self.sig)] = self.sig
        b[544:544 + len(self.pk)] = self.pk
        b[688:688 + len(self.exp_res)] = self.exp_res
        return bytes(b)


def flip(b, i, m=1):
    b = bytearray(b)
    b[i] ^= m
    return bytes(b)


def ed_set(name, vecs, nb, big):
    out = []
    c = name
    for n, (sk, pk, msg, sig) in enumerate(vecs):
        tag = '%s rfc%d' % (name, n)
        out.append(Vec(tag + ' verify ok', c, 2, msg=msg, sig=sig, pk=pk, exp_ok=1))
        if msg:
            out.append(Vec(tag + ' verify bad msg', c, 2, msg=flip(msg, 0), sig=sig, pk=pk, exp_ok=0))
        out.append(Vec(tag + ' verify bad S', c, 2, msg=msg, sig=flip(sig, nb + 5, 4), pk=pk, exp_ok=0))
        out.append(Vec(tag + ' verify bad R', c, 2, msg=msg, sig=flip(sig, 3, 1), pk=pk, exp_ok=0))
        out.append(Vec(tag + ' sign', c, 1, msg=msg, key=sk, exp_ok=1, exp_res=sig))
        out.append(Vec(tag + ' keygen', c, 0, key=sk, exp_ok=1, exp_res=pk))
        out.append(Vec(tag + ' sign+vas', c, 3, msg=msg, key=sk, exp_ok=1, exp_res=sig))
        out.append(Vec(tag + ' sign+corrupt+vas', c, 4, msg=msg, key=sk, exp_ok=0))
        if n == 0:
            cv = CURVES[name]
            s_big = int.from_bytes(sig[nb:2 * nb], 'little')
            bad = sig[:nb] + cv.n.to_bytes(nb, 'little')
            out.append(Vec(tag + ' verify S = L', c, 2, msg=msg, sig=bad, pk=pk, exp_ok=0))
            ybad = (cv.p + 1).to_bytes(nb, 'little')
            out.append(Vec(tag + ' verify non-canonical A', c, 2, msg=msg, sig=sig, pk=ybad, exp_ok=0))
    return out


def edvar_set():
    """Ed25519ctx, Ed25519ph, Ed448 with a context and Ed448ph (RFC 8032 sections 7.2 to 7.5). The message of the ph forms is the
    digest PH(M); the context stands right after the message in the buffer."""
    out = []
    for n, (cname, sk, pk, msg, ctx, f, sig) in enumerate(_t().ed_variant_cases()):
        alg = {('Ed25519', 0): 'Ed25519ctx', ('Ed25519', 1): 'Ed25519ph', ('Ed448', 0): 'Ed448', ('Ed448', 1): 'Ed448ph'}[(cname, f)]
        nb = 32 if cname == 'Ed25519' else 57
        tag = '%s var%d' % (alg, n)
        out.append(Vec(tag + ' verify ok', alg, 2, msg=msg, ctx=ctx, sig=sig, pk=pk, exp_ok=1))
        out.append(Vec(tag + ' verify bad msg', alg, 2, msg=flip(msg, 0), ctx=ctx, sig=sig, pk=pk, exp_ok=0))
        if ctx:
            out.append(Vec(tag + ' verify bad ctx', alg, 2, msg=msg, ctx=flip(ctx, 0), sig=sig, pk=pk, exp_ok=0))
            out.append(Vec(tag + ' verify ctx dropped', alg, 2, msg=msg, ctx=b'', sig=sig, pk=pk, exp_ok=0))
        out.append(Vec(tag + ' verify bad S', alg, 2, msg=msg, ctx=ctx, sig=flip(sig, nb + 5, 4), pk=pk, exp_ok=0))
        out.append(Vec(tag + ' sign', alg, 1, msg=msg, ctx=ctx, key=sk, exp_ok=1, exp_res=sig))
        out.append(Vec(tag + ' keygen', alg, 0, key=sk, ctx=ctx, exp_ok=1, exp_res=pk))
        out.append(Vec(tag + ' sign+vas', alg, 3, msg=msg, ctx=ctx, key=sk, exp_ok=1, exp_res=sig))
        out.append(Vec(tag + ' sign+corrupt+vas', alg, 4, msg=msg, ctx=ctx, key=sk, exp_ok=0))
    return out


def ecdsa_set(cname, per_curve=None):
    out = []
    c = CURVES[cname]
    nb = c.nbytes
    used = {}
    for (cn, x, ux, uy, hop, msg, k, r, s) in _t().ecdsa_vectors():
        if cn != cname:
            continue
        key = (hop, msg)
        if per_curve is not None and (hop, msg) not in per_curve:
            continue
        tag = '%s hash%d %s' % (cname, hop, msg.decode())
        xb = x.to_bytes(nb, 'big')
        sig = r.to_bytes(nb, 'big') + s.to_bytes(nb, 'big')
        pk = ux.to_bytes(nb, 'big') + uy.to_bytes(nb, 'big')
        pool = (k - 1).to_bytes(nb, 'big') + bytes(8)
        out.append(Vec(tag + ' verify ok', cname, 2, hash_=hop, msg=msg, sig=sig, pk=pk, exp_ok=1))
        out.append(Vec(tag + ' verify bad msg', cname, 2, hash_=hop, msg=flip(msg, 0), sig=sig, pk=pk, exp_ok=0))
        out.append(Vec(tag + ' verify bad s', cname, 2, hash_=hop, msg=msg, sig=flip(sig, nb + 3, 8), pk=pk, exp_ok=0))
        out.append(Vec(tag + ' sign', cname, 1, hash_=hop, msg=msg, key=xb, pool=pool, exp_ok=1, exp_res=sig))
        if len(used) == 0:
            out.append(Vec(tag + ' keygen', cname, 0, key=xb, pool=b'', exp_ok=1, exp_res=pk))
            out.append(Vec(tag + ' sign+vas', cname, 3, hash_=hop, msg=msg, key=xb, pool=pool, exp_ok=1, exp_res=sig))
            out.append(Vec(tag + ' sign+corrupt+vas', cname, 4, hash_=hop, msg=msg, key=xb, pool=pool, exp_ok=0))
            out.append(Vec(tag + ' verify r = 0', cname, 2, hash_=hop, msg=msg, sig=bytes(nb) + sig[nb:], pk=pk, exp_ok=0))
            out.append(Vec(tag + ' verify s = n', cname, 2, hash_=hop, msg=msg, sig=sig[:nb] + c.n.to_bytes(nb, 'big'), pk=pk, exp_ok=0))
            badpk = pk[:-1] + bytes([pk[-1] ^ 1])
            out.append(Vec(tag + ' verify point not on curve', cname, 2, hash_=hop, msg=msg, sig=sig, pk=badpk, exp_ok=0))
            out.append(Vec(tag + ' sign d = 0 (BADKEY)', cname, 1, hash_=hop, msg=msg, key=bytes(nb), pool=pool, exp_ok=0, exp_err=8))
            out.append(Vec(tag + ' sign d = n (BADKEY)', cname, 1, hash_=hop, msg=msg, key=c.n.to_bytes(nb, 'big'), pool=pool, exp_ok=0, exp_err=8))
        used[key] = 1
    return out


def det_set():
    """ECDSA signing with the deterministic nonce of RFC 6979 computed by the engine: every RFC 6979 vector of A.2.5 to A.2.7
    (SHA-256, SHA-384, SHA-512), no random pool; the signature must equal the vector. One verify-after-sign per curve."""
    out = []
    seen = set()
    for (cn, x, ux, uy, hop, msg, k, r, s) in _t().ecdsa_vectors():
        c = CURVES[cn]
        nb = c.nbytes
        sig = r.to_bytes(nb, 'big') + s.to_bytes(nb, 'big')
        tag = '%s hash%d %s det' % (cn, hop, msg.decode())
        out.append(Vec(tag + ' sign', cn, 1, hash_=hop, msg=msg, key=x.to_bytes(nb, 'big'), exp_ok=1, exp_res=sig, det=1))
        if cn not in seen:
            seen.add(cn)
            if cn in ('P-384', 'P-521'):
                # key generation uses no hash: the curve and hash pairing must not reject it (hash code 0)
                out.append(Vec('%s keygen with hash code 0' % cn, cn, 0, hash_=0, key=x.to_bytes(nb, 'big'), exp_ok=1,
                               exp_res=ux.to_bytes(nb, 'big') + uy.to_bytes(nb, 'big')))
            out.append(Vec(tag + ' sign+vas', cn, 3, hash_=hop, msg=msg, key=x.to_bytes(nb, 'big'), exp_ok=1, exp_res=sig, det=1))
    # secp256k1 has no RFC 6979 vector: the nonce comes from the reference of RFC 6979 section 3.2 in test_rfc6979_retry.py
    # (written from the text) and the signature from the textbook group law
    import test_rfc6979_retry as R6
    c = CURVES['secp256k1']
    for hop, hname in ((0, 'sha256'), (1, 'sha384'), (2, 'sha512')):
        d = 0x1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD + hop
        msg = b'deterministic secp256k1 %d' % hop
        h1 = getattr(hashlib, hname)(msg).digest()
        k, _ = R6.ref_k(d, h1, c.n, 256, hname, c.n)
        e = R6.bits2int(h1, 256) % c.n
        Rp = mul(c, k, (c.gx, c.gy))
        r = Rp[0] % c.n
        s = pow(k, -1, c.n) * (e + r * d) % c.n
        sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
        out.append(Vec('secp256k1 hash%d det sign' % hop, 'secp256k1', 1, hash_=hop, msg=msg, key=d.to_bytes(32, 'big'), exp_ok=1,
                       exp_res=sig, det=1))
    return out


def ed_pub(cname, seed):
    """Public key from the definition of RFC 8032 sections 5.1.5 and 5.2.5 with the textbook Edwards group law of
    ec_curves.py (independent of the engine programs)."""
    c = CURVES[cname]
    if cname == 'Ed25519':
        h = hashlib.sha512(seed).digest()[:32]
        a = bytearray(h); a[0] &= 248; a[31] &= 127; a[31] |= 64
    else:
        h = hashlib.shake_256(seed).digest(114)[:57]
        a = bytearray(h); a[0] &= 252; a[55] |= 128; a[56] = 0
    s = int.from_bytes(a, 'little')
    x, y = mul(c, s, (c.gx, c.gy))
    nb = c.nbytes
    return (y | ((x & 1) << (8 * nb - 1))).to_bytes(nb, 'little')


def ct_set():
    """REQ-SEC-002: key generation with three keys of very different Hamming weight per curve (ECDSA: d = 1, n - 1, random;
    EdDSA: three random seeds) and ECDSA signing with the nonces k = 1, n - 1 and a random one. The test bench checks the
    results (textbook group law) and that the cycle count is the same inside each group of curve and operation."""
    out = []
    rnd = random.Random(6979)
    for cname in ('Ed25519', 'Ed448'):
        for i in range(3):
            seed = bytes(rnd.randrange(256) for _ in range(CURVES[cname].nbytes))
            out.append(Vec('%s ct keygen %d' % (cname, i), cname, 0, key=seed, exp_ok=1, exp_res=ed_pub(cname, seed)))
    msg = b'constant time'
    for cname in ('P-256', 'P-384', 'P-521', 'secp256k1'):
        c = CURVES[cname]
        nb = c.nbytes
        hop = {'P-384': 1, 'P-521': 2}.get(cname, 0)
        e = int.from_bytes(HASHF[hop](msg).digest(), 'big')
        hl = 8 * HASHF[hop]().digest_size
        if hl > c.nbits:
            e >>= hl - c.nbits
        for i, d in enumerate((1, c.n - 1, rnd.randrange(2, c.n - 1))):
            Q = mul(c, d, (c.gx, c.gy))
            out.append(Vec('%s ct keygen d%d' % (cname, i), cname, 0, hash_=hop, key=d.to_bytes(nb, 'big'), exp_ok=1,
                           exp_res=Q[0].to_bytes(nb, 'big') + Q[1].to_bytes(nb, 'big')))
        d = rnd.randrange(2, c.n - 1)
        for i, k in enumerate((1, c.n - 1, rnd.randrange(2, c.n - 1))):
            Rp = mul(c, k, (c.gx, c.gy))
            r = Rp[0] % c.n
            sg = pow(k, -1, c.n) * (e % c.n + r * d) % c.n
            pool = (k - 1).to_bytes(nb, 'big') + bytes(8)
            out.append(Vec('%s ct sign k%d' % (cname, i), cname, 1, hash_=hop, msg=msg, key=d.to_bytes(nb, 'big'), pool=pool,
                           exp_ok=1, exp_res=r.to_bytes(nb, 'big') + sg.to_bytes(nb, 'big')))
    return out


def k256_set():
    out = []
    c = CURVES['secp256k1']
    rnd = random.Random(11)
    nb = 32
    for i in range(3):
        d = rnd.randrange(1, c.n)
        k = rnd.randrange(1, c.n - 1)
        msg = bytes(rnd.randrange(256) for _ in range(20 + 9 * i))
        e = int.from_bytes(hashlib.sha256(msg).digest(), 'big')
        R = mul(c, k, (c.gx, c.gy))
        r = R[0] % c.n
        s = pow(k, -1, c.n) * (e + r * d) % c.n
        Q = mul(c, d, (c.gx, c.gy))
        sig = r.to_bytes(nb, 'big') + s.to_bytes(nb, 'big')
        pk = Q[0].to_bytes(nb, 'big') + Q[1].to_bytes(nb, 'big')
        pool = (k - 1).to_bytes(nb, 'big') + bytes(8)
        tag = 'secp256k1 rnd%d' % i
        out.append(Vec(tag + ' verify ok', 'secp256k1', 2, msg=msg, sig=sig, pk=pk, exp_ok=1))
        out.append(Vec(tag + ' verify bad msg', 'secp256k1', 2, msg=flip(msg, 1), sig=sig, pk=pk, exp_ok=0))
        out.append(Vec(tag + ' sign', 'secp256k1', 1, msg=msg, key=d.to_bytes(nb, 'big'), pool=pool, exp_ok=1, exp_res=sig))
        if i == 0:
            out.append(Vec(tag + ' keygen', 'secp256k1', 0, key=d.to_bytes(nb, 'big'), exp_ok=1, exp_res=pk))
            out.append(Vec(tag + ' sign+vas', 'secp256k1', 3, msg=msg, key=d.to_bytes(nb, 'big'), pool=pool, exp_ok=1, exp_res=sig))
            out.append(Vec(tag + ' sign+corrupt+vas', 'secp256k1', 4, msg=msg, key=d.to_bytes(nb, 'big'), pool=pool, exp_ok=0))
    return out


OPENSSL = os.environ.get('OPENSSL', 'C:/Users/PC/Tools/msys64/usr/bin/openssl.exe')
CURVE_OID = {'P-256': '06082a8648ce3d030107', 'P-384': '06052b81040022', 'P-521': '06052b81040023',
             'secp256k1': '06052b8104000a'}


def _der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255]))
    return bytes([tag]) + ln + body


def _der_int(v):
    b = v.to_bytes((v.bit_length() + 8) // 8, 'big')
    return _der(0x02, b)


def openssl_verify(cname, qx, qy, msg, r, s, hname):
    """Independent check of an ECDSA signature with OpenSSL (dgst -verify over the message with the SHA3 hash)."""
    import subprocess
    import tempfile
    nb = CURVES[cname].nbytes
    spki = _der(0x30, _der(0x30, bytes.fromhex('06072a8648ce3d0201' + CURVE_OID[cname])) +
                _der(0x03, b'\x00\x04' + qx.to_bytes(nb, 'big') + qy.to_bytes(nb, 'big')))
    sig = _der(0x30, _der_int(r) + _der_int(s))
    with tempfile.TemporaryDirectory() as d:
        open(d + '/pub.der', 'wb').write(spki)
        open(d + '/sig.der', 'wb').write(sig)
        open(d + '/msg.bin', 'wb').write(msg)
        p = subprocess.run([OPENSSL, 'dgst', '-' + hname.replace('_', '-'), '-verify', d + '/pub.der', '-keyform', 'DER',
                            '-signature', d + '/sig.der', d + '/msg.bin'], capture_output=True, text=True)
    return 'Verified OK' in p.stdout


def sha3_set():
    """DEC-018: ECDSA with the SHA3 hashes (dsig_op.hash 3, 4, 5 = SHA3-256, SHA3-384, SHA3-512) and a given nonce (pool).
    The signature is computed with the textbook group law (e = leftmost bits of the digest, FIPS 186-5 section 6.4.1) and
    then checked by OpenSSL (dgst -verify); a vector that OpenSSL does not verify stops the generator. Per pair: verify ok,
    verify with a changed message, sign (the result must equal the signature)."""
    out = []
    rnd = random.Random(3202)
    pairs = [('P-256', 3, 'sha3_256'), ('P-384', 4, 'sha3_384'), ('P-521', 5, 'sha3_512'), ('P-256', 5, 'sha3_512'),
             ('secp256k1', 3, 'sha3_256'), ('P-256', 4, 'sha3_384'), ('P-384', 5, 'sha3_512'), ('secp256k1', 1, 'sha384'),
             ('secp256k1', 2, 'sha512'), ('secp256k1', 4, 'sha3_384'), ('secp256k1', 5, 'sha3_512')]
    for cname, hop, hname in pairs:
        c = CURVES[cname]
        nb = c.nbytes
        d = rnd.randrange(1, c.n)
        k = rnd.randrange(2, c.n - 1)
        msg = b'ECDSA %s with %s' % (cname.encode(), hname.encode())
        dig = getattr(hashlib, hname)(msg).digest()
        e = int.from_bytes(dig, 'big') >> max(0, 8 * len(dig) - c.n.bit_length())
        R = mul(c, k, (c.gx, c.gy))
        r = R[0] % c.n
        s = pow(k, -1, c.n) * (e + r * d) % c.n
        Q = mul(c, d, (c.gx, c.gy))
        assert openssl_verify(cname, Q[0], Q[1], msg, r, s, hname), ('OpenSSL rejects', cname, hname)
        sig = r.to_bytes(nb, 'big') + s.to_bytes(nb, 'big')
        pk = Q[0].to_bytes(nb, 'big') + Q[1].to_bytes(nb, 'big')
        pool = (k - 1).to_bytes(nb, 'big') + bytes(8)
        tag = '%s %s' % (cname, hname)
        out.append(Vec(tag + ' verify ok', cname, 2, hash_=hop, msg=msg, sig=sig, pk=pk, exp_ok=1))
        out.append(Vec(tag + ' verify bad msg', cname, 2, hash_=hop, msg=flip(msg, 2), sig=sig, pk=pk, exp_ok=0))
        out.append(Vec(tag + ' sign', cname, 1, hash_=hop, msg=msg, key=d.to_bytes(nb, 'big'), pool=pool, exp_ok=1, exp_res=sig))
    return out


def prehash_set():
    """DEC-062: prehash form of ECDSA. The message area holds the digest H(M) and the engine must use it as it is. Every curve with
    every allowed hash: the signature comes from the textbook group law with e = leftmost bits of H(M) (FIPS 186-5 section 6.4.1).
    Per pair: verify ok, a changed digest, the same input as a pure message (rejected), sign; the SHA-2 pairs also sign with
    the RFC 6979 nonce (reference of test_rfc6979_retry.py), and one verify-after-sign, good and corrupted, per curve."""
    import test_rfc6979_retry as R6
    out = []
    rnd = random.Random(6200)
    names = ['sha256', 'sha384', 'sha512', 'sha3_256', 'sha3_384', 'sha3_512']
    minb = {'P-384': 48, 'P-521': 64}
    for cname in ('P-256', 'P-384', 'P-521', 'secp256k1'):
        c = CURVES[cname]
        nb = c.nbytes
        first = True
        for hop, hname in enumerate(names):
            dig = getattr(hashlib, hname)(b'prehash %s %s' % (cname.encode(), hname.encode())).digest()
            if len(dig) < minb.get(cname, 32):
                continue
            e = int.from_bytes(dig, 'big') >> max(0, 8 * len(dig) - c.n.bit_length())
            d = rnd.randrange(1, c.n)
            Q = mul(c, d, (c.gx, c.gy))
            pk = Q[0].to_bytes(nb, 'big') + Q[1].to_bytes(nb, 'big')
            key = d.to_bytes(nb, 'big')

            def sign(k):
                r = mul(c, k, (c.gx, c.gy))[0] % c.n
                return r.to_bytes(nb, 'big') + (pow(k, -1, c.n) * (e + r * d) % c.n).to_bytes(nb, 'big')

            k = rnd.randrange(2, c.n - 1)
            sig, pool = sign(k), (k - 1).to_bytes(nb, 'big') + bytes(8)
            tag = '%s prehash %s' % (cname, hname)
            out.append(Vec(tag + ' verify ok', cname, 2, hash_=hop, msg=dig, sig=sig, pk=pk, exp_ok=1, form=1))
            out.append(Vec(tag + ' verify bad digest', cname, 2, hash_=hop, msg=flip(dig, 0), sig=sig, pk=pk, exp_ok=0, form=1))
            out.append(Vec(tag + ' digest as a pure message', cname, 2, hash_=hop, msg=dig, sig=sig, pk=pk, exp_ok=0))
            out.append(Vec(tag + ' sign', cname, 1, hash_=hop, msg=dig, key=key, pool=pool, exp_ok=1, exp_res=sig, form=1))
            if hop < 3:
                kd, _ = R6.ref_k(d, dig, c.n, c.n.bit_length(), hname, c.n)
                out.append(Vec(tag + ' det sign', cname, 1, hash_=hop, msg=dig, key=key, exp_ok=1, exp_res=sign(kd), det=1, form=1))
            if first:
                first = False
                out.append(Vec(tag + ' sign+vas', cname, 3, hash_=hop, msg=dig, key=key, pool=pool, exp_ok=1, exp_res=sig, form=1))
                out.append(Vec(tag + ' sign+corrupt+vas', cname, 4, hash_=hop, msg=dig, key=key, pool=pool, exp_ok=0, form=1))
    return out


XSIZE = {'X25519': 32, 'X448': 56}
BADPT, BADKEY = 16, 8                       # dsig_err flags of the engine errors (bit 4, bit 3)


def ecdh_set():
    """ ECDH on the four Weierstrass curves (SP 800-56A): the shared secret is the x-coordinate of d Q. References: OpenSSL (pkeyutl
    -derive, checked against the group law at generation time). Per curve: a valid key pair, a point off the curve, a key that is not
    in 1..n-1; P-256 also with the key 1 and n - 1; every curve also with a coordinate that is not below p; and the scrub of
    the result area (vector op 6) per curve."""
    out = []
    rnd = random.Random(5903)
    for cname in ('P-256', 'P-384', 'P-521', 'secp256k1'):
        c = CURVES[cname]
        nb = c.nbytes
        da, db = rnd.randrange(2, c.n - 1), rnd.randrange(2, c.n - 1)
        qb = K.ec_public(cname, db)
        pk = qb[0].to_bytes(nb, 'big') + qb[1].to_bytes(nb, 'big')
        ss = K.ec_derive(cname, da, qb[0], qb[1])
        assert ss == K.ec_shared(cname, da, qb)
        out.append(Vec(cname + ' ecdh valid', cname, 5, key=da.to_bytes(nb, 'big'), pk=pk, exp_ok=1, exp_res=ss))
        if cname == 'P-256':
            for d in (1, c.n - 1):
                out.append(Vec('%s ecdh d = %s' % (cname, 'n - 1' if d > 1 else '1'), cname, 5, key=d.to_bytes(nb, 'big'), pk=pk,
                               exp_ok=1, exp_res=K.ec_derive(cname, d, qb[0], qb[1])))
        out.append(Vec(cname + ' ecdh point off the curve', cname, 5, key=da.to_bytes(nb, 'big'), pk=flip(pk, 2 * nb - 1), exp_err=BADPT))
        # a point on the curve whose x-coordinate is written as x + p: the curve equation holds modulo p, so only the range
        # check of SP 800-56A 5.6.2.3.3 rejects it (x is small so that x + p still fits in the field element length)
        xs = rnd.getrandbits(31 if cname == 'secp256k1' else 100)
        while True:
            rhs = (xs ** 3 + c.a * xs + c.b) % c.p
            ys = pow(rhs, (c.p + 1) // 4, c.p)
            if ys * ys % c.p == rhs:
                break
            xs += 1
        assert xs + c.p < (1 << (8 * nb))
        out.append(Vec(cname + ' ecdh x + p (valid modulo p)', cname, 5, key=da.to_bytes(nb, 'big'),
                       pk=(xs + c.p).to_bytes(nb, 'big') + ys.to_bytes(nb, 'big'), exp_err=BADPT))
        bad = bytes(nb) if cname in ('P-256', 'P-521') else c.n.to_bytes(nb, 'big')
        out.append(Vec(cname + ' ecdh d = %s' % ('0' if cname in ('P-256', 'P-521') else 'n'), cname, 5, key=bad, pk=pk, exp_err=BADKEY))
        out.append(Vec(cname + ' scrub', cname, 6, exp_ok=1, exp_res=bytes(nb)))
    return out


def xdh_set():
    """ X25519 and X448 (RFC 7748): the vectors of sections 5.2 and 6, the iterated X25519 (1 iteration), the public key from the base
    point, non-canonical u and bit 255 of u, results of small order (all zero: BADPT), random pairs; each checked by OpenSSL at
    generation time. The scrub of the result area per curve."""
    out = []
    rnd = random.Random(7748)
    for name in ('X25519', 'X448'):
        nb = XSIZE[name]
        base = bytes([9 if name == 'X25519' else 5]) + bytes(nb - 1)
        for i, (k, u, o) in enumerate(K.RFC7748[name]):
            out.append(Vec('%s rfc7748 5.2 #%d' % (name, i), name, 5, key=bytes.fromhex(k), pk=bytes.fromhex(u), exp_ok=1, exp_res=bytes.fromhex(o)))
        ka, pa, kb, pb, ss = [bytes.fromhex(v) for v in K.RFC7748_DH[name]]
        out.append(Vec(name + ' public key (base point)', name, 5, key=ka, pk=base, exp_ok=1, exp_res=pa))
        out.append(Vec(name + ' shared secret', name, 5, key=ka, pk=pb, exp_ok=1, exp_res=ss))
        k, u = rnd.randbytes(nb), rnd.randbytes(nb)
        ref = K.x_derive(name, k, u)
        out.append(Vec(name + ' random pair', name, 5, key=k, pk=u, exp_ok=1, exp_res=ref))
        u0 = (5).to_bytes(nb, 'little')
        if name == 'X25519':
            p = 2 ** 255 - 19
            it = K.x_derive(name, base, base)
            assert it.hex() == '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079'
            out.append(Vec(name + ' iterated 1', name, 5, key=base, pk=base, exp_ok=1, exp_res=it))
            hi = bytearray(u0)
            hi[-1] |= 0x80
            out.append(Vec(name + ' u with bit 255 set', name, 5, key=k, pk=bytes(hi), exp_ok=1, exp_res=K.x_derive(name, k, u0)))
            out.append(Vec(name + ' u of order 8', name, 5, key=k, exp_err=BADPT,
                           pk=bytes.fromhex('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800')))
        else:
            p = 2 ** 448 - 2 ** 224 - 1
        out.append(Vec(name + ' non-canonical u = 5 + p', name, 5, key=k, pk=(5 + p).to_bytes(nb, 'little'), exp_ok=1, exp_res=K.x_derive(name, k, u0)))
        out.append(Vec(name + ' u = 0', name, 5, key=k, pk=bytes(nb), exp_err=BADPT))
        out.append(Vec(name + ' u = 1', name, 5, key=k, pk=bytes([1]) + bytes(nb - 1), exp_err=BADPT))
        out.append(Vec(name + ' scrub', name, 6, exp_ok=1, exp_res=bytes(nb)))
    return out


def ctkex_set():
    """ Constant time of the key agreement (REQ-SEC-002): valid vectors with very different keys and points. The testbench
    option +CT requires the same number of cycles for every vector of an algorithm and operation."""
    out = []
    rnd = random.Random(2002)
    for cname in ('P-256', 'P-521'):
        c = CURVES[cname]
        nb = c.nbytes
        qb = K.ec_public(cname, 12345)
        pk = qb[0].to_bytes(nb, 'big') + qb[1].to_bytes(nb, 'big')
        for d in (1, 2, c.n - 1, (1 << (c.n.bit_length() - 1)) + 1, rnd.randrange(2, c.n)):
            out.append(Vec('%s ecdh d = %x' % (cname, d % (1 << 32)), cname, 5, key=d.to_bytes(nb, 'big'), pk=pk, exp_ok=1,
                           exp_res=K.ec_derive(cname, d, qb[0], qb[1])))
    for name in ('X25519', 'X448'):
        nb = XSIZE[name]
        for k in (bytes(nb), bytes([255]) * nb, rnd.randbytes(nb), bytes([1]) + bytes(nb - 1)):
            u = rnd.randbytes(nb)
            out.append(Vec('%s k = %s' % (name, k[:2].hex()), name, 5, key=k, pk=u, exp_ok=1, exp_res=K.x_derive(name, k, u)))
    return out


def build(setname):
    if setname == 'prehash':
        return prehash_set()
    if setname == 'k256':
        return k256_set()
    if setname == 'sha3':
        return sha3_set()
    if setname == 'ct':
        return ct_set()
    if setname == 'ecdh':
        return ecdh_set()
    if setname == 'xdh':
        return xdh_set()
    if setname == 'ctkex':
        return ctkex_set()
    ed25519 = _t().ed25519_vectors()
    ed448 = _t().ed448_vectors()
    if setname == 'ed25519':
        return ed_set('Ed25519', ed25519, 32, False)
    if setname == 'ed448':
        return ed_set('Ed448', ed448, 57, True)
    if setname == 'det':
        return det_set()
    if setname == 'edvar':
        return edvar_set()
    if setname == 'p256':
        return ecdsa_set('P-256')
    if setname == 'p384':
        return ecdsa_set('P-384', per_curve=[(1, b'sample'), (2, b'test')])
    if setname == 'p521':
        return ecdsa_set('P-521', per_curve=[(2, b'sample')])
    if setname == 'p384full':
        return ecdsa_set('P-384')
    if setname == 'p521full':
        return ecdsa_set('P-521')
    if setname == 'quick':
        return (ed_set('Ed25519', ed25519[:1], 32, False)[:6] + ecdsa_set('P-256', per_curve=[(0, b'sample')])[:4])
    raise SystemExit('unknown set ' + setname)


def main(setname, out, manifest):
    try:
        vecs = build(setname)
    except FileNotFoundError:
        # the standards text (RFC 8032, RFC 6979) that the sets of the signature algorithms are generated from is not installed:
        # use the frozen copy that this generator wrote on 2026-11-26 (verification/vectors/ec)
        import shutil
        fz = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'vectors', 'ec', setname)
        if not os.path.exists(fz + '.hex'):
            raise
        shutil.copyfile(fz + '.hex', out)
        shutil.copyfile(fz + '.txt', manifest)
        print('%s: frozen vectors (the standards text is not installed)' % setname)
        return
    with open(out, 'w') as fh:
        for v in vecs:
            for byte in v.block():
                fh.write('%02x\n' % byte)
    with open(manifest, 'w') as fh:
        for i, v in enumerate(vecs):
            fh.write('%d\t%s\n' % (i, v.name))
    print('%s: %d vectors' % (setname, len(vecs)))


if __name__ == '__main__':
    main(*sys.argv[1:4])
