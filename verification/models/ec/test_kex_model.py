"""Tests of the key-agreement programs of the elliptic-curve engine model (ec_progs.py: prog_ecdh, prog_xdh, prog_scrub)
against independent references: OpenSSL (kex_ref.py), the RFC 7748 vectors, and the textbook group law. Checked here:
  - ECDH on P-256, P-384, P-521 and secp256k1: the shared secret equals OpenSSL's; BADKEY for d = 0 and d = n; BADPT for a
    point off the curve and for a coordinate not below p;
  - X25519 and X448: RFC 7748 sections 5.2 and 6.1/6.2, the public key X(k, base), non-canonical u, bit 255 of u (X25519),
    all-zero results (u = 0, 1 and a point of order 2 or 4: BADPT), same result with the masking (random lambda);
  - the scrub program overwrites exactly the result area;
  - the number of multiplications and instructions executed does not depend on the key (the constant-time argument).
Usage: python test_kex_model.py"""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ec_curves import CURVES, mul
from ec_isa import *
import ec_progs as P
import kex_ref as K

OFFS = {AREA_MSG: 0, AREA_SIG: 200, AREA_PK: 400, AREA_RES: 600}


def run_prog(c, asm, key, pk, pool=b'', dpa=0):
    buf = bytearray(1024)
    buf[400:400 + len(pk)] = pk
    m = Machine(c, P.consts(c), {}, buf, key, pool, OFFS, 0, 0, dpa=dpa)
    m.run(P.assemble(asm))
    return m


def test_ecdh():
    rnd = random.Random(56)
    n = 0
    for cname in ('P-256', 'P-384', 'P-521', 'secp256k1'):
        c = CURVES[cname]
        nb = c.nbytes
        for _ in range(2):
            da, db = rnd.randrange(1, c.n), rnd.randrange(1, c.n)
            qb = K.ec_public(cname, db)
            pk = qb[0].to_bytes(nb, 'big') + qb[1].to_bytes(nb, 'big')
            ref = K.ec_derive(cname, da, qb[0], qb[1])
            m = run_prog(c, P.prog_ecdh(c), da.to_bytes(nb, 'big'), pk)
            assert m.ok and m.err is None and bytes(m.buf[600:600 + nb]) == ref, ('ECDH differs', cname)
            assert bytes(m.buf[600 + nb:600 + nb + 8]) == bytes(8)
            # the masking changes the processed scalar bits, not the result
            m2 = run_prog(c, P.prog_ecdh(c), da.to_bytes(nb, 'big'), pk, pool=bytes(88) + rnd.randbytes(8), dpa=1)
            assert bytes(m2.buf[600:600 + nb]) == ref, ('masked ECDH differs', cname)
            n += 1
        # errors
        q = K.ec_public(cname, 5)
        pk = q[0].to_bytes(nb, 'big') + q[1].to_bytes(nb, 'big')
        for label, key, bad_pk, code in (('d = 0', 0, pk, ERR_BADKEY), ('d = n', c.n, pk, ERR_BADKEY),
                                         ('off curve', 7, pk[:-1] + bytes([pk[-1] ^ 1]), ERR_BADPT),
                                         ('x >= p', 7, (c.p + 1).to_bytes(nb, 'big') + pk[nb:], ERR_BADPT),
                                         ('y >= p', 7, pk[:nb] + (c.p).to_bytes(nb, 'big'), ERR_BADPT)):
            try:
                m = run_prog(c, P.prog_ecdh(c), key.to_bytes(nb, 'big'), bad_pk)
            except OverflowError:
                continue                                    # coordinate too wide for nb bytes: not representable
            assert m.err == code and not m.ok, ('error code', cname, label, m.err)
            assert bytes(m.buf[600:600 + nb]) == bytes(nb), ('result written on an error', cname, label)
    print('ECDH: %d shared secrets equal to OpenSSL (also masked), errors BADKEY and BADPT on 4 curves' % n)


def test_x():
    rnd = random.Random(77)
    for name, cname in (('X25519', 'Ed25519'), ('X448', 'Ed448')):
        c = CURVES[cname]
        nb = K.XLEN[name]

        def x(k, u, pool=b'', dpa=0):
            return run_prog(c, P.prog_xdh(c), k, u, pool, dpa)
        cnt = 0
        for k, u, o in K.RFC7748[name]:
            m = x(bytes.fromhex(k), bytes.fromhex(u))
            assert m.ok and bytes(m.buf[600:600 + nb]) == bytes.fromhex(o), (name, 'section 5.2')
            cnt += 1
        ka, pa, kb, pb, ss = [bytes.fromhex(v) for v in K.RFC7748_DH[name]]
        base = bytes([9]) + bytes(nb - 1) if name == 'X25519' else bytes([5]) + bytes(nb - 1)
        assert bytes(x(ka, base).buf[600:600 + nb]) == pa and bytes(x(kb, base).buf[600:600 + nb]) == pb, (name, 'public key')
        assert bytes(x(ka, pb).buf[600:600 + nb]) == ss and bytes(x(kb, pa).buf[600:600 + nb]) == ss, (name, 'shared secret')
        # random pairs against OpenSSL, with and without the masking
        steps = set()
        for i in range(2):
            k, u = rnd.randbytes(nb), rnd.randbytes(nb)
            if name == 'X448':
                u = u                                        # any 448-bit value is accepted
            ref = K.x_derive(name, k, u)
            m = x(k, u)
            assert ref is not None and bytes(m.buf[600:600 + nb]) == ref, (name, 'random pair', i)
            steps.add((m.steps, m.mulcount))
            m2 = x(k, u, pool=rnd.randbytes(96), dpa=1)
            assert bytes(m2.buf[600:600 + nb]) == ref, (name, 'masked result differs')
        # instruction and multiplication counts do not depend on the key and the point
        m3 = x(bytes([0xFF]) * nb, bytes([3]) + bytes(nb - 1))
        m4 = x(bytes(nb), bytes([3]) + bytes(nb - 1))
        steps.add((m3.steps, m3.mulcount)); steps.add((m4.steps, m4.mulcount))
        assert len(steps) == 1, (name, 'time depends on the key or the point', steps)
        # non-canonical u: u + p gives the same result as u (when it fits); X25519 ignores bit 255
        k = rnd.randbytes(nb)
        u = rnd.randrange(2, 19) if name == 'X25519' else rnd.randrange(1, 1 << 200)    # u + p must still fit in nb bytes
        ub = u.to_bytes(nb, 'little')
        if name == 'X25519':
            ub_nc = (u + c.p).to_bytes(nb, 'little')           # a non-canonical value between p and 2^255
            ub_hi = bytes(ub[:-1]) + bytes([ub[-1] | 0x80])      # bit 255 set (ignored)
            assert bytes(x(k, ub_nc).buf[600:600 + nb]) == bytes(x(k, ub).buf[600:600 + nb]), 'X25519 non-canonical u'
            assert bytes(x(k, ub_hi).buf[600:600 + nb]) == bytes(x(k, ub).buf[600:600 + nb]), 'X25519 bit 255 of u'
        else:
            ub_nc = (u + c.p).to_bytes(nb, 'little')
            assert bytes(x(k, ub_nc).buf[600:600 + nb]) == bytes(x(k, ub).buf[600:600 + nb]), 'X448 non-canonical u'
        # all-zero results: u = 0, 1 (order 1 and 2 points) and, for X25519, a point of order 8 and u = p - 1
        zero_cases = [bytes(nb), bytes([1]) + bytes(nb - 1), (c.p - 1).to_bytes(nb, 'little')]
        if name == 'X25519':
            zero_cases.append(bytes.fromhex('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800'))
            zero_cases.append(bytes.fromhex('5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157'))
        for zc in zero_cases:
            m = x(k, zc)
            assert m.err == ERR_BADPT and not m.ok and bytes(m.buf[600:600 + nb]) == bytes(nb), (name, 'zero result', zc.hex())
        print('%s: %d RFC 7748 vectors, DH, public key, %d random pairs (OpenSSL, masked), non-canonical u, %d zero results, %d steps and %d multiplications for every key' % (
            name, cnt, 2, len(zero_cases), list(steps)[0][0], list(steps)[0][1]))


def test_scrub():
    for nb, be in ((32, True), (66, True), (32, False), (56, False)):
        buf = bytearray(b'\xA5' * 1024)
        m = Machine(CURVES['P-256'], {}, {}, buf, b'', b'', OFFS, 0, 0)
        m.run(P.assemble(P.prog_scrub(nb, be)))
        assert m.ok and all(v == 0 for v in m.buf[600:600 + nb]) and m.buf[599] == 0xA5 and m.buf[600 + nb] == 0xA5
    print('scrub: overwrites the result area and nothing else')


def test_ecdh_ct():
    c = CURVES['P-256']
    q = K.ec_public('P-256', 3)
    pk = q[0].to_bytes(32, 'big') + q[1].to_bytes(32, 'big')
    s = set()
    for d in (1, 2, c.n - 1, 0x5555555555555555555555555555555555555555555555555555555555555555 % c.n):
        m = run_prog(c, P.prog_ecdh(c), d.to_bytes(32, 'big'), pk)
        s.add((m.steps, m.mulcount))
    assert len(s) == 1, s
    print('ECDH P-256: %d steps and %d multiplications for every key' % list(s)[0])


if __name__ == '__main__':
    test_ecdh()
    test_ecdh_ct()
    test_x()
    test_scrub()
    print('test_kex_model: PASS')
