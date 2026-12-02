"""Independent references of the key agreement (ECDH on P-256, P-384, P-521 and secp256k1; X25519 and X448): OpenSSL
(`pkeyutl -derive`, `pkey -pubout`) driven through DER files, and the textbook group law of ec_curves.py. Nothing here is
taken from the RTL or from the engine programs.
Usage as a script: python kex_ref.py   (self test: the RFC 7748 vectors of sections 5.2 and 6.1 against OpenSSL)"""
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ec_curves import CURVES, mul

OPENSSL = os.environ.get('OPENSSL', 'C:/Users/PC/Tools/msys64/usr/bin/openssl.exe')
CURVE_OID = {'P-256': '2a8648ce3d030107', 'P-384': '2b81040022', 'P-521': '2b81040023', 'secp256k1': '2b8104000a'}
XOID = {'X25519': '2b656e', 'X448': '2b656f'}
XLEN = {'X25519': 32, 'X448': 56}


def _der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255]))
    return bytes([tag]) + ln + body


def _run(args, files):
    with tempfile.TemporaryDirectory() as d:
        for k, v in files.items():
            open(os.path.join(d, k), 'wb').write(v)
        p = subprocess.run([OPENSSL] + [a.replace('@', d + '/') if a.startswith('@') else a for a in args], capture_output=True)
        out = open(os.path.join(d, 'out.bin'), 'rb').read() if os.path.exists(os.path.join(d, 'out.bin')) else p.stdout
    return p.returncode, out


def ec_derive(cname, d, qx, qy):
    """Shared secret (x-coordinate, big endian, nbytes) of the private key d and the public point (qx, qy), by OpenSSL."""
    nb = CURVES[cname].nbytes
    oid = bytes.fromhex(CURVE_OID[cname])
    priv = _der(0x30, _der(0x02, b'\x01') + _der(0x04, d.to_bytes(nb, 'big')) + _der(0xA0, _der(0x06, oid)))
    pub = _der(0x30, _der(0x30, _der(0x06, bytes.fromhex('2a8648ce3d0201')) + _der(0x06, oid)) +
               _der(0x03, b'\x00\x04' + qx.to_bytes(nb, 'big') + qy.to_bytes(nb, 'big')))
    rc, out = _run(['pkeyutl', '-derive', '-inkey', '@priv.der', '-keyform', 'DER', '-peerkey', '@pub.der', '-peerform', 'DER',
                    '-out', '@out.bin'], {'priv.der': priv, 'pub.der': pub})
    assert rc == 0, ('openssl derive failed', cname)
    return out


def _x_priv(name, k):
    oid = bytes.fromhex(XOID[name])
    return _der(0x30, _der(0x02, b'\x00') + _der(0x30, _der(0x06, oid)) + _der(0x04, _der(0x04, k)))


def _x_pub(name, u):
    oid = bytes.fromhex(XOID[name])
    return _der(0x30, _der(0x30, _der(0x06, oid)) + _der(0x03, b'\x00' + u))


def x_derive(name, k, u):
    """X25519 / X448 of the raw scalar k and the raw u-coordinate (both little endian byte strings), by OpenSSL. Returns None when
    OpenSSL rejects the result (a value of small order gives the all-zero output)."""
    rc, out = _run(['pkeyutl', '-derive', '-inkey', '@priv.der', '-keyform', 'DER', '-peerkey', '@pub.der', '-peerform', 'DER',
                    '-out', '@out.bin'], {'priv.der': _x_priv(name, k), 'pub.der': _x_pub(name, u)})
    return out if rc == 0 else None


def x_public(name, k):
    """Public key X(k, base point) by OpenSSL (`pkey -pubout`)."""
    rc, out = _run(['pkey', '-inform', 'DER', '-in', '@priv.der', '-pubout', '-outform', 'DER', '-out', '@out.bin'],
                   {'priv.der': _x_priv(name, k)})
    assert rc == 0
    return out[-XLEN[name]:]


def ec_public(cname, d):
    c = CURVES[cname]
    q = mul(c, d, (c.gx, c.gy))
    return q


def ec_shared(cname, d, q):
    """Shared secret by the textbook group law (affine x of d Q), big endian."""
    c = CURVES[cname]
    r = mul(c, d, q)
    return r[0].to_bytes(c.nbytes, 'big')


# RFC 7748 vectors (sections 5.2 and 6.1), as published; the self test confirms them against OpenSSL
RFC7748 = {
    'X25519': [
        ('a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
         'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c',
         'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552'),
        ('4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
         'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493',
         '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957')],
    'X448': [
        ('3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3',
         '06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086',
         'ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f'),
        ('203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f',
         '0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db',
         '884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a5700df34321d62077e63633c575c1c954514e99da7c179d')]}
# section 6.1 (X25519) and 6.2 (X448): Alice private, Alice public, Bob private, Bob public, shared secret
RFC7748_DH = {
    'X25519': ('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
               '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
               '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb',
               'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
               '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'),
    'X448': ('9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf574a9419744897391006382a6f127ab1d9ac2d8c0a598726b',
             '9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc836647241d953d40c5b12da88120d53177f80e532c41fa0',
             '1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120bb5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d',
             '3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972fc3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609',
             '07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d')}


def main():
    bad = 0
    for name, vecs in RFC7748.items():
        for k, u, o in vecs:
            got = x_derive(name, bytes.fromhex(k), bytes.fromhex(u))
            if got != bytes.fromhex(o):
                bad += 1
                print('MISMATCH', name, 'section 5.2 vector')
    for name, (ka, pa, kb, pb, ss) in RFC7748_DH.items():
        if x_public(name, bytes.fromhex(ka)) != bytes.fromhex(pa) or x_public(name, bytes.fromhex(kb)) != bytes.fromhex(pb):
            bad += 1
            print('MISMATCH', name, 'public key')
        if x_derive(name, bytes.fromhex(ka), bytes.fromhex(pb)) != bytes.fromhex(ss):
            bad += 1
            print('MISMATCH', name, 'shared secret')
    # the group law against OpenSSL on one random pair per curve
    import random
    rnd = random.Random(7)
    for cname in CURVE_OID:
        c = CURVES[cname]
        da, db = rnd.randrange(1, c.n), rnd.randrange(1, c.n)
        qb = ec_public(cname, db)
        if ec_derive(cname, da, qb[0], qb[1]) != ec_shared(cname, da, qb):
            bad += 1
            print('MISMATCH group law', cname)
    print('kex_ref: %s' % ('PASS' if bad == 0 else 'FAIL (%d)' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
