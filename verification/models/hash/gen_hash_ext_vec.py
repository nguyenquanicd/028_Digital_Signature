"""Vectors of tests/hash/tb_hash_ext.sv, made with hashlib (independent of the RTL): long messages, long SHAKE outputs, full head
and middle parts, high source addresses.
Line: n mode outlen hlen taddr tlen taddr2 tlen2 midlen digest_hex (the first 64 bytes of the digest). The message is
head || mem[taddr +: tlen] || mid || mem[taddr2 +: tlen2], with the byte functions below (the bench has the same ones).
Usage: python gen_hash_ext_vec.py <file>"""
import hashlib
import random
import sys

MODES = {1: ('sha256', 32), 2: ('sha384', 48), 3: ('sha512', 64), 9: ('sha3_256', 32), 10: ('sha3_384', 48), 11: ('sha3_512', 64),
         12: ('shake_128', None), 13: ('shake_256', None)}


def mem(i):
    return ((i * 73) ^ ((i >> 5) * 37) ^ ((i >> 11) * 91) ^ ((i >> 17) * 113) ^ 0x5A) & 255


def head(n, i):
    return (((i + 1) * (2 * n + 167)) ^ (i * i * 29 >> 2) ^ (n >> 1)) & 255


def mid(n, i):
    return (((i + 3) * (2 * n + 91)) ^ (i * i * 13 >> 3) ^ 0xA5) & 255


def main(path):
    r = random.Random(20261223)
    jobs = []
    for mode in MODES:                                     # every mode: all parts full, then every part missing once
        jobs += [(mode, 128, 7, 1000, 9, 700, 128), (mode, 0, 0, 0, 0, 0, 0), (mode, 0, 3, 77, 0, 0, 5), (mode, 5, 0, 0, 0, 0, 100)]
    for k in range(120):
        jobs.append((r.choice(list(MODES)), r.randrange(129), r.randrange(65536), r.choice([0, r.randrange(20), r.randrange(5000)]),
                     r.randrange(65536), r.choice([0, r.randrange(20), r.randrange(3000)]), r.randrange(129)))
    jobs += [(1, 33, 0xFFFFF5, 9000, 0xAAAAAB, 33000, 64), (13, 64, 0x555554, 40001, 0xFF0003, 17000, 0), (3, 1, 0x800000, 70000, 0x7FFFFE, 66000, 1)]
    lines = []
    for n, (mode, hl, ta, tl, ta2, tl2, ml) in enumerate(jobs):
        name, dl = MODES[mode]
        ol = dl or r.choice([1, 64, 137, 169, 1000, 0x1555, 0x2AAA, 0x7FFF, 0xFFFF] if n % 5 == 0 else [1, 32, 64, 200, 400])
        if (mode, n) in ((13, len(jobs) - 2),):
            ol = 0xFFFF
        if not ml:
            tl2 = 0 if not tl else tl2
        if ml == 0 and tl2 and not tl:
            tl2 = 0
        msg = bytes(head(n, i) for i in range(hl)) + bytes(mem(ta + i & 0xFFFFFF) for i in range(tl))
        msg += bytes(mid(n, i) for i in range(ml)) + bytes(mem(ta2 + i & 0xFFFFFF) for i in range(tl2))
        h = getattr(hashlib, name)(msg)
        dig = h.digest() if dl else h.digest(ol)
        lines.append('%d %d %d %d %d %d %d %d %d %s' % (n, mode, ol, hl, ta, tl, ta2, tl2, ml, dig[:64].hex()))
    open(path, 'w').write('\n'.join(lines) + '\n')
    print(len(lines), 'vectors')


main(sys.argv[1])
