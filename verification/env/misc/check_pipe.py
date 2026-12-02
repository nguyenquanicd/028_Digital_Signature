"""Timing option PARA_PIPE_ROM (DEC-057): with the option the engine takes one fetch cycle more for every instruction, so the cycle
count of a vector must rise by exactly the number of instructions that the model executes for it. The check compares the
logs of the engine test without the option (sim/ec_final) and with it (sim/ec_final_pipe) for the first X25519, the first X448 and the first
P-256 ECDH vector and the instruction counts of the model (ec_isa.Machine.steps). Writes sim/pipe_delta.txt.
Usage: python check_pipe.py"""
import os
import random
import re
import sys

V = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')).replace(chr(92), '/')
S = V + '/sim/'
sys.path.insert(0, V + '/models/ec')
from ec_curves import CURVES
from ec_isa import *
import ec_progs as P
import kex_ref as K


def cycles(tag, s, n):
    txt = open(S + '%s/%s.log' % (tag, s), errors='replace').read()
    return int(re.search(r'VEC %d (?:PASS|FAIL) cycles=(\d+)' % n, txt).group(1))


def steps(c, asm, key, pk):
    buf = bytearray(1024)
    buf[400:400 + len(pk)] = pk
    m = Machine(c, P.consts(c), {}, buf, key, b'', {AREA_MSG: 0, AREA_SIG: 200, AREA_PK: 400, AREA_RES: 600}, 0, 0)
    m.run(P.assemble(asm))
    return m.steps


def main():
    out = []
    ok = True
    cases = [('X25519', 'xdh', 0), ('X448', 'xdh', 12), ('ECDH', 'ecdh', 0)]
    got = {}
    for name, s, n in cases:
        d = cycles('ec_final_pipe', s, n) - cycles('ec_final', s, n)
        if name == 'ECDH':
            c = CURVES['P-256']
            q = K.ec_public('P-256', 5)
            m = steps(c, P.prog_ecdh(c), (7).to_bytes(32, 'big'), q[0].to_bytes(32, 'big') + q[1].to_bytes(32, 'big'))
        else:
            c = CURVES['Ed25519' if name == 'X25519' else 'Ed448']
            nb = 32 if name == 'X25519' else 56
            m = steps(c, P.prog_xdh(c), bytes([3]) * nb, bytes([9]) + bytes(nb - 1))
        got[name] = (d, m)
        ok &= (d == m)
    line = 'pipe delta: X25519 %d X448 %d ECDH %d' % (got['X25519'][0], got['X448'][0], got['ECDH'][0])
    out += [line, 'model instructions: X25519 %d X448 %d ECDH %d' % (got['X25519'][1], got['X448'][1], got['ECDH'][1]),
            'RESULT: %s' % ('PASS' if ok else 'FAIL')]
    open(S + 'pipe_delta.txt', 'w').write('\n'.join(out) + '\n')
    print('\n'.join(out))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
