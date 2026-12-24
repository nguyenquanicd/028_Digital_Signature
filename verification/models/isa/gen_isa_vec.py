"""Random programs of the three engine processors (instruction-level test, tests/isa/tb_isa.sv).

The product programs in the ROMs do not use every instruction (DEC-052). This generator writes legal random programs of the whole
instruction set, places them at random addresses of a test program memory, runs them on the bit-exact engine model
(ltp_isa.py, htp_isa.py, ec_isa.py) and writes the expected end state: registers, flags, local RAM, buffer, result. The expected
values never come from the RTL. Only operands that the model documents as legal are used: operands of modular operations are smaller
than the modulus, addresses are inside their memory, the call depth is at most that of the engine, both hash tails of the hash-tree
processor have the same source.
Usage: python gen_isa_vec.py <lat|hbs|ec> <programs> <seed> <output file> [pb18]
pb18: the curve programs use register 0 after the prehash form of HGO without a reload (regression test of the corrected finding PB-18).
Records of the output (hex): Z new program; P adr ins; A/B entry addresses (start, verify-after-sign); S field value; K/O key and pool;
D adr word initial buffer; T delay of the buffer; G 0|1 run (0 start, 1 verify-after-sign in the end cycle); after the run
X end word {vas, err, flags[11:0], sigok}; F flags; R reg value; M adr value local RAM; C adr word buffer; N compare everything."""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ('lat', 'hbs', 'ec', 'common'):
    sys.path.insert(0, os.path.join(HERE, '..', d))
AREA = 4096
BUF = 65536
PB18 = len(sys.argv) > 5 and sys.argv[5] == 'pb18'


class Prog:
    """Linear list of instructions with labels; place() cuts it into pieces at random addresses joined by jumps."""

    def __init__(self, rnd):
        self.r, self.code, self.lab, self.nl = rnd, [], {}, 0

    def e(self, op, rd=0, ra=0, rb=0, imm=0, to=None):
        self.code.append([op, rd, ra, rb, imm, to])

    def new(self):
        self.nl += 1
        return self.nl

    def at(self, lb):
        self.lab[lb] = len(self.code)

    def place(self, size):
        r, n = self.r, len(self.code)
        cuts = [0]
        while cuts[-1] < n:
            cuts.append(min(n, cuts[-1] + r.randint(20, 90)))
        parts = list(zip(cuts, cuts[1:]))
        need = n + len(parts)
        assert need < size - len(parts), need
        order = list(range(len(parts)))
        r.shuffle(order)
        gap, pos, base = size - need, 0, {}
        for k, p in enumerate(order):
            g = r.randint(0, 2 * gap // (len(parts) - k)) if k < len(parts) - 1 else gap
            g = min(g, gap)
            gap -= g
            pos += g
            base[p] = pos
            pos += parts[p][1] - parts[p][0] + 1
        adr = {}
        for p, (a, b) in enumerate(parts):
            for i in range(a, b):
                adr[i] = base[p] + i - a
        mem = {}
        for p, (a, b) in enumerate(parts):
            for i in range(a, b):
                op, rd, ra, rb, imm, to = self.code[i]
                if to is not None:
                    imm = (adr[self.lab[to[0]]] << 16) | adr[self.lab[to[1]]] | imm if isinstance(to, tuple) else adr[self.lab[to]]
                mem[adr[i]] = [op, rd, ra, rb, imm]
            if b < n:
                mem[base[p] + b - a] = ['JMP', 0, 0, 0, adr[b]]
        return mem, adr


class Mem:
    """Program memory for the model: an address without an instruction must never be reached."""

    def __init__(self, m):
        self.m = m

    def __getitem__(self, a):
        return self.m[a]


def value(r, w):
    k = r.random()
    if k < 0.12:
        return r.choice([0, 1, 2, (1 << w) - 1, (1 << w) - 2, 1 << (w - 1), (1 << (w - 1)) - 1])
    if k < 0.2:
        return 1 << r.randrange(w)
    if k < 0.3:
        return r.getrandbits(r.randint(1, w))
    return r.getrandbits(w)


class Common:
    NF, DEPTH, W = 8, 1, 32

    def __init__(self, r, I):
        self.r, self.I, self.p = r, I, Prog(r)
        self.avoid = set()                     # registers that the instructions of a loop or subroutine must not write
        self.favoid = set()

    def reg(self):
        return self.r.randrange(32)

    def dst(self):
        while True:
            d = self.r.randrange(32)
            if d not in self.avoid:
                self.wrote(d)
                return d

    def wrote(self, d):
        pass

    def fdst(self):
        while True:
            f = self.r.randrange(8)
            if f not in self.favoid:
                return f

    def distinct(self, n):
        c = [x for x in range(32) if x not in self.avoid]
        s = self.r.sample(c, n)
        for x in s:
            self.wrote(x)
        return s

    def flags(self):
        r, e = self.r, self.p.e
        for f in range(8):
            if f not in self.favoid and r.random() < 0.5:
                e('FSET', f, imm=r.randrange(2))
        for _ in range(4):
            e(r.choice(['FNOT', 'FAND', 'FOR']), self.fdst(), r.randrange(8), r.randrange(8))

    def diamond(self):
        r, p = self.r, self.p
        lb = p.new()
        self.compare()
        p.e(r.choice(['BRF', 'BRN']), 0, r.randrange(8), to=lb)
        for _ in range(r.randint(1, 4)):
            self.alu()
        p.at(lb)

    def calls(self, body):
        """DEPTH nested subroutines behind a jump; the last one calls the one before it, and so on."""
        p = self.p
        over, prev = p.new(), None
        p.e('JMP', to=over)
        for _ in range(self.DEPTH):
            s = p.new()
            p.at(s)
            for _ in range(self.r.randint(1, 4)):
                body()
            if prev:
                p.e('CALL', to=prev)
                body()
            p.e('RET')
            prev = s
        p.at(over)
        return prev

    def finish(self, last):
        r, e = self.r, self.p.e
        if last and r.random() < 0.3:
            e('ERR', imm=r.randrange(12))
        else:
            e('FSET', 7, imm=r.randrange(2)) if r.random() < 0.5 else self.compare()
            e('END')


class Lat(Common):
    DEPTH, W = 8, 32
    A3 = ['ADD', 'SUB', 'AND', 'OR', 'XOR', 'SHL', 'SHR', 'SAR', 'MULL']
    AI = ['ADDI', 'SUBI', 'ANDI', 'SHLI', 'SHRI', 'SARI']

    def __init__(self, r, I, st):
        super().__init__(r, I)
        self.st, self.used = st, []

    def ldi(self, d, v):
        self.p.e('LDI', d, imm=(self.r.getrandbits(11) << 32) | (v & 0xFFFFFFFF))

    def alu(self):
        r, e = self.r, self.p.e
        k = r.random()
        if k < 0.25:
            self.ldi(self.dst(), value(r, 32))
        elif k < 0.55:
            e(r.choice(self.A3), self.dst(), self.reg(), self.reg())
        elif k < 0.85:
            e(r.choice(self.AI), self.dst(), self.reg(), 0, (r.getrandbits(11) << 32) | value(r, 32))
        elif k < 0.9:
            e('MOV', self.dst(), self.reg())
        elif k < 0.93:
            e('NOP')
        elif k < 0.96:
            e('LDZ', self.dst(), self.reg())
        elif k < 0.98:
            e('LDP', self.dst(), imm=r.randint(1, 15))
        else:
            e('LDS', self.dst(), imm=r.randrange(8))

    def compare(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        v = value(r, 32)
        self.ldi(a, v)
        self.ldi(b, r.choice([v, v ^ 0x80000000, v + 1, v - 1, value(r, 32)]))
        for op in ('EQ', 'LTU', 'LTS'):
            e(op, self.fdst(), a, b)
        e('EQI', self.fdst(), a, 0, r.choice([v, value(r, 32)]))
        e('ISZ', self.fdst(), r.choice([a, b]))

    def mod(self):
        r, e, Q = self.r, self.p.e, self.I.Q
        a, b, t = self.distinct(3)
        for x in (a, b):
            if r.random() < 0.5:
                self.ldi(x, r.choice([0, 1, Q - 1, Q - 2, r.randrange(Q), r.randrange(Q)]))
            else:
                self.ldi(x, value(r, 32))
                self.ldi(t, Q)
                e('MODU', x, x, t)
        for op in ('ADDQ', 'SUBQ', 'MULQ'):
            e(op, self.dst() if op == 'MULQ' else t, a, b)

    def div(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        self.ldi(a, value(r, 32))
        self.ldi(b, r.choice([0, value(r, 32), r.getrandbits(8), r.getrandbits(20)]))
        e('DIVU', self.dst(), a, b) if r.random() < 0.5 else e('MODU', self.dst(), a, b)

    def ea(self, a, adr):
        """Loads register a so that a + imm is adr modulo 2^32; returns imm."""
        x = value(self.r, 32)
        self.ldi(a, x)
        return (adr - x) & 0xFFFFFFFF

    def ram(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        adr = r.randrange(32768)
        self.ldi(b, value(r, 32))
        e('SW', 0, a, b, self.ea(a, adr))
        self.used.append(adr)
        e('LW', self.dst(), a, 0, self.ea(a, r.choice(self.used)))

    def buf(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        self.ldi(b, value(r, 32))
        off, x = r.randrange(AREA), value(r, 32)
        self.ldi(a, x)
        e('BSB', 0, a, b, (((off - x) & 0xFFFFFF) << 2) | r.randrange(4))
        e('BLB', self.dst(), a, b, self.ea(a, r.randrange(AREA)))
        e('LDK', self.dst(), a, 0, self.ea(a, r.choice([r.randrange(68), r.randrange(68), 68, r.randrange(1 << 24)])))
        e('LDR', self.dst(), a, 0, self.ea(a, r.choice([r.randrange(96), r.randrange(96), 96, r.randrange(1 << 24)])))

    def hash(self):
        r, e, I = self.r, self.p.e, self.I
        n = r.choice([1, 7, 8, 9, 32, 64, 136, 168, 169, r.randint(1, 400)])
        a = self.distinct(1)[0]
        if r.random() < 0.3:
            e('XDRAIN')                        # no job open: no effect
        self.ldi(a, (r.getrandbits(16) << 16) | n)
        e('XSTART', 0, a, 0, r.choice([I.H_SHAKE128, I.H_SHAKE256]))
        for _ in range(r.choice([0, 1, 7, 8, 9, r.randint(0, 200)])):
            e('XPUT', 0, self.reg())
            if r.random() < 0.3:
                self.alu()
        e('XFIN')
        k = r.choice([n, n, 0, r.randrange(n), max(0, n - 1)])
        for _ in range(k):
            e('XGET', self.dst())
        if k < n or r.random() < 0.3:
            e('XDRAIN')

    def loop(self):
        r, e, p = self.r, self.p.e, self.p
        c = self.distinct(1)[0]
        f = r.randrange(8)
        self.ldi(c, r.randint(1, 12))
        self.avoid, self.favoid = {c}, {f}
        lb = p.new()
        p.at(lb)
        for _ in range(r.randint(2, 6)):
            r.choice([self.alu, self.alu, self.compare, self.mod])()
        e('SUBI', c, c, 0, 1)
        e('ISZ', f, c)
        e('BRN', 0, f, to=lb)
        self.avoid, self.favoid = set(), set()

    def fill(self):
        for i in range(32):
            self.ldi(i, value(self.r, 32))

    def body(self, n):
        r, p = self.r, self.p
        self.fill()
        self.flags()
        sub = self.calls(self.alu)
        for k in range(8):
            p.e('LDS', self.dst(), imm=k)
        for k in range(1, 16):
            p.e('LDP', self.dst(), imm=k)
        for _ in range(n):
            r.choice([self.alu] * 6 + [self.compare, self.flags, self.mod, self.mod, self.div, self.ram, self.ram, self.buf, self.buf, self.diamond, self.loop])()
            if r.random() < 0.02:
                p.e('CALL', to=sub)
        self.hash()
        p.e('CALL', to=sub)
        self.hash()


class Hbs(Common):
    DEPTH, W = 4, 64
    A3 = ['ADD', 'SUB', 'AND', 'OR', 'XOR', 'SHL', 'SHR', 'MUL']
    AI = ['ADDI', 'SUBI', 'ANDI', 'SHLI', 'SHRI']
    RAM = 16384

    def __init__(self, r, I, st):
        super().__init__(r, I)
        self.st = st

    def alu(self):
        r, e = self.r, self.p.e
        k = r.random()
        if k < 0.2:
            e('LDI', self.dst(), imm=value(r, 43))
        elif k < 0.3:
            a, b = self.distinct(2)
            e('LDI', a, imm=value(r, 43))
            e('LDI', b, imm=value(r, 43))
            e('SHLI', a, a, 0, r.randint(21, 63))
            e('XOR', a, a, b)
        elif k < 0.6:
            e(r.choice(self.A3), self.dst(), self.reg(), self.reg())
        elif k < 0.88:
            e(r.choice(self.AI), self.dst(), self.reg(), 0, value(r, 43))
        elif k < 0.92:
            e('MOV', self.dst(), self.reg())
        elif k < 0.94:
            e('NOP')
        elif k < 0.97:
            e('LDS', self.dst(), imm=r.randrange(10))
        else:
            self.table()

    def table(self):
        r, e = self.r, self.p.e
        a = self.distinct(1)[0]
        (tab, key), fields = r.choice(self.st['tablist'])
        e('LDI', a, imm=key)
        e('LDT', self.dst(), a, 0, (tab << 8) | r.choice(sorted(fields)))

    def compare(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        v = value(r, 43)
        e('LDI', a, imm=v)
        e('LDI', b, imm=r.choice([v, v ^ 1, value(r, 43)]))
        e('EQ', self.fdst(), a, b)
        e('LTU', self.fdst(), a, b)
        e('LTU', self.fdst(), self.reg(), self.reg())
        e('EQI', self.fdst(), a, 0, r.choice([v, value(r, 43)]))
        e('ISZ', self.fdst(), r.choice([a, b]))

    def ea(self, a, adr, w=43):
        """Loads register a so that (a + imm) modulo 2^24 is adr; returns imm."""
        x = value(self.r, 43)
        self.p.e('LDI', a, imm=x)
        return (adr - x) & 0xFFFFFF

    def ram(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        adr = r.randrange(self.RAM)
        e('LDI', b, imm=value(r, 43))
        i = self.ea(a, adr)
        e('RSB', 0, a, b, i)
        e('RLB', self.dst(), a, 0, i) if r.random() < 0.5 else e('RLB', self.dst(), a, 0, self.ea(a, r.randrange(self.RAM)))
        off = r.randrange(AREA)
        x = r.randrange(off + 1)
        e('LDI', a, imm=x)
        e('BLB', self.dst(), a, 0, ((off - x) << 2) | r.randrange(3))

    def move(self):
        r, e = self.r, self.p.e
        d, s, t, n = self.distinct(4)
        ln = r.choice([0, 1, 7, 8, 16, 32, r.randint(1, 70)])
        A = lambda: r.randrange(self.RAM - 80)
        e('LDI', n, imm=ln)
        e('LDI', d, imm=A())
        e('LDI', s, imm=r.randrange(AREA - 80))
        e('CPBR', d, s, n, r.randrange(3))
        e('LDI', t, imm=A())
        e('CPRR', t, d, n)
        e('CMPRR', self.fdst(), t, d, n)
        if ln and r.random() < 0.6:            # one byte differs
            x = r.randrange(ln)
            e('RLB', s, t, 0, x)
            e('LDI', d, imm=1 << r.randrange(8))
            e('XOR', s, s, d)
            e('RSB', 0, t, s, x)
            e('LDI', d, imm=A())
            e('CPRR', d, t, n)
        e('CMPRR', self.fdst(), t, d, n)
        e('LDI', s, imm=A())
        e('XORR', s, t, d, n)

    def hash(self):
        r, e, I = self.r, self.p.e, self.I
        a, b, c = self.distinct(3)
        if r.random() < 0.85 or not self.st.get('head'):
            e('HCLR')
            left = 256
            for _ in range(r.randint(1, 6)):
                k = r.randrange(5)
                n = min(left, r.choice([1, 8, 32, 64, r.randint(1, 120)]))
                if n == 0:
                    break
                if k == 0:
                    n = min(n, 8)
                    e('HREG', 0, self.reg(), 0, n)
                elif k == 1:
                    e('LDI', a, imm=r.randrange(self.RAM - 260))
                    e('LDI', b, imm=n)
                    e('HRAM', 0, a, b)
                elif k == 2:
                    e('LDI', a, imm=r.randrange(AREA - 260))
                    e('LDI', b, imm=n)
                    e('HBUF', 0, a, b, r.randrange(3))
                elif k == 3:
                    e('LDI', a, imm=(r.getrandbits(30) << 8) | (n & 255))
                    e('HZERO', 0, a)
                else:
                    e('HZERI', imm=n & 255)
                left -= n
            self.st['head'] = 1
        src, t1 = r.randrange(2), r.random() < 0.7
        lim = AREA if src else self.RAM
        for op, on in (('HT1', t1), ('HT2', r.random() < 0.5)):
            if on:
                n = r.choice([1, 8, 32, 64, 128, r.randint(1, 500)])
                e('LDI', a, imm=r.randrange(lim - n))
                e('LDI', b, imm=n)
                e(op, 0, a, b, (r.randrange(3) << 1) | src)
        left = 16
        while r.random() < 0.5 and left:
            n = r.randint(1, min(8, left))
            e('HMID', 0, self.reg(), 0, n)
            left -= n
        m = r.choice([I.H_SHA256, I.H_SHA512, I.H_SHAKE256])
        out = {I.H_SHA256: 32, I.H_SHA512: 64}.get(m) or r.randint(1, 64)
        e('LDI', c, imm=out)
        e('HGO', 0, c, 0, m)
        e('LDI', a, imm=r.randrange(self.RAM - 80))
        e('LDI', b, imm=r.choice([out, r.randint(0, out)]))
        e('DST', 0, a, b)

    def loop(self):
        r, e, p = self.r, self.p.e, self.p
        c, f = self.distinct(1)[0], r.randrange(8)
        e('LDI', c, imm=r.randint(1, 10))
        self.avoid, self.favoid = {c}, {f}
        lb = p.new()
        p.at(lb)
        for _ in range(r.randint(2, 6)):
            r.choice([self.alu, self.alu, self.compare])()
        e('SUBI', c, c, 0, 1)
        e('ISZ', f, c)
        e('BRN', 0, f, to=lb)
        self.avoid, self.favoid = set(), set()

    def body(self, n):
        r, p = self.r, self.p
        for i in range(32):
            p.e('LDI', i, imm=value(r, 43))
        for i in range(32):
            if r.random() < 0.8:
                p.e('SHLI', i, i, 0, r.randint(0, 40))
        self.flags()
        sub = self.calls(self.alu)
        for k in range(10):
            p.e('LDS', self.dst(), imm=k)
        for _ in range(n):
            r.choice([self.alu] * 6 + [self.compare, self.flags, self.ram, self.move, self.move, self.hash, self.diamond, self.loop, self.table])()
            if r.random() < 0.02:
                p.e('CALL', to=sub)
        p.e('CALL', to=sub)


class Ec(Common):
    DEPTH, W = 1, 576

    def __init__(self, r, I, st):
        super().__init__(r, I)
        self.st, self.red, self.free, self.dlen, self.inbuf = st, set(), True, 0, False

    def wrote(self, d):
        self.red.discard(d)

    def raw(self, d):
        """A full-width random value: from the buffer, key or pool, or a constant."""
        r, e, I = self.r, self.p.e, self.I
        k, en = r.random(), r.randrange(2)
        if k < 0.6 and self.free:
            n = r.choice([72, 72, 72, r.randint(1, 72)])
            e('RDB', d, r.randrange(4), en, (r.randrange(AREA - 72) << 12) | n)
            self.inbuf = None                  # the buffered digest of the prehash form is gone
        elif k < 0.7:
            n = r.randint(1, 68)
            e('LDK', d, 0, en, (r.randint(0, 68 - n) << 12) | n)
        elif k < 0.8:
            n = r.randint(1, 72)
            e('LDR', d, 0, en, (r.randint(0, 96 - n) << 12) | n)
        elif k < 0.9:
            e('LDC', d, imm=r.choice(sorted(self.st['consts'])))
        else:
            e('LDI', d, imm=value(r, 43))

    def alu(self):
        r, e = self.r, self.p.e
        k = r.random()
        if k < 0.25:
            self.raw(self.dst())
        elif k < 0.45:
            e(r.choice(['AND', 'OR']), self.dst(), self.reg(), self.reg())
        elif k < 0.7:
            e(r.choice(['SHR', 'SHL']), self.dst(), self.reg(), 0, r.choice([r.randrange(576), r.randrange(64), r.randrange(1024)]))
        elif k < 0.8:
            e('XORB', self.dst(), self.reg(), 0, r.randrange(256))
        elif k < 0.86:
            e('SETB', self.dst(), self.reg(), r.randrange(8), r.randrange(576))
        elif k < 0.9:
            e('CMOV', self.dst(), self.reg(), r.randrange(8))
        elif k < 0.93:
            e('MOV', self.dst(), self.reg())
        elif k < 0.95:
            e('LDV', self.dst(), imm=r.randrange(3))
        elif k < 0.98:
            e('TRUNCE', self.dst(), self.reg())
        else:
            e('NOP')

    def compare(self):
        r, e = self.r, self.p.e
        a, b = self.distinct(2)
        self.raw(a)
        e('MOV', b, a)
        if r.random() < 0.6:
            i = r.randrange(576)
            e('BIT', self.fdst(), a, 0, i)
            e('SETB', b, b, r.randrange(8), i)
        e('EQ', self.fdst(), a, b)
        e('LTU', self.fdst(), a, b)
        e('LTU', self.fdst(), self.reg(), self.reg())
        e('BIT', self.fdst(), self.reg(), 0, r.randrange(576))
        e('ISZ', self.fdst(), r.choice([a, self.reg()]))

    def setm(self):
        r, e = self.r, self.p.e
        self.sel = r.choice([0, 0, 1, 1, 2, 26])
        e('SETM', imm=self.sel)
        self.red = set()
        for d in r.sample(range(32), 5):
            self.raw(d)
            e('RED', d, d)
            self.red.add(d)

    def modop(self, dest=None, src=None):
        r, e = self.r, self.p.e
        s = sorted(src or self.red)
        d = r.choice(dest) if dest else r.randrange(32)
        e(r.choice(['ADD', 'SUB', 'MUL']), d, r.choice(s), r.choice(s))
        self.red.add(d)

    def pow(self):
        r, e = self.r, self.p.e
        x = r.randrange(32)
        self.wrote(x)
        serial = self.sel > 1
        e('LDI', x, imm=r.choice([0, 1, 2, 3, r.getrandbits(6), r.getrandbits(8 if serial else 24)]))
        if not self.red:
            return
        d = r.randrange(32)
        e('POW', d, r.choice(sorted(self.red)), x)
        self.red.add(d)

    def smul(self):
        r, e, p = self.r, self.p.e, self.p
        k = r.randrange(4, 32)
        over, dbl, add = p.new(), p.new(), p.new()
        self.red -= {0, 1, 2, 3}
        out = sorted(self.red)
        e('JMP', to=over)
        for lb in (dbl, add):
            p.at(lb)
            for _ in range(r.randint(1, 4)):
                self.modop([0, 1, 2, 3], [0, 1, 2, 3] + out)
            e('RET')
        p.at(over)
        e('SMUL', 0, k, 0, r.randint(1, 6) << 33, to=(dbl, add))
        self.red |= {0, 1, 2, 3}

    def wrb(self):
        r = self.r
        n = r.randint(1, 72)
        self.p.e('WRB', self.reg(), 3, r.randrange(2), (r.randrange(AREA - 72) << 12) | n)

    def hash(self):
        r, e, I, st = self.r, self.p.e, self.I, self.st
        e('HDCLR')
        for lim in (128, 256):
            left = lim
            for _ in range(r.randint(1, 5)):
                if r.random() < 0.3:
                    i = r.randrange(2)
                    n = len(st['strings'][i])
                    if n <= left:
                        e('HDIMM', imm=i)
                        left -= n
                else:
                    n = min(left, r.choice([1, 32, 57, 66, 72, r.randint(1, 72)]))
                    if n:
                        e('HDREG', 0, self.reg(), r.randrange(2), n)
                        left -= n
            if lim == 128:
                if r.random() < 0.3:
                    break
                e('HMID')
        tail = r.randrange(4)
        mode = r.choice([1, 2, 3, 9, 10, 11, 12, 13, 15, 15])
        if st['prehash'] and tail == 1:
            mode = 15
        real = I.HASH_OF_OP[st['hash']] if mode == 15 else mode
        self.dlen = {1: 32, 2: 48, 3: 64, 9: 32, 10: 48, 11: 64}.get(real) or r.randint(1, 128)
        e('HGO', 0, mode, tail, self.dlen)
        self.inbuf = bool(st['prehash'] and tail == 1)
        if self.inbuf and not PB18:            # the set pb18 checks that register 0 is kept (PB-18, corrected)
            self.wrote(0)
            e('LDI', 0, imm=value(r, 43))
        for _ in range(3):
            if self.dlen <= 72 and self.inbuf is not None and r.random() < 0.6:
                e('HRDV', self.dst())
            if self.inbuf is False:
                n = r.randint(1, min(72, self.dlen))
                e('HRD', self.dst(), 0, r.randrange(2), (r.randint(0, self.dlen - n) << 12) | n)
            e('TRUNCE', self.dst(), self.reg())

    def body(self, n):
        r, p = self.r, self.p
        p.e('HDCLR')
        for i in range(32):
            self.raw(i)
        self.flags()
        sub = self.calls(self.alu)
        self.red = set()
        self.setm()
        for _ in range(n):
            f = r.choice([self.alu] * 5 + [self.modop] * 6 + [self.compare, self.flags, self.diamond, self.pow, self.pow, self.wrb, self.hash, self.setm, self.smul])
            if f in (self.modop, self.smul) and not self.red:
                f = self.setm
            f()
            if r.random() < 0.03:
                p.e('CALL', to=sub)
                self.red = set()
        p.e('CALL', to=sub)


def main(unit, nprog, seed, path):
    r = random.Random('%s-%s' % (unit, seed))
    out = open(path, 'w', newline='\n')
    w = lambda *a: out.write(' '.join([a[0]] + ['%x' % x for x in a[1:]]) + '\n')
    buf = bytearray(r.getrandbits(8) for _ in range(BUF))
    for a in range(0, BUF, 8):
        w('D', a // 8, int.from_bytes(buf[a:a + 8], 'little'))
    ops = {}
    ram = None
    for n in range(nprog):
        # four areas at random byte offsets that do not overlap
        slots = r.sample(range(8), 4)
        off = [s * 8192 + r.randrange(8192 - AREA) for s in slots]
        key = bytes(r.getrandbits(8) for _ in range(68))
        pool = bytes(r.getrandbits(8) for _ in range(96))
        two = unit != 'hbs' and r.random() < 0.6
        f = {}
        if unit == 'lat':
            import ltp_isa as I
            f = dict(alg=r.randint(9, 11), op=r.randrange(4), form=r.randrange(4), hedged=r.randrange(2), hash=r.randrange(8),
                     lenmsg=r.getrandbits(32), lenctx=r.getrandbits(8))
            st, G, size, nb = {}, Lat, 4096, 200
        elif unit == 'hbs':
            import gen_hbs_rom as GH
            import htp_isa as I
            tabs = {}
            for t in (GH.S.slh_table(), GH.LM.lms_tables(), GH.XM.xmss_tables()):
                tabs.update(t)
            f = dict(alg=12 + n % 3, form=r.randrange(4), hash=r.randrange(8), slh=r.randrange(16), lmstype=r.randrange(32), lmots=r.randrange(16),
                     hsslvl=r.randrange(16), xmss=r.randrange(64), lenmsg=r.getrandbits(32), lenctx=r.getrandbits(8))
            st, G, size, nb = {'tablist': sorted(tabs.items())}, Hbs, 4096, 170
        else:
            import ec_isa as I
            import ec_progs as EP
            import gen_ec_rom as GE
            alg = n % 9
            cv = GE.CURVES[['Ed25519', 'Ed25519', 'Ed25519', 'Ed448', 'Ed448', 'P-256', 'P-384', 'P-521', 'secp256k1'][alg]]
            hsh, form = r.randrange(6), r.randrange(4)
            pre = int(form == 1 and alg >= 5)
            lm = {0: 32, 1: 48, 2: 64, 3: 32, 4: 48, 5: 64}[hsh] if pre else r.choice([0, 1, 100, r.randint(1, 3000)])
            f = dict(alg=alg, op=r.choice([0, 1, 2, 4, 5]), form=form, hash=hsh, det=r.randrange(2), lenmsg=lm, lenctx=r.choice([0, 1, r.randrange(256)]))
            st = {'consts': EP.consts(cv), 'strings': EP.STRINGS, 'prehash': pre, 'hash': hsh}
            G, size, nb = Ec, 8192, 150
        # the program: one body per run, all in one memory
        g = G(r, I, st)
        starts = []
        for k in range(1 + two):
            starts.append(len(g.p.code))
            g.body(nb)
            g.finish(k == two)
        mem, adr = g.p.place(size)
        for a in mem:
            ops[mem[a][0]] = ops.get(mem[a][0], 0) + 1
        w('Z')
        for a in sorted(mem):
            op, rd, ra, rb, imm = mem[a]
            if op == 'LDC':
                imm = GE.CID[imm]
            assert 0 <= imm < 1 << 43
            w('P', a, (I.OPC[op] << 58) | (rd << 53) | (ra << 48) | (rb << 43) | imm)
        w('A', adr[starts[0]])
        w('B', adr[starts[-1]])
        names = ['alg', 'op', 'form', 'hedged', 'hash', 'lenmsg', 'lenctx', 'det', 'slh', 'lmstype', 'lmots', 'hsslvl', 'xmss']
        for i, nm in enumerate(names):
            w('S', i, f.get(nm, 0))
        for i in range(4):
            w('S', 16 + i, off[i])
        w('K', int.from_bytes(key, 'little'))
        w('O', int.from_bytes(pool, 'little'))
        w('T', r.choice([0, 0, 1, 3]))
        area = {i: bytearray(buf[off[i]:off[i] + AREA]) for i in range(4)}
        old = bytes(buf)
        if unit == 'lat':
            snap = {I.S_LEN_MSG: f['lenmsg'], I.S_LEN_CTX: f['lenctx'], I.S_FORM: f['form'], I.S_OP: f['op'], I.S_LEVEL: f['alg'], I.S_HEDGED: f['hedged'], I.S_HASH: f['hash'], I.S_DPA: 0}
            m = I.Machine(I.param_table(), snap, area, key, pool)
        elif unit == 'hbs':
            snap = {I.S_LEN_MSG: f['lenmsg'], I.S_LEN_CTX: f['lenctx'], I.S_FORM: f['form'], I.S_SLH: f['slh'], I.S_LMSTYPE: f['lmstype'], I.S_LMOTS: f['lmots'],
                    I.S_HSSLVL: f['hsslvl'], I.S_XMSS: f['xmss'], I.S_ALG: f['alg'], I.S_HASH: f['hash']}
            m = I.Machine(tabs, snap, area)
            if ram is not None:
                m.ram = ram
        else:
            m = I.Machine(cv, st['consts'], EP.STRINGS, buf, key, pool, {i: off[i] for i in range(4)}, f['lenmsg'], hsh, len_ctx=f['lenctx'], f_ph=int(alg in (2, 4)), prehash=pre)
        for k in range(1 + two):
            m.F = [0] * 8
            m.err, m.ok = None, False
            m.run(Mem(mem), adr[starts[k]])
            w('G', k)
            w('X', (k << 14) | (int(m.err is not None) << 13) | ((0 if m.err is None else 1 << m.err) << 1) | int(m.ok))
        if unit == 'ec':
            buf = m.buf
        else:
            for i in range(4):
                buf[off[i]:off[i] + AREA] = m.buf[i]
        assert len(buf) == BUF
        w('F', sum(b << i for i, b in enumerate(m.F)))
        for i in range(32):
            w('R', i, m.R[i])
        if unit == 'lat':
            for a, v in enumerate(m.W):
                if v:
                    w('M', a, v)
        elif unit == 'hbs':
            ram = m.ram
            for a in range(0, len(ram), 8):
                w('M', a // 8, int.from_bytes(ram[a:a + 8], 'little'))
        for a in range(0, BUF, 8):
            if buf[a:a + 8] != old[a:a + 8]:
                w('C', a // 8, int.from_bytes(buf[a:a + 8], 'little'))
        w('N')
    out.write('Q\n')
    out.close()
    print('%s: %d programs, %d instructions, unused opcodes: %s' % (unit, nprog, sum(ops.values()), [o for o in I.OPS if o not in ops]))


if __name__ == '__main__':
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4])
