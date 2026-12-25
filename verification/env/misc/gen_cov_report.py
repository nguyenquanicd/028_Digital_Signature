"""Writes verification/coverage/coverage_report.md and coverage/uncovered.csv from sim/codecov.json (run_codecov.py).
The numbers are the raw counts; nothing is excluded. Usage: python gen_cov_report.py <date YYYY-MM-DD>"""
import collections
import csv
import hashlib
import json
import os
import re
import sys

V = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')).replace(chr(92), '/')
J = json.load(open(V + '/sim/codecov.json'))
NAME = dict(line='Line', branch='Branch', expr='Expression', toggle='Toggle', fsm_state='FSM states', fsm_arc='FSM transitions')
TARGET = dict(line=99, expr=99, toggle=95, fsm_state=99, fsm_arc=99)

# Class of an uncovered point: the first rule that fits (file, signal, metric). The reasons come from reading the RTL; none is a formal proof.
RULES = [
    ('csr', r'_value$|w_wmask|w_.*_value', 'toggle', 'K1', 'read value of a write-only or reserved field: constant 0'),
    ('harb', r'.*', 'toggle', 'K2', 'internal 32-bit copy of a short field: the upper bits are zero-extended'),
    ('dsig_ec', r'w_str|w_rom_r2|reg_r2|w_rom_mp|reg_mp|w_const|reg_m$|reg_mm_t|w_mm_r|w_key_vec', 'toggle', 'K3', 'bits of ROM constants and of moduli that have the same value in all curves, and bits above the largest modulus'),
    ('dsig_mmul', r'.*', 'toggle', 'K3', 'bits above the largest modulus or below the word size'),
    ('dsig_key', r'w_mask', 'toggle', 'K2', 'word mask: the words needed by every algorithm are constant'),
    ('sha_pad', r'.*', 'toggle', 'K2', 'length arithmetic in 32 or 64 bits: constant upper and lower bits'),
    ('dsig_ctl', r'w_op32|w_alg32|w_.*_len|w_len_.*|w_wipe_.*|w_.*_end|w_hss_node|o_wipe_addr|w_chk_flag', 'toggle', 'K2', 'zero-extended or table value with constant bits'),
    ('dsig_hseq', r'reg_tot', 'toggle', 'O1', 'byte counter above bit 18: needs a message of more than 512 KiB; the buffer holds at most 64 KiB'),
    ('', r'.*err_flags', 'toggle', 'K4', 'error flag that this engine never raises'),
    ('', r'.*(outlen|hout|xout)', 'toggle', 'K2', 'output length: the upper bits stay 0 for the lengths in use'),
    ('dsig_lat', r'o_hs_in_data|w_key_byte|w_pool_byte', 'toggle', 'K2', 'the lattice engine sends one byte per word: the upper bytes are 0'),
    ('dsig_top', r'.*', 'toggle', 'K2', 'connection of signals of the classes K2 to K4'),
    ('dsig_ctl', r'.*XMSS.*', 'expr', 'U2', 'an algorithm code above XMSS is reserved: refused before the engine start'),
    ('dsig_ec', r'.*', 'line', 'U4', 'LDV with selector 3: a reserved instruction code; no legal program contains it'),
    ('dsig_hseq', r'.*', 'line|expr', 'U4', 'output length 0: the block raises it to 1 byte when it takes the job (line 371)'),
    ('dsig_key', r'.*', 'line|expr', 'U4', 'no key source selected: needs a build with neither the port nor the registers'),
    ('sha_', r'.*', 'line', 'U1', 'default branch of the round constant function: the index never has this value'),
    ('dsig_ctl', r'.*', 'line', 'U2', 'default branch or defensive check that an earlier check makes unreachable (COVERAGE_LINE_REVIEW groups A and C)'),
    ('dsig_hbs', r'.*', 'expr', 'O2', 'engine built without an algorithm group and started with it: the control block refuses the start first'),
    ('dsig_top', r'.*', 'expr', 'U3', 'error report of the lattice or hash-based engine: the control block refuses the causes first'),
]
CLASS = dict(K1='reserved or write-only bit', K2='zero-extended or constant bit', K3='constant of the curves', K4='unused flag of an engine',
             U1='unreachable default', U2='unreachable in the control block', U3='prevented by the control block', U4='excluded by the rules of the block', O1='needs a message above the buffer size',
             O2='needs a build without a group', OP='open: no reason recorded')


def classify(m, f, o):
    s = re.sub(r'\[.*?\]|:.*$', '', o)
    for ff, rs, mm, c, why in RULES:
        if ff in f and m in mm.split('|') and re.fullmatch(rs, s):
            return c, why
    return 'OP', 'reachable or not is not decided'


def decision(rtl):
    """Engineer decision at gate G5 (g5_decision.json, written only on the decision of the engineer); valid for its RTL only."""
    p = V + '/coverage/g5_decision.json'
    g = json.load(open(p, encoding='utf-8')) if os.path.exists(p) else {}
    if g.get('rtl_lf_sha256') != rtl:
        return 'Pending: engineer decision at gate G5' + (' (the approval of %s was for another RTL revision)' % g['date'] if g else '')
    return 'Gate G5 %s by %s, %s. %s' % (g['decision'], g['engineer'], g['date'], g['comment'])


def main(date):
    os.makedirs(V + '/coverage', exist_ok=True)
    rows = [(NAME[t], f, l, o) + classify(t, f, o) for t, f, l, c, o in J['uncovered']]
    with open(V + '/coverage/uncovered.csv', 'w', newline='', encoding='utf-8') as fh:
        w = csv.writer(fh)
        w.writerow(['metric', 'file', 'line', 'point', 'class', 'reason (by reading the RTL, no proof)', 'approver'])
        w.writerows(r + ('',) for r in rows)
    h = hashlib.sha256()
    hl = hashlib.sha256()
    rtl = V + '/../rtl'
    for d, _, fs in sorted(os.walk(rtl)):
        for f in sorted(fs):
            if f.endswith('.sv'):
                x = open(d + '/' + f, 'rb').read()
                h.update(x)
                hl.update(x.replace(b'\r\n', b'\n'))
    L = ['# Coverage report', '',
         'Generated by `verification/env/misc/gen_cov_report.py` from `verification/sim/codecov.json`. The numbers are raw: nothing is excluded.', '',
         '| Field | Value |', '|---|---|',
         '| Design and revision | `m_vlsit_dsig_top` and its blocks; SHA-256 over the RTL files %s |' % h.hexdigest()[:16],
         '| Campaign and scope | Verilator coverage of %d runs that passed (%s); merged by point over all instances and builds |' % (len(J['accepted']), date),
         '| Decision | %s |' % decision(hl.hexdigest()[:16]), '', '## Calculation method', '',
         'A point is a line, an expression term, one direction of one signal bit, an FSM state or an FSM transition of one source file. It counts',
         'once, whatever the number of instances, builds and runs that hit it. Only runs with the pass line are merged. Runs left out:',
         ', '.join('`%s`' % x for x in J['missing']) + ' (they fail on open findings, see `docs/FINDINGS.md`).' if J['missing'] else 'none.', '',
         'The program ROMs are not measured (constant tables). Branch coverage is not reported by this tool version as an own metric: the',
         'branches are in the line and expression points. Rate = hit / total. The two hash cores and the padder of IP 019 are included.', '',
         '**What the engine numbers mean.** The instruction-level tests (`isa_*`, TEST-047) run random programs in place of the program ROM.',
         'Lines hit only by them show that the engine executes the instruction correctly, not that a product program uses it. Illegal state',
         'codes are forced by the test (injected faults). Decision DEC-052 had left these lines untested; the 99 % target replaces that choice.', '',
         '## Coverage before and after exclusions', '',
         '| Metric | Scope | Raw hit / total | Raw % | Approved excluded | Adjusted | Target | Status |', '|---|---|---:|---:|---:|---|---:|---|']
    for m in ('line', 'expr', 'toggle', 'fsm_state', 'fsm_arc'):
        a, b = J['total'][m]
        L.append('| %s | merged | %d / %d | %.2f | 0 / 0 | same as raw | %d %% | %s |' % (NAME[m], a, b, 100.0 * a / b, TARGET[m], 'reached' if 100 * a >= TARGET[m] * b else '**missed**'))
    L += ['| Branch | merged | not measured | - | - | - | - | see the method |', '', '### Per file (raw hit / total)', '',
          '| File | Line | Expression | Toggle | FSM states | FSM transitions |', '|---|---|---|---|---|---|']
    for f in sorted(J['files']):
        L.append('| %s | %s |' % (f, ' | '.join(('%d / %d (%.1f %%)' % (t[0], t[1], 100.0 * t[0] / t[1])) if t[1] else '-' for t in
                                               (J['files'][f].get(m, [0, 0]) for m in ('line', 'expr', 'toggle', 'fsm_state', 'fsm_arc')))))
    L += ['', '## Uncovered points and exclusion decisions', '',
          'Every point is in `uncovered.csv` with its class. The classes K and U are **candidates** for exclusion; the reasons come from reading',
          'the RTL and are not proven by a tool. None is excluded: an exclusion needs a named engineer. Classes O and OP are open.', '',
          '| Class | Meaning | Line | Expression | Toggle | FSM transitions |', '|---|---|---:|---:|---:|---:|']
    n = collections.Counter((r[4], r[0]) for r in rows)
    for c in CLASS:
        v = [n[(c, NAME[m])] for m in ('line', 'expr', 'toggle', 'fsm_arc')]
        if sum(v):
            L.append('| %s | %s | %s |' % (c, CLASS[c], ' | '.join(map(str, v))))
    L += ['', 'Points other than toggle:', '', '| Metric | Place | Point | Class and reason |', '|---|---|---|---|']
    for r in rows:
        if r[0] != 'Toggle':
            L.append('| %s | %s:%s | `%s` | %s: %s |' % (r[0], r[1], r[2], r[3].replace('|', '\\|')[:110], r[4], r[5]))
    L += ['', '## Related files', '', '| File or path | Purpose |', '|---|---|', '| `verification/env/misc/run_codecov.py` | builds, runs and merges; `--report-only` repeats the merge |',
          '| `verification/coverage/uncovered.csv` | every uncovered point with class and an empty approver column |', '| `verification/docs/FINDINGS.md` | open findings behind the runs left out |',
          '| `verification/docs/coverage_mutation_report.md`, `mutation_report.md` | injected faults that show the tests detect errors |', '| `verification/docs/FUNC_COVERAGE.md` | functional bins of the operation space |',
          '| `verification/docs/COVERAGE_LINE.md`, `COVERAGE_LINE_REVIEW.md` | earlier line measurement (2026-12-02), kept as history |']
    open(V + '/coverage/coverage_report.md', 'w', encoding='utf-8', newline='\n').write('\n'.join(L) + '\n')
    print(collections.Counter(r[4] for r in rows))
    print([r[:4] for r in rows if r[4] == 'OP' and r[0] != 'Toggle'])
    print(collections.Counter((r[1], re.sub(r'\[.*', '', r[3])) for r in rows if r[4] == 'OP' and r[0] == 'Toggle').most_common(12))


if __name__ == '__main__':
    main(sys.argv[1])
