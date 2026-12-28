"""Code coverage of the RTL with Verilator: line, branch, expression, toggle, FSM state and FSM arc.

Every bench of BUILDS is built once with the coverage options into sim/cc_<build> and run with each of its stimulus sets; every
run writes its own database sim/cc_<build>/<run>.dat. The databases of the runs that end with RESULT: PASS are merged by point
identity (file, line, column, metric, point name; the instance and the parameter variant are not part of it), so a point counts
once and is hit when any accepted run hits it. The scope is cov_scope.vlt: the RTL of the IP and the hash cores of 019, without
test benches, technology cells and program ROMs. Results: sim/codecov.json (counts and every uncovered point).
Usage: python run_codecov.py [--builds a,b] [--runs a,b] [--jobs N] [--report-only]"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_unit as U
V = os.path.normpath(os.path.join(HERE, '..', '..')).replace(chr(92), '/')
S = V + '/sim'
FLAGS = ['--coverage-line', '--coverage-toggle', '--coverage-expr', '--coverage-fsm', '--coverage-max-width', '1200']
ECF = U.HASHCORES + [U.R + f for f in ('m_vlsit_sha_eng.sv', 'm_vlsit_dsig_hseq.sv', 'm_vlsit_dsig_harb.sv', 'm_vlsit_dsig_hfeed.sv',
       'm_vlsit_dsig_brd.sv', 'm_vlsit_dsig_bwr.sv', 'm_vlsit_dsig_mmul.sv', 'm_vlsit_dsig_csadd.sv',
       'm_vlsit_dsig_ppa.sv', 'm_vlsit_dsig_mmulp.sv', 'm_vlsit_dsig_ec_rom.sv', 'm_vlsit_dsig_ec.sv', 'm_vlsit_dsig_ecp.sv')]
U.UNITS['ec'] = ('tb_ec', U.T + 'ec/tb_ec.sv', ECF)
P1 = V + '/env/dsig_p1/'


def hx(name):
    n = len(open(S + '/%s.txt' % name).read().splitlines()) if os.path.exists(S + '/%s.txt' % name) else 0
    return ['+VEC=%s/%s.hex' % (S, name), '+NVEC=%d' % n]


def dr(name, kind, n):
    return ['+DIR=%s/%s' % (S, name), '+KIND=' + kind, '+NVEC=%d' % n]


# a mutant run (run_mutants.py): MUT_FILE replaces the RTL file of the same name, COV_TAG keeps its files apart
MUTF, TAG = os.environ.get('MUT_FILE', ''), os.environ.get('COV_TAG', '')
assert bool(MUTF) == bool(TAG), 'MUT_FILE and COV_TAG are used together'

# build -> (unit, defines, {run: plusargs})
BUILDS = {
    'p1a': ('p1', ['-DCSR_ASYNC=1', '-DTB_CAP_KEX=416'], {'s1': ['+SEED=1', '+N=200'], 's2': ['+SEED=2', '+N=200']}),
    'p1s': ('p1', ['-DCSR_ASYNC=0'], {'s3': ['+SEED=3', '+N=200']}),
    # configuration variants of the control block (section 8): all hash-based sets; the smallest feature set; prehash only
    'p1sets': ('p1', ['-DCSR_ASYNC=0', "-DTB_SLH=32'hFFF", "-DTB_LMS=32'hFFFFF", "-DTB_LMOTS=32'hFFFF", "-DTB_XMLO=32'hFFFFFFFF", "-DTB_XMHI=32'hFFF"], {'v': ['+VARIANT', '+SEED=4', '+N=200']}),
    'p1min': ('p1', ['-DCSR_ASYNC=1', '-DTB_CAP_KEX=489', '-DTB_PREHASH=0', '-DTB_LOCK=0', '-DTB_LOG=0', '-DTB_VAS=0', '-DTB_HYBRID=0', '-DTB_DPA_EC=1', '-DTB_DPA_PQ=1', '-DTB_NONCE=1'], {'v': ['+VARIANT', '+SEED=5', '+N=300']}),
    'p1pre': ('p1', ['-DCSR_ASYNC=0', '-DTB_PURE=0', '-DTB_LOCK=0', '-DTB_HYBRID=0', '-DTB_NONCE=0'], {'v': ['+VARIANT', '+SEED=6', '+N=300']}),
    'axi': ('axi', [], {'r': []}),
    'axi_aw32': ('axi', ['-DTB_AW=32'], {'r': []}),
    'axi_wide': ('axi', ['-DTB_BUFB=65536', '-DTB_NRND=400'], {'r': []}),
    'hash_ext': ('hash_ext', [], {'r': ['+VEC=' + S + '/hash_ext.txt']}),
    'helpers': ('helpers', [], {'s5': [], 's6': ['+SEED=6']}),
    'key_rng': ('key_rng', [], {'r': [], 'tmomax': ['+TMOMAX']}),
    'rng_drbg': ('rng_drbg', [], {'r': ['+VEC=' + S + '/drbg_vec.txt'], 'katfail': ['+VEC=' + S + '/drbg_vec.txt', '+KATFAIL'], 'abort': ['+VEC=' + S + '/drbg_vec.txt', '+ABORT']}),
    'key_rng_st': ('key_rng', ['-DTB_NO_ILL'], {'r': []}),
    'isa_lat_st': ('isa_lat', ['-DISA_LAT', '-DTB_NO_ILL'], {'r': ['+VEC=' + S + '/isa_lat.txt', '+ABORT=13']}),
    'hash_par': ('hash_par', [], {'r': []}),
    'hseq': ('hseq', [], {'r': ['+VEC=' + S + '/hseq_final.txt']}),
    'hfeed': ('hfeed', [], {'r': ['+VEC=' + S + '/hfeed_final.txt']}),
    'hfeed_wide': ('hfeed', ['-DTB_HEAD=256', '-DTB_DIG=128', '-DTB_MID=256'], {'r': ['+VEC=' + S + '/hfeed_wide.txt']}),
    'mmul': ('mmul', [], {'r': ['+VEC=' + S + '/mmul_vec.txt']}),
    'csr': ('csr', [], {'s1': ['+SEED=1'], 'sparse0': ['+SPARSE0']}),
    'csr_async': ('csr', ['-DTB_ASYNC=1'], {'s2': ['+SEED=2']}),
    'ec': ('ec', [], {k: hx(k) for k in ('p256', 'p384', 'p521', 'sha3', 'prehash', 'ed448', 'ed25519')}),
    'ec_abort': ('ec', [], {k: hx(k) + ['+ABORT=6'] for k in ('quick', 'xdh')}),
    'lat': ('lat', [], {'abort': ['+DIR=%s/lat_all' % S, '+NVEC=3', '+ABORT=3'], 'place': dr('lat_place', 'lat', 9)}),
    'hbs': ('hbs', [], dict({'abort': ['+DIR=%s/hbs_quick' % S, '+NVEC=19', '+ABORT=19']},
            **{k: ['+DIR=%s/hbs_%s' % (S, k), '+NVEC=%d' % n] for k, n in (('place', 8), ('slh', 56), ('lms', 50), ('xmss', 32))})),
    'isa_lat_pipe': ('isa_lat', ['-DISA_LAT', '-DTB_PIPE=1', '-DTB_NO_ILL'], {'r': ['+VEC=' + S + '/isa_lat.txt', '+ABORT=13']}),
    'isa_lat': ('isa_lat', ['-DISA_LAT'], {'r': ['+VEC=' + S + '/isa_lat.txt', '+ABORT=13']}),
    'isa_hbs': ('isa_hbs', ['-DISA_HBS'], {'r': ['+VEC=' + S + '/isa_hbs.txt', '+ABORT=13']}),
    'isa_ec': ('isa_ec', ['-DISA_EC'], {'r': ['+VEC=' + S + '/isa_ec.txt', '+ABORT=4'], 'pb18': ['+VEC=' + S + '/isa_ec_pb18.txt']}),
    'isa_ec_pipe': ('isa_ec', ['-DISA_EC', '-DTB_PIPE=1', '-DTB_NO_ILL'], {'r': ['+VEC=' + S + '/isa_ec2.txt', '+ABORT=4']}),
    # PARA_PIPE 1 (DEC-083): the multi-cycle multiplier and engine
    'mmulp': ('mmul', ['-DTB_PIPE=1'], {'r': ['+VEC=' + S + '/mmul_vec.txt']}),
    'ecp': ('ec', ['-DTB_PIPE_2', '-DTB_HPIPE'], {k: hx(k) for k in ('p256', 'p521', 'sha3', 'prehash', 'ed448', 'ed25519')}),
    'ecp_abort': ('ec', ['-DTB_PIPE_2'], {k: hx(k) + ['+ABORT=6'] for k in ('quick', 'xdh')}),
    'isa_ecp': ('isa_ec', ['-DISA_EC', '-DTB_PIPE_2'], {'r': ['+VEC=' + S + '/isa_ec.txt', '+ABORT=4'], 'r2': ['+VEC=' + S + '/isa_ec2.txt', '+ABORT=4'], 'pb18': ['+VEC=' + S + '/isa_ec_pb18.txt']}),
    # PARA_PIPE 1: the hash path (sequencer, feeder, hash-based engine, Hash_DRBG); +STALL stops both streams in random cycles
    'hash_extp': ('hash_ext', ['-DTB_HPIPE'], {'r': ['+VEC=' + S + '/hash_ext.txt']}),
    'hseqp': ('hseq', ['-DTB_HPIPE'], {'r': ['+VEC=' + S + '/hseq_final.txt']}),
    'hfeedp': ('hfeed', ['-DTB_HPIPE'], {'r': ['+VEC=' + S + '/hfeed_final.txt'], 'stall': ['+VEC=' + S + '/hfeed_final.txt', '+STALL']}),
    'hfeedp_wide': ('hfeed', ['-DTB_HPIPE', '-DTB_HEAD=256', '-DTB_DIG=128', '-DTB_MID=256'], {'r': ['+VEC=' + S + '/hfeed_wide.txt'], 'stall': ['+VEC=' + S + '/hfeed_wide.txt', '+STALL']}),
    'hbsp': ('hbs', ['-DTB_HPIPE'], dict({'abort': ['+DIR=%s/hbs_quick' % S, '+NVEC=19', '+ABORT=19']},
             **{k: ['+DIR=%s/hbs_%s' % (S, k), '+NVEC=%d' % n] for k, n in (('place', 8), ('slh', 56), ('lms', 50), ('xmss', 32))})),
    'rng_drbgp': ('rng_drbg', ['-DTB_HPIPE'], {'r': ['+VEC=' + S + '/drbg_vec.txt'], 'katfail': ['+VEC=' + S + '/drbg_vec.txt', '+KATFAIL'], 'abort': ['+VEC=' + S + '/drbg_vec.txt', '+ABORT']}),
    'isa_hbsp': ('isa_hbs', ['-DISA_HBS', '-DTB_HPIPE'], {'r': ['+VEC=' + S + '/isa_hbs.txt', '+ABORT=13']}),
    'top_ec': ('top_ec', [], {k: hx(k) for k in ('quick', 'edvar', 'ecdh', 'xdh', 'p521')}),
    'top_ec_dpa': ('top_ec', ['-DTB_RNG_SRC=1', '-DTB_DPA_EC=1'], {k: hx(k) for k in ('det', 'xdh')}),
    'top_ec_pipe': ('top_ec', ['-DTB_PIPE=1', '-DTB_NO_ILL'], {'quick': hx('quick')}),
    'top_pq': ('top_pq', [], {'latpre': dr('lat_prehash', 'lat', 16), 'hbs': dr('hbs_quick', 'hbs', 19), 'hbspre': dr('hbs_prehash', 'hbs', 12)}),
    'top_pq_dpa': ('top_pq', ['-DTB_DPA_PQ=1'], {'lat': dr('lat_all', 'lat', 25)}),
    'top_err': ('top_err', [], {'r': []}),
    'top_cfg': ('top_cfg', [], {'s1': [], 's2': ['+SEED=2']}),
    'top_if': ('top_if', [], {'s1': [], 's2': ['+SEED=2']}),
    'top_sys': ('top_sys', [], {'r': ['+DIR=' + S + '/sys']}),
    'top_rev': ('top_rev', [], {'t%d' % t: ['+T=%d' % t] for t in (1, 3, 4, 5, 7, 8, 9, 10, 11, 12, 14, 15, 16, 18)}),
    'top_rev_ed': ('top_rev', ['-DCFG_ED'], {'t17': ['+T=17']}),
    'top_rev_acsr': ('top_rev', ['-DCFG_ACSR'], {'t12': ['+T=12'], 't16': ['+T=16']}),
    'top_rev_nowin': ('top_rev', ['-DCFG_NOWIN'], {'t13': ['+T=13']}),
    'top_rev_rng': ('top_rev', ['-DCFG_RNG'], {'t2': ['+T=2', '+K0=0', '+K1=3']}),
    'top_rev_lat': ('top_rev', ['-DCFG_LAT'], {'t6': []}),
}


def p1_copy(d):
    """Copies of the control bench with every task marked no_inline_task: Verilator inlines each task call, and the nested tasks of
    this bench (written for Icarus) make that grow without end. The text is otherwise unchanged; the checks of the bench prove the run."""
    os.makedirs(d + '/src', exist_ok=True)
    for folder in (P1, V + '/tests/dsig_p1/'):
        for f in sorted(os.listdir(folder)):
            if f.endswith(('.sv', '.svh')):
                t = open(folder + f, encoding='utf-8').read()
                t = re.sub(r'(?ms)^(\s*task\b(?:\s+automatic)?\s+\w+\s*(?:\([^;]*?\))?\s*;)', r'\1 /*verilator no_inline_task*/', t)
                open(d + '/src/' + f, 'w', encoding='utf-8').write(t)
    return d + '/src/'


def build(b):
    unit, defs, _ = BUILDS[b]
    d = S + '/cc_' + b + TAG
    os.makedirs(d, exist_ok=True)
    if unit == 'p1':
        top, cwd = 'tb_dsig_p1', V + '/../rtl'
        q = p1_copy(d)
        src = ['-Wno-IMPURE', '-Wno-MULTIDRIVEN', '-DVLSIT_SYNTHESIS', '-I' + q, '-I' + V + '/models/dsig_p1', '-f', 'filelist.f']
        src += [q + f for f in ('dsig_p1_wrap.sv', 'dsig_apb_assert.sv', 'dsig_p1_assert.sv', 'dsig_wf_probe.sv', 'tb_dsig_p1.sv')]
        if MUTF:
            fl = [MUTF if os.path.basename(x.strip()) == os.path.basename(MUTF) else x for x in open(cwd + '/filelist.f').read().split('\n')]
            assert MUTF in fl
            open(d + '/filelist.f', 'w').write('\n'.join(fl))
            src[src.index('-f') + 1] = d + '/filelist.f'
    else:
        top, tb, files = U.UNITS[unit]
        files = [MUTF if MUTF and os.path.basename(x) == os.path.basename(MUTF) else x for x in files]
        if unit.startswith('isa_'):                              # the real ROM under another name, for its tables
            rom = 'm_vlsit_dsig_%s_rom' % unit[4:]
            open(d + '/%s_real_rom.sv' % unit, 'w', encoding='utf-8').write(open(U.R + rom + '.sv', encoding='utf-8').read().replace('module ' + rom, 'module ' + rom + '_real'))
            files = [d + '/%s_real_rom.sv' % unit] + files
        cwd, src = d, ['-I' + U.T + 'top'] + files + [tb]
    exe = d + '/obj/V' + top + '.exe'
    if os.path.exists(exe):
        os.remove(exe)
    cmd = [U.VBIN, '--binary', '--timing', '-O2', '-Wno-fatal', '-Wno-lint', '-Wno-style', '-Wno-USEBEFOREDECL', '--top-module', top,
           '--x-assign', '0', '--x-initial', '0', '-Mdir', d + '/obj', '-j', '3', '-CFLAGS', '-O1 -std=gnu++17', '-LDFLAGS',
           '-static-libstdc++ -static-libgcc', '-o', 'V' + top] + FLAGS + defs + [HERE + '/cov_scope.vlt'] + src
    r = subprocess.run(cmd, capture_output=True, text=True, env=U.env_for(d), cwd=cwd)
    open(d + '/build.log', 'w').write(r.stdout + r.stderr)
    return exe if os.path.exists(exe) else None


def simulate(b, exe, run, args):
    d, t0 = S + '/cc_' + b + TAG, time.time()
    dat = '%s/%s.dat' % (d, run)
    if os.path.exists(dat):
        os.remove(dat)
    with open('%s/%s.log' % (d, run), 'w') as fh:
        subprocess.run([exe, '+verilator+coverage+file+' + dat] + args, stdout=fh, stderr=subprocess.STDOUT, env=U.env_for(d), cwd=d)
    print('%-12s %-8s %-6s %5.0f s' % (b, run, 'PASS' if passed(b, run) else 'FAIL', time.time() - t0), flush=True)


def passed(b, run):
    f = '%s/cc_%s%s/%s.log' % (S, b, TAG, run)
    return os.path.exists(f) and 'RESULT: PASS' in open(f, errors='replace').read()


def points(dat):
    for ln in open(dat, encoding='latin-1'):
        if not ln.startswith("C '"):
            continue
        body, cnt = ln.rstrip().rsplit("' ", 1)
        k = dict(p.split('\x02', 1) for p in body[3:].split('\x01') if '\x02' in p)
        m, name = k['page'].split('/')[0][2:], k.get('o', '')
        if m.startswith('fsm'):
            name = name.rsplit('.', 1)[-1]                      # the point name of an FSM starts with the instance path
            if 'default' in k.get('Ff', '') + k.get('Ft', ''):
                continue
        yield (m, re.split(r'[\\/]', k['f'])[-1], int(k['l']), int(k.get('n', 0)), name), k.get('h', ''), int(cnt)


def report():
    hit, by, acc, bad = {}, {}, [], []
    for b, (_, _, runs) in BUILDS.items():
        for run in runs:
            dat = '%s/cc_%s/%s.dat' % (S, b, run)
            if not (os.path.exists(dat) and passed(b, run)):
                print('not accepted: %s %s' % (b, run))
                bad.append(b + '/' + run)
                continue
            acc.append(b + '/' + run)
            for key, _, c in points(dat):
                hit[key] = hit.get(key, 0) + c
                if c:
                    by.setdefault(key, b + '/' + run)
    ms = ['line', 'branch', 'expr', 'toggle', 'fsm_state', 'fsm_arc']
    tab = {}
    for (m, f, *_), c in hit.items():
        t = tab.setdefault(f, {}).setdefault(m, [0, 0])
        t[0] += c > 0
        t[1] += 1
    tot = {m: [sum(t.get(m, [0, 0])[i] for t in tab.values()) for i in (0, 1)] for m in ms}
    cell = lambda t: '%6d/%-6d %5.1f' % (t[0], t[1], 100.0 * t[0] / t[1]) if t[1] else '%19s' % '-'
    print('%-26s' % 'file' + ''.join('%-20s' % m for m in ms))
    for f in sorted(tab):
        print('%-26s' % f + ' '.join(cell(tab[f].get(m, [0, 0])) for m in ms))
    print('%-26s' % 'TOTAL' + ' '.join(cell(tot[m]) for m in ms))
    miss = [list(k) for k, c in sorted(hit.items()) if not c]
    json.dump(dict(accepted=acc, missing=bad, files=tab, total=tot, uncovered=miss), open(S + '/codecov.json', 'w'), indent=0)
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--builds', default='')
    ap.add_argument('--runs', default='', help='only these runs, as build/run; the build is reused when it exists')
    ap.add_argument('--jobs', type=int, default=3)
    ap.add_argument('--report-only', action='store_true')
    a = ap.parse_args()
    if not a.report_only:
        only = [x for x in a.runs.split(',') if x]
        sel = [x for x in a.builds.split(',') if x] or sorted({x.split('/')[0] for x in only}) or list(BUILDS)

        def one(b):
            exe = '%s/cc_%s/obj/V%s.exe' % (S, b + TAG, 'tb_dsig_p1' if BUILDS[b][0] == 'p1' else U.UNITS[BUILDS[b][0]][0])
            if MUTF or not (only and os.path.exists(exe)):
                t0, exe = time.time(), build(b)
                print('%-12s build %s %5.0f s' % (b, 'ok' if exe else 'FAILED', time.time() - t0), flush=True)
            return b, exe
        with ThreadPoolExecutor(a.jobs) as ex:
            futs = [ex.submit(lambda b=b: [simulate(b, e, r, p) for b, e in [one(b)] if e for r, p in BUILDS[b][2].items()
                                           if not only or b + '/' + r in only]) for b in sel]
            for f in futs:
                f.result()
    if TAG:
        return 0                                                # a mutant run: never part of the coverage result
    return report()



if __name__ == '__main__':
    sys.exit(main())
