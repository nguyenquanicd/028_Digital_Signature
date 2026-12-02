"""Waveforms WF-019 (key agreement) and WF-020 (wipe of the shared secret) of section 10.3, made from a simulation of the
control block, CSR and buffer in the build that has the key agreement (TB_CAP_KEX 0x1A0): scenarios 19 and 20 of the testbench
dump a VCD of the probe signals (dsig_wf_probe.sv); vcd_compare.py writes the simulated window as WaveJSON on the rows of a
skeleton (the figure has no expectation: every slot is x), the skill renders the SVG, and both files go to spec/figures.
The figures show what the RTL does; the behavior is checked by phase 1 t_kex and tb_top_ec (TEST-040, TEST-041).
Usage: python run_kex_waveforms.py
Not part of the RTL."""
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VER = os.path.dirname(os.path.dirname(HERE))
IP = os.path.dirname(VER)
RTL = os.path.join(IP, 'rtl')
FIG = os.path.join(IP, 'spec', 'figures')
OUT = os.path.join(VER, 'sim', 'waveforms_kex')
MODELS = os.path.join(VER, 'models', 'dsig_p1')
TESTS = os.path.join(VER, 'tests', 'dsig_p1')
SKILL = os.path.expanduser('~/.claude/skills/vlsit-asic-ip-microspec')
N = 40

PLAN = [
    ('WF-019', 19, 'wf_019_key_agreement', 'o_dsig_cmd_start', 'OP-009, success: ECDH on P-256 from the start command to the result',
     [('command', ['o_dsig_cmd_start', 'o_key_start']),
      ('control block', ['reg_fsm_ctl_current_state', 'w_eng_start', 'w_run_op', 'i_dsig_sts_busy']),
      ('result', ['i_dsig_sts_resvld', 'i_dsig_sts_sigok', 'o_irq'])]),
    ('WF-020', 20, 'wf_020_secret_wipe', 'o_dsig_cmd_clr', 'OP-010, success: the clear command after a key agreement runs the wipe of the shared secret',
     [('command', ['o_dsig_cmd_clr']),
      ('control block', ['reg_fsm_ctl_current_state', 'w_eng_start', 'w_run_op', 'i_dsig_sts_busy']),
      ('result', ['i_dsig_sts_resvld', 'i_hw_clr_dsig_key_0_data'])]),
]
DATA = ('reg_fsm_ctl_current_state', 'w_eng_start', 'w_run_op')


def skeleton(rows):
    sig = [{'name': 'i_clk_core', 'wave': 'p' + '.' * (N - 1)}]
    for g, names in rows:
        grp = [g]
        for n in names:
            grp.append({'name': n, 'wave': ('=' if n in DATA else 'x') + 'x' * (N - 1)} if n in DATA else {'name': n, 'wave': 'x' * N})
        sig.append(grp)
    return {'signal': sig}


def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(os.path.join(VER, 'sim', 'build'), exist_ok=True)
    vvp = os.path.join(VER, 'sim', 'build', 'wf_kex.vvp')
    cmd = ['iverilog', '-g2012', '-DVLSIT_SYNTHESIS', '-DCSR_ASYNC=0', '-DTB_CAP_KEX=416', '-s', 'tb_dsig_p1', '-I', HERE, '-I', MODELS, '-I', TESTS,
           '-o', vvp, '-f', os.path.join(RTL, 'filelist.f')]
    cmd += [os.path.join(HERE, f) for f in ('dsig_p1_wrap.sv', 'dsig_apb_assert.sv', 'dsig_p1_assert.sv', 'dsig_wf_probe.sv')]
    cmd += [os.path.join(TESTS, 'tb_dsig_p1.sv')]
    r = subprocess.run(cmd, cwd=RTL, capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr[:2000])
        return 2
    res = os.path.join(OUT, '_results.jsonl')
    if os.path.exists(res):
        os.remove(res)
    svg_tool = os.path.join(SKILL, 'scripts', 'vlsit_waveform_svg.py')
    for wid, num, stem, anchor, head, rows in PLAN:
        vcd = os.path.join(OUT, stem + '.vcd')
        subprocess.run(['vvp', vvp, '+WAVE=%d' % num, '+DUMP=' + vcd], cwd=RTL, capture_output=True, text=True)
        sk = skeleton(rows)
        sk['head'] = {'text': head}
        skp = os.path.join(OUT, stem + '_skeleton.json')
        json.dump(sk, open(skp, 'w'), indent=1)
        r = subprocess.run([sys.executable, os.path.join(HERE, 'vcd_compare.py'), skp, vcd, os.path.join(OUT, stem), '--anchor', anchor],
                           capture_output=True, text=True)
        print(r.stdout.rstrip(), r.stderr[-300:])
        sim = json.load(open(os.path.join(OUT, stem + '.json'), encoding='utf-8'))
        sim['head'] = {'text': head}
        sim['config'] = {'hscale': 4}
        sim['foot'] = {'text': 'Simulated (phase 1 testbench, build with key agreement for P-256, P-521 and secp256k1, engine model latency 12 cycles, zeroization model 8 cycles); '
                               'the slots are core clock cycles.'}
        json.dump(sim, open(os.path.join(OUT, stem + '.json'), 'w'), indent=1)
        sc = subprocess.run([sys.executable, svg_tool, 'check', os.path.join(OUT, stem + '.json')], capture_output=True, text=True)
        print(sc.stdout[-300:])
        rd = subprocess.run([sys.executable, svg_tool, 'render', os.path.join(OUT, stem + '.json'), '--out', os.path.join(OUT, stem + '.svg'), '--force'],
                            capture_output=True, text=True)
        if rd.returncode != 0:
            print('render failed', stem, rd.stdout[-300:], rd.stderr[-300:])
            return 3
        shutil.copyfile(os.path.join(OUT, stem + '.json'), os.path.join(FIG, stem + '.json'))
        shutil.copyfile(os.path.join(OUT, stem + '.svg'), os.path.join(FIG, stem + '.svg'))
    print('RESULT: PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
