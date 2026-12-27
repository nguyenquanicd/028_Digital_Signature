"""Gate levels of the longest combinational path of every block against the 800 MHz target (specification section 13, DEC-079).
yosys: two-input gates and multiplexers, `ltp -noff`. Not an STA result: no library, no wires, two synthesis
recipes, because the area recipe of abc turns fast adders into ripple chains. Memories are cut
out, so paths through a word memory are missing. Each run has a time limit of 400 s (DEPTH_TMO: another
limit in seconds, for a loaded computer); run a few blocks per call.
Usage: python run_depth_blocks.py <block ...>     prints one line per block and recipe; the results are recorded in docs/DEPTH_BLOCKS.md"""
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

V = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')).replace(chr(92), '/')
R = os.path.normpath(V + '/../rtl').replace(chr(92), '/') + '/'
H = os.path.normpath(V + '/../../019_SHA2_SHA3_Hash/rtl').replace(chr(92), '/') + '/'
M = os.path.normpath(V + '/../../002_SyncFIFO/rtl/m_vlsit_sfifo_mem.sv').replace(chr(92), '/')
D = R + 'm_vlsit_dsig_'
IO = [D + 'brd.sv', D + 'bwr.sv']
BLOCKS = {
    'axi': ('m_vlsit_dsig_axi', [D + 'axi.sv'], {}), 'key': ('m_vlsit_dsig_key', [D + 'key.sv'], {'PARA_EN_KEYIF': 1, 'PARA_EN_KEYREG': 1}),
    'hfeed': ('m_vlsit_dsig_hfeed', [D + 'hfeed.sv'], {}), 'ctl': ('m_vlsit_dsig_ctl', [D + 'ctl.sv'], {}), 'buf': ('m_vlsit_dsig_buf', [D + 'buf.sv', M], {}),
    'lat': ('m_vlsit_dsig_lat', [D + 'lat.sv', D + 'lat_rom.sv', D + 'mul32.sv'] + IO, {}),
    'lat_pipe': ('m_vlsit_dsig_lat', [D + 'lat.sv', D + 'lat_rom.sv', D + 'mul32.sv'], {'PARA_PIPE': 1}), 'hbs': ('m_vlsit_dsig_hbs', [D + 'hbs.sv', D + 'hbs_rom.sv'] + IO, {}),
    'sha256': ('m_vlsit_sha_core256', [H + 'm_vlsit_sha_core256.sv'], {}), 'sha512': ('m_vlsit_sha_core512', [H + 'm_vlsit_sha_core512.sv'], {}),
    'csadd': ('m_vlsit_dsig_csadd', [D + 'csadd.sv'], {}), 'ppa': ('m_vlsit_dsig_ppa', [D + 'ppa.sv'], {'PARA_XW': 64, 'PARA_PW': 642}),
    'mmulp': ('m_vlsit_dsig_mmulp', [D + 'mmulp.sv', D + 'ppa.sv', D + 'csadd.sv'], {}),
    # the engine with its multiplier and hash feeder left out: they are the blocks mmulp and hfeed
    'ecp': ('m_vlsit_dsig_ecp', [D + 'ecp.sv', D + 'ec_rom.sv', D + 'csadd.sv', V + '/tests/ec/ecp_stub.sv'] + IO, {'PARA_KEX_MASK': 489}),
    'harb': ('m_vlsit_dsig_harb', [D + 'harb.sv'], {}), 'rng': ('m_vlsit_dsig_rng', [D + 'rng.sv', D + 'drbg.sv', D + 'hfeed.sv'], {}),
    'keccak': ('m_vlsit_sha_keccak', [H + 'm_vlsit_sha_keccak.sv'], {})}


RECIPES = {
    'area': "techmap; opt -fast; abc -g AND,NAND,OR,NOR,XOR,XNOR,MUX",
    'delay': "booth; alumacc; opt; techmap; opt -fast; abc -g AND,NAND,OR,NOR,XOR,XNOR,MUX -script +strash;balance;map,-B,0.0"}


TMO = int(os.environ.get('DEPTH_TMO', '400'))


def run(job):
    n, rec = job
    top, files, prm = BLOCKS[n]
    ch = 'chparam %s %s; ' % (' '.join('-set %s %d' % k for k in prm.items()), top) if prm else ''
    s = ('read_verilog -sv -defer %s; %shierarchy -top %s; proc; flatten; opt; memory -nomap; delete t:$mem*; opt; %s; '
         'opt -fast; clean; ltp -noff' % (' '.join(files), ch, top, RECIPES[rec]))
    env = dict(os.environ, PATH='C:/Tools/oss-cad-suite/bin;C:/Tools/oss-cad-suite/lib;' + os.environ.get('PATH', ''))
    try:
        r = subprocess.run(['C:/Tools/oss-cad-suite/bin/yosys.exe', '-p', s], capture_output=True, text=True, timeout=TMO, env=env)
    except subprocess.TimeoutExpired:
        return '%-7s %-5s no result in %d s' % (n, rec, TMO)
    m = re.findall(r'\(length=(\d+)\)', r.stdout)
    return '%-7s %-5s %s gate levels' % (n, rec, m[-1]) if m else '%-7s %-5s FAILED (exit %d) %s' % (n, rec, r.returncode, r.stderr.strip()[-200:])


if __name__ == '__main__':
    with ThreadPoolExecutor(3) as ex:
        for line in ex.map(run, [(n, rec) for n in (sys.argv[1:] or BLOCKS) for rec in RECIPES]):
            print(line, flush=True)
