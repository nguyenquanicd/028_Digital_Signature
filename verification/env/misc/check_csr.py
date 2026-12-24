"""Checks that the register definition and every file made from it agree.

  1  spec/csr/gen_dsig_csr_json.py (the source) writes exactly spec/csr/dsig_regs.json
  2  sheet ASYNC_CSR of the workbook holds the same registers, fields and descriptions as the JSON file
  3  the SHA-256 values in rtl/csr/CSR_GENERATED.md are those of the workbook and of the generated RTL (LF line ends)
  4  rtl/csr/debug.json (written by the generator) holds the same field descriptions
After a change of the source: write the JSON file, update the workbook, generate rtl/csr again, run this check.
Usage: python check_csr.py [root of the IP]      exit code 0 when all agree. Python standard library only."""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile

IP = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))
NS = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
RID = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id'
XLSX = IP + '/spec/VLSIT_DIGITAL_SIGNATURE_CSR.xlsx'

RESERVED = 'This field is unused.\nRead-as-zero and write-ignored.'          # fixed text of the workbook for reserved bits


def raw(p):
    with open(p, 'rb') as fh:
        return fh.read()


def lf(p):
    return raw(p).replace(b'\r\n', b'\n')


def sheet_rows(path, name):
    """Rows of one sheet as {column letter: text}."""
    z = zipfile.ZipFile(path)
    text = lambda e: ''.join(t.text or '' for t in e.iter(NS + 't'))
    shared = [text(s) for s in ET.fromstring(z.read('xl/sharedStrings.xml'))] if 'xl/sharedStrings.xml' in z.namelist() else []
    rel = {r.get('Id'): r.get('Target') for r in ET.fromstring(z.read('xl/_rels/workbook.xml.rels'))}
    target = [rel[s.get(RID)] for s in ET.fromstring(z.read('xl/workbook.xml')).iter(NS + 'sheet') if s.get('name') == name][0].lstrip('/')
    for row in ET.fromstring(z.read(target if target.startswith('xl/') else 'xl/' + target)).iter(NS + 'row'):
        out = {}
        for c in row.iter(NS + 'c'):
            v = c.find(NS + 'v')
            val = text(c) if c.get('t') == 'inlineStr' else None if v is None else shared[int(v.text)] if c.get('t') == 's' else v.text
            if val not in (None, ''):
                out[re.match('[A-Z]+', c.get('r')).group()] = val.replace('\r\n', '\n')
        yield out


def main():
    bad = []
    with tempfile.TemporaryDirectory() as d:
        r = subprocess.run([sys.executable, IP + '/spec/csr/gen_dsig_csr_json.py', d + '/j'], capture_output=True, text=True)
        if r.returncode or lf(d + '/j') != lf(IP + '/spec/csr/dsig_regs.json'):
            bad.append('1 dsig_regs.json is not the output of gen_dsig_csr_json.py')
    regs = json.loads(raw(IP + '/spec/csr/dsig_regs.json'))['registers']
    want, got, on = [], [], False
    for g in sorted(regs, key=lambda g: int(g['offset'], 16)):                                   # the workbook is in address order
        want.append((g['name'], g['offset'], g['description']))
        want += [(g['name'] + '.' + f['name'], f['bits'], f['type'], f['reset'], RESERVED if f['name'] == 'reserved' else f['description']) for f in
                 sorted(g['fields'], key=lambda f: -int(re.search(r'\d+', f['bits']).group()))]      # the workbook starts at bit 31
    cur = ''
    for c in sheet_rows(XLSX, 'ASYNC_CSR'):
        if not on:
            on = 'REGISTER' in c.get('A', '')
        elif 'A' in c:
            cur = c['A']
            got.append((cur, c.get('B'), c.get('G')))
        elif c:
            got.append((cur + '.' + c.get('C', ''), c.get('D'), c.get('E'), c.get('F'), c.get('G')))
    if len(want) != len(got):
        bad.append('2 workbook has %d rows, the JSON file %d' % (len(got), len(want)))
    for w, g in zip(want, got):
        if w != g:
            bad.append('2 workbook differs from the JSON file at %s (workbook row %s)' % (w[0], g[0]))
    man = lf(IP + '/rtl/csr/CSR_GENERATED.md').decode('utf-8')
    sums = re.findall(r'(?m)^\| (\S+\.sv) \| ([0-9a-f]{64}) \|$', man)
    if not re.search(r'\| Workbook SHA-256 \| %s \|' % hashlib.sha256(raw(XLSX)).hexdigest(), man):
        bad.append('3 the workbook is not the one of CSR_GENERATED.md: generate rtl/csr again')
    if len(sums) != 2:
        bad.append('3 CSR_GENERATED.md lists %d RTL files, not 2' % len(sums))
    for f, h in sums:
        if hashlib.sha256(lf(IP + '/rtl/csr/' + f)).hexdigest() != h:
            bad.append('3 %s is not the generated file (edited by hand?)' % f)
    seen = set()

    def walk(x):
        if isinstance(x, str):
            seen.add(' '.join(x.split()))
        elif isinstance(x, (dict, list)):
            for y in (x.values() if isinstance(x, dict) else x):
                walk(y)
    walk(json.loads(raw(IP + '/rtl/csr/debug.json')))
    for g in regs:
        for f in g['fields']:
            if f['name'] != 'reserved' and ' '.join(f['description'].split()) not in seen:
                bad.append('4 debug.json: other description of %s.%s' % (g['name'], f['name']))
    for b in bad[:20]:
        print('FAIL: ' + b)
    print('check_csr: %d registers, %d rows compared, %d differences' % (len(regs), len(want), len(bad)))
    print('RESULT: %s' % ('FAIL' if bad else 'PASS'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
