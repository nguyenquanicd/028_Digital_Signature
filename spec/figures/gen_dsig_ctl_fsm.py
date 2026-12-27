"""Draws the state diagram of the control block (Figure 10-1): dsig_ctl_fsm.json, .drawio, .svg and _layout_report.txt.
The source of the transitions is the next-state process p_com_fsm_nxt of rtl/m_vlsit_dsig_ctl.sv. Positions and paths are given by
hand; the script checks that every transition path is free of crossings and of states that it does not belong to.
Usage: python gen_dsig_ctl_fsm.py        (writes into its own folder)"""
import itertools
import json
import os
import sys
from xml.sax.saxutils import escape, quoteattr

HERE = os.path.dirname(os.path.abspath(__file__))
P = 'ENUM_ST_'
# state: center x, center y, half width, half height, exit condition may be false (hold loop)
ST = {'IDLE': (250, 620, 105, 40), 'CHECK': (250, 190, 105, 40), 'KEY': (700, 190, 105, 40), 'RNG': (700, 395, 105, 40), 'RUN': (700, 620, 150, 48),
      'VAS': (1200, 620, 105, 40), 'RESULT': (1200, 850, 105, 40), 'CLEAR': (700, 850, 105, 40), 'ERR': (1200, 1010, 105, 40)}
# source, destination, label, condition in the RTL, path (first and last point are moved onto the ovals), label position
TR = [
    ('IDLE', 'CHECK', 'start', 'w_start_ok', [(200, 620), (200, 190)], (196, 400, 'end')),
    ('IDLE', 'RUN', 'clear, secret pending', '!w_start_ok && w_clr_req && w_scrub_now', [(250, 620), (700, 620)], (452, 612, 'middle')),
    ('IDLE', 'CLEAR', 'clear', '!w_start_ok && w_clr_req && !w_scrub_now', [(200, 620), (200, 868), (700, 868)], (400, 886, 'middle')),
    ('CHECK', 'ERR', 'check fails', '!w_chk_ok', [(250, 190), (250, 50), (1420, 50), (1420, 1010), (1200, 1010)], (850, 42, 'middle')),
    ('CHECK', 'KEY', 'key needed', 'w_chk_ok && w_needs_key', [(250, 190), (700, 190)], (475, 182, 'middle')),
    ('CHECK', 'RNG', 'only random bytes needed', 'w_chk_ok && !w_needs_key && w_needs_rng', [(320, 190), (320, 395), (700, 395)], (455, 387, 'middle')),
    ('CHECK', 'RUN', 'neither needed', 'w_chk_ok && !w_needs_key && !w_needs_rng', [(270, 190), (270, 510), (610, 510), (610, 620)], (440, 502, 'middle')),
    ('KEY', 'RNG', 'key taken, random needed', '!i_cmd_abort && !i_key_tmo && i_key_done && w_needs_rng', [(700, 190), (700, 395)], (692, 290, 'end')),
    ('KEY', 'RUN', 'key taken, no random', '!i_cmd_abort && !i_key_tmo && i_key_done && !w_needs_rng', [(700, 190), (980, 190), (980, 510), (790, 510), (790, 620)], (988, 350, 'start')),
    ('RNG', 'RUN', 'random ready', '!i_cmd_abort && !i_rng_tmo && i_rng_done', [(700, 395), (700, 620)], (692, 480, 'end')),
    ('RUN', 'VAS', 'done, verify-after-sign', '!i_cmd_abort && !i_eng_err && i_eng_done && w_vas_en && !reg_scrub', [(700, 620), (1200, 620)], (975, 612, 'middle')),
    ('RUN', 'RESULT', 'done, no check', '!i_cmd_abort && !i_eng_err && i_eng_done && !w_vas_en && !reg_scrub', [(800, 620), (800, 740), (1160, 740), (1160, 850)], (980, 732, 'middle')),
    ('RUN', 'CLEAR', 'wipe ended', '!i_cmd_abort && reg_scrub && (i_eng_done || i_eng_err)', [(700, 620), (700, 850)], (708, 765, 'start')),
    ('VAS', 'RESULT', 'signature good', '!i_cmd_abort && i_vas_done && i_vas_ok', [(1230, 620), (1230, 850)], (1238, 735, 'start')),
    ('RESULT', 'CLEAR', 'next cycle', '1', [(1200, 850), (700, 850)], (950, 842, 'middle')),
    ('ERR', 'CLEAR', 'next cycle', '1', [(1200, 1010), (740, 1010), (740, 850)], (950, 1002, 'middle')),
    ('CLEAR', 'IDLE', 'cleared', 'w_clr_exit', [(700, 832), (300, 832), (300, 620)], (450, 824, 'middle')),
    # hold loops: no exit condition is true
    ('IDLE', 'IDLE', '', 'hold', [(270, 620), (270, 550), (320, 550), (320, 620)], None),
    ('KEY', 'KEY', '', 'hold', [(675, 190), (675, 105), (725, 105), (725, 190)], None),
    ('RNG', 'RNG', '', 'hold', [(700, 375), (870, 375), (870, 415), (700, 415)], None),
    ('RUN', 'RUN', '', 'hold', [(590, 620), (590, 715), (640, 715), (640, 620)], None),
    ('VAS', 'VAS', '', 'hold', [(1200, 600), (1365, 600), (1365, 640), (1200, 640)], None),
    ('CLEAR', 'CLEAR', '', 'hold', [(630, 850), (630, 935), (680, 935), (680, 850)], None),
]
RESET = [(40, 620), (250, 620)]
NOTES = [
    'From several states (not drawn as arrows):',
    'Abort: KEY, RNG, RUN, VAS to CLEAR when i_cmd_abort is 1 (first priority).',
    'Error: KEY (i_key_tmo), RNG (i_rng_tmo), RUN (i_eng_err, not in a wipe) and VAS (i_vas_done && !i_vas_ok) to ERR.',
    'Unused state code 9 to 15 to CLEAR, with dsig_alarm.fault.',
    'A loop without a label: the state is held while no exit condition is true.']
W, H = 1480, 1210


def edge(s, a, b):
    """Point of the oval s on the segment from a (inside) to b (outside)."""
    cx, cy, rx, ry = ST[s]
    lo, hi = 0.0, 1.0
    for _ in range(40):
        m = (lo + hi) / 2
        x, y = a[0] + (b[0] - a[0]) * m, a[1] + (b[1] - a[1]) * m
        if ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 < 1:
            lo = m
        else:
            hi = m
    return (round(a[0] + (b[0] - a[0]) * hi, 1), round(a[1] + (b[1] - a[1]) * hi, 1))


def clip(s, d, p):
    p = list(p)
    if s:
        p[0] = edge(s, p[0], p[1])
    p[-1] = edge(d, p[-1], p[-2])
    return p


def near(a, b, c, d):
    """Distance of two axis-parallel segments."""
    dx = max(min(c[0], d[0]) - max(a[0], b[0]), min(a[0], b[0]) - max(c[0], d[0]), 0)
    dy = max(min(c[1], d[1]) - max(a[1], b[1]), min(a[1], b[1]) - max(c[1], d[1]), 0)
    return (dx * dx + dy * dy) ** 0.5


def main():
    paths = [(s, d, clip(s, d, p)) for s, d, _, _, p, _ in TR] + [(None, 'IDLE', clip(None, 'IDLE', RESET))]
    bad = []
    for (s1, d1, p), (s2, d2, q) in itertools.combinations(paths, 2):
        m = min(near(a, b, c, e) for a, b in zip(p, p[1:]) for c, e in zip(q, q[1:]))
        if m < 12:
            bad.append('%s-%s and %s-%s: %.1f px' % (s1, d1, s2, d2, m))
    for s, d, p in paths:
        for n, (cx, cy, rx, ry) in ST.items():
            if n not in (s, d) and min(near(a, b, (cx - rx, cy - ry), (cx + rx, cy + ry)) for a, b in zip(p, p[1:])) < 12:
                bad.append('%s-%s touches %s' % (s, d, n))
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" font-family="Arial, Helvetica, sans-serif" font-size="15">' % (W, H, W, H),
           '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto"><path d="M0 0L10 5L0 10z"/></marker></defs>',
           '<rect width="100%" height="100%" fill="white"/>']
    cells = []
    for s, (cx, cy, rx, ry) in ST.items():
        svg.append('<ellipse cx="%d" cy="%d" rx="%d" ry="%d" fill="white" stroke="black" stroke-width="1.6"/><text x="%d" y="%d" text-anchor="middle">%s</text>' % (cx, cy, rx, ry, cx, cy + 5, P + s))
        cells.append('<mxCell id="st_%s" value="%s" style="ellipse;whiteSpace=wrap;html=1;fillColor=#ffffff;strokeColor=#000000;fontSize=15;" vertex="1" parent="1"><mxGeometry x="%d" y="%d" width="%d" height="%d" as="geometry"/></mxCell>' % (s, P + s, cx - rx, cy - ry, 2 * rx, 2 * ry))

    def text(i, x, y, anchor, t):
        svg.append('<text x="%d" y="%d" text-anchor="%s">%s</text>' % (x, y, anchor, escape(t)))
        w = 9 * len(t) + 10
        x0 = {'start': x, 'middle': x - w // 2, 'end': x - w}[anchor]
        cells.append('<mxCell id="%s" value=%s style="text;html=1;align=%s;verticalAlign=middle;fontSize=15;" vertex="1" parent="1"><mxGeometry x="%d" y="%d" width="%d" height="20" as="geometry"/></mxCell>'
                     % (i, quoteattr(escape(t)), {'start': 'left', 'middle': 'center', 'end': 'right'}[anchor], x0, y - 15, w))

    for k, (s, d, p) in enumerate(paths):
        svg.append('<path d="M%s" fill="none" stroke="black" stroke-width="1.6" marker-end="url(#a)"/>' % ' L'.join('%g %g' % q for q in p))
        con, style = '', 'endArrow=block;endFill=1;html=1;rounded=0;strokeColor=#000000;'
        for tag, n, q in (('source', s, p[0]), ('target', d, p[-1])):
            if n:
                cx, cy, rx, ry = ST[n]
                con += ' %s="st_%s"' % (tag, n)
                pre = 'exit' if tag == 'source' else 'entry'
                style += '%sX=%.4f;%sY=%.4f;%sPerimeter=0;' % (pre, (q[0] - cx + rx) / (2 * rx), pre, (q[1] - cy + ry) / (2 * ry), pre)
        pts = ''.join('<mxPoint x="%g" y="%g"/>' % q for q in p[1:-1])
        cells.append('<mxCell id="tr_%d" style="%s" edge="1" parent="1"%s><mxGeometry relative="1" as="geometry"><mxPoint x="%g" y="%g" as="sourcePoint"/><mxPoint x="%g" y="%g" as="targetPoint"/>%s</mxGeometry></mxCell>'
                     % (k, style, con, *p[0], *p[-1], '<Array as="points">%s</Array>' % pts if pts else ''))
    for k, t in enumerate(TR):
        if t[5]:
            text('lb_%d' % k, *t[5], t[2])
    text('lb_reset', 20, 600, 'start', 'reset')
    for k, t in enumerate(NOTES):
        text('note_%d' % k, 40, 1090 + 24 * k, 'start', t)
    svg.append('</svg>')
    spec = dict(function='dsig_ctl', source='rtl/m_vlsit_dsig_ctl.sv, process p_com_fsm_nxt', generator='gen_dsig_ctl_fsm.py', initial=P + 'IDLE', reset='i_rst_n_core low',
                states=[P + s for s in ST], transitions=[dict(src=P + s, dst=P + d, label=lb, condition=c) for s, d, lb, c, _, _ in TR], common=NOTES[1:4])
    dio = '<mxfile host="app.diagrams.net"><diagram id="fsm" name="FSM_DSIG_CTL"><mxGraphModel dx="1000" dy="800" grid="1" gridSize="10" page="1" pageWidth="%d" pageHeight="%d"><root><mxCell id="0"/><mxCell id="1" parent="0"/>%s</root></mxGraphModel></diagram></mxfile>' % (W, H, ''.join(cells))
    rep = ['FSM: dsig_ctl', 'STATES: %d, TRANSITIONS DRAWN: %d (%d hold loops)' % (len(ST), len(TR), sum(t[0] == t[1] for t in TR)),
           'PATHS CLOSER THAN 12 px OR OVER A STATE: %d' % len(bad)] + bad + ['RESULT: %s' % ('FAIL' if bad else 'PASS')]
    for ext, t in (('.json', json.dumps(spec, indent=2)), ('.drawio', dio), ('.svg', '\n'.join(svg)), ('_layout_report.txt', '\n'.join(rep))):
        open(os.path.join(HERE, 'dsig_ctl_fsm' + ext), 'w', encoding='utf-8', newline='\n').write(t + '\n')
    print('\n'.join(rep))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
