#!/usr/bin/env python3
"""pcfg_casegen.py - emit pcfg_utf8.c's case-mapping runs from UnicodeData.txt

    pcfg_casegen.py hx-support/data/UnicodeData-18.0.0.txt

Prints two C arrays of {first, last, step, delta}: every codepoint
first, first+step, ... last maps to codepoint+delta.  Paste the output
between the CASEGEN markers in pcfg_utf8.c.

Only SIMPLE mappings (UnicodeData fields 12 and 13) are used, and only
pairs whose UTF-8 encodings are the same length, so applying a case mask
never changes a candidate's byte length.  Three are left out on purpose:
U+0130 and U+0131, the Turkish dotted capital and dotless small i, whose
mapping is locale-dependent, and U+1E9E capital sharp s.
"""
import sys

EXCLUDE = {0x0130, 0x0131, 0x1E9E}

def u8len(cp):
    return 1 if cp < 0x80 else 2 if cp < 0x800 else 3 if cp < 0x10000 else 4

def runs(pairs):
    out = []
    for cp, to in sorted(pairs.items()):
        d = to - cp
        if out:
            f, l, st, dl = out[-1]
            if dl == d and (f == l and cp - l <= 2 or cp - l == st):
                out[-1] = [f, cp, cp - f if f == l else st, d]
                continue
        out.append([cp, cp, 1, d])
    return out

lower, upper = {}, {}
for line in open(sys.argv[1]):
    f = line.split(';')
    cp = int(f[0], 16)
    if cp in EXCLUDE:
        continue
    up, lo = f[12], f[13]
    if lo:
        t = int(lo, 16)
        if t not in EXCLUDE and u8len(t) == u8len(cp):
            lower[cp] = t
    if up:
        t = int(up, 16)
        if t not in EXCLUDE and u8len(t) == u8len(cp):
            upper[cp] = t

for name, m in (('CaseLower', lower), ('CaseUpper', upper)):
    r = runs(m)
    print('/* %d codepoints in %d runs */' % (len(m), len(r)))
    print('static const CaseRun %s[] = {' % name)
    for i in range(0, len(r), 3):
        print('    ' + ' '.join('{0x%04X,0x%04X,%d,%d},' % tuple(x) for x in r[i:i+3]))
    print('};')
