"""Per-test outcome differences between two meson testlog.json files.

Usage: conformance-vm-diff.py A.json B.json. Prints the tests whose result
differs (or that ran in only one) and exits 1 if B regresses: a test that
passed or was skipped in A fails, times out or is missing in B.
"""

import json
import sys


def results(path):
    out = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                t = json.loads(line)
                out[t["name"]] = t["result"]
    return out


def main():
    a, b = (results(p) for p in sys.argv[1:3])
    diffs = []
    regressions = 0
    for name in sorted(set(a) | set(b)):
        ra, rb = a.get(name, "-"), b.get(name, "-")
        if ra != rb:
            worse = ra in ("OK", "SKIP", "EXPECTEDFAIL") or rb == "-"
            regressions += worse
            diffs.append(f"{name}: {ra} -> {rb}{' (regression)' if worse else ''}")
    counts = {}
    for label, r in (("A", a), ("B", b)):
        c = {}
        for v in r.values():
            c[v] = c.get(v, 0) + 1
        counts[label] = dict(sorted(c.items()))
    print(f"A {sys.argv[1]}: {counts['A']}")
    print(f"B {sys.argv[2]}: {counts['B']}")
    print(f"{len(diffs)} tests differ, {regressions} regressions in B")
    for d in diffs:
        print("  " + d)
    sys.exit(1 if regressions else 0)


main()
