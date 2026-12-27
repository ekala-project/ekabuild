#!/usr/bin/env python3
"""Summarises a bench-eval-upload work dir (bench.sh) as Markdown tables.

    report.py WORK

Reads WORK/times.tsv (timed rounds), WORK/counts/order.tsv and
WORK/counts/<daemon>.jsonl (round 0, through wireproxy.py), and
WORK/trees.json (trees.py) and WORK/subtrees.json (subtrees.py), and prints: median seconds per daemon and
scenario; per scenario, the ops and client bytes (from the C++ daemon's
counted run, or the first daemon counted); the tree upload estimate.
"""

import collections
import json
import os
import statistics
import sys


def mb(n):
    return f"{n / 1e6:.1f}"


def main():
    work = sys.argv[1]
    times = collections.defaultdict(list)
    with open(os.path.join(work, "times.tsv")) as f:
        next(f)
        for line in f:
            d, sc, _, t = line.rstrip("\n").split("\t")
            times[(d, sc)].append(float(t))
    daemons = [d for d in ("cpp", "ekabuild", "base") if any(k[0] == d for k in times)]
    scenarios = []
    for d, sc in times:
        if d != "client" and sc not in scenarios:
            scenarios.append(sc)

    n = max((len(v) for v in times.values()), default=0)
    print(f"### Wall time (seconds, median / min of {n} rounds)\n")
    print("| scenario | " + " | ".join(daemons) + " |")
    print("|---|" + "---:|" * len(daemons))
    for sc in scenarios:
        cells = []
        for d in daemons:
            v = times.get((d, sc))
            cells.append(f"{statistics.median(v):.2f} / {min(v):.2f}" if v else "—")
        print(f"| {sc} | " + " | ".join(cells) + " |")
    client = {sc: v for (d, sc), v in times.items() if d == "client"}
    if client:
        print("\nClient alone: " + ", ".join(f"`{sc}` {v[0]:.2f} s" for sc, v in sorted(client.items())))

    # Counted runs: the i-th record of <d>.jsonl is the i-th order row of d.
    order = collections.defaultdict(list)
    with open(os.path.join(work, "counts", "order.tsv")) as f:
        for line in f:
            d, sc = line.rstrip("\n").split("\t")
            order[d].append(sc)
    counted = {}
    for d, scs in order.items():
        with open(os.path.join(work, "counts", f"{d}.jsonl")) as f:
            recs = [json.loads(x) for x in f]
        for sc, rec in zip(scs, recs):
            counted[(d, sc)] = rec

    print("\n### Ops and client bytes (round 0, through wireproxy.py)\n")
    print("| daemon | scenario | ops | adds (nar/text/git) | uploaded MB | in adds MB | IsValidPath | QueryPathInfo | AddTempRoot(s) |")
    print("|---|---|---:|---|---:|---:|---:|---:|---:|")
    for d in daemons:
        for sc in scenarios:
            r = counted.get((d, sc))
            if not r:
                continue
            ops = r["ops"]
            n = sum(o["count"] for o in ops.values())
            meth = collections.Counter()
            for a in r["adds"]:
                m = a["method"]
                meth["git" if "git" in m else "text" if m.startswith("text") else "nar"] += 1
            added = sum(a["bytes"] for a in r["adds"])
            c = lambda k: ops.get(k, {}).get("count", 0)
            note = f" ({r['note']})" if "note" in r else ""
            print(
                f"| {d} | {sc} | {n} | {meth['nar']}/{meth['text']}/{meth['git']} | "
                f"{mb(r['client_bytes'])} | {mb(added)} | {c('IsValidPath')} | "
                f"{c('QueryPathInfo')} | {c('AddTempRoot') + c('AddTempRoots')}{note} |"
            )

    # Largest uploads of the NixOS eval.
    for d in daemons:
        r = counted.get((d, "nixos-warm"))
        if r:
            top = sorted(r["adds"], key=lambda a: -a["bytes"])[:8]
            print(f"\nLargest re-uploads in `nixos-warm` ({d}): " + ", ".join(
                f"{a['name']} {mb(a['bytes'])} MB" for a in top))
            src = [a for a in r["adds"] if not a["method"].startswith("text")]
            print(f"Source (non-text) adds: {len(src)}, {mb(sum(a['bytes'] for a in src))} MB")
            break

    p = os.path.join(work, "trees.json")
    if os.path.exists(p):
        with open(p) as f:
            t = json.load(f)
        a, b, u = t["a"], t["b"], t["bump"]
        print("\n### Trees and a tree upload by root (estimate)\n")
        print("| | files | dirs | file MB | NAR MB | full manifest MB |")
        print("|---|---:|---:|---:|---:|---:|")
        for k, v in (("A", a), ("B", b)):
            print(f"| {k} | {v['files']} | {v['dirs']} | {mb(v['file_bytes'])} | {mb(v['nar_size'])} | {mb(v['manifest_bytes'])} |")
        z = u.get("new_blob_zstd_bytes")
        print(
            f"\nBump A -> B: {u['new_blobs']} new blobs, {mb(u['new_blob_bytes'])} MB"
            + (f" ({mb(z)} MB zstd-3)" if z is not None else "")
            + f"; {u['new_dirs']} changed directories, DirRef manifest {mb(u['dirref_manifest_bytes'])} MB "
            f"({u['dirref_entries']} entries)."
        )
        upload = (z if z is not None else u["new_blob_bytes"]) + u["dirref_manifest_bytes"]
        print(f"Tree upload for the bump: {mb(upload)} MB = {100 * upload / b['nar_size']:.1f}% of the NAR.")

    p = os.path.join(work, "subtrees.json")
    if os.path.exists(p):
        with open(p) as f:
            st = json.load(f)
        print(
            f"\nNixOS eval source paths that are verbatim parts of nixpkgs (a DirRef could name them): "
            f"{st['matched']} ({st['matched_dirs']} directories), {mb(st['matched_bytes'])} MB of files; "
            f"not: {st['unmatched']}, {mb(st['unmatched_bytes'])} MB. Largest not: "
            + ", ".join(f"{n} {mb(b)} MB" for n, b in st["largest_unmatched"][:5])
        )


if __name__ == "__main__":
    main()
