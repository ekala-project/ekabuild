#!/usr/bin/env python3
"""Summarises a soak run (docs/m7-design.md §3.3): report.py OUT_DIR.

Reads OUT_DIR/cycles.jsonl, metrics.jsonl and meta.json (written by
conformance/soak/driver.py); writes OUT_DIR/summary.json and report.md.

Pass criteria checked (§3.3 "Pass"):
- zero invariant violations and zero failed operations;
- no monotonic growth after the warm-up (the first sixth of the run, at
  most a day): the least-squares slope of RSS, fds, threads and WAL size
  over the samples after the warm-up, projected over that window, must
  stay within 25% of the window's median (RSS and WAL) or within 16 (fds,
  threads); at least 30 samples (minutes) after the warm-up, else no
  verdict. DB and pack sizes are reported but not judged (they follow the
  generations' contents). RSS is taken per daemon lifetime, so restarts do not hide or
  fake a trend: the slope is fitted to samples with at least 10 minutes of
  daemon uptime, against uptime, pooled over lifetimes.
Throughput against a C++ control node is not measured here (no control
node yet; see docs/release-readiness.md).
"""
import json
import os
import statistics
import sys


def load_jsonl(path):
    out = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line.startswith("{"):
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    except OSError:
        pass
    return out


def num(v):
    """`v` if it is a number (not a bool), else None: a sample line torn or
    spliced in transit can carry a string where a number belongs (the
    2026-12-27b run's `wal_bytes`, concern 262)."""
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def samples(metrics):
    """Valid samples, each once, in time order (a driver before concern 262
    appended the whole file again after some pulls)."""
    seen, out = set(), []
    for m in metrics:
        t = num(m.get("t"))
        if t is None or (t, m.get("pid")) in seen:
            continue
        seen.add((t, m.get("pid")))
        out.append(m)
    out.sort(key=lambda m: m["t"])
    return out


def slope(xs, ys):
    n = len(xs)
    if n < 3:
        return None
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx


def pct(xs, q):
    xs = sorted(x for x in xs if num(x) is not None)
    if not xs:
        return None
    return xs[min(len(xs) - 1, int(q * len(xs)))]


def main():
    out = sys.argv[1]
    cycles = load_jsonl(f"{out}/cycles.jsonl")
    metrics = samples(load_jsonl(f"{out}/metrics.jsonl"))
    try:
        with open(f"{out}/meta.json") as f:
            meta = json.load(f)
    except OSError:
        meta = {}
    numbered = [c for c in cycles if isinstance(c.get("cycle"), int)]
    failures = [c["failure"] for c in cycles if c.get("failure")]
    violations = [f for f in failures if "INVARIANT VIOLATION" in f]
    faults = {}
    for c in numbered:
        if c.get("fault"):
            faults[c["fault"]] = faults.get(c["fault"], 0) + 1
    t0 = metrics[0]["t"] if metrics else (numbered[0]["t"] if numbered else 0)
    t1 = metrics[-1]["t"] if metrics else t0
    span_h = (t1 - t0) / 3600
    warm = min(span_h / 6, 24) * 3600
    steady = [m for m in metrics if m["t"] - t0 >= warm]

    trends = {}
    # Gating: RSS, fds, threads, WAL (§3.3). DB and pack sizes follow the
    # generations' contents, so they are reported, not judged.
    gating = {"rss_kib", "wal_bytes", "fds", "threads"}
    for key, kind in [("rss_kib", "rel"), ("wal_bytes", "rel"), ("fds", "abs"), ("threads", "abs"),
                      ("db_bytes", "rel"), ("packs", "abs")]:
        if key == "rss_kib":
            pts = [(num(m.get("daemon_uptime_s")), num(m.get(key))) for m in steady]
            pts = [(x, y) for x, y in pts if y and x is not None and x >= 600]
        else:
            pts = [(m["t"] - t0, num(m.get(key))) for m in steady]
            pts = [(x, y) for x, y in pts if y is not None]
        # Fewer than 30 samples (half an hour after the warm-up) say
        # nothing about a trend.
        if len(pts) < 30:
            trends[key] = {"samples": len(pts), "verdict": "too few samples"}
            continue
        xs, ys = [p[0] for p in pts], [p[1] for p in pts]
        s = slope(xs, ys)
        window = max(xs) - min(xs)
        med = statistics.median(ys)
        growth = (s or 0) * window
        limit = 0.25 * med if kind == "rel" else 16
        ok = growth <= limit or key not in gating
        trends[key] = {"samples": len(pts), "median": med, "min": min(ys), "max": max(ys),
                       "slope_per_hour": round((s or 0) * 3600, 3),
                       "projected_growth_over_window": round(growth, 1), "limit": round(limit, 1),
                       "verdict": ("ok" if growth <= limit else "growing (not gating)") if key not in gating
                       else ("ok" if ok else "GROWTH")}

    lat = {}
    for c in numbered:
        for op, v in (c.get("latency") or {}).items():
            lat.setdefault(op, {"p50": [], "p99": [], "errors": 0})
            lat[op]["p50"].append(v.get("p50_ms"))
            lat[op]["p99"].append(v.get("p99_ms"))
            lat[op]["errors"] += num(v.get("errors")) or 0
    latency = {op: {"p50_ms_median": pct(v["p50"], 0.5), "p99_ms_median": pct(v["p99"], 0.5),
                    "p99_ms_worst": pct(v["p99"], 1.0), "errors": v["errors"]} for op, v in lat.items()}
    ops = {}
    for c in numbered:
        for op, s in c.get("ops", {}).items():
            if num(s) is not None:
                ops.setdefault(op, []).append(s)
    op_times = {op: {"n": len(v), "median_s": round(statistics.median(v), 1), "max_s": round(max(v), 1)}
                for op, v in ops.items()}
    err_lines = sum((c.get("daemon") or {}).get("error_lines", 0) for c in numbered)
    warn_lines = sum((c.get("daemon") or {}).get("warn_lines", 0) for c in numbered)
    auto_gc = sum((c.get("daemon") or {}).get("auto_gc_runs", 0) for c in numbered)
    rollbacks = sum(1 for c in numbered if c.get("rollback"))
    deep = sum(1 for c in cycles if c.get("deep") or c.get("cycle") == "final")
    last = metrics[-1] if metrics else {}
    growth_flags = [k for k, v in trends.items() if v.get("verdict") == "GROWTH"]
    summary = {
        "meta": meta, "cycles": len(numbered), "hours": round(span_h, 2),
        "faults": faults, "rollbacks": rollbacks, "deep_checks": deep,
        "invariant_violations": violations, "failures": failures,
        "daemon_error_lines": err_lines, "daemon_warn_lines": warn_lines, "auto_gc_runs": auto_gc,
        "latency": latency, "op_times": op_times, "trends": trends,
        "last_sample": last,
        "pass": not failures and not growth_flags,
        "growth_flags": growth_flags,
    }
    with open(f"{out}/summary.json", "w") as f:
        json.dump(summary, f, indent=1)

    md = [f"# Soak report ({os.path.basename(os.path.abspath(out))})", "",
          f"- duration: {span_h:.2f} h, {len(numbered)} cycles, {rollbacks} rollbacks, {deep} deep checks",
          f"- faults: {', '.join(f'{k} ×{v}' for k, v in sorted(faults.items())) or 'none'}",
          f"- invariant violations: {len(violations)}; failed operations: {len(failures) - len(violations)}",
          f"- daemon log: {err_lines} error lines, {warn_lines} warning lines; auto-GC runs: {auto_gc}",
          f"- verdict: **{'PASS' if summary['pass'] else 'FAIL'}**"
          + (f" (growth: {', '.join(growth_flags)})" if growth_flags else ""), "",
          "| metric | samples | median | min | max | slope/h | growth over window | limit | verdict |",
          "|---|---|---|---|---|---|---|---|---|"]
    for k, v in trends.items():
        if "median" in v:
            md.append(f"| {k} | {v['samples']} | {v['median']} | {v['min']} | {v['max']} | "
                      f"{v['slope_per_hour']} | {v['projected_growth_over_window']} | {v['limit']} | {v['verdict']} |")
        else:
            md.append(f"| {k} | {v['samples']} | | | | | | | {v['verdict']} |")
    md += ["", "| op latency | p50 (median of cycles) | p99 (median) | p99 (worst) | errors |", "|---|---|---|---|---|"]
    for op, v in latency.items():
        md.append(f"| {op} | {v['p50_ms_median']} ms | {v['p99_ms_median']} ms | {v['p99_ms_worst']} ms | {v['errors']} |")
    md += ["", "| operation | n | median | max |", "|---|---|---|---|"]
    for op, v in op_times.items():
        md.append(f"| {op} | {v['n']} | {v['median_s']} s | {v['max_s']} s |")
    if failures:
        md += ["", "## Failures", ""] + [f"- {f}" for f in failures]
    with open(f"{out}/report.md", "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # A report is always written, if only to say that it failed.
        import traceback
        err = traceback.format_exc()
        out = sys.argv[1]
        with open(f"{out}/summary.json", "w") as f:
            json.dump({"pass": False, "report_error": err}, f, indent=1)
        with open(f"{out}/report.md", "w") as f:
            f.write(f"# Soak report ({os.path.basename(os.path.abspath(out))})\n\n"
                    f"The report failed; verdict: **FAIL**.\n\n```\n{err}```\n")
        print(err, file=sys.stderr)
        sys.exit(1)
