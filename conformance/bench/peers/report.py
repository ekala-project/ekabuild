"""W5 report: `w5-path.json` and `w5-sample.json` in OUT -> `w5.md`."""
import json
import sys

out = sys.argv[1]
runs = {m: json.load(open(f"{out}/w5-{m}.json"))["run"] for m in ("path", "sample")}
lines = [
    "| mode | wall s | staged MiB | home tx MiB | jobs A/B/C | sample decisions |",
    "|---|---|---|---|---|---|",
]
for m, r in runs.items():
    p = r["perPeer"]
    lines.append(
        f"| {m} | {r['wallSeconds']} | {r['stagedBytes'] / 2**20:.1f} | {r['homeTxBytes'] / 2**20:.1f} | "
        f"{p['a']['jobs']}/{p['b']['jobs']}/{p['c']['jobs']} | {r['sampleDecisions']} |"
    )
ratio = runs["path"]["stagedBytes"] / max(runs["sample"]["stagedBytes"], 1)
lines.append("")
lines.append(f"path/sample staged bytes: {ratio:.2f}x; wall {runs['path']['wallSeconds']} s vs {runs['sample']['wallSeconds']} s")
open(f"{out}/w5.md", "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
