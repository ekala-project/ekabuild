# Dedup measurement on a real /nix/store

*Run 2026-12-21 on the author's workstation: ext4 `/nix/store` (689 GiB used, 77k entries), 24 cores. The tool is `dedup-measure/`, built offline. Raw output and the exact path lists are in `results/`.*

## Question

How much do different dedup strategies save on real Nix store contents?

- **Whole-file dedup.** This is what `auto-optimise-store` / `nix-store --optimise` hardlinking achieves today.
- **Content-defined chunking (FastCDC 2020).** Tested with min/avg/max 4/16/64 KiB and 16/64/256 KiB (the second is the ekapkgs-cli castore setting).
- **Reference masking.** Before hashing or chunking, each 32-char store hash that follows `/nix/store/` is replaced with a placeholder. This simulates a store that keeps reference-normalised content plus a small patch list to restore the real hashes, an idea sometimes floated for Nix.
- **Per-object zstd -3.** Applied on top of the dedup strategies.

The measurement covers regular-file contents only. NAR framing, directories, and symlinks are not counted.

## Datasets

| | Description | Paths | Files | Logical bytes |
|---|---|---|---|---|
| A | Union of the two NixOS system closures (system-32 ∪ system-33; 1672 of ~1770 paths shared) | 1818 | 240k | 10.5 GiB |
| B | 3000 random store dirs (seeded `shuf`) | 3000 | 577k | 35.4 GiB |
| C | 200 random `name-version` groups that exist in ≥3 differently-hashed builds (mass-rebuild churn) | 1124 | 412k | 6.9 GiB |

## Results (unique bytes as % of logical file bytes; lower is better)

| Strategy | A | B | C (rebuild churn) |
|---|---|---|---|
| whole-file | 93.1 | 93.9 | 76.3 |
| whole-file, masked | 92.7 | 93.6 | 74.7 |
| CDC 16K avg | 86.1 | 80.3 | **57.0** |
| CDC 16K avg, masked | 85.8 | 80.2 | 56.2 |
| CDC 64K avg | 88.1 | 83.4 | 61.8 |
| CDC 64K avg, masked | 87.6 | 83.2 | 60.6 |
| **whole-file + zstd3** | 41.0 | 34.4 | 25.6 |
| **CDC 64K + zstd3 (per chunk)** | 41.4 | 32.2 | 23.2 |
| CDC 64K masked + zstd3 | 41.3 | 32.1 | 22.8 |

Other numbers:

- **Small files dominate counts but not bytes.** 63–79% of files are under 16 KiB, but they hold only 3–10% of bytes. 25–44% of files are under 1 KiB. Pack files or inlining for small objects are mandatory; one file per object would be terrible.
- **Store-hash occurrences are few in bytes.** There are 66k–401k occurrences, so a patch list would be 0.4–2.3 MiB per dataset.

## Takeaways

1. **Compression is the dominant win (about 60–75%), not chunking.** zstd -3 on unique objects cuts stored bytes to 23–41% of logical. Today's Nix store keeps files uncompressed on disk. Any block store should compress, and must then decompress or materialize for builds and runtime.
2. **CDC beats whole-file dedup only modestly, except under rebuild churn.**
   - On realistic "a couple of generations" data (A), CDC 64K gains about 5 points over hardlink-style dedup.
   - On a broad store sample (B) it gains about 10 points.
   - On same-version rebuilds (C) it gains about 15–19 points, and smaller chunks (16K avg) gain 4–5 points more than 64K.
   - **After compression, the gap shrinks to 0–2.4 points** (per-chunk compression ratio is slightly worse than whole-file).
3. **Reference masking adds little on top of CDC on these datasets** (about 1 point). In dataset C, rebuilt artifacts differ by more than their embedded store hashes.
   - Upstream [#1644](https://github.com/NixOS/nix/issues/1644) reports a 24% saving, but relative to *whole-NAR* storage, where CDC already recovers most of it.
   - casita reports large gains for strictly *hash-only* rebuilds, which these datasets may under-represent.
   - Re-test on a staging mass-rebuild pair before deciding.
4. **Implication for ekabuild's design.**
   - The storage-efficiency case for a block CAS on a single machine rests on **compression + dedup together** (≈2.5–4× smaller), and on **cheap retention of many generations and versions**, where CDC's edge grows with churn.
   - CDC on its own over today's hardlink optimiser is a modest gain locally.
   - CDC matters more for **transfer**: substitution, `nix copy`, and binary caches, where only missing chunks cross the wire.
5. **Chunk size.** 16K average dedups better than 64K by 2–5 points but makes 2–2.3× as many chunk records (index and IO overhead). Treat it as a tunable. ekapkgs's 64K / 1 KiB-inline choice is reasonable, and a 16–32K average is worth benchmarking.

## Update deltas: what an update costs when the previous generation is present

This section was added after the user stated the goal: *make frequent (daily/weekly) updates cheap*. The metric is **new bytes** that generation N+1 needs given generation N, computed as `unique(N ∪ N+1) − unique(N)`. "Today" is what Nix transfers: the whole NARs of every new path. That is approximated here by per-file zstd -3; real caches use xz/zstd over the whole NAR, which is a little smaller. Raw output is in `results/delta.txt`.

| Scenario | Today (new paths' NARs) | Whole-file dedup | CDC 16K | CDC 16K + mask | CDC 64K |
|---|---|---|---|---|---|
| **E1**: real system update, system-32 → system-33. 96 new paths, 525 MiB logical | ~220 MiB | 77 MiB raw / **31 MiB zstd** | 70 / 31 | 70 / 31 | 72 / 30 |
| **E2**: rebuild proxy. 200 packages, a second same-`name-version` build given the first. 1137 MiB logical | ~333 MiB | 1044 / 304 | 688 / **259** | 668 / 251 | 797 / 273 |

Findings:

- **For an ordinary update, content-level dedup cuts transfer about 7×** (220 → 31 MiB).
  - Even whole-file dedup captures essentially all of it. Most "new" store paths contain mostly files the machine already has.
  - CDC and reference masking add nothing measurable here.
- **For rebuild-heavy updates** (E2: same version, different dependency hashes or flags), the gain is smaller: about 22% fewer compressed bytes with CDC 16K.
  - Masking adds about 3 points.
  - Most of CDC's raw advantage (34%) is lost to weaker per-chunk compression.
  - casita's *sliced wire delta* (4–300× on strict hash-only rebuilds) is the lever for this case, not storage-format masking.
- **Implication.** The cheap-update win needs **substitution at file/chunk granularity**: "which of these files/chunks do I lack?" A stock HTTP binary cache only serves whole NARs, so ekabuild needs a CAS-aware cache peer (ekapkgs-serve's castore + negotiate protocol, or ekabuild-to-ekabuild). It can fall back to normal NAR substitution when none is configured.
- **Locally**, keeping the previous generation(s) costs about the delta above (~31 MiB compressed for E1) instead of a full second copy of every changed path.
- **Caveat:** E1 is a single, small update (96 new paths). A weekly nixpkgs bump with a stdenv rebuild changes far more paths, and behaves more like E2 scaled up. Measure a real channel bump before tuning chunk parameters.

## Caveats

- This is a single machine's store, and an x86_64-linux NixOS user's working set; it may not generalise. Hydra- or cache-scale data (many nixpkgs revisions) would likely show larger CDC gains.
- zstd was applied per unique object (level 3, no dictionary). A shared dictionary, larger compression frames (pack-level), or a higher level would change the absolute numbers. Measuring compressed sizes for the 16K chunks was skipped.
- Symlinks, directory entries, and NAR framing are excluded. They are small in bytes but large in object count (dataset B has 210k symlinks and 204k dirs vs 577k files).

## Reproduce

```sh
cd research/experiments/dedup-measure
cargo build --release --offline   # needs a C compiler on PATH (zstd-sys)
nix-store -qR /nix/var/nix/profiles/system-*-link | sort -u > /tmp/paths.txt
./target/release/dedup-measure < /tmp/paths.txt
```

## Channel bumps (real nixpkgs updates)

*Run 2026-12-22. This answers the E1 caveat: what does a real daily or weekly nixos-unstable bump cost? Raw output, path lists and scripts are in `results/bump-channel/`.*

### Method

- **Revisions.** These are nixos-unstable channel releases. Dates are the upload time of the channel's `git-revision` object in the releases bucket.

  | | Release | Rev | Date |
  |---|---|---|---|
  | R0 | nixos-27.05pre1143916 | `23bf3288d87f` | 2026-12-17 15:36Z (channel head on 12-22) |
  | R-1d | nixos-27.05pre1143173 | `0e38b80e8995` | 2026-12-16 10:28Z (29 h older) |
  | R-2d | nixos-27.05pre1142255 | `39b5f66b5e5b` | 2026-12-15 12:17Z (second daily pair: R-2d → R-1d, 22 h) |
  | R-7d | nixos-27.05pre1139489 | `a349d4b3ce42` | 2026-12-11 11:31Z (6.2 days older) |

- **Package set.** The x86_64-linux runtime closures (`nix path-info -r`) of these packages:
  - `stdenv`, `firefox`, `libreoffice`, `gimp`, `vscodium`
  - `git`, `python3`, `nodejs`, `rustc`, `cargo`, `gcc`
  - `systemd`, `linux`, `openssh`, `curl`, `neovim`
  - `kdePackages.konsole`, `gnome-terminal`, `nixos-rebuild`

  `thunderbird` was dropped because it is not on cache.nixos.org at any of the revisions. Each closure has about **782 paths, 7.8 GiB of NARs and 1.76 GiB of compressed downloads**.
- **Fetching.** Out paths were evaluated with `nix eval --read-only` against GitHub tarballs. The closures were substituted with `nix copy --from https://cache.nixos.org` into a chroot store, which worked unprivileged. Nothing was built.
- **Delta.** Computed as `unique(A ∪ B) − unique(A)` from `dedup-measure`, with B \ A measured on its own as well. "Stock" is the sum of the narinfo `FileSize` of B \ A, which is the real bytes Nix downloads today (zstd NARs from cache.nixos.org).
- **Normalised estimate.** Each strategy's zstd delta is scaled by `stock FileSize / (that strategy's zstd size of B \ A alone)`. Per-object zstd -3 is 1.3–1.5× larger than the cache's NAR compression, so this approximates "the same dedup with cache-grade compression". Treat it as a rough estimate.

### Churn

| Pair | New paths | Same `name-version` (hash-only churn) | Version changes | Stock download | NAR bytes |
|---|---|---|---|---|---|
| **daily** R-1d → R0 | 6 | 4 | 2 (firefox 162.0 → 162.0.1) | 129.7 MiB | 529 MiB |
| **daily-b** R-2d → R-1d | 23 | 20 | 3 (linux, boost, upower) | 134.1 MiB | 497 MiB |
| **weekly** R-7d → R0 | **764 of 782** | 672 | 90 (+2 renames) | **1797 MiB** | 7983 MiB |

The weekly bump contains a mass rebuild: glibc 2.44-57 → 2.44-79 (a patch-level bump) went through between 12-11 and 12-15, so nearly the whole closure got new hashes. Daily bumps between mass rebuilds are small but are dominated by large leaf binaries (libxul, the kernel).

### Results (delta MiB given the previous closure; zstd = per-object zstd -3)

| Strategy | daily raw | daily zstd (≈norm.) | daily-b raw | daily-b zstd (≈norm.) | weekly raw | weekly zstd (≈norm.) | weekly, rebuilds only: zstd |
|---|---|---|---|---|---|---|---|
| **Stock Nix (FileSize of new NARs)** | 529 (NAR) | **129.7** | 497 (NAR) | **134.1** | 7983 (NAR) | **1797** | **1435** |
| file | 401 | 132 (≈102) | 439 | 151 (≈120) | 5470 | 1801 (≈1300) | 1401 |
| file-mask | 370 | 121 | 431 | 148 | 5247 | 1727 | 1328 |
| cdc16 | 201 | **91 (≈62)** | 238 | 111 (≈76) | 2167 | **855 (≈580)** | **535** |
| cdc16-mask | 197 | 90 | 236 | 110 | 2132 | 839 | 519 |
| cdc64 | 228 | 92 (≈66) | 259 | 110 (≈80) | 2561 | 931 (≈650) | 607 |
| cdc64-mask | 220 | 89 | 256 | 109 | 2479 | 899 | 575 |
| *file-mask, name too* | 370 | 121 | 431 | 148 | 3798 | 1221 | – |
| *cdc16-mask, name too* | 197 | 90 | 236 | 110 | 2062 | 819 | – |
| *cdc64-mask, name too* | 220 | 89 | 256 | 109 | 2328 | 848 | – |

Notes on the table:

- "*name too*" rows come from a variant (`results/bump-channel/namemask.patch`, `MASK_NAME=1`). It also deletes the `-name-version` that follows a masked hash, so `/nix/store/<h>-glibc-2.44-57` and `…-2.44-79` normalise to the same string.
- "weekly, rebuilds only" is A = R-7d plus only the 672 same-`name-version` new paths.
- In the weekly delta, the new objects number 13.7k files, 113k chunks for cdc16, and 41k chunks for cdc64.

### Comparison to E1 / E2

- **E1 does not generalise.** In E1, whole-file dedup cut a system update about 7×. Those 96 new paths were mostly NixOS system glue (units, etc, wrappers) whose files the machine already had. Here the new paths are big rebuilt or upgraded binaries, and whole-file dedup gives **~0% saving** on per-object-zstd bytes: daily 132 vs 130 MiB stock, weekly 1801 vs 1797 MiB. Even with the generous normalisation it is only about 20–28%.
- **The weekly bump looks like E2 scaled to the whole closure,** but CDC does better here. CDC16 cuts compressed transfer **2.1×** (1797 → 855 MiB), or about 3× normalised. For the hash-only rebuild subset it cuts it **2.7×** (1435 → 535 MiB). E2 got only 1.3×.
  - The reason is that same-version rebuilds after a glibc patch bump are near-identical. A probe (`probe-weekly.txt`) looked at 6.2 GiB of rebuilt files. Of that:
    - 1.9 GiB is byte-identical, and 0.23 GiB is identical after hash masking.
    - 2.75 GiB has the same size but still differs. Example: gcc's 50 MB `cc1` differs in **24 bytes** after masking. The differences are the `glibc-2.44-57` → `-79` *name* inside store paths, plus a 16-byte internal checksum.
- **Daily bumps:** CDC16/64 cut the transfer by about 30% (130 → 91 MiB and 134 → 110 MiB). That is modest, because a firefox point release really rewrites libxul.

### Conclusions

1. **Whole-file dedup does not capture most of the savings for real channel bumps.** It was enough for E1 (config-only churn). For the binaries that dominate real bumps it is roughly break-even with stock NAR substitution, and with per-object zstd -3 it is no better at all.
2. **CDC is where the update savings come from.**
   - Compared with whole-file dedup, CDC 16K saves about 30% on daily bumps and about **53% on a mass-rebuild week** (1801 → 855 MiB compressed). Against stock Nix it is a 2.1× saving, or about 3× with cache-grade compression.
   - CDC 64K is 0–9% worse than 16K after compression: daily is equal, weekly is +9% (931 vs 855), and rebuilds only are +14% (607 vs 535). In exchange it needs about 2.8× fewer new chunk records (41k vs 113k).
3. **Reference masking does not matter enough to bring back for storage.**
   - Hash-only masking on top of CDC gains 1–3.5% (cdc16 855 → 839, cdc64 931 → 899).
   - Masking the full store-path basename (hash plus name) gains 4% for cdc16 and 9% for cdc64. It recovers a lot for whole-file dedup (1801 → 1221), but CDC already gets more than that without masking.
   - **For wire deltas, the remaining lever is a byte-level delta, not masking.** The probe shows that hash-only rebuilds differ in tens of bytes per large binary, yet CDC16 still sends 535 MiB for them, because one differing byte costs a whole chunk and many files differ in many scattered places. A casita-style sliced delta, or a `zstd --patch-from` delta of a same-`name-version` path against the locally present previous build, could take the 672-rebuild case far below 535 MiB. **This is the next experiment.** Any masking used there should cover the whole store path (hash *and* `-name-version`), not the hash alone, since nixpkgs patch bumps rename the dependencies.
4. **Recommended v2 chunk parameters:**
   - FastCDC 2020 with **min/avg/max = 4/16/64 KiB** for anything that crosses the wire (substitution, copy, cache peering). It is the best measured, and its index cost (about 113k new chunks per mass-rebuild week for this ~780-path set, ~5 MiB of 40-byte records) is affordable.
   - If per-chunk metadata or IO turns out to dominate locally, 32K avg is the untested compromise. 64K costs about 9–14% more transfer on rebuild-heavy weeks.
   - Keep small-file inlining (≤ 1 KiB), and compress chunks before transfer.
   - Do **not** make the storage format reference-masked. Revisit only together with a sliced or patch-based wire delta.

### Caveats

- **Package set.** These are desktop and dev applications plus the toolchain, but without NixOS system glue (no `system` toplevel, etc, units), which is where E1 got its easy whole-file wins. A real `nixos-rebuild` bump sits somewhere between E1 and these numbers. Thunderbird was dropped (uncached).
- **One week, one mass rebuild.** The weekly pair happened to straddle a glibc patch bump. A week with a gcc or stdenv major bump would produce more real code changes, and CDC would help less. A quiet week would look like a few daily bumps. The two daily pairs are only two samples.
- **Prior content is only the A closure.** A real machine has older generations and other packages, so these deltas are upper bounds for any local-CAS scheme.
- **Hardlinks.** The chroot store was freshly substituted, so it had no hardlink optimisation. This does not affect the numbers: `dedup-measure` dedups by content, so "file" is exactly what `nix-store --optimise` would achieve. Stock Nix downloads whole NARs whether or not the store is optimised.
- **Compression.** zstd -3 is per object, with no dictionary. The cache uses stronger whole-NAR compression, hence the "≈ normalised" columns; the proportional scaling is an approximation. Dirs, symlinks and NAR framing are excluded, as before.
- **Sources.** nixpkgs tarballs went to `~/.cache/nix` (fetcher cache) rather than the chroot store. Nothing was written to `/nix/store`.

## M4a transfer (update-delta benchmark)

*Run 2026-12-24 on the same workstation (24 cores, ext4 at 88% full). This is the M4a gate of Decision 30, measured with the real protocol rather than predicted. The harness is `conformance/bench/update-delta/` (`nix run .#bench-update-delta`); raw JSON, the E1 stock sizes and exclusions are in `results/m4a-transfer/`.*

### Method

- **Scenarios.** The same pairs as above: daily R-1d → R0, daily-b R-2d → R-1d, weekly R-7d → R0 (`results/bump-channel/roots-*.txt`, the 19 package roots), and E1, this machine's system-32 → system-33.
  - E1 caveat: `system-units` of system-33 was modified on disk after registration (also seen in `docs/m1-results.md`), so `ekabuild push` refuses it. It and its two referrers (`etc`, the toplevel) are left out, and B is realised as the 209 tops of the rest: 93 of the 96 new paths (concern 132).
- **Fixtures (built once, then offline).**
  - The channel closures' narinfos and NARs are mirrored byte for byte from cache.nixos.org (3.8 GiB, `mirror.sh`).
  - A fixture ekabuildd substitutes R-7d, R-2d, R-1d and R0 from that mirror, in date order, and `ekabuild push --no-nar --key …` publishes each into one `file://` CAS cache (so R0's new objects are in R0's packs, after R-7d's). E1 is pushed straight from this machine's `/nix/store` (system-32, then system-33).
  - Push recompresses published records and manifests at **zstd 19** (`--zstd-level`, default; see "Fixes" below).
- **Measurement.** A fresh relocated ekabuildd (logical `/nix/store`) has one substituter: `ekabuild-bench-serve`, a static server on loopback that counts the HTTP body bytes it sends per class (manifest, pack range, listing, narinfo, NAR). The client realises A's roots, then the counters are reset and it realises B's roots. **"cas" is every byte served for B**: packs plus manifests, listings and `nix-cache-info`.
- **Stock** is the narinfo `FileSize` sum of B \ A as served by cache.nixos.org (what `nix-daemon` downloads today). For E1, 23 of the 93 new paths are on cache.nixos.org (28.8 MiB); the other 70 were built locally and are counted as `nix-store --dump | zstd -19` (157.1 MiB), which favours stock.
- **Prediction** is `dedup-measure`'s cdc16 delta with per-object zstd -3 (tables above; E1: `results/delta.txt`).
- **Rollback** (Decision 31, `docs/m4-design.md` §6.3): root B, `nix-store --gc` (A \ B goes to the cold tier), `sync`, then realise A again with the substituter still configured. Bytes are counted at the server; the time is the median of 5 rounds.

### Results (final run, push at zstd 19; MiB)

| Scenario | New paths | Stock | Prediction | **CAS transfer** (packs + metadata) | **Stock / CAS** (gate) | Data / prediction (≤ 1.10) | Metadata share (≤ 3%) | Requests | Rollback bytes | Rollback time (budget) |
|---|---|---|---|---|---|---|---|---|---|---|
| daily | 6 | 129.7 | 90.9 | **84.0** (82.8 + 1.2) | **1.54×** (≥ 1.3: pass) | 0.91 | 1.5% | 77 (69 ranges) | 0 | 1.10 s (≤ 2 s: pass) |
| daily-b | 23 | 134.1 | 110.5 | **102.4** (101.2 + 1.2) | **1.31×** (≥ 1.3: pass) | 0.92 | 1.2% | 114 (87 ranges) | 0 | 1.59 s (≤ 2 s: pass) |
| weekly | 764 | 1797.3 | 855.0 | **821.5** (800.1 + 21.4) | **2.19×** (≥ 2.0: pass) | 0.94 | 2.6% | 1695 (912 ranges) | 0 | 35.7 s (≤ 35 s: **fail**); rerun 26.9 s (pass) |
| E1 | 93 | 185.9 | 31.0 | **29.7** (27.9 + 1.8) | **6.25×** (≥ 5: pass) | 0.90 | **6.2%** | 213 (86 ranges) | 0 | 1.92 s (≤ 2 s: pass) |

- **Rollback rounds.**
  - daily: 1.48, 1.11, 1.10, 1.04, 1.07 s.
  - daily-b: 1.65, 1.59, 1.36, 1.36, 2.35 s.
  - E1: 1.92, 1.92, 1.77, 2.67, 2.27 s.
  - weekly (whole 763-path, 7.8 GiB cold closure): 35.4, 35.7, 33.8, 41.4, 48.0 s in the final run. A rerun gave 28.6, 26.9, 26.6 s, and earlier single rounds 27.0 and 23.7 s. The daemon used ~108 CPU-seconds per weekly round (about 4 cores): writeback and CPU (the NAR is rendered twice, concern 106) together.
- **No NAR fallbacks and no 404s** in any run; every path came through manifests and pack ranges. Range coalescing wastes little: the packs fetched for daily-b (101.2 MiB) are within 1% of the bytes push uploaded for R-1d's new objects.
- **Cold closures and wall time.** Realising A (≈780 paths, 7.8 GiB NAR, ≈2.5 GiB of CAS records) took 46–73 s by CAS from loopback. The fixture daemon took 14 s to substitute the same closure as NARs from a `file://` mirror. The weekly update itself took 55–71 s. This is not a gate item, because on a real link the 1.8 GiB a stock client downloads dominates, but CAS substitution is CPU- and latency-bound on fast links (concern 130).

### Fixes made while measuring

1. **Push at zstd 19.** The first run published records as the local store writes them (zstd 3):

   | Scenario | Transfer at level 3 | Ratio | At level 19 | Ratio |
   |---|---|---|---|---|
   | daily | 94.4 MiB | 1.37× | 84.0 MiB | 1.54× |
   | daily-b | 114.0 MiB | **1.18× (fail)** | 102.4 MiB | 1.31× |
   | weekly | 908.5 MiB, 3.1% metadata | **1.98× (fail)** | 821.5 MiB, 2.6% metadata | 2.19× |
   | E1 | 33.8 MiB | 5.5× | 29.7 MiB | 6.25× |

   - At level 3 every scenario was within 3% of its prediction: per-object zstd -3 is exactly what the prediction assumed. The misses were therefore the prediction's own ceiling, not protocol overhead: daily-b predicts 134.1 / 110.5 = 1.21×.
   - On 16 KiB blocks of libxul, zstd 19 is 9.7% smaller than zstd 3 (`zstd -b -B16384`). On the fixture it cut pack bytes by 10% and manifests by 25%. Manifests gain more because the blob indexes and locations repeat each digest beyond the level-3 window.
   - The format is unchanged and readers do not care which level was used. The cost is push time: 80 → 186 s for the R-7d closure (concern 128).
2. **`QueryMissing` on manifest-only caches.** Paths of a `--no-nar` cache were "unknown" (no narinfo) while `BuildPaths` substituted them. They are now looked up by manifest (concern 127).
3. **`ekabuild push --store-root`.** This pushes from a relocated store, which the fixture needs (concern 119).
4. **Interop.** ekapkgs-serve sent empty zstd-encoded bodies to every client accepting zstd (concern 126). This is fixed in the WP8 worktree, and `conformance/interop/ekapkgs.sh` now passes, with push to ekapkgs-serve an expected failure (concern 114 (a)).

### What remains

- **Metadata on small updates of big paths (E1: 6.2%).** One `google-chrome` manifest is 1.0 MiB of the 1.6 MiB: a manifest carries the whole tree and a 49-byte location for every object, including those the client already has. This needs an `ekm.v1` change (concern 129).
  - The total still meets the transfer criterion: 29.7 MiB against 31.0 MiB predicted (0.96×).
  - The ≤ 3% metadata bound was written for the channel pairs, which all meet it.
- **Rollback of a whole cold closure** sits at the 35 s budget: it passed 3 of 4 times, and the median of the 5-round run was 35.7 s. It is writeback-bound on this nearly full disk. Rendering the NAR once instead of twice (concern 106) is the available lever.

### Verdict on the M4a gate (Decision 30)

| Criterion | Result |
|---|---|
| Transfer within 10% of the dedup-measure prediction | **Pass**, all four (0.90–0.94 of prediction; 1.00–1.03 at the prediction's own zstd 3) |
| Weekly ≥ 2× | **Pass**, 2.19× |
| Daily ≥ 1.3× | **Pass**, 1.54× and 1.31× (daily-b only after the level-19 fix; the margin is 1%) |
| E1 ≥ 5× | **Pass**, 6.25× |
| Rollback fetches 0 bytes | **Pass**, every round of every scenario: 0 bytes and 0 requests |
| Rollback ≤ 2 s (update-sized) | **Pass**: medians 1.10, 1.59 and 1.92 s (E1 at the edge) |
| Rollback ≤ 35 s (whole cold closure) | **Borderline**: 23.7, 27.0, 26.9 s, then a 35.7 s median |
| Metadata ≤ 3% | Pass for the channel pairs (1.2–2.6%); E1 6.2% |

**M4a passes on transfer**, with rollback time at the edge of its budget on this machine.

### M4b: a quick `zstd --patch-from` estimate (weekly)

This is a first cut at `docs/m4-design.md` §7 step 1, not the WP9 experiment. The scripts are `delta-measure/patch-from-quick.sh` and `patch-from-refine.sh`; the totals and per-file costs are in `results/delta-quick/`. Both weekly closures were copied from the mirror into a chroot store.

**Method.** Each regular file of the 764 new paths is costed as follows:
- **0** if its content is anywhere in R-7d or earlier in the update;
- otherwise **`zstd -19 --long=31 --patch-from=<base>`**, where the base is the same relative path in the R-7d path with the same `name-version` (rebuilds) or the same pname (version changes).
  - The second pass also matches names that differ only in a 16-hex-digit hash. rustc's `librustc_driver-<hash>.so` and `*.rmeta` change name on every rebuild; without this, rustc alone cost 242 MiB.
- otherwise **`zstd -19 --long=31`** of the whole file.

| Subset | Files | Raw | Patch-from estimate | CDC16 today (M4a, level 3 / level 19) | Stock |
|---|---|---|---|---|---|
| rebuilds (672 paths) | 60,794 | 6234 MiB | **86.7 MiB** (patches 38.0, masked-name patches 48.8) | 535 MiB predicted | 1435 MiB |
| version changes (90) | 39,755 | 1717 MiB | 149.7 MiB (patches 69.8, new files 79.9) | — | 362 MiB |
| **weekly total** | 100,596 | 7951 MiB | **236.4 MiB** | 855 / 800 MiB | 1797 MiB |

**Against the go criterion** (§7: weekly ≤ 360 MiB and rebuild subset ≤ 150 MiB): **met**, at 236 and 87 MiB. That is 7.6× below stock in data alone.
- Adding today's 21 MiB of manifests, and CDC chunks instead of whole-file zstd 19 for the 80 MiB of files without a base, gives roughly 260–280 MiB, about **6.5×**. Decision 30's ≥ 5× weekly therefore looks reachable.

**Caveats (for WP9):**
- One week, one glibc patch bump: a gcc or stdenv bump rewrites more code.
- Small files and the delta-object and manifest overhead are not modelled.
- Base selection must handle hashed file names; a rename-blind matcher loses most of the rustc gain.
- Publisher CPU is real: about 6 minutes on 20 threads for this one week.
- The client needs the base blob in its CAS (true for an update from the previous generation; the cold tier keeps it within retention).

## M4b transfer (byte deltas, WP9)

*Run 2026-12-25 on the same workstation, same harness and fixtures as "M4a transfer" (`conformance/bench/update-delta/bench.sh`, now with deltas by default; `--no-deltas` gives the M4a caches). Raw JSON and the fixture push summaries are in `results/m4b-transfer/`. The binaries were the workspace's `cargo build --release` (the flake app `nix run .#bench-update-delta` runs the same script against the Nix-built package).*

### What changed

- **Format.** `delta.v1` objects (kind 4) in their own published packs, listed in the manifest's delta section (`crates/ekacas/FORMATS.md` §7). Each one is a `zstd --patch-from` frame from a base blob to a target blob, with both digests and both sizes in a fixed header.
- **Push** (`ekabuild push --delta-base ROOT…`). Bases are chosen by name, as in the quick estimate above. The base path is the same `name-version`, else the same name with the version component dropped, else the same pname. The base file is the same relative path, else equal once 16-hex hashes are masked and the version is replaced. A delta is computed at zstd 19 with long-distance matching and a window covering base and target. It is published only if it is below 50% of the published records of the target's chunks that the base lacks (`--delta-margin`). Every earlier revision was named as a base generation: R-2d from R-7d; R-1d from R-7d and R-2d; R0 from all three. A client on any of them therefore finds deltas from what it has.
- **Client.** For each file with missing chunks, the client looks for a delta whose base blob its CAS holds and whose record is smaller than those chunks. It fetches the delta records (coalesced, 4 KiB gap) and applies each to the base read from the CAS. The output is accepted only if its BLAKE3 is the target digest and it re-chunks to the manifest's blob index; anything else falls back to chunks. Memory is bounded by a daemon-wide 1 GiB budget for base and target, with no zstd window buffer.

### Fixture push

| Revision | New paths | Delta pairs tried | Deltas published | Delta bytes | Chunk bytes they replace |
|---|---|---|---|---|---|
| R-2d (bases R-7d) | 764 | 51,649 | 10,441 | 128.1 MiB | 710.0 MiB |
| R-1d (R-7d, R-2d) | 23 | 2,655 | 441 | 56.3 MiB | 193.3 MiB |
| R0 (R-7d, R-2d, R-1d) | 6 | 3,738 | 407 | 72.2 MiB | 241.4 MiB |
| system-33 (system-32) | 93 | 833 | 20 | 1.0 MiB | 3.3 MiB |

- **Cache size.** The channel cache grows from 3.4 to 3.7 GiB (+8%), because one target gets a delta per base generation.
- **Publisher CPU.**
  - Pushing R-2d took 16 min, against about 3 min without deltas.
  - The firefox 162 `libxul.so` version change (250 MB, a 30 MB patch) alone runs about 10 min on one thread at zstd 19. The rest runs in parallel under an 8 GiB memory budget.

### Results (MiB)

| Scenario | Stock | M4a CAS | **M4b CAS** (data + metadata) | **Stock / CAS** | Target (D1, M4b) | Metadata share | Requests (M4a → M4b) | Update wall time | Rollback bytes | Rollback median |
|---|---|---|---|---|---|---|---|---|---|---|
| daily | 129.7 | 84.0 (1.54×) | **26.7** (25.5 + 1.2) | **4.85×** | ≥ 2: pass | 4.7% | 77 → 48 | 3.1 s | 0 | 1.07 s |
| daily-b | 134.1 | 102.4 (1.31×) | **41.0** (39.7 + 1.3) | **3.27×** | ≥ 2: pass | 3.1% | 114 → 155 | 3.9 s | 0 | 1.10 s |
| weekly | 1797.3 | 821.5 (2.19×) | **244.2** (222.3 + 21.8) | **7.36×** | **≥ 5: pass** | 9.0% | 1695 → 7354 | 50.6 s | 0 | 22.4 s (≤ 35) |
| E1 | 185.9 | 29.7 (6.25×) | **27.5** (25.6 + 1.9) | **6.77×** | ≥ 5: pass | 6.7% | 213 → 215 | 6.5 s | 0 | 1.71 s |

- **Every scenario meets its M4b target**, and weekly is 7.36× against the ≥ 5× of Decision 30.
  - The weekly result matches the quick estimate: 222 MiB of data against 236 MiB predicted.
  - The rebuilds collapse to tiny patches. The remainder is mostly the version changes (firefox, rustc, python) and files without a base.
- **Rollback still fetches 0 bytes and 0 requests** in every round of every scenario. Weekly rounds took 14.0, 22.4 and 37.2 s; as before, they are writeback-bound (concern 133).
- **No NAR fallbacks and no 404s.**
- **The M4a "metadata ≤ 3%" criterion no longer holds.** Manifests did not grow (weekly 21.4 → 21.8 MiB; the extra delta entries cost little), but data shrank 3.6× around them. Manifest size is now the largest lever left: concern 129 (a manifest carries a 49-byte location for every object, including the ones the client has).
- **Requests.**
  - Weekly makes 4.3× more range requests: 6571 small delta runs, because deltas from different bases interleave in the delta packs.
  - On loopback the update itself is no slower: 50.6 s against 55–71 s for M4a.
  - On a high-latency link, grouping each delta pack by base generation would cut the request count (concern 158).

### Verdict on the M4b gate (Decision 30)

| Criterion | Result |
|---|---|
| Weekly ≥ 5× | **Pass**, 7.36× |
| Daily ≥ 2× (D1) | **Pass**, 4.85× and 3.27× |
| E1 ≥ 5× | **Pass**, 6.77× |
| Rollback fetches 0 bytes | **Pass**, every round |
| Fallback | Unchanged. Delta failures are per file and fall back to chunks (`ekabuild-subst/tests/cas_cache.rs`: lying base, missing base) |

## M6 peer deltas (M6c WP8, D3, gate E5)

*Run 2026-12-26 on the same workstation (24 threads, ext4 at 88% full), offline from the bench's NAR mirror. The driver is `delta-measure/peer-delta.sh` (unpacks with `delta-measure/unpack.sh`, measures with `crates/ekacas/examples/peer_delta_measure.rs`, which calls the real `ekacas::delta::Delta::compute`); per-level summaries and the level-3 per-file table are in `results/peer-delta/`.*

**Question.** In peer-to-peer staging, a builder holds an older version of an input and a peer holds the new one (and the old one). How much does an on-demand `delta.v1`, computed by the holder, save over sending the chunks the builder lacks, and at what sender CPU? E5 (`docs/m6-design.md` §1.2): the weekly bump's rebuild subset staged peer to peer within **1.5× of M4b's published-delta bytes**, with **sender CPU ≤ 2× the transfer's wall time on 2 cores**.

### Method

- **Receiver** holds the whole R-7d closure (781 paths, 101,523 files, 410,819 chunks). **Holder** holds R-7d and R0's 672 rebuilt paths (60,794 files).
- Per file of the rebuilt paths, in path order: its chunks the receiver lacks (not in R-7d, not sent earlier in the update) cost their **local-store records at zstd 3**, which is what `CasFetchStream` sends between peers. 9,214 files have missing chunks: 1394 MiB raw, **547.5 MiB of records** (501.1 MiB at the published zstd 19).
- **Base**: the same file of the R-7d path with the same name, or equal once 16-hex hashes are masked (`ekacas::delta_base`, the rule `ekabuild push --delta-base` uses). 9,212 of the 9,214 files have one.
- **Delta**: `Delta::compute` (long mode, window over base and target) at zstd 1, 3, 6, 9, 19; its record replaces the chunks when it is smaller. **Sender CPU** is the computing thread's `schedstat` time (BLAKE3 of both blobs included); 12 workers.
- **M4b reference**: level-19 deltas against zstd-19 chunk records with M4b's 50% margin, i.e. what M4b's publisher would have published for this subset: **100.5 MiB**. (The quick estimate above gave 86.7 MiB of patch data for the same subset, without chunk costs for files left without a delta.)

### Results (rebuild subset; transfer = chunks plus deltas, MiB)

The deployed rule (`ekabuildd/src/peer_delta.rs`): targets of at least 2 KiB, the asker's budget is half the raw bytes of the target's missing chunks, and a delta is used if it fits the budget.

| zstd level | Transfer | vs chunks (547.5) | vs M4b ref. (100.5; E5 ≤ 1.5×) | Sender CPU (7,174 deltas) | Largest one | E5 CPU holds up to (2·bytes/CPU) | Deltas beat chunks up to (2·saved/CPU) |
|---|---|---|---|---|---|---|---|
| 1 | 123.1 | 4.45× fewer | 1.22× | 9.0 s | 0.42 s | 27.4 MiB/s (230 Mbit/s) | 94 MiB/s (790 Mbit/s) |
| **3** | **118.1** | **4.64×** | **1.18×** | **9.5 s** | **0.47 s** | **24.9 MiB/s (209 Mbit/s)** | **90 MiB/s (758 Mbit/s)** |
| 6 | 114.1 | 4.80× | 1.14× | 28.9 s | 1.6 s | 7.9 MiB/s (66 Mbit/s) | 30 MiB/s (252 Mbit/s) |
| 9 | 108.4 | 5.05× | 1.08× | 48.8 s | 4.1 s | 4.4 MiB/s (37 Mbit/s) | 18 MiB/s (151 Mbit/s) |
| 19 | 90.8 | 6.03× | 0.90× | 1271.8 s | 118.2 s | 0.14 MiB/s (1.2 Mbit/s) | 0.7 MiB/s (6 Mbit/s) |

- **Bytes.** Every level is within 1.5× of M4b's reference, and the low levels lose little: level 3 sends 30% more than level 19 for 0.75% of its CPU. A level-3 delta costs about 1.3 ms of CPU per file and 22 ms per MiB of chunks it replaces.
- **CPU.** The E5 bound (CPU ≤ 2 × the transfer's wall time; two cores can keep up) holds at level 3 on links up to about **200 Mbit/s**, which covers home and WAN links between peers. At level 9 (D3's proposed default) it holds only below 37 Mbit/s, and at level 19 not at all.
- **On a LAN** (≥ 1 Gbit/s) chunks are as fast: level 3 breaks even with plain chunk transfer near 760 Mbit/s (compute not overlapped with sending). The bytes are still saved; the wall clock is not.
- **Base choice matters more than level.** D3's proposed eligibility (targets ≥ 256 KiB with ≥ 50% of their chunk bytes missing) sends **204.3 MiB** at level 3 (2.0× the reference: **fails E5**). Small files dominate: 7,174 targets of at least 2 KiB carry the saving, and only 438 qualify under that rule. Targets ≥ 64 KiB give 154.3 MiB (1.5×, at the edge); ≥ 16 KiB give 124.6 MiB.
- **Budget.** The asker cannot know the holder's record sizes. A budget of half the missing raw bytes loses nothing measurable against the exact record cost (118.2 vs 118.1 MiB); a budget of the raw bytes sends 120.5 MiB.
- **Memory.** Process peak with 12 workers (which also compressed every missing chunk twice) was 1.7 GB at level 3, 2.3 GB at 9 and 3.9 GB at 19. One delta needs base + target + the zstd tables (the M4b publisher accounts 256 MiB for a level-19 context; this daemon accounts 128 MiB at the default level).

### Verdict (D3, E5)

**Go, at level 3.** On-demand `delta.v1` meets E5's bytes at every level and its CPU bound at level 3 on links up to ~200 Mbit/s: the weekly rebuild subset moves as **118 MiB instead of 548 MiB of chunks (4.6×)**, within 1.18× of M4b's published deltas, for 9.5 CPU-seconds on the holder. Two changes to D3 as written:
- `peer-delta-level` defaults to **3**, not 9 (9 misses the CPU bound above 37 Mbit/s for 8% fewer bytes).
- Eligibility is **targets ≥ 2 KiB** (as M4b's publisher), not "≥ 256 KiB and ≥ 50% missing", which fails E5 on bytes.

`CasDeltas` is implemented (`ekabuildd/src/peer_delta.rs`) and used by peer fetches (`PeerFetch`) and copy-back. This is a measurement of the codec on real data; the end-to-end peer run (W5 "bump" of `docs/m6-design.md` §10) is still to come.

**Caveats.**
- One week, one glibc patch bump; the version-change subset (firefox, rustc, python) was not measured. Its large files (a 250 MB `libxul.so`) are where level 3 against 19 matters most in bytes, and where a single level-19 delta took 10 minutes.
- CPU was measured with 12 concurrent workers on a 12-core/24-thread machine (SMT shares cores), so a quiet 2-core holder is likely somewhat faster per delta.
- The holder must hold the base too. A fleet's home does; a peer that only holds the new generation answers "none", and the asker fetches chunks (tested).
- Receiver CPU (apply, re-chunk, store) is not counted. zstd decoding runs at GB/s, and storing the output costs what storing fetched chunks costs.

## M7c throughput (WP11, concerns 96, 106, 130)

*Run 2026-12-26 on the same workstation (24 threads, ext4 at 89–92% full), offline from the bench fixtures. The machine was shared with other jobs (test suites, power-loss loops; load 5–30), so single rounds vary by up to 2×: every comparison below interleaves or repeats the runs and reports medians. Harness: `conformance/bench/update-delta/bench.sh`, now with `--profile DIR` (`perf record` of the client daemon during the cold closure and the first rollback round) and `--nar-baseline` (a fresh daemon first realises A as NARs from the mirror, served by the same loopback server: the stock path on the same fixture). Raw JSON, profiles and the interleaved cold runs are in `results/m7-throughput/`. "Before" is the tree before WP11; "after" is WP11's.*

### Profile (before)

The weekly cold closure (A = R-7d, 781 paths, 7.8 GiB NAR, 420k records) by CAS, `perf` at 499 Hz:

| Cost | Share of daemon CPU | Where |
|---|---|---|
| `sqlite3BtreeSavepoint` (in-memory sub-journal truncation) | **44%**, all on the one DB writer thread | per-row `objects` inserts; quadratic because of the sampling triggers (concern 190) |
| zstd decompression | 21% | every payload decoded 4×: on fetch (`verify_record`), on ingest (`ingest_records` re-parses), staging, and the narHash render (concern 106) |
| BLAKE3 | 13% | the same four passes (chunked files hash chunks and the whole blob) |
| SHA-256 | 4% | the narHash |

The rollback (one adoption batch of 763 paths) had no DB hot spot: zstd 26%, BLAKE3 24%, SHA-256 10%, i.e. staging plus the second render.

### Fixes

1. **Set-based object inserts** (`index_db.rs`): one `insert … select … from json_each(?)` per 4096 rows. This also speeds up the NAR path, which inserts the same rows (concern 190).
2. **No second verification at ingest**: `ObjectStore::ingest_verified_records` for ekabuild-subst's `VerifiedRecord`s (only its verification creates them); the header and length are still checked and directories still decoded.
3. **Parallel verify and ingest**: each fetched run is verified and ingested on a blocking thread, at most one run per CPU (`fetch.rs`), instead of on the task that awaits all runs.
4. **Single-render adoption** (concern 106): `Store::stage_in` with `render` stages each path while rendering its NAR into SHA-256 from the same reads. One thread per path, paths in parallel, largest first (started strictly in that order, so the 1.5 GiB and 1.1 GiB paths do not end up on one thread).
5. **Batched adoption commits** (concern 96): `Store::submit_staged`/`wait_staged`, a leader/follower group commit (one `commit_staged`: one `syncfs` pair, one pack sync, one durable write per batch). A CAS path is submitted once each reference is valid **or already submitted** (`TreeAdopt::submits_early`, the substituter's early gate); batches commit in submission order, so closure order holds and a failed reference fails its referrers in the same or a later batch. `.drv`s still wait for their inputs. The weekly cold closure took **28** group commits for 781 paths. The power-loss loop now also adopts chains through the queue (`queued_chain` in `ekabuild-store/tests/powerloss.rs`), and `tests/adopt.rs` `queued_group_commit` covers the ordering and failure rules.
6. Tried and dropped: `POSIX_FADV_DONTNEED` after each staged file, to start writeback early. It cost more daemon CPU and was slower in two interleaved rounds (concern 191).

### Results

Cold closure (weekly A, CAS from loopback), interleaved runs of `cold.sh`-style realisations (`cold-ab.txt`):

| Build | Rounds (s) | Median | Daemon CPU (median) |
|---|---|---|---|
| before | 78.2, 139.6, 127.4, 119.1, 79.9 | **119.1 s** | 197 s |
| + SQLite, ingest, verify, single render | 54.3, 74.1, 90.3, 69.9, 43.0 | 69.9 s | 103 s |
| + group commits (WP11) | 45.7, 80.7, 62.3 | **62.3 s** | 100 s |

Full bench, one run per build (rollback rounds: 5; the after weekly row is a rerun without other jobs of ours on the machine, the first after-run overlapped our own test suite and gave 40.2 s):

| Scenario | Measure | Before | After |
|---|---|---|---|
| weekly | cold A by CAS | 69.3 s (CPU 151 s) | **43.4 s** (CPU 96 s) |
| weekly | cold A by NAR (`--nar-baseline`) | 84.3 s (CPU 197 s) | 47.3 s (CPU 179 s) |
| weekly | CAS / NAR | 0.82× | **0.92×** (M7 exit: ≤ 1.5×) |
| weekly | rollback median (budget 35 s; target ≤ 28 s) | 29.28 s [15.4, 25.6, 31.0, 36.0, 29.3] | **26.48 s** [23.0, 26.4, 26.5, 34.3, 35.2] |
| weekly | rollback daemon CPU | 114 s | **49 s** |
| daily | rollback median (≤ 2 s) | 1.14 s (CPU 5.0 s) | 1.70 s (CPU 2.6 s) |
| daily-b | rollback median (≤ 2 s) | 2.04 s (CPU 4.8 s) | 1.18 s (CPU 2.7 s) |
| E1 | rollback median (≤ 2 s) | 1.22 s (CPU 7.5 s) | 1.84 s (CPU 3.4 s) |
| all | rollback bytes | 0 | 0 |
| all | transfer (stock / CAS) | 7.36×, 4.85×, 3.27×, 6.77× | unchanged |

- **The NAR comparison changed meaning.** The M4a note "≈14 s by NAR" was the fixture daemon substituting from a `file://` mirror. On the same loopback server ekabuildd's NAR path took 84 s before WP11: it inserted the same object rows (concern 190). Both paths are now ~45 s, and CAS is not slower than NAR.
- **Rollback is writeback-bound.** CPU fell 57% (114 → 49 s), but the wall time is the `syncfs` of 7.8 GiB of small files. The after-median of 26.5 s meets ≤ 0.8 × 35 s only just, and single rounds still reach 35 s when other jobs write (concern 191). Update-sized rollbacks halve their CPU; their wall time (1.1–2.0 s either way) is the `syncfs` pair and noise.
- **After profile** (`profile-after-cold.txt`, weekly cold closure): the DB writer thread is 7% (was 48%); zstd 25%, BLAKE3 17%, SHA-256 11%. Each payload is now decoded twice (fetch, then staging), not four times.

## M7c manifests and delta packing (WP9, WP10; concerns 129, 158, 160)

*Run 2026-12-26 on the same workstation, same harness (`conformance/bench/update-delta/bench.sh`, now `--manifest-v1` for the M4b caches) and mirror. Raw JSON and the fixture push summaries are in `results/m7c-transfer/` (`bench.json` the final run; `bench-run1.json` the first run, before the two fixes below; `bench-m4b-caches.json` this client on the M4b caches, as a same-day baseline). Offline manifest sizes: `crates/ekacas/examples/manifest_v2_measure.rs`.*

### What changed

- **`ekm.v2`** (`crates/ekacas/FORMATS.md` §8, Decision 36). Locations carry no digest: a bitmap over the manifest's sorted chunk list, then `(pack, offset, len)` per set bit. A manifest may be **relative to a base path** (the same package in a listed generation): it carries only the directories not in the base's tree, the blob indexes of files neither in the base nor produced by a delta from it, locations for chunks the base lacks, and the deltas (from the base's blobs, plus all deltas of targets that have none from the base). The client asks `cas/v1/m2/<hash>-<base hash>.ekm` for at most two local paths of the same name (the delta base rule), then the complete `cas/v1/m2/<hash>.ekm`, then `ekm.v1`; anything missing from its CAS or a delta that does not apply retries the path once with the complete manifest. A cache advertises `CASManifests: v1 v2`; `ekabuild push --manifest-version 2` (default) writes both versions.
- **Delta packs per base generation.** Each `--delta-base` is one generation (`R1,R2,…` roots); deltas are packed by the set of generations holding their base path, newest generation first, each group its own pack sequence. The bench pushes one `--delta-base` per earlier revision.
- **Client:** the deltas of one fetched run are applied in parallel (4); with contiguous deltas a run holds a path's whole set. `downloadSize` counts the chosen delta per file.
- **Push:** deltas are journaled; HTTP targets upload them to `push/delta-pack`.

### Manifest sizes (offline, the weekly M4b cache, zstd 19)

| Update | `ekm.v1` | complete `ekm.v2` | `ekm.v2` relative to the base | What the based ones carry |
|---|---|---|---|---|
| weekly (764 paths, 762 with a base) | 21.8 MiB | 19.8 MiB | **4.5 MiB** | 6,435 of 26,876 directories, 98 of 7,693 blob indexes, 17,504 of 454,687 locations, 10,134 deltas |
| daily-b (23) | 1.26 | 1.14 | 0.10 | |
| daily (6) | 1.25 | 1.13 | 0.12 | |
| E1 (93, 44 with a base) | 1.59 | 1.46 | 0.33 | |

Eliding digests alone saves only 9%: at level 19 zstd already finds each location's digest in the blob index before it. The base is what counts: the locations of everything the client holds go, and so do the blob indexes of rebuilt files (their deltas produce them). What remains is mostly the changed directories (a rebuilt file changes every directory above it; 5.4 MiB raw).

### Results (MiB; final run)

| Scenario | Stock | M4b CAS (7.36× …) | **M7c CAS** (data + metadata) | **Stock / CAS** | Manifests (share) | Requests (M4a → M4b → M7c) | Pack ranges | Update wall time (same-day M4b caches) | Rollback bytes | Rollback median |
|---|---|---|---|---|---|---|---|---|---|---|
| daily | 129.7 | 26.7 (4.85×) | **25.5** (25.4 + 0.1) | **5.08×** | 0.1 (0.5%) | 77 → 48 → **24** | 16 | 3.0 s | 0 | 1.25 s |
| daily-b | 134.1 | 41.0 (3.27×) | **40.2** (40.1 + 0.1) | **3.34×** | 0.1 (0.3%) | 114 → 155 → **94** | 67 (128) | 3.9 s (3.9 s) | 0 | 1.23 s |
| weekly | 1797.3 | 244.2 (7.36×) | **223.9** (219.4 + 4.6) | **8.03×** | 4.5 (**2.0%**) | 1695 → 7354 → **2433** | 1649 (6570) | 46.8 s (54.9 s) | 0 | 23.2 s |
| E1 | 185.9 | 27.5 (6.77×) | **26.2** (25.6 + 0.6) | **7.09×** | 0.3 (1.1%; 2.3% with the listing) | 213 → 215 → **215** | 88 | 5.9 s | 0 | 1.79 s |

- **Every M7c transfer target is met** (`docs/m7-design.md` §4): weekly 8.03× (≥ 7.8), E1 7.09× (≥ 7.0), manifests 2.0% and 1.1% of the transfer (≤ 3%), weekly requests 2433 (≤ 1.5 × 1695 = 2542), daily and daily-b better than M4b, **rollback 0 bytes and 0 requests** in every round. The weekly manifest bytes match the offline estimate (4.5 MiB).
- **Data fell slightly too** (weekly 222.3 → 219.4 MiB, daily-b 39.7 → 40.1 MiB up by the remaining forced deltas below); not analysed further.
- **Range requests**: weekly pack ranges 6570 → 1649 (one run per path's deltas instead of one per delta); 765 manifest requests (one 404: a base candidate the publisher had not listed).
- **Fixture push**: unchanged delta work (R-2d 10,441 deltas, as M4b); R-1d and R0 reused 10 and 19 deltas from the journal (identical `(target, base)` pairs published by the previous revision's push). `ekm.v2` adds 53 MiB of manifests to the 3.7 GiB cache during the transition window (v1 49 MiB).

### Fixes made while measuring

1. **Serial delta application.** The first run's weekly update took 87 s (M4b 51 s): with one path's deltas contiguous, a run held hundreds of them and `fetch_run` applied them one after another. Applying four at a time: 46.8 s, faster than this client on the M4b caches (54.9 s the same day).
2. **Deltas from other bases.** The first run's daily-b was 41.5 MiB (3.24×, a 1% regression): a based manifest kept only the deltas from its base's blobs, so a file whose only good delta came from another base held locally (another same-name path) was fetched as chunks. A simulation of both clients' choices reproduced the 1.6 MiB; based manifests now keep every delta of targets that have none from the base (+53 entries on the weekly update), and daily-b is 40.2 MiB (3.34×). Tried and dropped: keeping a delta target's blob index unless its delta is ≤ 1/4 of the chunks it replaces (so a client could pick chunks): daily-b data unchanged, weekly manifests 4.5 → 6.6 MiB. The fixture's based manifests were regenerated with the fixed publisher code (`manifest_v2_measure --rewrite`, the same `ManifestV2::based` that push calls) rather than re-pushed.

### Caveats

- Base discovery is a client-side guess by name (two candidates at most); a client on a generation the publisher did not list pays a 404 per path and gets the complete `ekm.v2` (still 9% below `ekm.v1`).
- The changed directories are now most of the based manifests; a directory delta against the base's would shrink them further, but needs a format change.
- Wall times and rollback medians come from a shared machine (other agents' builds and tests); bytes and requests are exact.
