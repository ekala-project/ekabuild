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
