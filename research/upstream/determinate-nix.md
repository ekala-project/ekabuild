# Determinate Nix (DeterminateSystems/nix-src): what's worth adopting for ekabuild

Research date: 2026-12-21. Scope: the daemon, store, build and substitution side of Determinate Nix (DetNix), seen from a Rust `nix-daemon` rewrite with a block/chunk content-addressed local store.

**What was analysed**
- `DeterminateSystems/nix-src` at commit `1064a64` (2026-12-18). `.version` is `2.36.1` and `.version-determinate` is `3.25.0`. The newest release note (3.25.0) still says "based on upstream 2.35.6", so `main` has already been rebased onto 2.36.1 but not released.
- Precise diff: `diff -r` of `src/` against a fresh clone of the upstream tag `2.36.1` (in `/tmp/ekabuild-src/det-diff/nix-2.36.1`). This found 623 modified files and about 120 DetNix-only files. The `libstore` diff alone is about 9.5k lines.
- Comparison with upstream `master` (2.37.0) at `/tmp/ekabuild-src/nix`.
- All 81 files under `doc/manual/source/release-notes-determinate/` (3.0.0 to 3.25.0).
- GitHub issues and PRs, and the public docs and blog (sections 3 and 4).

Citations of the form `path:line` are relative to `nix-src/src/` unless noted. **(inferred)** marks conclusions that were not read directly in code or docs.

---

## Key takeaways for ekabuild

1. **DetNix has extended the worker protocol, and the extensions are fully feature-negotiated.** It defines 7 feature strings that upstream lacks: `queryActiveBuilds`, `provenance`, `versionedAddToStoreMultiple`, `queryPathInfos`, `open-telemetry`, `named-activities` and `stringly-results`. It also uses 2 opcodes that upstream only reserves: `QueryActiveBuilds = 48` and `QueryPathInfos = 50`. Two new stderr messages are `STDERR_START_ACTIVITY_STRINGLY = 0x5354524e` and `STDERR_RESULT_STRINGLY = 0x52534c4e`, and one new handshake reply is `WORKER_MAGIC_ACCESS_DENIED = 0xab9a9ff0`. A daemon that advertises none of these is still fully compatible with DetNix clients, which fall back. This is verified in `libstore/remote-store.cc` (see §2.1 and §5).
2. **One un-gated wire divergence must be tolerated.** DetNix's `BuildResult` status table has `Cancelled = 16` (and `HashMismatch = 15` on read), and DetNix goals default to `Cancelled` (`libstore/include/nix/store/build/goal.hh:174`). Upstream only knows 0–14. A daemon serving both kinds of client should **never emit 15 or 16**. When acting as a *client* of a DetNix remote builder, it should **accept** them.
3. **The upstream-reserved opcodes 48 and 50 belong to DetNix.** Upstream `worker-protocol.hh` comments them as reserved for `NixOS/nix#15979` and `DeterminateSystems/nix-src#539`. Op 49 (`AddTempRoots`) began in DetNix and is now upstream. ekabuild should treat 48–50 as allocated and implement 49 and 50: batched temp roots and batched path-info queries remove per-path round trips (§2.1).
4. **Batch the store's write path.** DetNix's `LocalStore::addMultipleToStore` does three stages (`libstore/local-store.cc:1355-1503`): (A) lock and re-check validity, (B) extract the NARs in parallel, largest first, on a pool of `max(cores, http-connections)` threads, (C) register all paths as valid in **one SQLite transaction**. This keeps the closure invariant (a path is valid only after its references are) while making `nix copy` about 2.5x faster. It is a direct template for a chunk store: ingest chunks in parallel, then commit the metadata once.
5. **Make interrupted imports resumable.** DetNix writes a `<storepath>.unpacked` marker next to each extracted but not yet registered path and reuses the path on retry if both are owned by the daemon's euid. The GC deletes the marker before the path. In a CAS store the same idea is simpler: chunks that already exist are already reusable.
6. **GC correctness and speed work is directly portable** (`libstore/gc.cc`):
   - closure marking stops at paths already known to be alive (2.4x faster),
   - the shared lock is not held while computing closures, so temp-root registration doesn't stall,
   - the path-info cache is cleared at GC start,
   - temp-roots files are named `pid | rand<<22` to survive PID namespaces, and are only deleted after an inode check,
   - GC progress is streamed to the client,
   - deletion errors explain *why* a path is alive, with PIDs censored for untrusted clients.
7. **Active builds (`nix ps` / `nix top`) are a cheap, useful daemon API.** Each build writes a locked JSON file in `/nix/var/nix/active-builds/` (`libstore/local-store-active-builds.cc:294`). Op 48 returns a JSON array of builds with per-process argv, CPU time and RSS, taken from cgroup `memory.stat` (anon + file_mapped) when cgroups are on. Adopt the API, but gate it: DetNix performs **no trust check** on op 48, so any client can read every build's argv.
8. **Provenance is unsigned metadata.** It is a JSON chain (`build` → `derivation` → `flake` → `subpath` → `tree`, plus `copied{from}`) stored in a new `ValidPaths.provenance` column, a `Provenance:` narinfo line and the wire `UnkeyedValidPathInfo`, all behind the `provenance` experimental feature. It is **not** part of the signature fingerprint. Worth adopting as an *optional, opaque JSON blob per path*. Don't treat it as attestation.
9. **Observability is the biggest product theme.** It covers OpenTelemetry (a W3C `traceparent` after every opcode, `TRACEPARENT` env for the build hook, HTTP headers on substituter requests), string-named activities with OTel-style keys (`nix.store.path`, `error.type`), structured results (JSON field type `2` on the wire), `json-log-path` with a session ID (`sid`), and per-build cgroup stats. For a Rust daemon built on `tracing`, the wire-compatible subset is cheap.
10. **Three build-side novelties to be aware of:**
    - `wasm32-wasip1` derivations built in-process with wasmtime. The builder preopens the whole real store directory with `fs_mutable = true`.
    - `builtin:substitute` "baked" derivations: platform `builtin`, no inputs, env or args, and arbitrary declared input-addressed output paths, which the daemon only substitutes.
    - Creating builders directly in their cgroup via `clone3(CLONE_INTO_CGROUP)`. Building 10k trivial derivations went from 164s to 128s.
11. **Several SQLite and engineering tips carry over even if ekabuild doesn't use SQLite for the main store:**
    - `pragma temp_store = memory`: GC 17% faster, `register-validity` 32% faster.
    - Upsert `... on conflict(path) do update ... returning id`.
    - Path IDs cached alongside path info.
    - Chunked, locked, resumable purge of the narinfo disk cache.
    - Atomic schema-file writes.
    - Re-checking schema migrations inside the transaction.
12. **There is a working chunked CAS precedent in DetNix itself:** the fetcher tarball cache moved from a bare git repo to a SQLite CAS (`libfetchers/tarball-cache.cc`). It has `Blobs(oid, size)`, `BlobChunks(oid, seq, size, compression, data)` with 1 MiB chunks each zstd-compressed only if that makes them smaller, `Trees(oid, entries)`, git SHA-1 object IDs, a "Blobs row written last means the blob is complete" rule, and `insert or ignore` chunk reuse after interruption. Multi-threaded evaluation got 51% faster. It is a useful design data point for ekabuild's block store (§2.12).
13. **determinate-nixd is precedent for a (Rust, per DetSys) supervisor around `nix-daemon`.** It owns configuration, auth/netrc, certificates, GC policy and the macOS Linux builder, and leaves the Nix wire protocol to the C++ daemon (§3).

---

## 1. Condensed changelog of Determinate-specific features

The upstream base moved from 2.26.2 (3.0.0, 2025-03) to 2.35.6 (3.25.0, 2026-12), and `main` is now 2.36.1-based. Security releases (GHSA fixes) were shared with upstream and are omitted here.

### 1a. Daemon / store / build / substitution (detailed)

| Ver | Feature | Notes / PRs |
|---|---|---|
| 3.1.0 | `json-log-path`: copy of all log messages as JSON to a file or Unix socket | Upstreamed in 2.30 (#13003). DetNix later added `sid` and named activities. |
| 3.5.1 | Better build/dependency failure messages ("Cannot build X. Reason: … Output paths: …") | #58. Now upstream. |
| 3.6.2 | GC no longer gives up on an undeletable file; `copy-sigs` parallelised via `http-connections` | #83, #80 |
| 3.6.5 | `--keep-failed` with remote builders: "you can rerun" only shown if the platform is local; better `sandbox-paths` missing-file error | #85, #87, #88. Error check at `libstore/unix/build/unix-derivation-builder.cc:449` |
| 3.7.0 | `nix store delete` explains why ("referenced by GC root X", "in use by {nix-process:PID}") | #130. `gc.cc` throws for `gcDeleteSpecific` |
| 3.8.3 | **External builders** (experimental): a JSON-configured helper program per system | #141, #152, #78. Upstreamed in 2.32 |
| 3.8.5 | Faster store adds (async path writer); fewer duplicate daemon queries (12k fewer per eval); ZFS SQLite stall workaround | #162, #157, #158 |
| 3.8.6 | `queryPathInfo` negative caching fixed; invalid paths don't throw on the client | #172, #173 |
| 3.9.0 | Build-time flake inputs (`build-time-fetch-tree`): fetching is deferred to a derivation | #49 |
| 3.11.3 | `NIX_SSHOPTS` and `ssh-ng://user@localhost` fix; `exportReferencesGraph` heterogeneous-array fix | #219, #221 |
| 3.12.0 | **`nix nario`** replaces `nix-store --export/--import`. Format v2 (magic `NARIO2`) carries full path info including signatures | #215. `libstore/export-import.cc:12` |
| 3.12.1 | JSON logger `resBuildResult` event fix | #246 |
| 3.14.0 | **`nix ps`**: active builds with CPU time, via the daemon | #282, #287 |
| 3.15.2 | Bounded number of concurrent curl transfers (110k-path queries were quadratic in curl) | #315, #327 |
| 3.16.1 | `narinfo-cache-meta-ttl` setting; `nix store info --refresh/--offline` | #355. Now upstream |
| 3.17.1 | **Build provenance tags** (`build-provenance-tags`); locked flake inputs substituted from caches | #374, #380 |
| 3.17.2 | Concurrent substitutions of the same path download once | #398 |
| 3.18.0 | Pre-build hook gets `NIX_DERIVATION_V4=<file with drv JSON>` | #424. `unix-derivation-builder.cc:500` |
| 3.19.0 | Provenance preserved across `nix copy` to the daemon | #399 |
| 3.20.0 | Resume or retry downloads from caches without range support; `session-id` / `sid` in JSON logs | #445, #440 |
| 3.21.0 | **ECDSA P-384 and ML-DSA-44/65/87 signatures**; **`nix serve`** built-in binary cache server; 401/407 no longer ignored; TCP keep-alive; S3 XML errors | #449, #428, #461, #463 |
| 3.21.1 | **Parallel `nix copy`** (not topologically serialised): 117.7s → 47.2s. Affects local stores and binary caches, not the daemon path | #477, #478, #480, #481 |
| 3.21.2 | Multi-threaded `nix store optimise` (301s → 111s); **access-denied handshake magic**; `select()` → `poll()` in `--stdio`; `doAddToStore` checks NAR size before hash; larger coroutine stacks | #492, #498, #504, #512, #511 |
| 3.21.5 | Async rewrites for missing-path queries; **`AddTempRoots` batching** over ssh-ng; **`QueryPathInfos` batch op** (`nix-store -qR` on high-latency stores); arbitrary `nix-cache-info` fields kept | #514, #538, #539, #525 |
| 3.22.1 | LocalStore makes fewer SQLite calls; "waiting for exclusive access" migration hang fixed | #574, #594 |
| 3.22.2 | `nix copy` skips remote temp roots on daemons without `AddTempRoots` (trades GC safety for speed) | #598, #610 |
| 3.22.3 | Atomic schema-file update; GC interrupt crash fixed; `netrc-file` forwarded to the daemon | #606, #612, #616 |
| 3.22.5 | Zero-copy `copy_file_range` from a POSIX accessor to an fd sink | #630 |
| 3.23.0 | **OpenTelemetry** (traceparent propagated over the daemon protocol, ssh-ng, the build hook and HTTP); `nix flake bake` / `builtin:substitute`; async path writer skips already-valid paths | #615, #450, #637, #638 |
| 3.23.1 | Cgroup controllers `cpu,memory,io,pids` delegated (backport of NixOS/nix#16024); **narinfo disk cache purge** is chunked, indexed and single-process; no `fsync` of the active-build file; ZFS `-shm` workaround SIGBUS fixed; build-hook kill crash fixed | #655, #667, #650, #664, #658 |
| 3.23.2 | Shared GHSAs; build users group/user with GID/UID 0 refused | #679 |
| 3.23.3 | **GC temp-root races fixed** (threads, PID namespaces); "waiting for lock on <path>" status; daemon activities included in JSON logs | #696, #692, #693 |
| 3.24.0 | **`nix top`**, RSS from cgroups; **SQLite `temp_store=memory`** (GC +17%, register-validity +32%, copy +20%); stdout from the build hook forwarded; GC-concurrent `storePath`/`fetchurl` fix | #710, #715, #717, #697, #714 |
| 3.24.1 | Brotli 1.2.1 (CVE); `nix ps` doesn't show a pre-exec daemon fork | #729 |
| 3.24.2 | **Builders created directly in their cgroup** (164.5s → 127.9s for 10k trivial builds); EXDEV rename fallback; directory-read errors no longer ignored (GC could miss roots); `ca-derivations` enabled late now errors instead of asserting; thread-safe user/group lookups | #738, #743, #751, #754, #733, #741 |
| 3.24.3 | **GC skips already-alive closures** (39.7s → 16.2s); no stalls from temp-root registration during GC; **GC progress** via the daemon; `fsync-store-paths` streams large files; `nix copy` to a cache verifies NAR hash and size; `max-connections` deadlock in closure queries fixed; GC no longer deletes a rooted path that the GC process had looked up earlier | #769, #805, #808, #765, #766, #777, #806 |
| 3.24.4 | `nix nario import --repair`; **failure reasons in OTel spans and JSON logs** (`error.type`), with result type `10114` replacing `109/110/10111/10112` because upstream reused 109/110 | #837, #821 |
| 3.24.5 | Daemon no longer crashes on invalid UTF-8 in failed-build log tails; corrupt narinfo `CA` field no longer aborts | #839, #840 |
| 3.25.0 | ECDSA/ML-DSA signatures stable (no `cnsa` experimental feature); `nix-store --verify` no longer unregisters paths added concurrently | #845, #847 |

### 1b. Evaluator / flakes / CLI (summary)

- **Stable flakes and the `nix` CLI**: the experimental features `flakes` and `nix-command` were removed. `nix-channel` and `channel:` URLs are deprecated, as are indirect or registry flake inputs (#34, #37). There is a built-in, mirrored flake registry.
- **Lazy trees** (3.5.1+, `lazy-trees`, still off by default in the code): inputs are mounted as virtual store paths with random hashes and copied only when they end up in derivation string context. `lazy-locks` controls whether `narHash` is written to lock files. `fetchTarball` and `path:` inputs became lazy too (3.15.2, 3.21.0).
- **Parallel evaluation** (3.11.0+, `eval-cores`, using fibers since 3.23.0): parallel instantiation of derivation dependencies (3.24.0), `builtins.parallel`, many Boehm-GC contention fixes.
- **Flake schemas**, plus `exportedSchemas` (3.17.0, 3.21.1). `nix flake prefetch-inputs` and `nix registry resolve`. Better `nix flake check` and `nix build` per-output result reporting.
- **`builtins.wasm`** (an experimental Wasm/WASI language extension, also used for a Nix-based C++ build system "nix-make"), `builtins.filterAttrs`, `builtins.bakedDerivation`.
- **Fetcher work**: SQLite tarball cache (3.24.2), parallel unpack, parallel `revCount`, Git 2.19 compatibility mode (`nix-219-compat`), and per-source-tree locks to avoid duplicate downloads across processes (3.17.3).
- **Ops**: Sentry crash reporting (opt-in via `/etc/nix/sentry-endpoint`), exit code 12 on out-of-memory, evaluator stack-usage reductions, `--drv-link` for GC-safe `nix eval --json`.

---

## 2. Daemon / store / build divergences verified in code

### 2.0 Summary table

| Candidate | Verdict on DetNix | Where | Upstream (2.36.1 / 2.37)? | ekabuild |
|---|---|---|---|---|
| Worker protocol extensions | **Confirmed**: 7 features, 2 ops, 2 stderr messages, 1 magic | `libstore/include/nix/store/worker-protocol.hh:15,31-32,125-182,307-309` | Only `addTempRoots` (op 49) upstream; ops 48 and 50 reserved | **Adopt** 49/50 now; 48 gated |
| Lazy trees | Confirmed. Evaluator-side; reduces `AddToStore` traffic; virtual paths never reach the daemon | `libexpr/paths.cc:76-118` (`mountInput`, `StorePath::random`) | No | N/A (expect fewer adds from DetNix clients) |
| Async path writer | Confirmed. The client computes the `.drv` path, returns immediately, and batches writes via `addMultipleToStore` | `libstore/async-path-writer.cc` | No | Make `AddMultipleToStore` fast |
| External builders | Confirmed, **but upstreamed** (2.32) | `libstore/include/nix/store/local-settings.hh:685`, `unix/build/external-derivation-builder.cc` | Yes | **Consider** |
| Native Linux builder on macOS | **Not in nix-src.** It lives in determinate-nixd and uses external builders (see §3) | n/a | n/a | Consider (design) |
| Build provenance | Confirmed. Experimental feature `provenance`, DB column, narinfo line, wire field | `libstore/provenance.cc`, `local-store.cc:713`, `nar-info.cc:94`, `worker-protocol.cc:443` | No | **Consider** (opaque JSON) |
| Attestation | **Refuted** as signing: provenance is not in the fingerprint and not signed. `nix provenance verify` rebuilds | `nix/provenance.cc`, `nix/provenance-verify.md` | No | Avoid conflating |
| `nix ps` / `nix top` | Confirmed. Op 48 plus active-builds dir and cgroup stats | `libstore/local-store-active-builds.cc:232,294`, `daemon.cc:1185` | No (reserved #15979) | **Adopt** (with authz) |
| `json-log-path` | Confirmed, **upstreamed** 2.30. DetNix adds `session-id`/`sid`, named activities and `10113/10114` types | `libutil/include/nix/util/logging.hh:58,88,127,139` | Base yes; extensions no | **Adopt** sink; Consider extensions |
| Builder failure reporting | Confirmed, mostly upstreamed. DetNix adds `error.type` / `nix.build.result` structured results | `libstore/build-result.cc` (`logBuildResult`) | Partly | Adopt (structured) |
| Substitution / narinfo | Confirmed: transfer queue bounding, resume without Range, 401/407 surfaced, dedup of concurrent substitution, `Provenance:` narinfo field, arbitrary `nix-cache-info` fields, separate cache DB `binary-cache-detsys-v4.sqlite` | `libstore/filetransfer.cc`, `binary-cache-store.cc`, `nar-info-disk-cache.cc:107,178` | Mostly no | **Adopt** behaviours |
| FlakeHub cache auth / netrc | **Not in nix-src** apart from forwarding `netrc-file` to the daemon (#616). determinate-nixd writes the netrc (§3) | n/a | n/a | Consider |
| GC improvements | Confirmed (many) | `libstore/gc.cc:64-230,439-1000` | No | **Adopt** |
| `nix store` improvements | Confirmed: parallel `optimise`, `nario`, `serve`, verify race fix, `delete` explanations | `optimise-store.cc:330`, `nix/nario.cc`, `nix/serve.cc` | No | Adopt selectively |
| Wasm / builtins affecting builds | Confirmed: `wasm32-wasip1` builder; `builtin:substitute` | `libstore/unix/build/wasi-derivation-builder.cc`, `unix-derivation-builder.cc:1149`, `derivations.cc:248,378`, `build/derivation-trampoline-goal.cc:189` | No | Consider / tolerate |
| `--keep-failed` | Confirmed, but the remote "rerun" message is already upstream | `nix/build-remote/build-remote.cc:408` | Yes | N/A |
| Sandbox | Minor: `sandbox-paths` existence check; UID/GID-0 build user refusal | `unix-derivation-builder.cc:449`, `unix/user-lock.cc:88,103` | No | **Adopt** checks |
| Cgroups | Confirmed: `clone3(CLONE_INTO_CGROUP)`; cgroup RSS from `memory.stat`; `getPidsInCgroup` | `libutil/unix/processes.cc:278`, `linux/build/linux-derivation-builder.cc:580`, `libutil/linux/cgroup.cc` | Controller delegation is upstream; clone-into-cgroup is not | **Adopt** |
| Performance (copy, NAR, queries) | Confirmed: parallel `addMultipleToStore`, `temp_store`, upsert, ID cache, `copy_file_range`, `QueryPathInfos`, async `queryPathInfos` | `local-store.cc:615,1355-1503`; `remote-store.cc:274-353` | No | **Adopt** |
| Store URI types | **Refuted**: no new store types (same `uriSchemes()` set). `nix serve` is a server, not a store type | `libstore/*-store.hh` | n/a | N/A |
| New signature algorithms | Confirmed: ECDSA P-384 and ML-DSA via OpenSSL; key type detected from DER | `libutil/signature/local-keys.cc:488-545` | No (2.37 ignores unparsable keys with a warning) | **Consider**; must tolerate |

### 2.1 Worker protocol: exact deltas (feature-gated; protocol version stays 1.38)

Features are exchanged only when the negotiated version is at least 1.38. Each side sends a string set and the intersection is used (`libstore/worker-protocol-connection.cc:216-252`). DetNix's `latest` set is upstream's set plus 7 (`worker-protocol.cc:21-39`). The client additionally offers upstream's `disable-set-options`, `add-to-store-scanning` and `submit-output` (`remote-store.cc:98-106`).

| Feature string | Wire effect when negotiated |
|---|---|
| `addTempRoots` (upstream too) | Op 49: `StorePathSet` → int. DetNix's client falls back to per-path op 11 (`AddTempRoot`) unless `skipIfSlow`. `nix copy` then **skips** temp roots entirely (#598, #610). |
| `queryPathInfos` | **Op 50**: client sends `StorePathSet`. Server replies (after stderr) with `count` + `count × ValidPathInfo` (path first). Paths left out are invalid (`daemon.cc:1007-1035`; client `remote-store.cc:274-353`). |
| `queryActiveBuilds` | **Op 48**: no arguments. Reply is one string containing a JSON array of `ActiveBuildInfo` (`daemon.cc:1185-1192`). The JSON schema is in `libstore/active-builds.cc:30-150`: `type:"build"`, `nixPid`, `clientPid`, `clientUid`, `mainPid`, `mainUser{uid,name}`, `mainUidCount`, `cgroup`, `startTime`, `derivation`, `utime`, `stime`, `rss`, `processes[{pid,parentPid,user,argv,utime,stime,cutime,cstime,rss}]`. |
| `provenance` | One extra string (JSON or `""`) **appended to every `UnkeyedValidPathInfo`** (`worker-protocol.cc:443,460`), **after `ca` in op 7 `AddToStore`** (`daemon.cc:526`) and **after `ca` in op 39 `AddToStoreNar`** (`daemon.cc:1086`). Both sides only offer it if the `provenance` experimental feature is enabled (`daemon.cc:1297`, `remote-store.cc:105`). |
| `versionedAddToStoreMultiple` | The inner `ValidPathInfo`s of op 44 `AddMultipleToStore` are read and written with the *negotiated* version (so with provenance) instead of the hard-coded 1.16 (`daemon.cc:623`). |
| `open-telemetry` | The client sends one string (W3C `traceparent`, possibly empty) **right after the handshake, before `postHandshake`** (`remote-store.cc:119-125`; server `daemon.cc:1306`), and **one string after every opcode** (`startOp`, `worker-protocol-connection.cc:274-281`; server `daemon.cc:1356`). |
| `named-activities` | The daemon may send `STDERR_START_ACTIVITY_STRINGLY (0x5354524e)`: `act u64, lvl, name str, text str, metadata[(key str, field)], parent u64` (`daemon.cc:203-220`). Without the feature, named activities go out as ordinary `STDERR_START_ACTIVITY` with type `actStringly = 10113` and no fields. |
| `stringly-results` | The daemon may send `STDERR_RESULT_STRINGLY (0x52534c4e)`: `act, metadata[(key, field)]`. Log fields gain type tag **2 = JSON string** (otherwise the JSON is sent as a type-1 string) (`daemon.cc:49-75,241-258`). Used for GC progress (`nix.gc.*`) and `nix.build.result`. |

Other wire-visible changes:
- **`WORKER_MAGIC_ACCESS_DENIED = 0xab9a9ff0`** is sent instead of `WORKER_MAGIC_2` when `allowed-users` rejects a peer (`nix/unix/daemon.cc:446`). The client maps it to a clear error (`worker-protocol-connection.cc:203`). Upstream clients just report "protocol mismatch". This is harmless to adopt.
- **BuildResult status 16 `Cancelled`** has no feature gate (`common-protocol.cc:101-119`). **(inferred)** An upstream client that gets 16 from `BuildPathsWithResults` would throw "Invalid BuildResult status 16 from remote", for example when goals are cancelled after a failure without `--keep-going`.
- `SetOptions`: DetNix lets **untrusted** clients set `session-id` (`daemon.cc:364`).
- `CollectGarbage`: `options.censor = !trusted` hides PIDs in "in use by" errors (`daemon.cc:879`). `ignoreLiveness` is still refused except under `_NIX_IN_TEST`.
- The daemon re-execs itself per connection (`--stdio`) in upstream 2.36 as well, so DetNix sets up OTel once per connection (`nix/unix/daemon.cc:50-66`).

### 2.2 Provenance

- **Model**: polymorphic JSON with `type` and `next` (`libutil/include/nix/util/provenance.hh`, `libstore/include/nix/store/provenance.hh`). The types are `build{drv, output, buildHost, system, tags, next}`, `copied{from, next}`, `derivation{meta, next}`, `flake{flakeOutput, pure, next}`, `subpath{subpath, next}`, `tree{attrs}`, and `fetchurl`. The schema is `src/nix-manual/source/protocols/json/schema/provenance-v1.yaml`, and it says to "preserve unknown types unchanged".
- **Recorded** at build registration (`build/derivation-builder-impl.cc:644`), with host from `host-name` and tags from `build-provenance-tags` (`worker-settings.hh:386-400`). On copy and substitution the upstream provenance is wrapped in `copied{from}`, except for local stores (`store-api.cc`). It is also in `BuildResult` JSON (not on the wire).
- **Stored** in `ValidPaths.provenance text` via migration `20241024-provenance` (`local-store.cc:713`), in a narinfo `Provenance: <json>` line (`nar-info.cc:94,143`), and in a narinfo disk-cache column.
- **Trust**: it is **not in the signed fingerprint** (path-info fingerprint unchanged). `nix provenance verify` re-fetches sources, re-evaluates and rebuilds to check it (`nix/provenance-verify.md`). **(inferred)** It is only as trustworthy as the store or cache that served it.
- **ekabuild**: store an optional opaque JSON blob per path and round-trip it on the wire if `provenance` is negotiated. Don't interpret it in the daemon beyond adding `build` and `copied` records.

### 2.3 Active builds (`nix ps`, `nix top`)

- `buildStarted()` writes `/nix/var/nix/active-builds/<pid>-<n>` (JSON `ActiveBuild`) and **holds a write lock** on it. There is no fsync (#650). Readers delete any file they can lock, which means the build is stale (`local-store-active-builds.cc:232-329`).
- Process data comes from `/proc/<pid>/{stat,statm,cmdline}` plus `task/*/children` recursion on Linux, or from the cgroup's `cgroup.procs` and `memory.stat` (anon + file_mapped), filtered to the build's UID range. On macOS it uses `sysctl(KERN_PROC)`.
- **ekabuild**: Adopt. A Rust daemon already knows its builds in memory, so it doesn't need the lock-file indirection unless several daemon processes coexist. Restrict to trusted users or the client's own builds, since argv can leak secrets **(inferred risk; DetNix has no trust check at `daemon.cc:1185`)**.

### 2.4 Logging and telemetry

- `json-log-path` (upstream since 2.30) is a tee logger to a file or Unix socket. DetNix adds a `sid` field (`session-id`, default UUIDv7), named activities (`"name"` plus a `"payload"` object), and results of type `10114` with OTel-style keys. Activity types ≥ 10000 are DetNix's (`actStringly 10113`). Builder `@nix` JSON log lines are validated with `isKnownActivityType()` and `isKnownResultType()` (`logging.hh`).
- OTel settings are `otlp`, `otlp-endpoint`, `otlp-headers` and `otlp-compression`, plus the standard `OTEL_EXPORTER_OTLP_*` env vars (`nix/otel-logger.cc:55-115`). These are deliberately **not** settable by clients through `setOptions`. Propagation goes over the worker protocol, the `TRACEPARENT` env var to the build hook (`unix/build/hook-instance.cc:50-57`), and HTTP request headers per transfer attempt (`filetransfer.cc:751-761`).
- **ekabuild**: map `tracing` spans to named activities and expose OTLP natively. Implement `open-telemetry` on the server side (two extra string reads) to parent spans under DetNix clients' traces.

### 2.5 Local store write path

- `addMultipleToStore` runs stages A/B/C (`local-store.cc:1355-1503`):
  - The pool size is `max(hardware_concurrency, http-connections)`, largest NAR first.
  - Every NAR is restored into a private temp dir and checked for size, then NAR hash, then CA (`doAddToStore`, `local-store.cc:1218-1330`).
  - Registration happens in one `registerValidPaths` transaction, and paths are locked in sorted order.
  - The daemon's op 44 still calls `addToStore` sequentially from one framed stream (`daemon.cc:607-635`). That's why release notes say the speedup doesn't apply "through the Nix daemon".
- Registration is an upsert (`insert … on conflict(path) do update … returning id`), and `LocalStorePathInfo` caches the row ID (`local-store.cc:111-131,402-412`).
- `pragma temp_store = memory` (`local-store.cc:615`). Schema migrations are idempotent inside `retrySQLite` with a re-check (`local-store.cc:660-713`). `writeSchemaFile` is atomic (tmp, fsync, rename, fsync parent).
- `nix-store --verify` no longer unregisters paths added concurrently: it re-checks on disk (`local-store.cc:1863-1890`).
- The EXDEV fallback copies directly into the final path (`moveTempPathIntoStore`).
- **ekabuild**: for op 44, **pipeline** the framed stream (parse NAR → chunk → hash → write chunks) and batch the metadata commit. Then a daemon-path `nix copy` gets the speedup that DetNix's own daemon lacks.

### 2.6 GC

- Temp-roots files are created with `O_EXCL` as `pid | rand<<22`, so they never collide in PID namespaces or across multiple stores in one process. The GC deletes stale ones only if `fstat` and `lstat` give the same inode (`gc.cc:64-230`).
- The client holds the GC-lock mutex across writing roots, because the fcntl lock is per open-file-description (#696).
- `collectGarbage` (`gc.cc:439+`):
  - clears the path-info cache,
  - marks liveness with `computePartialFSClosure` that stops at already-alive paths,
  - doesn't hold the shared state lock while computing closures,
  - re-checks `alive` before deleting,
  - keeps the temp-dir lock until deletion is done,
  - deletes `.unpacked` markers first,
  - reports progress as `nix.gc.{alive,deleted,dead}_paths` and `nix.gc.freed_bytes`.
- **ekabuild**: Adopt all of it. For a chunk store the GC becomes two-level (paths, then chunks by refcount or mark), but the root, temp-root and race logic is the same.

### 2.7 Substitution and file transfer

- The number of active curl handles is bounded (#315). Time spent waiting for a connection doesn't count toward `connect-timeout` unless the destination is failing (`filetransfer.cc`, `canRequeueAfterWaiting`).
- Resume uses Range when the server allows it; otherwise the transfer restarts and discards the bytes already received. Compressed responses can't be resumed.
- 401/407 are surfaced. A corrupt narinfo `CA` makes substitution skip that cache. Uploads verify NAR hash and size before writing the `.narinfo`.
- Concurrent substitutions of one path wait on the path lock with a "waiting for lock on" activity.
- The per-user narinfo cache is a **separate file**, `binary-cache-detsys-v4.sqlite`, with `fields text` (JSON of all `nix-cache-info` fields) and a `provenance` column. Purges happen in chunks of 1000 under `<db>.purge-lock`.

### 2.8 Build side

- **External builders** (upstream too): the JSON setting is `[{systems, program, args}]`. Nix writes `build.json` (`version:1`, `builder`, `args`, `env`, `inputPaths`, `outputs`, `realStoreDir`, `storeDir`, `system`, `tmpDir`, `tmpDirInSandbox`, `topTmpDir`) and execs `program args… <json>` (`local-settings.hh:685-748`).
- **WASI builder**: `drv.platform == "wasm32-wasip1"` is always buildable (`build/derivation-building-goal.cc:440`). wasmtime is instantiated in the forked child, with the real store preopened at `storeDir` (mutable) and `tmpDir` at `tmpDirInSandbox`, and `_start` is called. There is no chroot and the experimental feature is `wasm-derivations`. **(inferred)** File-permission isolation relies on the build user.
- **Baked derivations** (`builtin:substitute`, experimental `baked-derivations`): validity requires platform `builtin`, no args, env or inputs, and input-addressed non-deferred outputs (`derivations.cc:248-255,378-396`). The goal just substitutes each output (`derivation-trampoline-goal.cc:189+`). Output paths are *not* derived from the drv hash.
- **Cgroups**: `clone3` with `CLONE_INTO_CGROUP` (`libutil/unix/processes.cc:278-290`), which avoids an RCU wait on `cgroup.procs` writes.
- **Pre-build hook** gets `NIX_DERIVATION_V4` (a JSON file).
- Build-user GID 0 or member UID 0 is refused (`unix/user-lock.cc:88,103`). Group and user DB lookups are thread-safe (`getGroupByName`).
- `build-hook-timeout` default goes from 500 ms to 10 s, and the hook is not sent SIGTERM so it can flush telemetry.

### 2.9 Signatures

- Key strings stay `name:base64`. Ed25519 is recognised by length. Otherwise the key is parsed as DER (PKCS#8 for secret keys, SPKI for public keys) and its type is detected: `ML-DSA-44/65/87` or EC `secp384r1`, using SHA-384 with ECDSA (`libutil/signature/local-keys.cc:30-545`). Signature strings keep the `name:base64` format but are much larger (ML-DSA-87 is about 4.6 KB raw).
- **ekabuild**: accept large `Sig` values. Either implement verification (RustCrypto `ml-dsa` and `p384`) or ignore unparsable trusted keys with a warning, as upstream 2.37 will (`rl-next/ignore-unsupported-trusted-public-keys.md`).

### 2.10 nario v2 and `nix serve`

- nario v1 is unchanged. v2 is `u64 magic 0x324f4952414e`, then repeated `1, ValidPathInfo(v1.16, short store paths = basenames), NAR`, then `0` (`libstore/export-import.cc`). Import with `--repair` adds missing signatures or replaces paths whose contents differ.
- `nix serve` (libmicrohttpd) serves `/nix-cache-info`, `/<hash>.narinfo`, `/nar/<hash>-<narhash>.nar` (uncompressed, streamed) and `/log/…` (`nix/serve.cc:100-230`). It is a reference binary-cache server.

### 2.11 Lazy trees and the async path writer: effect on daemon traffic

- With `lazy-trees`, flake inputs get `StorePath::random(name)` and are mounted in the evaluator's virtual store FS (`libexpr/paths.cc:84`). They are copied with `AddToStore` only when "devirtualised" into derivation context. **(inferred)** The daemon therefore sees fewer and later source imports, and should never see a random virtual path. If one does arrive, it is an evaluator bug, and the daemon should treat it as an ordinary missing path.
- The async path writer batches `.drv` and `toFile` writes through `addMultipleToStore`, so DetNix clients send **large `AddMultipleToStore` bursts of small text-CA paths** during evaluation. Performance of op 44 on small paths matters.

### 2.12 SQLite tarball cache: a chunked-CAS precedent

`libfetchers/tarball-cache.cc` (908 lines):
- Tables: `Blobs(oid PK, size)`, `BlobChunks(oid, seq, size, compression, data, PK(oid,seq))` and `Trees(oid PK, entries blob)`, in WAL mode with `synchronous=normal`, `mmap_size` 1 GiB and a 16 MiB page cache.
- `chunkSize = 1 MiB` is part of the on-disk format. Chunks are compressed with zstd, using per-thread contexts, and only if that makes them smaller.
- The `Blobs` row is written last, so its existence means the blob is complete. Chunks from interrupted imports are reused via `insert or ignore`.
- The NAR hash of a tree is memoised.

**Lesson for ekabuild (inferred)**: fixed 1 MiB chunks keyed by blob OID give no cross-file dedup. If ekabuild wants dedup across versions of a file, it should use content-defined chunking with a chunk index separate from the file index. The "commit marker row last" and "reuse partial chunks" patterns transfer directly.

---

## 3. determinate-nixd

Each fact is tagged with its basis:
- **[D]** documented (docs.determinate.systems, blog, manual)
- **[S]** public source: nix-installer, `DeterminateSystems/determinate` modules, fh, magic-nix-cache
- **[B]** printable strings from the published v3.25.0 binaries. They were never executed. This is evidence, not a contract.
- **[I]** inference

### 3.1 What it is
- **What and who**: a Rust daemon from Determinate Systems that "supervises the regular Nix daemon" [D]. Crates seen in the binary: tokio, axum/hyper over UDS, `sd_notify`, `command-fds`, `netrc-rs`, `sysinfo`, opentelemetry-otlp and `detsys-ids-client` [B].
- **Licence**: closed source ("determinate-nixd executes the nix daemon underneath it, we don't link to it", grahamc on Lobsters). It ships as prebuilt blobs from `install.determinate.systems/determinate-nixd/tag/v3.25.0/…` [S].
- **Versioning and platforms**: versioned in lockstep with Determinate Nix since 3.x. Platforms are x86_64-linux, aarch64-linux and aarch64-darwin.
- **macOS**: it also links Swift and Virtualization.framework for the Linux builder [B][D].

### 3.2 Process model: wrapping `nix-daemon`
- **Linux** [S], from nix-installer `configure_determinate_nixd_init_service`:
  - `nix-daemon.service` runs `ExecStart=@/usr/local/bin/determinate-nixd determinate-nixd daemon`, with `KillMode=process`, `LimitNOFILE=1048576`, `LimitSTACK=64M` and `TasksMax=1048576`.
  - Two socket units feed that one service: `nix-daemon.socket` (`ListenStream=/nix/var/nix/daemon-socket/socket`, `FileDescriptorName=nix-daemon.socket`) and `determinate-nixd.socket` (`/nix/var/determinate/determinate-nixd.socket`).
  - The NixOS module does the same and adds `--nix-bin ${nix.package}/bin`.
- **macOS** [S]:
  - launchd `systems.determinate.nix-daemon` with sockets `/var/run/determinate-nixd.socket` and `/var/run/nix-daemon.socket`.
  - `systems.determinate.nix-store` runs `determinate-nixd init` to unlock and mount the encrypted APFS `/nix` volume, using a keychain password.
- **Spawn sequence** [B]:
  1. Take the named fds from init, or create the sockets itself (e.g. on CI without systemd).
  2. Spawn `nix-daemon --option json-log-path /nix/var/determinate/determinate-nixd-logger.socket`.
  3. Pass the worker socket using `LISTEN_FDS=1` and `LISTEN_FDNAMES=nix-daemon.socket`.
  4. Restart or stop the child on upgrade or config change.

  **[I]** The C++ daemon still speaks the whole worker protocol. determinate-nixd never sits on the data path; it taps the child's structured log stream through `json-log-path`.

### 3.3 Configuration management
- **Owned nix.conf** [D][C]: determinate-nixd writes and owns `/etc/nix/nix.conf` ("do not modify! … user modification can go in nix.custom.conf") and `!include`s `nix.custom.conf`. On NixOS the generated `nix.conf` is moved to `nix.custom.conf`.
- **Typical managed settings** [C]:
  - `lazy-trees = true`, `eval-cores`
  - `netrc-file = /nix/var/determinate/netrc`
  - `always-allow-substitutes = true`
  - FlakeHub substituters and keys `cache.flakehub.com-3..10`
  - `ssl-cert-file = /etc/nix/macos-keychain.crt`
  - `upgrade-nix-store-path-url`
  - `external-builders` when the Linux builder is on

  So **lazy trees are "on by default" through this file**, even though the C++ default is `false`.
- **Reserved keys** [S]: the nix-darwin module refuses user overrides of `bash-prompt-prefix`, `external-builders`, `extra-nix-path`, `netrc-file`, `ssl-cert-file` and `upgrade-nix-store-path-url`.
- **Own config** in `/etc/determinate/config.json` [D][S]:
  - `garbageCollector.strategy` (`automatic` or `disabled`)
  - `authentication.additionalNetrcSources` (merged into one netrc; duplicates rejected)
  - `builder.{state,memoryBytes,cpuCount}`
  - `telemetry.sentry.endpoint`
  - `edgeCacheSubstituters`
  - It also watches the config [B].

### 3.4 Auth, netrc and certificates
- **Login commands** [D]: `determinate-nixd login [token|aws|gcp|github-action(s)|gitlab-pipeline]`, `auth bind <org>`, `auth reset`, and device tokens (`auth token device …`, org-scoped, 90 days).
- **Token and netrc** [D][S]: the token is in `/nix/var/determinate/token`. The netrc lines are `machine cache.flakehub.com login flakehub password flakehub1_<JWT>`.
  - GitHub Actions JWTs are refreshed about every 2 minutes.
  - magic-nix-cache watches the token file's inode.
  - AWS (STS `GetCallerIdentity`) and GCP identity tokens are exchanged automatically.
- **Implication for Nix**: substitution auth is just netrc plus `netrc-file` forwarding to the daemon (nix-src #616).
- **Certificates** [D][C]: on macOS the System Keychain certificates (Zscaler, Fortinet and the like) are exported to `/etc/nix/macos-keychain.crt` at start, and a restart picks up changes. On Linux the installer just writes `ssl-cert-file`.

### 3.5 Automatic GC
- **Policy** [D]: keep at least about 30 GB free and aim for 5–20% free, with an "urgent" mode below 5%. It deletes a little at a time. Disable with `garbageCollector.strategy`.
- **Mechanism** [B]: it identifies the store volume, computes `bytes_to_free` from a "rubric" (`upgrade_buffer`, `urgent_percent`, `target_percent`, `hysteresis_percent`), and **shells out to `nix store gc --max <bytes>`**.
- **Gaps** [C]:
  - no age policy and no optimise step
  - no ordering against CI jobs ("whenever it likes")
  - a reported race with lazily materialised sources (nix-src issue #820)

### 3.6 Builder management: the Native Linux Builder on macOS
- **What it is** [D]: GA, and on for logged-in users. A Linux VM under Virtualization.framework, with the host `/nix/store` shared into it over virtio-fs; outputs are written directly into the host store. x86_64-linux runs via Rosetta 2. Host features include `apple-virt`.
- **Dispatch** goes through **external builders**, not `builders=`:
  ```
  external-builders = [{"systems":["aarch64-linux","x86_64-linux"],
                        "program":"/usr/local/bin/determinate-nixd","args":["builder"]}]
  ```
  The guest image is fetched as store paths [B].
- **Known problems** [D][C]: a DHCP lease per build (the 254th FOD in an hour stalls), virtio-fs `cp` errors, case-insensitive APFS hash mismatches, and ACL xattr leakage (nix-src issue #801).

### 3.7 Upgrades, telemetry and diagnostics
- **Upgrades** [D][S]: `determinate-nixd upgrade [--version]` substitutes a store path listed in `…/determinate-nix/stable/fallback-paths.nix`, then restarts `nix-daemon.service`.
- **Telemetry** [D][S]: detsys-ids (PostHog-like events plus a feature-flag check-in); disabling it also disables feature rollout. Sentry is opt-out, and the default OTLP endpoint is `otel.determinate.systems`.
- **Diagnostics** [D]: `determinate-nixd status`, `version` (shows enabled features), `bug`, and `fix hashes [--auto-apply]`, which works from hash-mismatch events.

### 3.8 HTTP/IPC API (HTTP/1.1 over a Unix socket)
- **Socket**: `/nix/var/determinate/determinate-nixd.socket` on Linux, `/var/run/determinate-nixd.socket` on macOS.
- **Documented or used by public clients**:
  - `GET /events`: SSE, with frames like `data: {"v":"1","c":"BuiltPathResponseEventV1",…}`. Other kinds: `BuildFailureResponseEventV1` and `HashMismatchResponseEventV1{drv,bad,good}`. Provenance and `timing` fields are optional, and consumers must ignore unknown kinds [D].
  - `GET /events/recent?since=` [S, nix-installer-action].
  - `GET /info` [S, fh].
- **Seen only in binary strings** [B]: `/status`, `/auth/{login,logout,bind,reset,refresh}`, `/admin/tracing/directives` (root only, so a peer-credential check), `/admin/experimental/nlb/setup`.
- **Where events come from** [B]: they are derived from the child daemon's JSON log. determinate-nixd parses the `10114` results (3.24.4+).

### 3.9 What this implies for ekabuild (inferred)
- **Precedent for the shape.** A Rust supervisor around a C++ `nix-daemon` is in production at scale. The seams are clean and reusable:
  - named socket activation (worker, control, logger)
  - fd hand-off through `LISTEN_FDS`/`LISTEN_FDNAMES`
  - `--option json-log-path <uds>` for events
  - an axum-over-UDS control plane with SSE
  - owning `nix.conf` with an `!include`d user file
  - GC policy through `nix store gc --max`

  ekabuild could reuse the same seams to ship *incrementally*, starting with control, GC and events around a stock daemon before replacing the worker protocol.
- **Drop-in compatibility.** If ekabuild *replaces* `nix-daemon` on a host running determinate-nixd, it must:
  1. Accept `LISTEN_FDS`/`LISTEN_FDNAMES` with `nix-daemon.socket`.
  2. Accept `--option json-log-path <uds>` and emit internal-json, including the type `10114` build results that `/events` depends on.
  3. Support `nix store gc --max N` semantics. This lives in the CLI, but it needs daemon `CollectGarbage` `maxFreed`.
  4. Accept the managed nix.conf settings, many of them DetNix-only, without failing.
  5. Ignore client-sent `otlp*` settings.
  6. Honour `netrc-file` forwarded from trusted clients.
- **What ekabuild can do better.** determinate-nixd's GC is a policy loop outside the daemon, unaware of jobs and blind to the store's structure. A Rust daemon that owns the store can do root-aware, chunk-refcount-aware, build-aware GC. Users complain about exactly this gap.
- **Constraint from the Linux builder.** It writes into the host's POSIX `/nix/store` over virtio-fs. A chunk-backed store must still expose a materialised POSIX store view, or external builders of this kind break.

---

## 4. Issues and PRs in DeterminateSystems/nix-src

**Coverage**
- Issues: all 87 bodies read (42 open, 45 closed).
- PRs: 778 in total (690 merged, 35 open, 53 closed without merging). About 297 were read in detail, 25 sync PRs were read, and for about 10 key PRs the diff was grepped to confirm opcodes and feature strings.
- About 456 PRs were skipped by title: about 105 release/process, 95 eval/Boehm/Wasm, 80 CI/packaging, 65 flakes/fetchers/lazy-trees, 28 Sentry, 21 CLI UX, 19 docs, and about 40 other.

The categorised list was gathered by a helper agent. I spot-checked it against the code in §2. The verdicts are for ekabuild. Links are to `https://github.com/DeterminateSystems/nix-src/pull/N`, or `/issues/N` where marked "issue".

### 4.1 Worker protocol and daemon

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#539](https://github.com/DeterminateSystems/nix-src/pull/539), [#542](https://github.com/DeterminateSystems/nix-src/pull/542) | merged | `QueryPathInfos` op 50. `-qR` over ssh-ng at 10 ms RTT went 119.7s → 2.0s. #542 adds incremental recursion. | **Adopt** |
| [#777](https://github.com/DeterminateSystems/nix-src/pull/777) / [issue #776](https://github.com/DeterminateSystems/nix-src/issues/776) | merged / closed | Closure walk deadlocked when its depth exceeded `max-connections`, because a pooled connection was held while the callback ran | **Adopt** the lesson |
| [#538](https://github.com/DeterminateSystems/nix-src/pull/538), [#598](https://github.com/DeterminateSystems/nix-src/pull/598), [#610](https://github.com/DeterminateSystems/nix-src/pull/610) / [issue #533](https://github.com/DeterminateSystems/nix-src/issues/533) | merged | Per-path remote temp roots made ssh-ng copy 66× slower than upstream. Fixed with op 49, then by skipping roots on old daemons. A user switched back to upstream. | **Adopt** op 49 and fast fallbacks |
| [#282](https://github.com/DeterminateSystems/nix-src/pull/282), [#287](https://github.com/DeterminateSystems/nix-src/pull/287) | merged | `QueryActiveBuilds` op 48 and active-builds files; records are an internally tagged `type` enum for extensibility | **Adopt** (gated) |
| [#399](https://github.com/DeterminateSystems/nix-src/pull/399) / [issue #369](https://github.com/DeterminateSystems/nix-src/issues/369) | merged | `versionedAddToStoreMultiple`, so provenance survives `nix copy` | Consider (with provenance) |
| [#498](https://github.com/DeterminateSystems/nix-src/pull/498) | merged | `WORKER_MAGIC_ACCESS_DENIED` instead of hanging up | **Adopt** |
| [#704](https://github.com/DeterminateSystems/nix-src/pull/704) | merged | DetNix clients aborted (`map::at`) because upstream 2.34+ daemons omit results for cancelled or never-started builds | **Adopt**: tolerate missing results |
| [#172](https://github.com/DeterminateSystems/nix-src/pull/172), [#173](https://github.com/DeterminateSystems/nix-src/pull/173) | merged | An invalid path from `QueryPathInfo` is a normal reply, not a connection-poisoning error; negative caching fixed | **Adopt** |
| [#514](https://github.com/DeterminateSystems/nix-src/pull/514) | merged | Async `queryMissing` and closure walks (asio) | **Adopt** (Tokio) |
| [#162](https://github.com/DeterminateSystems/nix-src/pull/162), [#637](https://github.com/DeterminateSystems/nix-src/pull/637), [#716](https://github.com/DeterminateSystems/nix-src/pull/716) | merged | Client async path writer; evaluation through the daemon went 6.05s → 4.67s | Consider: make bursty op 44 cheap |
| [#861](https://github.com/DeterminateSystems/nix-src/pull/861) | **open** | Daemon fast path: small `AddMultipleToStore` batches (≤4096 paths, ≤64 MiB) committed in one transaction | **Adopt** (future direction) |
| [#851](https://github.com/DeterminateSystems/nix-src/pull/851) | **open draft** | `json-build-result` feature: BuildResult as JSON with `resourceUsage` (cgroup `memory.peak`, `io.stat`, OOM). Mirrors upstream NixOS/nix#16995. | **Adopt** when it settles upstream |
| [#581](https://github.com/DeterminateSystems/nix-src/pull/581) | open | The daemon loses CPU-time stats in `DerivationTrampolineGoal` | Adopt: carry stats through |
| [#561](https://github.com/DeterminateSystems/nix-src/pull/561) | merged | `TunnelLogger` threw after a client disconnect and crashed the daemon; logging is now `noexcept` | **Adopt** the lesson |
| [#839](https://github.com/DeterminateSystems/nix-src/pull/839) | merged | Invalid UTF-8 in failed-build log tails crashed the daemon's JSON forwarding | **Adopt**: lossy UTF-8 |
| [#502](https://github.com/DeterminateSystems/nix-src/pull/502), [#504](https://github.com/DeterminateSystems/nix-src/pull/504), [#184](https://github.com/DeterminateSystems/nix-src/pull/184) | merged | SIGINT between `accept()` and spawn; `select` → `poll`; macOS 15.4 hang-up detection needs POLLIN as well as POLLHUP | Adopt (Darwin) |
| [#616](https://github.com/DeterminateSystems/nix-src/pull/616) / [issue #591](https://github.com/DeterminateSystems/nix-src/issues/591) | merged | Forward `netrc-file` from trusted clients again (a merge regression had broken cachix/attic auth) | **Adopt** |
| [#816](https://github.com/DeterminateSystems/nix-src/pull/816), [#848](https://github.com/DeterminateSystems/nix-src/pull/848) | merged / open draft | 2.36 sync, with per-connection re-exec of workers (about 15 ms per connection); `nix-worker@.service` with `Accept=yes`, `Delegate=yes` (as in Lix) | Consider |

### 4.2 Build, sandbox, cgroups and external builders

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#738](https://github.com/DeterminateSystems/nix-src/pull/738), [#743](https://github.com/DeterminateSystems/nix-src/pull/743) | merged | `clone3(CLONE_INTO_CGROUP)`; 10k builds went 164.5s → 127.9s | **Adopt** |
| [#742](https://github.com/DeterminateSystems/nix-src/pull/742) ([#739](https://github.com/DeterminateSystems/nix-src/pull/739) closed) | **open draft** | "Spawner" fork server: a small `posix_spawn`ed helper with fds passed over SCM_RIGHTS, plus async `startBuild`; 9.4 → 2.5 ms per build | **Adopt** the design |
| [#655](https://github.com/DeterminateSystems/nix-src/pull/655), [#715](https://github.com/DeterminateSystems/nix-src/pull/715) | merged | Daemon leaf cgroup plus controller delegation; RSS = `anon + file_mapped` (PSS is too expensive) | **Adopt** |
| [#741](https://github.com/DeterminateSystems/nix-src/pull/741), [#679](https://github.com/DeterminateSystems/nix-src/pull/679) | merged | Reentrant passwd/group lookups; refuse GID/UID 0 build users | **Adopt** |
| [#658](https://github.com/DeterminateSystems/nix-src/pull/658), [#516](https://github.com/DeterminateSystems/nix-src/pull/516) | merged | Kill-timeout path could call `kill(-1, SIGKILL)` | **Adopt** the lesson |
| [#195](https://github.com/DeterminateSystems/nix-src/pull/195), [#559](https://github.com/DeterminateSystems/nix-src/pull/559) | merged | Fork in a multithreaded process inherited pipe ends (CLOEXEC); hang when the sandbox helper died before opening the pty | **Adopt** the lessons |
| [#798](https://github.com/DeterminateSystems/nix-src/pull/798) / [issue #797](https://github.com/DeterminateSystems/nix-src/issues/797) | open | macOS discards unread pty output 0.6s after the last close, so builder output must be drained continuously | **Adopt** |
| [#745](https://github.com/DeterminateSystems/nix-src/pull/745) | merged | The "building" activity starts only when the build really starts, not while queued | Adopt |
| [#424](https://github.com/DeterminateSystems/nix-src/pull/424), [#697](https://github.com/DeterminateSystems/nix-src/pull/697) | merged | Pre-build hook gets the drv as JSON; build-hook stderr is forwarded to the client | Consider |
| [#520](https://github.com/DeterminateSystems/nix-src/pull/520), [#72](https://github.com/DeterminateSystems/nix-src/pull/72), [#58](https://github.com/DeterminateSystems/nix-src/pull/58) | merged | Don't swallow `inputSrcs` substitution failures; `BuildError` on platform mismatch; clearer failure messages | **Adopt** |
| [#207](https://github.com/DeterminateSystems/nix-src/pull/207) / [issue #204](https://github.com/DeterminateSystems/nix-src/issues/204) | merged / closed | Build-dir names without the drv name; a bcachefs build dir corrupted binaries | Adopt / note |
| [#347](https://github.com/DeterminateSystems/nix-src/pull/347), [#774](https://github.com/DeterminateSystems/nix-src/pull/774), [#753](https://github.com/DeterminateSystems/nix-src/pull/753) | merged | Raise `RLIMIT_NOFILE`; ignore SIGXFSZ (but restore it for children); fast fd closing | **Adopt** |
| [#863](https://github.com/DeterminateSystems/nix-src/pull/863) | open draft | With `auto-allocate-uids`, the build-users group becomes a supplementary group, so `root:nixbld 0640` secrets work (upstream #9276) | Consider |
| [#701](https://github.com/DeterminateSystems/nix-src/pull/701) | open | `builtin:fetchurl` reads the netrc and CA file before forking into the sandbox | **Adopt** |
| [issue #487](https://github.com/DeterminateSystems/nix-src/issues/487) | open | Interrupted unsandboxed CA build leaves an undeletable scratch dir at a deterministic path | **Adopt**: clean or own scratch paths |
| [issue #707](https://github.com/DeterminateSystems/nix-src/issues/707) | open | macOS sandbox profile exceeds the 64 KiB limit with about 1100+ inputs (upstream fix #16617 uses regex alternation) | Adopt (Darwin) |
| [#78](https://github.com/DeterminateSystems/nix-src/pull/78), [#141](https://github.com/DeterminateSystems/nix-src/pull/141), [#152](https://github.com/DeterminateSystems/nix-src/pull/152), [#120](https://github.com/DeterminateSystems/nix-src/pull/120) | merged | External builders, the base of the macOS native Linux builder | **Adopt** as a plugin point |
| Issues [#294](https://github.com/DeterminateSystems/nix-src/issues/294), [#326](https://github.com/DeterminateSystems/nix-src/issues/326), [#334](https://github.com/DeterminateSystems/nix-src/issues/334), [#421](https://github.com/DeterminateSystems/nix-src/issues/421), [#801](https://github.com/DeterminateSystems/nix-src/issues/801) | open | Native Linux builder VM problems: no network for `__impure`; fd limits; a DHCP lease per build; virtiofs `cp` errors; **ACL xattrs leak onto store files** (NAR hashes don't cover xattrs) | **Adopt** the lessons: strip xattrs/ACLs on registration, apply a seccomp filter, pass rlimits |
| [#309](https://github.com/DeterminateSystems/nix-src/pull/309), [#633](https://github.com/DeterminateSystems/nix-src/pull/633) | merged | `wasm32-wasip1` WASI builder | Consider |
| [#450](https://github.com/DeterminateSystems/nix-src/pull/450) ([#408](https://github.com/DeterminateSystems/nix-src/pull/408) closed) | merged | `builtin:substitute` / `DerivationType::Substituted` | **Avoid** emitting; tolerate (reject cleanly) |
| [#621](https://github.com/DeterminateSystems/nix-src/pull/621) | closed | Port of upstream "separate building/scheduling from storage" | Consider (architecture reference) |

### 4.3 Substitution, binary cache, file transfer and narinfo

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#398](https://github.com/DeterminateSystems/nix-src/pull/398), [#400](https://github.com/DeterminateSystems/nix-src/pull/400), [#692](https://github.com/DeterminateSystems/nix-src/pull/692) | merged | Download once under concurrent substitution: re-check validity under the lock and drain via `EnsureRead`; "waiting for lock" activity | **Adopt** |
| [#315](https://github.com/DeterminateSystems/nix-src/pull/315), [#327](https://github.com/DeterminateSystems/nix-src/pull/327), [#789](https://github.com/DeterminateSystems/nix-src/pull/789) | merged | Bounded curl handles; queue wait excluded from connect-timeout; failing-destination tracking | **Adopt** |
| [#445](https://github.com/DeterminateSystems/nix-src/pull/445), [#467](https://github.com/DeterminateSystems/nix-src/pull/467); [issue #750](https://github.com/DeterminateSystems/nix-src/issues/750) | merged; open | Restart-and-discard resume where Range isn't supported; HTTP 416 at `offset == size` should mean done | **Adopt** |
| [#461](https://github.com/DeterminateSystems/nix-src/pull/461), [#463](https://github.com/DeterminateSystems/nix-src/pull/463) | merged | 401/407 are not treated as "missing" (only 403 is, for S3); TCP keep-alive; S3 XML errors | **Adopt** |
| [#477](https://github.com/DeterminateSystems/nix-src/pull/477), [#478](https://github.com/DeterminateSystems/nix-src/pull/478), [#481](https://github.com/DeterminateSystems/nix-src/pull/481), [#766](https://github.com/DeterminateSystems/nix-src/pull/766), [#708](https://github.com/DeterminateSystems/nix-src/pull/708) | merged | Upload NARs in parallel and order only the narinfos; verify NarHash and NarSize before publishing | **Adopt** |
| [#493](https://github.com/DeterminateSystems/nix-src/pull/493), [#525](https://github.com/DeterminateSystems/nix-src/pull/525), [#355](https://github.com/DeterminateSystems/nix-src/pull/355) | merged | Keep all `nix-cache-info` fields generically; configurable meta TTL | **Adopt** |
| [#667](https://github.com/DeterminateSystems/nix-src/pull/667) | merged | Narinfo-cache purge: index, 1000-row chunks, single purger under a lock (it had held the write lock for more than 2 minutes) | **Adopt** |
| [#344](https://github.com/DeterminateSystems/nix-src/pull/344), [#390](https://github.com/DeterminateSystems/nix-src/pull/390), [#524](https://github.com/DeterminateSystems/nix-src/pull/524) | merged | Narinfo cache DB renamed `binary-cache-detsys-*` after colliding with upstream's `-v8` | **Adopt** the lesson: namespace your files |
| [#840](https://github.com/DeterminateSystems/nix-src/pull/840) | merged | A corrupt narinfo CA is an error that skips that substituter, not an assert | **Adopt** |
| [#523](https://github.com/DeterminateSystems/nix-src/pull/523) | closed | `PartialClosure` narinfo field plus `/get-narinfos-v1` batch endpoint: 3592 requests → 22 | Consider (own cache protocol) |
| [#488](https://github.com/DeterminateSystems/nix-src/pull/488) | closed | Bloom filter of cache contents advertised in `nix-cache-info` | Consider |
| [#279](https://github.com/DeterminateSystems/nix-src/pull/279) | closed draft | CA local NAR cache shared between CI runs | Consider (a chunk store gives this for free) |
| [#428](https://github.com/DeterminateSystems/nix-src/pull/428), [#771](https://github.com/DeterminateSystems/nix-src/pull/771) | merged | `nix serve` | Consider: serve from the chunk store |
| [#858](https://github.com/DeterminateSystems/nix-src/pull/858), [#866](https://github.com/DeterminateSystems/nix-src/pull/866), [#702](https://github.com/DeterminateSystems/nix-src/pull/702), [#767](https://github.com/DeterminateSystems/nix-src/pull/767) | open | GCS `gs://` caches, sliced downloads and multipart uploads; zstd `jobSize` tuning | Consider |
| [issue #645](https://github.com/DeterminateSystems/nix-src/issues/645) | open | HTTP/3 available but off | Consider |

### 4.4 Local store, SQLite, GC and optimise

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#480](https://github.com/DeterminateSystems/nix-src/pull/480), [#513](https://github.com/DeterminateSystems/nix-src/pull/513) | merged | Parallel `addMultipleToStore`: sorted locks, largest first, one registration transaction (8.8s → 5.4s) | **Adopt** |
| [#717](https://github.com/DeterminateSystems/nix-src/pull/717) | merged | `temp_store=memory`; about 13M `pwrite`s avoided in one GC | **Adopt** (if SQLite) |
| [#574](https://github.com/DeterminateSystems/nix-src/pull/574) | merged | Upsert plus ID cache: 379k → 225k SQLite calls | **Adopt** |
| [#594](https://github.com/DeterminateSystems/nix-src/pull/594), [#606](https://github.com/DeterminateSystems/nix-src/pull/606), [#664](https://github.com/DeterminateSystems/nix-src/pull/664), [#158](https://github.com/DeterminateSystems/nix-src/pull/158) | merged | Migrations under BUSY retry; atomic schema file; POSIX-lock-drop SIGBUS from the ZFS `-shm` hack | **Adopt** the lessons |
| [#696](https://github.com/DeterminateSystems/nix-src/pull/696) | merged | Temp-root races: lock shared across threads; PID namespaces; `O_EXCL` names; inode-checked deletes | **Adopt** |
| [#806](https://github.com/DeterminateSystems/nix-src/pull/806), [#714](https://github.com/DeterminateSystems/nix-src/pull/714), [#791](https://github.com/DeterminateSystems/nix-src/pull/791), [#754](https://github.com/DeterminateSystems/nix-src/pull/754) | merged | GC trusted a stale negative cache entry; root before the validity check; `readdir` errors silently ended listings | **Adopt** |
| [#768](https://github.com/DeterminateSystems/nix-src/pull/768) | open | Inputs of `BuildDerivation` never rooted on the builder | **Adopt** |
| [#769](https://github.com/DeterminateSystems/nix-src/pull/769), [#805](https://github.com/DeterminateSystems/nix-src/pull/805) | merged | No lock held during closure computation; stop at alive paths (39.7s → 16.2s) | **Adopt** |
| [#756](https://github.com/DeterminateSystems/nix-src/pull/756) | open draft | Rename dead paths into a trash directory and delete in the background (`gc-delete-threads`) | **Adopt** (fits chunk GC) |
| [#808](https://github.com/DeterminateSystems/nix-src/pull/808), [#130](https://github.com/DeterminateSystems/nix-src/pull/130), [#83](https://github.com/DeterminateSystems/nix-src/pull/83), [#809](https://github.com/DeterminateSystems/nix-src/pull/809) | merged | GC progress; "why can't I delete X"; continue past undeletable files; dry run no longer deletes `tmp-*` | **Adopt** |
| Issues [#820](https://github.com/DeterminateSystems/nix-src/issues/820), [#266](https://github.com/DeterminateSystems/nix-src/issues/266), [#395](https://github.com/DeterminateSystems/nix-src/issues/395) | open | Auto-GC deletes lazily materialised sources mid-evaluation; Home Manager lost; re-check temp roots during the deletion loop | **Adopt** the lesson: root for the whole lifetime |
| [#751](https://github.com/DeterminateSystems/nix-src/pull/751), [#765](https://github.com/DeterminateSystems/nix-src/pull/765), [#630](https://github.com/DeterminateSystems/nix-src/pull/630) | merged | EXDEV on overlayfs; `sync_file_range` writeback during restore (final fsync 1.21s → 0.01s); `copy_file_range` / reflink | **Adopt** |
| [#847](https://github.com/DeterminateSystems/nix-src/pull/847), [#799](https://github.com/DeterminateSystems/nix-src/pull/799), [#512](https://github.com/DeterminateSystems/nix-src/pull/512) | merged | Verify race; self-referencing text path is an error; check size before hash | **Adopt** |
| [#492](https://github.com/DeterminateSystems/nix-src/pull/492), [#590](https://github.com/DeterminateSystems/nix-src/pull/590) | merged | Parallel hard-link optimise; missing paths skipped | N/A (chunk dedup replaces it) |
| [#646](https://github.com/DeterminateSystems/nix-src/pull/646), [#862](https://github.com/DeterminateSystems/nix-src/pull/862) | merged | SQLite chunked tarball cache. About 27% larger than git packs; reviewers raised the lack of delta compression; no GC yet | **Consider** (closest prior art) |

### 4.5 Remote stores (ssh-ng)

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#125](https://github.com/DeterminateSystems/nix-src/pull/125) / issues [#749](https://github.com/DeterminateSystems/nix-src/issues/749), [#441](https://github.com/DeterminateSystems/nix-src/issues/441) | merged / open | `max-connections` default 1 → 64 caused SSH ControlMaster storms: 270 orphaned masters, sshd `MaxSessions` overflow, and "started" leaking into the protocol stream | **Avoid** big SSH pools |
| [#787](https://github.com/DeterminateSystems/nix-src/pull/787), [#781](https://github.com/DeterminateSystems/nix-src/pull/781), [#786](https://github.com/DeterminateSystems/nix-src/pull/786), [#691](https://github.com/DeterminateSystems/nix-src/pull/691), [#569](https://github.com/DeterminateSystems/nix-src/pull/569), [#522](https://github.com/DeterminateSystems/nix-src/pull/522) (open) | merged | Master registry killed at exit; lazy temp dir; stale master socket; fd hygiene | **Adopt** |
| [#747](https://github.com/DeterminateSystems/nix-src/pull/747), [#748](https://github.com/DeterminateSystems/nix-src/pull/748) | merged | Realisation queries over `ssh://` return "none"; callback was called twice | Adopt |

### 4.6 Logging, telemetry, provenance and signatures

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#13](https://github.com/DeterminateSystems/nix-src/pull/13) | merged | `json-log-path` (upstreamed as #13003) | **Adopt** |
| [#615](https://github.com/DeterminateSystems/nix-src/pull/615), [#693](https://github.com/DeterminateSystems/nix-src/pull/693), [#821](https://github.com/DeterminateSystems/nix-src/pull/821) | merged | OTel, named activities, field results (`10114`) | **Consider**: feature-gated subset |
| [issue #659](https://github.com/DeterminateSystems/nix-src/issues/659), [#772](https://github.com/DeterminateSystems/nix-src/pull/772) (closed) | closed | Activity type 10113 broke nix-output-monitor and harmonia/Hydra; DetNix refused an `actUnknown` fallback | **Avoid** ungated new types |
| [#440](https://github.com/DeterminateSystems/nix-src/pull/440) | merged | `session-id` | Consider |
| Issues [#358](https://github.com/DeterminateSystems/nix-src/issues/358), [#429](https://github.com/DeterminateSystems/nix-src/issues/429), [#439](https://github.com/DeterminateSystems/nix-src/issues/439) | mixed | JSON log sink EPIPE and interrupt crashes | **Adopt**: resilient sinks |
| Sentry: [#418](https://github.com/DeterminateSystems/nix-src/pull/418), [#433](https://github.com/DeterminateSystems/nix-src/pull/433), [#618](https://github.com/DeterminateSystems/nix-src/pull/618), [#695](https://github.com/DeterminateSystems/nix-src/pull/695) and others | merged | Crash-reporter threads stole SIGINT and broke the chroot helper; empty `$HOME` | **Avoid** an in-process crash reporter in the daemon |
| [#321](https://github.com/DeterminateSystems/nix-src/pull/321), [#374](https://github.com/DeterminateSystems/nix-src/pull/374), [#712](https://github.com/DeterminateSystems/nix-src/pull/712) / [issue #773](https://github.com/DeterminateSystems/nix-src/issues/773) | merged / closed | Provenance, build tags and JSON schema. Collecting metadata once broke builds of dirty trees. | Consider; never fail on metadata |
| [#449](https://github.com/DeterminateSystems/nix-src/pull/449), [#845](https://github.com/DeterminateSystems/nix-src/pull/845), [#864](https://github.com/DeterminateSystems/nix-src/pull/864) | merged | ECDSA-P384 and ML-DSA keys | **Consider**; tolerate large sigs |
| [#466](https://github.com/DeterminateSystems/nix-src/pull/466) | open draft | PKCS#11 / OpenSSL-provider keystore (`name:scheme:uri`) | Consider (HSM) |
| [#215](https://github.com/DeterminateSystems/nix-src/pull/215), [#837](https://github.com/DeterminateSystems/nix-src/pull/837), [#232](https://github.com/DeterminateSystems/nix-src/pull/232) | merged | nario v2, `--repair`, seekable listing | Consider (interop) |
| [#674](https://github.com/DeterminateSystems/nix-src/pull/674) | open draft | nario binary diffs (HDiffPatch or zstd with a dictionary): a NixOS update shrinks to about 2.6 MB | Consider (chunk diffs are the natural equivalent) |

### 4.7 Upstream relationship (see §5)

- Sync PRs: #2 … [#816](https://github.com/DeterminateSystems/nix-src/pull/816) (32 merged). Most bodies are empty.
- Standing "upstream tracking" diff PRs: [#4](https://github.com/DeterminateSystems/nix-src/pull/4) and [#165](https://github.com/DeterminateSystems/nix-src/pull/165).
- [issue #201](https://github.com/DeterminateSystems/nix-src/issues/201): "sunsetting upstream Nix in the Determinate Nix Installer".
- [#648](https://github.com/DeterminateSystems/nix-src/pull/648): `/upstream` and `/downstream` skills.
- Merge regressions: [#591](https://github.com/DeterminateSystems/nix-src/issues/591), #246, #744.
- [issue #857](https://github.com/DeterminateSystems/nix-src/issues/857): `nix flake show --json` incompatible with upstream.

---

## 5. Relationship with upstream and compatibility constraints

### 5.1 Policy and practice
- **Positioning.** DetNix calls itself "not a fork … a downstream Nix distribution", "fully compatible with and includes everything in upstream Nix", and "continuously rebased" [D].
  - Determinate Nix officially means the CLI *plus* determinate-nixd. Running the CLI alone is unsupported (nix-src README).
  - The only formal stability promise is **flakes and the new CLI are stable** (3.0). I found **no written guarantee about worker-protocol or on-disk compatibility**.
- **Mechanics.**
  - Roughly monthly "Sync with upstream" PRs (32 merged, #2 → #816 for 2.36.1), plus cherry-picked upstream backports.
  - Standing "upstream tracking" diff PRs (#4, #165).
  - `/upstream` and `/downstream` Claude skills that cherry-pick commits between the repos and drop DetNix-only files (`.claude/skills/upstream/SKILL.md`).
- **Upstreamed** (verified in the upstream tree or release notes):
  - `json-log-path` (2.30)
  - external builders (2.32)
  - `nix flake clone` for all inputs, parallel `revCount`, git progress, `nix registry resolve` (2.33 notes say "Upstreamed from Determinate Nix")
  - `narinfo-cache-meta-ttl`
  - the curl handle limit
  - the batched `AddTempRoots` op 49 (NixOS/nix#16113)
  - many fixes
- **Proposed upstream but not merged**:
  - lazy trees (#6530 and #13225, both closed)
  - the multithreaded evaluator (#10938, closed)
  - provenance (#11749, open)
  - `nix ps` (#15979, open; op 48 reserved)
  - `json-build-result` (#16995)
- **Kept downstream**:
  - parallel eval and fibers, lazy trees, flake schemas, wasm, baked derivations
  - nario, `nix serve`, ECDSA/ML-DSA, OTel, Sentry, the SQLite tarball cache
  - named activities and stringly results, op 50
- **Friction** (factual): a 2024 governance dispute; objections to the "3.0" framing and to "soft fork" divergence; Determinate's installer dropped upstream Nix (default since 2025-11); third-party tools (e.g. nix-eval-jobs) that work with upstream but not DetNix. Divergence regularly bites DetNix itself:
  - issue #533: ssh-ng 66× slower against upstream daemons
  - #704: DetNix clients aborted against upstream 2.34+
  - #390: cache file-name collision
  - #821: result type 109/110 collision
  - issue #659: activity type 10113 broke nix-output-monitor and Hydra/harmonia
  - #857: `flake show --json` incompatible

### 5.2 What an ekabuild daemon must tolerate from DetNix peers

| Area | Divergence | Required behaviour |
|---|---|---|
| Handshake | DetNix clients offer 7 extra feature strings | Intersect as usual. Advertise only what you implement. Unknown strings are harmless. |
| `open-telemetry` | If advertised, **one extra string after the handshake and one after every opcode** | Don't advertise it unless you read them. Otherwise the stream desynchronises. |
| `provenance` | Extra string in every `UnkeyedValidPathInfo`, `AddToStore` and `AddToStoreNar` | Same rule. If implemented, store the JSON opaquely. |
| Ops 48 and 50 | DetNix-only (upstream reserves them) | Never reuse 48–50 for anything else. Implement 49 and 50; implement 48 with authz. |
| Missing `AddTempRoots` | DetNix `nix copy` **skips remote temp roots** on daemons without op 49 | Implement op 49, or accept a GC race during DetNix copies. |
| BuildResult status | DetNix daemons emit **16 (Cancelled)**; readers accept 15 and 16 | As a daemon, emit only 0–14 (use 9 `MiscFailure` for cancelled). As a client of a DetNix builder, accept 15 and 16. |
| Activities and results | DetNix daemons send type 10113 (`actStringly`) to clients without `named-activities`. Field type 2 (JSON) and `STDERR_*_STRINGLY` appear only when negotiated. | As a client (build hook to a DetNix remote), accept unknown activity and result types. |
| Access-denied magic | `0xab9a9ff0` instead of `WORKER_MAGIC_2` | Optional to send; harmless. |
| Baked derivations | `builtin:substitute`, platform `builtin`, arbitrary IA output paths | Reject cleanly ("unsupported derivation type"), or implement as "substitute only". Never build it, and never accept its output paths without signature-checked substitution. |
| WASI derivations | `system = "wasm32-wasip1"` is always "local" in DetNix | Report platform unsupported unless implemented. |
| Signatures | `trusted-public-keys` and `Sig:` may contain ECDSA-P384 or ML-DSA keys and signatures (DER, about 6 KB base64) | Parse or ignore with a warning (as upstream 2.37 does). No length limits that would reject them. |
| nix.conf | DetNix-only keys: `lazy-trees`, `lazy-locks`, `eval-cores`, `eval-max-fibers`, `otlp*`, `session-id`, `build-provenance-tags`, `host-name`, `nix-219-compat`. Experimental features `provenance`, `baked-derivations`, `wasm-derivations`, `wasm-builtin`, `parallel-eval`, `build-time-fetch-tree`. `flakes` and `nix-command` are no longer features in DetNix but still appear in managed configs. | Warn and ignore. Never fail on an unknown key or feature. |
| `SetOptions` | Untrusted clients may set `session-id` | Ignore or accept. |
| On-disk DB | `ValidPaths.provenance` column; `SchemaMigrations` row `20241024-provenance`; `drop-redundant-indexreferrer`; schema stays 10 | If ekabuild imports an existing `/nix/var/nix/db`, ignore extra columns and preserve provenance. |
| On-disk state | `/nix/var/nix/active-builds/<pid>-<n>` (locked JSON); temp-roots files named `pid\|rand<<22` (not a PID); `<store path>.unpacked` markers in the store dir | Temp-roots readers must not assume a filename is a PID, and must lock-test every file. GC must delete stray `.unpacked` entries; they look like store paths with name suffix `.unpacked`. |
| Per-user caches | `binary-cache-detsys-v4.sqlite`, `tarball-cache-detsys-v1.sqlite` | Separate file names, so no conflict. Namespace ekabuild's own files the same way. |
| determinate-nixd host | Owns `nix.conf`; launches the daemon with `LISTEN_FDS` and `--option json-log-path`; runs `nix store gc --max` | See §3.9. |

---

## 6. Top recommendations for ekabuild

1. **Implement `AddTempRoots` (op 49) and `QueryPathInfos` (op 50) on the server, and treat opcodes 48–50 as allocated.** These give DetNix clients GC-safe, round-trip-free copies and closure queries (119.7s → 2.0s on high-latency links). Never hold a pooled connection while running a per-result callback (#776).
2. **Make `AddMultipleToStore` (op 44) a pipelined, batch-committed ingest.** Parse the framed stream, chunk and hash concurrently, then register all paths valid in one metadata transaction. Upstream and DetNix daemons both process op 44 sequentially, so this beats both. It also serves DetNix's async path writer bursts (#861 shows the same direction).
3. **Adopt DetNix's GC design and race fixes as requirements:**
   - stop marking at alive paths
   - don't hold locks while computing closures
   - clear caches at GC start
   - temp roots before validity checks, for the whole "materialise then use" lifetime
   - `O_EXCL` temp-root files that are safe across PID namespaces
   - stream GC progress
   - explain why a path can't be deleted, censoring PIDs for untrusted clients

   Consider background deletion through a trash area (#756), which maps naturally onto chunk GC.
4. **Never emit BuildResult status 15 or 16; accept them as a client.** Gate every new message or type behind a negotiated feature. DetNix's own history (10113, 109/110, #533, #704) shows the cost of not doing so.
5. **Expose active builds (op 48, JSON-compatible with `nix ps`)**, with cgroup RSS (`anon + file_mapped`) and CPU stats, restricted to trusted users or the caller's own builds. In Rust, keep the state in memory rather than in lock files, unless several daemon processes must cooperate.
6. **Use cgroups well:** create builders with `clone3(CLONE_INTO_CGROUP)`, delegate the `cpu,memory,io,pids` controllers, and plan for a `json-build-result` with `resourceUsage` (#851 / upstream #16995). Consider a single-threaded spawner process for builder start (#742). Refuse UID/GID-0 build users. Drain builder output continuously (#797).
7. **Store an opaque, extensible metadata blob per path, with an unbounded signature list.** This lets provenance (JSON, unknown types preserved) and ML-DSA or ECDSA signatures round-trip through `nix copy` and substitution. Implement the `provenance` and `versionedAddToStoreMultiple` features once that exists. Treat provenance as unsigned.
8. **Observability first-class:**
   - `tracing` spans mapped to named activities with OTel-style keys (`nix.store.path`, `error.type`, `nix.build.result`)
   - an OTLP exporter configured only by the daemon's own config, never by clients
   - a server-side `open-telemetry` feature (just two extra string reads)
   - a `json-log-path`-style UDS sink with session IDs

   Log sinks must never fail an operation: lossy UTF-8, survive EPIPE.
9. **Substitution robustness:**
   - a bounded transfer queue whose wait time doesn't count toward the timeout
   - resume, or restart-and-discard
   - treat HTTP 416 at `offset == size` as complete
   - never cache 401/407 as "missing"
   - de-duplicate concurrent fetches of one path, with a visible "waiting for lock"
   - skip a substituter whose narinfo has a bad `CA`
   - verify NAR hash and size before publishing to a cache
   - keep unknown `nix-cache-info` fields
   - re-read rotating netrc credentials

   Avoid SSH connection pools larger than the server's `MaxSessions`.
10. **Use DetNix's SQLite tarball cache as the closest prior art for the block store, but improve on it:**
    - keep: commit the "blob/tree complete" row last; reuse chunks after an interrupted import; per-thread zstd contexts; compress only when smaller
    - change: use content-defined chunks instead of fixed 1 MiB so that deduplication and nario-style deltas (#674) come for free, and plan GC from day one (the cache has none)
11. **Expose a materialised POSIX `/nix/store` view, with reflink or `copy_file_range` materialisation and streaming writeback.** External builders, including the macOS Linux VM over virtio-fs, sandboxes and users all expect real files. Strip xattrs and ACLs at registration (#801).
12. **Support external builders as the extension point for VM, emulation and remote-isolation backends.** The contract is upstream and stable. Make baked derivations (`builtin:substitute`) and `wasm32-wasip1` explicit "unsupported" errors at first. Reconsider baked derivations later as an "outputs must be substituted" fast path.
13. **Be deployable under determinate-nixd as well as on its own.** That means:
    - honour `LISTEN_FDS`/`LISTEN_FDNAMES` and `--option json-log-path`
    - emit internal-json with type `10114` build results
    - tolerate the managed `nix.conf` (unknown keys are warnings)
    - support `nix store gc --max`

    Separately, a determinate-nixd-like Rust control plane (HTTP over UDS plus SSE events) is a good model for ekabuild's own admin API. Ship it with built-in, store-aware GC policy instead of an external disk-pressure loop.
14. **Port the small hardening fixes:**
    - `WORKER_MAGIC_ACCESS_DENIED`
    - `RLIMIT_NOFILE` raised to the hard limit
    - SIGXFSZ ignored (and restored for children)
    - thread-safe NSS lookups
    - EXDEV fallback on overlayfs
    - no-throw handling of corrupt metadata (self-references, bad CA)
    - `nix-store --verify` that rechecks the disk before unregistering
    - namespaced cache and DB file names
15. **Avoid:** in-process crash reporters in the daemon; ungated wire or log type changes; large default SSH connection pools; per-path round trips for temp roots on high-latency links; and a store design that can't record per-path metadata beyond what is signed.

---

## Sources

**Code**
- `/tmp/ekabuild-src/nix-src`: DeterminateSystems/nix-src @ `1064a64498a589f4de1b613157d0ac1b6d43c472` (2026-12-18); `.version` 2.36.1, `.version-determinate` 3.25.0.
- `/tmp/ekabuild-src/det-diff/nix-2.36.1`: NixOS/nix tag `2.36.1`, the diff base. The libstore diff is saved in `det-diff/libstore.diff` and `libstore-full.diff`.
- `/tmp/ekabuild-src/nix`: NixOS/nix master (2.37.0), for the upstream status of ops 48–50, `rl-next/ignore-unsupported-trusted-public-keys.md` and `rl-2.33.md` ("Upstreamed from Determinate Nix").
- Release notes: `nix-src/doc/manual/source/release-notes-determinate/*.md` (3.0.0–3.25.0, plus `changes.md`).
- `nix-src/.claude/skills/upstream/SKILL.md` (upstreaming process); `nix-src/README.md`.

**GitHub** (read only)
- All issues and PRs of DeterminateSystems/nix-src, via `gh issue list`/`gh pr list` and per-item `gh pr view`. Scratch files are in `/tmp/ekabuild-src/det-diff/gh/`.
- NixOS/nix PRs #6530, #10938, #11749, #13003, #13225, #13251, #14145, #15979, #16113, #16995.
- DeterminateSystems/determinate (`flake.nix`, `modules/nixos.nix`, `modules/nix-darwin/*`).
- DeterminateSystems/nix-installer (`configure_determinate_nixd_init_service/*`, `place_nix_configuration.rs`, macOS volume actions, selinux `.fc`; issues #1669, #1465, #1396).
- DeterminateSystems/fh (`src/dnixd.rs`), magic-nix-cache, nix-installer-action (`src/events.ts`), and the detsys-ids-client README.

**Web**
- docs.determinate.systems:
  - `/`, `/determinate-nix/`, `/determinate-nix/determinate-nixd/`, `/determinate-nix/native-linux-builder/`, `/troubleshooting/native-linux-builder/`
  - `/determinate-nix/provenance/`, `/determinate-nix/opentelemetry/`, `/determinate-nix/lazy-trees/`, `/determinate-nix/parallel-eval/`, `/determinate-nix/best-practices/`
  - `/guides/{post-build-events,telemetry,migrating-from-upstream-nix,odds-and-ends,allowlist-configuration,mdm,log-in-with-aws-sts,determinate-ci}/`
  - `/flakehub/{cache,concepts/authentication,store-paths}/`
- manual.determinate.systems: `command-ref/conf-file.html`, `release-notes-determinate/changes.html`, `protocols/json/provenance.html`.
- determinate.systems/blog:
  - `announcing-determinate-nix`, `determinate-nix-30`
  - changelogs `030`, `331`, `352`, `362`, `384`, `390`, `3140`, `3-21-8`, `3-24-1`, `3-24-5`
  - `native-linux-builder-ga`, `determinate-nix-cnsa-stable`, `sentry`, `zscaler-macos-and-nix-on-corporate-networks`
  - `determinate-nix-recap`, `installer-dropping-upstream`, `determinate-nix-future`, `on-community-in-nix`
- Community: wiki.nixos.org/wiki/Determinate_Nix, lobste.rs/s/t0ange, news.ycombinator.com/item?id=41927286, discourse.nixos.org/t/determinate-nix-3-0/61202.
- install.determinate.systems: `determinate-nix/stable/fallback-paths.nix`, and the `determinate-nixd/tag/v3.25.0/{x86_64-linux,macOS}` binaries. These were inspected with `strings` only and never executed; they are in `/tmp/ekabuild-src/det-diff/web/dnixd-bin/`.
