# ekabuild: Rust crate stack survey

*Compiled 2026-12-21. Research only; nothing was built or run.*

## How this was checked

- **Licences and versions** come from the crates.io API: the `license` field of the newest published version, the latest version and its date, and total downloads. The GitHub API (read-only) gave repo licence, last push and archived status. Data was fetched 2026-12-21.
- **Code facts** come from local checkouts:
  - harmonia `f97ec1c` (2026-12-20) and snix `a05e4a25`;
  - ekapkgs-cli, casita and NixOS/nix;
  - crate sources already in `~/.cargo/registry` (rustix 1.1.6, tokio 1.54, fuser 0.15, fastcdc 3.2);
  - single files read from GitHub with `gh api` (manifests, READMEs, changelogs).
- **Marks:** **[inf]** means an inference, and **[unverified]** means from memory and not checked here. Anything unmarked was observed in the sources above.
- **Licence policy** (Decision 11): the project is MIT/Apache-2.0. Any permissive dep is fine, including Apache-2.0-only, BSD, ISC, CC0, Unlicense and Zlib. Flags used below:
  - ⚠MPL: allowed only as an unmodified dependency.
  - ⛔ marks GPL, LGPL or EUPL-only code; reuse is excluded.
  - External *programs* such as pasta, OpenSSH and newuidmap are invoked, not linked, so their licences don't propagate.
- casita's `deny.toml` (MIT, Apache variants, BSD, BSL, CC0, ISC, MPL, Unicode, Zlib, plus CDLA for webpki-roots) is a good starting point for ekabuild's `cargo-deny` policy. **Remove MPL-2.0 from `allow`** and grant it per crate instead.

---

## 1. Async runtime and IPC

| Candidate | Licence | Latest | Maturity | unsafe/FFI | Fit |
|---|---|---|---|---|---|
| `tokio` | MIT | 1.55.0 (2026-12-20) | De facto standard | Internal only | Runtime, `UnixListener`, `process`, `AsyncFd`. `UnixStream::peer_cred()` returns `UCred{uid,gid,pid}` (seen in 1.54 source) |
| `tokio-util` | MIT | 0.7.20 (2026-10) | Mature | none | `codec`, `CancellationToken`, `TaskTracker` for session shutdown |
| `rustix` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.1.7 (2026-12-22) | Mature (Bytecode Alliance; used by std-adjacent crates) | Raw syscalls via `linux_raw`, no libc | `net::sockopt::socket_peercred`, `sendmsg`/`recvmsg` with `SendAncillaryMessage::ScmRights` / `ScmCredentials` and `cmsg_space!`. Pairs with `AsyncFd`/`UnixStream::try_io` |
| `nix` (crate) | MIT | 0.32.0 (2026-11) | Mature | libc | `sendmsg` with `ControlMessage::ScmRights`. API churns every release; harmonia already uses it |
| `sendfd` | Apache-2.0 OR BSD-3-Clause | 0.4.5 (2026-09) | Small, stable | libc | `SendWithFd`/`RecvWithFd`, with a tokio feature **[unverified]** |
| `passfd` | MIT | 0.1.6 (2023) | Stale | libc | Skip |
| `uds` | Apache-2.0 OR MIT | 0.4.2 (2023) | Stale | libc | Skip |
| `tokio-seqpacket` | BSD-2-Clause | 0.9.1 (2026-08) | Small | libc | Only for internal helper channels with message boundaries |
| `listenfd` / `sd-notify` | Apache-2.0 / MIT OR Apache-2.0 | 1.0.2 (2025) / 0.5.0 (2026-03) | Stable | none | Socket activation (`nix-daemon.socket`-style) plus `READY=1`/watchdog |

**Notes:**
- **Peer credentials.**
  - `SO_PEERCRED` is all CppNix uses for `trusted-users`/`allowed-users`. The pid it returns is racy.
  - `SO_PEERPIDFD` (Linux 6.5) gives a race-free pidfd for the "who is building" API. rustix 1.1.6 has no wrapper (grep found only `socket_peercred`), so use one `getsockopt` through `libc` (~20 lines).
- **`SCM_RIGHTS`.**
  - The worker protocol never passes fds. ekabuild needs them only internally:
    - the daemon ⇄ privileged/sandbox-helper split (see the privilege-model doc);
    - handing build-dir dirfds, pidfds, netns fds and pasta sockets around.
  - std's ancillary-data API is still unstable **[unverified]**.
  - Write a ~100-line `AsyncFd` wrapper over `rustix::net::{sendmsg,recvmsg}` that:
    - sets `RecvFlags::CMSG_CLOEXEC`;
    - treats a truncated cmsg (`MSG_CTRUNC`) as a hard error, because leaked fds are a sandbox escape vector.
- **Blocking work** (SQLite, hashing, `fsync`) goes on dedicated threads (`spawn_blocking` or a rayon pool), never on the reactor. This is README rec. 13.
- **io_uring** (`io-uring` 0.7, MIT/Apache) is a later optimisation for the materialiser. `tokio-uring` is stale (2024-05). **Don't start with it.**

**Recommendation:**
- `tokio` (multi-thread) + `tokio-util` + `rustix` (features `net`, `fs`, `process`, `mount`, `thread`, `pty`).
- A small in-house `fdpass` module rather than `sendfd`/`nix`, so that all syscall wrappers come from one crate.
- `sd-notify`, plus either `listenfd` or a 30-line hand-rolled `LISTEN_FDS` parser.

---

## 2. Nix formats

### 2.1 Candidates

| Candidate | Licence (verified) | Latest / activity | Coverage | unsafe | Fit |
|---|---|---|---|---|---|
| **harmonia** crates (git only, not on crates.io) | Workspace `license = "MIT"`. 20 source files carry `SPDX: EUPL-1.2 OR MIT` (code derived from griff/Nix.rs; LICENSE says "Harmonia uses the MIT license option"). **Choose MIT and keep both copyright notices** | v3.3.0 (2026-09), pushed 2026-12-20 | `-protocol` 9.0k LoC + `-protocol-derive` 2.4k: client + server framework, protocol **1.37–1.38 only** (`version.rs:16-19`). `-file-nar` 5.8k, `-store-path` 1.4k, `-store-aterm` 2.4k, `-store-derivation` 3.2k, `-store-nar-info` 0.9k, `-store-ref-scan` 0.5k, `-utils-base-encoding` (nix32) 0.6k, `-utils-hash` 2.5k, `-utils-signature` 0.6k, `-store-db` 1.7k, `-store-gc` 4.4k | Few `unsafe` (protocol 4, file-nar 4, utils-io 25, gc 11) | **Best protocol base.** Needs extending down to 1.18 and needs the server ops. Uses tokio, `nix` 0.32, `aws-lc-rs`, `ed25519-dalek` 3, `sha2` 0.11 |
| **Cachix `nix-archive`** | Apache-2.0 | 0.6.0 (2026-09-17) | Byte-exact NAR encode/decode, allocation-free event decoder, streaming fs encode, **streaming reference scanning**, dirfd restoration that resists symlink swaps, git hashing, raw-byte names | Uses `rustix`/`libc` for dirfd ops | **Best NAR codec.** casita depends on it. Pins `sha2` 0.10 (duplicate with 0.11) |
| **Cachix `nix-derivation`** | Apache-2.0 | 0.6.1 (2026-09-04) | ATerm + `DrvWithVersion` (dyn-drv), JSON v4, hashDerivationModulo, store paths, nix32, `DerivedPath`, structured attrs (`.attrs.json`/`.attrs.sh`), depth limit | `#![forbid(unsafe_code)]` | **Adopt.** Covers CA/dynamic derivations (Decision 14) |
| **Cachix `nix-narinfo`** | Apache-2.0 (the GitHub API says NOASSERTION; Cargo.toml says Apache-2.0) | 0.4.0 (2026-09-04) | Parse/validate/write narinfo, ed25519 fingerprints, `build-trace-v2` realisations, CA path reconstruction | safe **[inf]** | **Adopt** for substitution. Pins `ed25519-dalek` 2 (duplicate with 3) |
| `nix-compat` (snix) | ⛔ GPL-3.0-only (`snix/LICENSE`; crates.io placeholder 0.0.0-pre) | Active | Most complete set (wire, daemon, narinfo, drv, nixhash, nix_http) | — | **Excluded.** Read only for design. Don't copy code |
| gorgon `nix-daemon` | ⛔ EUPL-1.2 (crates.io) | 0.1.1 (2024-07); mibmo fork 2026-01 | Client + `DaemonProtocolAdapter`, protocol 1.35 | — | **Excluded** |
| Tweag `nix-remote` | MIT | 0.1.1 (2024-04), pushed 2025-07 | serde-declarative, protocol 34 only | — | Reference only |
| numtide `nix-wire` (git) | MIT | Pushed 2026-12-21 | Libraries `nix-wire` (async parser for handshake/ops/stderr) and `nix-wire-recording`, plus tools | — | Test-only (§10). Useful as an **independent decoder** to cross-check ekabuild's encoder |
| `nix-nar` (scvalex) | Apache-2.0 OR ⛔LGPL-2.1+ (take Apache) | 0.6.0 (2026-10) | NAR read/write | — | Superseded by `nix-archive` |
| `nix-base32` | Apache-2.0 | 0.2.0 (2024-08) | nix32 only | — | Fine, but `nix-derivation` already exports nix32 |
| `nix-hash` (notashelf) | ⛔ EUPL-1.2 | 0.1.0 | — | — | Excluded |
| `medium` | ⛔ EUPL-1.2 | 0.1.0 (2026-12-16) | Claims a protocol server | — | Excluded |
| ekapkgs-cli `ekapkgs-nix/src/nar.rs` | ⚠ MPL-2.0 declared; the user owns it | — | 907 lines | safe | Weaker than `nix-archive`: `String` names/targets (UTF-8 only), the in-memory parser skips padding checks and allows trailing data, `color_eyre` errors. **Don't port.** If wanted, relicense it first (the user can) |

### 2.2 What to take and what to write

- **NAR:** `nix-archive` (dep).
  - Add ekabuild's own strictness tests from README rec. 6 (sorted names, depth < 64 vs nix-archive's limit, name ≤ 255, zero padding). Check nix-archive's depth limit matches Nix's **[unverified]**.
  - The CAS ingest walker is in-house, built on nix-archive's event decoder: NAR events go to file blobs, FastCDC, BLAKE3 and SHA-256 in one pass.
- **Store paths, nix32, derivations, hashes:** `nix-derivation` (dep). harmonia's `-store-path` and `-utils-hash` are a fallback.
  - Pick **one** `StorePath`/`NixHash` type family. Mixing harmonia's and Cachix's types everywhere is the main integration cost **[inf]**.
- **narinfo, signatures, realisations:** `nix-narinfo` (dep).
- **Worker protocol:**
  1. Vendor-fork `harmonia-protocol` + `-protocol-derive` + `-utils-io` under MIT. Keep the copyright and Nix.rs notice, and the `EUPL-1.2 OR MIT` SPDX lines (we elect MIT).
  2. Rebase its types on the Cachix types.
  3. Extend it to protocol 1.18–1.38, feature negotiation, and error-before-startWork semantics.

  The alternative is writing it from scratch, about 6–8k lines **[inf]**. Forking saves the framing, stderr/logger and derive machinery. Pin a harmonia git rev and track it upstream.
- **db.sqlite reader** (read-only import and coexistence): adapt `harmonia-store-db` (MIT, 1.7k). **Do not use its `open_system` (`immutable=1`) against a live daemon** (§5.3).
- **Ref scanning:** use `nix-archive`'s streaming scanner. harmonia `-store-ref-scan` (MIT, 520 lines) is the fallback.

**Recommendation:** Cachix trio as crates.io deps; harmonia protocol as a vendored fork; nothing from snix, gorgon, medium or ekapkgs `nar.rs`.

---

## 3. Hashing and signatures

| Candidate | Licence | Latest | Maturity | unsafe/FFI | Fit |
|---|---|---|---|---|---|
| `blake3` | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | 1.8.9 (2026-12-01) | Reference implementation | SIMD asm/C via `cc` (the `pure` feature avoids it); `rayon` feature for `update_rayon` | CAS identity. Use `derive_key`/keyed mode for domain separation |
| `bao-tree` (n0) | MIT OR Apache-2.0 | 0.17.0 (2026-10-22) | Active; used by iroh-blobs | safe **[inf]** | **Verified streaming with chunk groups** (smaller outboards) and range queries. casita uses it |
| `bao` | CC0-1.0 OR Apache-2.0 | 0.13.1 (2025-04) | Maintenance mode | — | Reference encoding; no chunk groups |
| `abao` | CC0 OR Apache | 0.2.0 (2023) | Stale | — | Skip |
| `sha2` (RustCrypto) | MIT OR Apache-2.0 | 0.11.3 (2026-11-30) | Mature | Intrinsics with runtime CPU detection; uses SHA-NI/ARMv8 SHA when present **[unverified for 0.11 details]** | NAR hash (SHA-256), SHA-512 for legacy CA |
| `aws-lc-rs` | ISC AND (Apache-2.0 OR ISC); `aws-lc-sys` is ISC/Apache/MIT/BSD-3 | 1.20.0 (2026-12) | Mature | Large C/asm FFI, cmake build | Fastest SHA-256 **[inf]**; harmonia uses it. Heavy build |
| `ring` | Apache-2.0 AND ISC | 0.17.14 (**2025-03**) | Slowing releases | C/asm | Avoid as a direct dep |
| `sha1`, `md-5` (RustCrypto) | MIT OR Apache-2.0 | 0.11.0 / 0.11.0 | Mature | none | Legacy flat-hash FODs (`md5:`, `sha1:`), git hashing |
| `ed25519-dalek` | BSD-3-Clause | 3.0.0 (2026-07) | Mature | none | narinfo signatures, build-trace signing. harmonia uses 3, `nix-narinfo` uses 2 |
| `data-encoding` | MIT | 2.11.1 | Mature | none | hex/base64/SRI |
| nix32 | in `nix-derivation`, `harmonia-utils-base-encoding`, `nix-base32` | — | — | — | Nix base32 isn't standard RFC 4648 (reversed bit order), so generic encoders don't fit it **[inf]** |

**Notes:**
- **Benchmark SHA-256 first.** It was 39% of CPU in a profiled `nix copy`. Benchmark `sha2` 0.11 against `aws-lc-rs` on the target CPUs before adding aws-lc.
  - Hash once per NAR in the same pass as BLAKE3, using two hashers fed from one buffer.
  - Parallelise across files with rayon. SHA-256 itself is serial; BLAKE3 is internally parallel.
- **Version skew is tolerable.** Cachix crates pull `sha2` 0.10 and `ed25519-dalek` 2 alongside harmonia's 0.11/3: two copies, compile time only.

**Recommendation:**
- `blake3` (features `rayon`, `mmap` optional), `bao-tree`, `sha2`, `sha1`, `md-5`, `ed25519-dalek` 3, `data-encoding`.
- `aws-lc-rs` only behind a feature, if benchmarks justify it.
- nix32 comes from `nix-derivation`.

---

## 4. Chunking and compression

| Candidate | Licence | Latest | Maturity | unsafe/FFI | Fit |
|---|---|---|---|---|---|
| `fastcdc` | MIT | 5.0.0 (2026-08-22); unreleased 30–60% x86 speed-up on master | Mature, single maintainer | safe | `fastcdc::v2020::{FastCDC, StreamCDC, AsyncStreamCDC}`, plus `rechunk` (5.0) |
| `zstd` / `zstd-safe` / `zstd-sys` | BSD-3-Clause (+BSD-2 for zstd-sys) | 0.14.5 / 8.4 / 2.2.0+zstd.1.6.0 (2026-11) | Mature | C libzstd (bundled or pkg-config) | Per-chunk compression, levels 1–19, dictionaries, `zstdmt` |
| `ruzstd` | MIT | 0.9.1 (2026-10) | Decoder mature | pure Rust | **Encoder only does "Fastest" (≈ level 1)**; Default and above are unimplemented (README). Decode-only use |
| `zeekstd` | BSD-2-Clause | 0.6.3 (2026-10); pushed 2026-12 | Active, fuzzed | via `zstd-safe` | Zstandard **Seekable Format** read/write. For multi-frame blobs/NARs with random access |
| `zstd-seekable` | BSD-3-Clause | 0.1.23 (**2023**) | Stale | C contrib | Skip |
| `async-compression` | MIT OR Apache-2.0 | 0.4.54 | Mature | wraps the codecs | Streaming decode of substituted NARs |
| `liblzma` / `xz2` | MIT OR Apache-2.0 | 0.4.9 (2026-10) / 0.1.7 (2022, stale) | `liblzma` is the maintained fork | C liblzma (0BSD) | `.nar.xz` (default cache.nixos.org compression) |
| `bzip2` | MIT OR Apache-2.0 | 0.6.1 | Trifecta (pure-Rust `libbz2-rs-sys` backend) **[unverified default]** | — | Nix build-log layout (`.bz2`) and `.nar.bz2` |
| `brotli`, `flate2` | BSD-3 AND MIT / MIT OR Apache | 9.1.6 / 1.1.11 | Mature | pure Rust | `br`/gzip cache compression |

**Notes:**
- **fastcdc cut-point stability is a real risk.**
  - 4.0.0 silently changed cut points for non-power-of-two `avg_size`; 4.0.1 reverted it.
  - 5.0.0 changed `AsyncStreamCDC` masks for non-power-of-two sizes, and the tail-chunk hash. It also now requires **even** sizes.
  - Mitigation: use power-of-two sizes only, pin `=5.0.x`, and keep a golden-vector test of cut points in the repo. Peers must agree on boundaries for dedup, though not for correctness.
  - Use only the cut offsets, never fastcdc's internal gear hash, as identity. BLAKE3 is the identity.
  - Version alignment: ekapkgs-cli and the dedup tool use 3.2; casita uses 5. With power-of-two sizes their cut points match.
- **Per-chunk zstd** (the CAS design) doesn't need the seekable format: every chunk is its own frame. `zeekstd` is only for serving byte ranges of large whole objects (NAR export, HTTP range on cold blobs).
- Use `zstd` with bundled libzstd. A C dependency is acceptable, and the Nix closure already ships zstd.

**Recommendation:** `fastcdc =5.0` (v2020), `zstd` 0.14, `zeekstd` (optional), `async-compression` (xz/zstd/bzip2/brotli/gzip features), `liblzma`, `bzip2`.

---

## 5. Metadata store

### 5.1 Candidates

| Candidate | Licence | Latest / cadence | Model | unsafe/FFI | Crash safety | Backup | Fit for ekabuild |
|---|---|---|---|---|---|---|---|
| **SQLite via `rusqlite` (`bundled`)** | MIT; SQLite is public domain | 0.44.0 (2026-12-10). Frequent semver bumps (0.39→0.44 in 2026) but small API changes | Relational, WAL, 1 writer + N readers | C FFI (`libsqlite3-sys`, MIT) | Excellent (decades) | **Online backup API** (`backup` feature), `VACUUM INTO` | Graph queries (referrers, recursive-CTE closures), ad-hoc debugging with `sqlite3`, migrations, ekapkgs production experience. Chunk rows: `WITHOUT ROWID` with 32-byte keys holds millions fine **[inf]** |
| `rusqlite_migration` | Apache-2.0 | 2.9.0 (2026-11) | `user_version`-based | — | — | — | Simple migrations. Or ~100 lines in-house |
| `sqlx` (sqlite) | MIT OR Apache-2.0 | 0.9.1 | Async facade over the same C SQLite on worker threads | FFI | same | same | Compile-time-checked SQL, but extra machinery. rusqlite on dedicated threads is simpler |
| `redb` | MIT OR Apache-2.0 | 5.0.1 (2026-12-02). **Majors: 2 (2024-03), 3 (2025-08), 4 (2026-04), 5 (2026-11)** | Copy-on-write B-tree KV, MVCC, single writer | pure Rust | Good (checksummed, repair on open) | No dedicated online backup **[inf]**; savepoints, compaction | snix uses it. Fast pure-Rust KV, but **5.0 changed `Option<&str>` encoding and can "silently misread existing tables" for custom `Value` impls** (CHANGELOG). Churn is too high for an on-disk format we own long term |
| `fjall` | MIT OR Apache-2.0 | 3.1.13 (2026-10); majors 1→2→3 within 2 years | LSM, keyspaces, cross-keyspace atomic batches, transactions | pure Rust | Journal + recovery | Snapshot/checkpoint **[unverified]** | Best write throughput for an append-heavy chunk index **[inf]**. No SQL, so the graph needs hand-built indexes |
| `heed` (LMDB) | MIT; LMDB is OpenLDAP Public License (permissive) | 0.23.1 (2026-10) | mmap B+tree, 1 writer + lock-free readers | C FFI (LMDB) | Excellent | `copy_to_file` / `mdb_env_copy` | Fast reads. Fixed map size, and long readers block page reuse. Raw KV |
| `sled` | MIT OR Apache-2.0 | **1.0.0-alpha.124 (2024-10)**; last stable 0.34.7 (2021); repo pushed 2026-04 | — | — | Historically weak | — | **Do not use.** Effectively abandoned rewrite |
| `turso` (ex-limbo) | MIT | **0.9.0-pre.10** (2026-12-14); 151 versions, a minor every 1–2 months | SQLite-compatible engine rewritten in Rust | pure Rust | Pre-release; MVCC experimental **[inf]** | — | **casita's risk** (pins `=0.9.0-pre.9`). Rejected per README rec. 11 |
| `libsql` | MIT | 0.10.0 | SQLite C fork | FFI | = SQLite | = SQLite | No benefit over upstream SQLite for a local daemon |

### 5.2 Recommendation for ekabuild's own DB

**Use SQLite (`rusqlite`, `bundled`) as the single transactional metadata store:**
- paths, references, derivers, realisations, the path → root-tree mapping, directory/file/chunk tables, pack locations, GC epochs, build history;
- one file, or two attached files (paths, CAS) if checkpoint contention shows up **[inf]**.

**Concurrency:**
- one **writer thread** owning the write connection, fed by a channel, which batches small transactions;
- a pool of read connections (`r2d2_sqlite` 0.38 or `deadpool-sqlite` 0.15, or ~80 lines hand-rolled).

**Pragmas:**
- `journal_mode=WAL`, `synchronous=NORMAL` (Nix's own choice, `local-store.cc:546-551`; WAL+NORMAL is consistent after a crash and may lose only the last commits);
- `foreign_keys=ON`, `temp_store=MEMORY`, a large `cache_size`, `mmap_size`;
- periodic `wal_checkpoint(TRUNCATE)` (README rec. 11).

**Durability ordering:** fsync chunk/pack files → commit metadata. A lost commit then leaves only orphans, which the orphan sweep reclaims.

**GC:** never mark inside SQL. Load the reference graph into memory (`Vec<u32>` CSR plus `roaring` bitmaps, MIT/Apache) and mark there. Sweep in batched delete transactions.

**Escape hatch:** keep the **chunk index** behind a trait. If ingest benchmarks show SQLite write amplification is the bottleneck at hundreds of millions of chunks, move only that table to `fjall`. The path graph stays relational.

**Schema migration:** `PRAGMA user_version` + `rusqlite_migration`, run inside one exclusive transaction at startup. Take a pre-migration copy with the backup API.

**Online backup:** `rusqlite::backup::Backup` (incremental pages, coexists with writers) or `VACUUM INTO`.

### 5.3 Reading Nix's `db.sqlite` read-only alongside a live nix-daemon

Facts from `nix/src/libstore`:
- `sqlite.cc:98-107`: Nix opens `file:<path>?immutable=0|1` with `SQLITE_OPEN_READWRITE|CREATE` normally, or `READONLY` + `immutable=1` for read-only stores. The VFS is `unix-dotfile` when WAL is off.
- `local-store.cc:555`: WAL is the default (`use-sqlite-wal`, off only on WSL1).
- `local-store.cc:256-279`: a shared `flock` on `db/big-lock` is held for the store's lifetime. An exclusive lock is taken only for schema upgrades.
- `sqlite.cc:113`: busy timeout is 1 h.

Rules for ekabuild (SQLite semantics from its docs, from memory, **[unverified]** where noted):

1. **Live reads:**
   - Open with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_URI` on `file:/nix/var/nix/db/db.sqlite?mode=ro`, **without `immutable`**. This is harmonia's `open_readonly`.
   - The connection takes normal shared locks and reads the WAL index, so it sees the daemon's committed transactions. That still means mmapping and locking `db.sqlite-shm`, which is not a DB modification.
   - As root, `-wal`/`-shm` are accessible. For an unprivileged reader, SQLite ≥ 3.22 can open read-only WAL DBs when `-wal`/`-shm` exist **[unverified]**.
2. **Add `PRAGMA query_only=1`.** Never issue `journal_mode`, `wal_checkpoint` or `VACUUM` on that connection: changing journal mode is a write.
3. **Keep read transactions short.** A long reader pins its WAL snapshot, which stops nix-daemon's checkpoints from completing and makes its `-wal` grow **[inf from WAL semantics]**.
4. **Take a shared `flock` on `db/big-lock`** while reading, exactly as Nix clients do. This blocks a concurrent schema upgrade without blocking the daemon.
5. **Never use `immutable=1` against a live DB.**
   - It disables locking and change detection, so SQLite may return stale, torn or `SQLITE_CORRUPT` results. Whether WAL frames are even consulted is **[unverified]**.
   - harmonia's `StoreDb::open_system` does exactly this (`harmonia-store-db/src/connection.rs:46`). Don't copy that default.
   - `immutable=1` is fine only on a private snapshot, or when no Nix process is running (coexistence detection: Decision 12).
6. **Bulk import/migration:** read through the backup API from a `mode=ro` connection into a private file, then import from the snapshot. That gives a consistent point-in-time view in one pass.
7. **Schema:** check `/nix/var/nix/db/schema` (expect `10`) and the presence of the `Realisations`/`BuildTraceV2` tables before trusting the layout.

---

## 6. Linux sandboxing

### 6.1 Syscall layer and path safety

| Candidate | Licence | Latest | unsafe/FFI | Coverage (checked in rustix 1.1.6 source) | Fit |
|---|---|---|---|---|---|
| `rustix` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.1.7 | Raw syscalls | Has: `openat2` (+`ResolveFlags`), `fsopen`/`fsconfig_*`/`fsmount`/`move_mount`/`open_tree`, `pivot_root`, `chroot`, `unshare`, `setns`, `pidfd_open`/`pidfd_send_signal`/`pidfd_getfd`, `waitid` (pidfd), `ioctl_ficlone`, `copy_file_range`, `statx`, `flock`, `set_no_new_privs`, `set_parent_process_death_signal`, `set_thread_res_{u,g}id`, `set_thread_groups`, capabilities, `openpt`/`grantpt`, `ioctl_tiocsctty`, `sethostname`, `setrlimit`, `memfd_create`, `syncfs`. **Missing:** `clone3` and `mount_setattr` (both in `not_implemented.rs`), `personality`, `SO_PEERPIDFD` | **Primary syscall layer** |
| `nix` (crate) | MIT | 0.32.0 | libc | Broad. Has `personality` and the old `clone`. API churn each release | Secondary only. Avoid two overlapping layers |
| `libc` | MIT OR Apache-2.0 | 0.2.x stable (1.0 is alpha) | FFI | Everything, raw | For `clone3`, `mount_setattr`, `personality(ADDR_NO_RANDOMIZE)`, `SO_PEERPIDFD`, seccomp `prctl` |
| `cap-std` / `cap-fs-ext` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 4.0.3 (2026-08) | via rustix | `Dir` capability API; uses `openat2(RESOLVE_BENEATH)` on Linux with a manual fallback **[unverified detail]** | Good ergonomic layer for build-dir and output handling (README rec. 14) |
| `openat2` crate | MIT | 0.1.2 (2021) | — | — | Stale; rustix covers it |
| `pathrs` (libpathrs, cyphar) | ⚠ MPL-2.0 OR ⛔LGPL-3.0+ | 0.2.7 (2026-11) | — | Hardened resolution, procfs safety | Best-in-class, but MPL. Usable only unmodified. Prefer `cap-std` + `openat2`; borrow ideas (safe `/proc` access via `fsopen("proc")` + `RESOLVE_NO_XDEV`) |

### 6.2 Seccomp and Landlock

| Candidate | Licence | Latest | FFI | Fit |
|---|---|---|---|---|
| `landlock` | MIT OR Apache-2.0 | 0.4.8 (2026-11-20); active (landlock-lsm org) | none (raw syscalls) | **Use.** ABI negotiation with best-effort compatibility. Scopes (ABI 6: abstract unix socket, signal) **[unverified exact version]**. Matches Nix's `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` |
| `libseccomp` (+`-sys`) | Crate MIT OR Apache-2.0; **links C libseccomp, ⛔LGPL-2.1** | 0.4.0 (2025-04) | C FFI | What Nix uses. Multi-arch filters (`x86`+`x32` on x86_64, `arm` on aarch64), arg comparisons. LGPL is OK dynamically linked, but it's a licence flag and a C dependency |
| `seccompiler` | Apache-2.0 OR BSD-3-Clause | 0.5.0 (2025-03). **GitHub repo archived; code moved to the rust-vmm monorepo** | none | Pure-Rust BPF compiler with `MaskedEq` arg conditions. Targets x86_64/aarch64/riscv64 only, with an arch-validation preamble that kills on a foreign arch **[inf from Firecracker's design; verify]**. That would **kill i686 builds on x86_64 hosts**, which Nix supports via the extra arch |
| `syscallz` | MIT/Apache-2.0 | 0.17.0 (2023) | links libseccomp | Stale |
| `extrasafe` | MIT | 0.5.1 (2024) | seccompiler + landlock | Opinionated app sandbox; not a fit |
| `seccomp-stream` | MIT | 0.2.1 (2024) | — | tokio adapter for `SECCOMP_USER_NOTIF`. Interesting later for a builder-RPC (RFC 203) |

**Recommendation:**
- `landlock`.
- An **in-house cBPF generator** (~400–600 lines). It covers:
  - arch checks for `AUDIT_ARCH_X86_64` + `I386` (+ the x32 bit) and `AARCH64` + `ARM`;
  - per-arch syscall-number tables;
  - Nix's exact rule set: the `S_ISUID|S_ISGID` mask on `chmod`/`fchmod`/`fchmodat`/`fchmodat2`, `ENOTSUP` for the `*xattr` families, and NNP.
- Install it with `prctl(PR_SET_SECCOMP)` / `seccomp(SECCOMP_SET_MODE_FILTER)` via libc.
- Test it against libseccomp-generated filters as a dev-only oracle (not distributed), and with `seccomp-tools`-style disassembly goldens.
- Fallback if time-pressed: the `libseccomp` crate, dynamically linked (LGPL flag).

### 6.3 Namespaces, clone3, mount API, pidfd

- **clone3 with `CLONE_INTO_CGROUP | CLONE_PIDFD | CLONE_NEW{USER,NS,PID,NET,IPC,UTS,CGROUP}`:**
  - No crate wraps this safely. rustix doesn't implement it, and `nix` exposes only legacy `clone`.
  - Hand-roll it with `libc::syscall(SYS_clone3, &clone_args, size)`. The child must only call async-signal-safe raw syscalls, then `execve` a dedicated **`ekabuild-sandbox` helper binary**. The helper is single-threaded and does the mount/pivot/uid-map/landlock/seccomp setup before exec'ing the builder.
  - This keeps the multithreaded tokio daemon free of fork-unsafe code (README rec. 14) and is the Determinate pattern.
  - Size: ~150 lines for clone3, plus the helper (below).
- **New mount API:** rustix `fsopen`/`fsconfig`/`fsmount`/`move_mount`/`open_tree(OPEN_TREE_CLONE)`. Add `mount_setattr` via libc for recursive read-only and idmapped mounts (~60 lines). Overlayfs `lowerdir+` (kernel ≥ 6.8 **[unverified]**) for composefs-style layering.
- **pidfd:** rustix `pidfd_open`/`pidfd_send_signal`/`waitid(WaitId::PidFd)`. Wrap the pidfd in `tokio::io::unix::AsyncFd`; it becomes readable on exit. Kill sequence: `cgroup.kill`, then pidfd wait.
- **UID mapping:**
  - Privileged daemon: write `/proc/<pid>/{uid_map,setgroups,gid_map}` directly.
  - Unprivileged/subuid mode: exec `newuidmap`/`newgidmap` (shadow-utils, external setuid binaries; no crate needed). Parse `/etc/subuid` (~50 lines).
- **Loopback in the build netns:** `ioctl(SIOCSIFFLAGS)` on `lo` via libc (~30 lines, what Nix does). `rtnetlink`/`netlink-packet-route` (MIT, **1.0.0-rc**) is unnecessary.
- **PTY for build logs:** rustix `openpt`/`grantpt`/`unlockpt`/`ptsname`. `rustix-openpty` 0.2 is optional.

### 6.4 cgroup v2

| Candidate | Licence | Latest | Fit |
|---|---|---|---|
| `cgroups-rs` (kata) | MIT OR Apache-2.0 | 0.5.1 (2026-07) | v1+v2 abstraction built for Kata's needs; heavier than needed |
| `libcgroups` (youki) | Apache-2.0 | 0.8.0 (2026-11) | v1/v2/systemd D-Bus; tied to oci-spec types |
| `cgroupfs` (Meta `below`) | Apache-2.0 | 0.9.0 (2025-02) | Read-only stats parsing; handy for `cpu.stat`/`memory.stat`/PSI |
| Hand-rolled cgroupfs | — | — | **Recommended.** ~400–600 lines: open the delegated subtree dirfd (systemd `Delegate=yes`), `mkdirat` per build, `cgroup.subtree_control`, write `memory.max`/`memory.high`/`cpu.max`/`pids.max`, read `memory.peak`, `memory.events` (oom_kill), `cpu.stat`, `*.pressure`, `cgroup.kill`, and the dirfd for `CLONE_INTO_CGROUP`. Everything dirfd-relative |

### 6.5 pasta for FOD networking

- `pasta` is part of **passt** (⛔GPL-2.0+). Invoke it as an external program, which is fine.
- No Rust crate (the crates.io `pasta` is unrelated).
- Plan: the daemon spawns pasta against the build's netns after clone3. Pasta's `--netns <path>`/`--config-net` usage follows podman's invocation **[unverified flags; check pasta(1)]**.
  - Run it in its own cgroup.
  - Supervise it via pidfd and kill it with the build.
  - Pass the netns as `/proc/<pid>/ns/net` or as an fd.
- Write the "pasta supervisor" in-house (~300 lines). Fail closed if pasta is missing and FOD isolation is required.

### 6.6 Existing Rust container runtimes

| Project | Licence | Status | What's reusable |
|---|---|---|---|
| **youki / `libcontainer`** | Apache-2.0 | 0.8.0 (2026-11-23), 7.8k★, very active | A full OCI runtime: namespaces, rootfs/pivot_root, `/dev` setup, uid mapping via newuidmap, seccomp (via the **libseccomp** feature), cgroups via `libcgroups`, notify socket. Dependencies include `pathrs` (⚠MPL/LGPL), `libseccomp` (LGPL C), `rust-criu`, `oci-spec`, `nix`, netlink. **As a dependency: no** (OCI-shaped, heavy, pulls MPL/LGPL). **As copyable Apache-2.0 reference code: yes** (keep NOTICE/attribution), especially rootfs/mount ordering and uid-map handling |
| `hakoniwa` | ⛔LGPL-3.0 WITH linking exception | 1.8.1 | Excluded |
| `birdcage` (Phylum) | ⛔GPL-3.0+ | 0.8.1 (2024) | Excluded |
| `syd` | ⛔GPL-3.0 | 3.60 | Excluded |
| `unshare` (tailhook) | MIT/Apache | 0.7.0 (2021) | Stale |

**Recommendation for §6:**
- `rustix` + `libc` + `cap-std`/`cap-fs-ext` + `landlock` + `caps` (MIT/Apache 0.5.6, optional; rustix covers capset).
- In-house: clone3, sandbox-helper binary, seccomp BPF, cgroupfs, pasta supervisor, uid-map.
- Use youki as reference code only.

---

## 7. Materialisation and filesystems

| Candidate | Licence | Latest | unsafe/FFI | Fit |
|---|---|---|---|---|
| **`composefs`** (composefs-rs) | MIT OR Apache-2.0 (LICENSE, LICENSE-MIT, LICENSE-APACHE; GitHub says NOASSERTION because of the dual file) | 0.10.1 (2026-12-01), pushed 2026-12-20; containers/bootc team | Pure-Rust **EROFS writer**, fs-verity ioctls (`composefs-ioctls`), mount via rustix. **Depends on `openssl`** (C; Apache-2.0 for OpenSSL 3) and tokio | Later backend (README rec. 4). Workspace also has `-fuse`, `-oci`, `-http`, `-splitdirfdstream`. Pre-1.0, a minor every 1–3 months |
| `erofs-rs` | MIT OR Apache-2.0 (crates.io; GitHub detects Apache) | 0.3.0 (2026-10) | safe **[inf]** | EROFS **reader** only; for verification/tests |
| `erofs` (clowdhaus) | Apache-2.0 | 0.0.2 | — | Toy CLI; skip |
| `fuser` | MIT | 0.23.0 (**2026-12-20**). **Six minors 0.18→0.23 since 2026-07** | Pure Rust (no libfuse) | **FUSE passthrough is supported on master** (`src/passthrough.rs`, `BackingId`, `ReplyOpen::opened_passthrough`). The 0.15 in cache lacked it. `tokio` feature provides an async adapter. Kernel ≥ 6.9 and `CAP_SYS_ADMIN` are needed for passthrough **[unverified]**. Fast API churn |
| `fuse3` | MIT | 0.10.0 (2026-11) | Pure Rust, async | Passthrough unknown **[unverified]** |
| `fuse-backend-rs` | Apache-2.0 AND BSD-3-Clause | 0.14.0 (2026-02) | — | virtio-fs/Nydus oriented. Relevant if VM builders ever share the CAS |
| `polyfuse` | MIT OR Apache | 0.5.1 | — | Smaller community |
| `reflink-copy` | MIT/Apache-2.0 | 0.1.34 (2026-12-05) | libc | `reflink()`/`reflink_or_copy()` (FICLONE on Linux) |
| rustix `ioctl_ficlone` | (rustix) | — | — | **Preferred**: dirfd-relative and one less dep. Use `copy_file_range` as fallback |

**Recommendation:**
- Phase 1: real files via rustix (`ioctl_ficlone` → `copy_file_range` → write), with `cap-std` dirfds.
- Later: `composefs` (accept the openssl dep, or ask upstream for a feature gate) and `fuser` (pin exactly; passthrough) for lazy/remote stores.
- `erofs-rs` in tests.

---

## 8. Networking and transfer

| Candidate | Licence | Latest | Maturity | Fit |
|---|---|---|---|---|
| `reqwest` | MIT OR Apache-2.0 | 0.13.5 (2026-09) | Standard | Binary-cache substitution: HTTP/1.1+2, rustls, streaming bodies. HTTP/3 is behind an unstable cfg (`reqwest_unstable`) **[unverified]** |
| `hyper` / `axum` | MIT / MIT | 1.13.1 / 0.8.9 | Standard | Serving castore/narinfo to peers or HTTP clients |
| `h3` + `quinn` | MIT / MIT OR Apache | 0.0.9 / 0.11.12 | h3 is still 0.0.x | Don't build on HTTP/3 yet |
| `tonic` + `prost` | MIT / Apache-2.0 | 0.14.11 / 0.14.6 | Mature | ekapkgs-serve uses them (tonic 0.12, prost 0.13). snix hit **4 MiB message limits** on big directories (#235). Use only if interop with ekapkgs-serve or snix protos is a goal |
| **`iroh`** | MIT OR Apache-2.0 | **1.7.0** (2026-12-10); 1.0 shipped 2026-05-07 | Stable 1.x | QUIC dialled by ed25519 node ID, hole punching, relays. Used by ekapkgs `lease` (iroh 1.5). Natural for the orchestrator's peer protocol (Decision 9) |
| `iroh-blobs` | MIT OR Apache-2.0 | 0.105.0 (2026-11). **Still 0.x, several releases per month** | Churning | BLAKE3/bao-tree blob transfer. Tempting, but its store model differs from ekabuild's chunk/pack CAS. Prefer a custom ALPN protocol on iroh streams using `bao-tree` directly **[inf]** |
| `russh` | Apache-2.0 | 0.66.2 (2026-12-15) | Active, pure Rust | In-process SSH. Doesn't honour `~/.ssh/config`, ControlMaster, ProxyJump, FIDO/agent edge cases, or `NIX_SSHOPTS` the way OpenSSH does **[inf]** |
| `openssh` (crate) | MIT OR Apache-2.0 | 0.11.6 (2025-12) | Stable | Wraps the system `ssh` with ControlMaster multiplexing |
| `ssh2` | MIT OR Apache | 0.9.7 | libssh2 C | Skip |
| `object_store` (Apache Arrow) | MIT/Apache-2.0 | 0.14.3 (2026-12-13) | Mature; used by snix and casita | S3/GCS/Azure/local/HTTP. Multipart and conditional puts |
| `aws-sdk-s3` | Apache-2.0 | 1.166.0 | Mature but huge, near-daily releases | Only for S3-specific features (casita pins it) |
| `rust-s3` | MIT | 0.39 | Smaller | Skip |
| `hickory-resolver` | MIT OR Apache | 0.26.4 | Mature | Only if a DNS stub is needed in-process |

**Notes:**
- **ssh-ng:** spawn **OpenSSH** exactly as CppNix does (`ssh … nix-daemon --stdio`), driven by `tokio::process` with an in-house ControlMaster/`-S` socket manager (~200 lines). The `openssh` crate is optional.
  - This keeps compatibility with users' `machines` files, `sshKey`, base64 host keys and `NIX_SSHOPTS`.
  - `russh` is a later option for an embedded SSH *server* side, if wanted.
- **Peer transfer:** `iroh` 1.x for ekabuild↔ekabuild. Also keep ssh-ng/`--stdio` as the universal fallback (orchestrator Decision 6).
- **TLS:** `rustls`. Its crypto provider is `aws-lc-rs` by default **[unverified for 0.23/0.24]**; choose `ring` or `aws-lc-rs` deliberately so there is one provider.

**Recommendation:** `reqwest` (rustls, stream), `iroh` 1.x, `bao-tree`, `object_store` (feature-gated), OpenSSH subprocesses; no gRPC in the core.

---

## 9. Observability

| Candidate | Licence | Latest | Fit |
|---|---|---|---|
| `tracing` / `tracing-subscriber` | MIT | 0.1.45 / 0.3.24 (2026-12-14) | Spans per client session, op, build and transfer. JSON formatter feature |
| `tracing-opentelemetry` + `opentelemetry` + `opentelemetry-otlp` | MIT / Apache-2.0 / Apache-2.0 | 0.34 / 0.33.1 / 0.33.1 | **Pre-1.0 and must move in lockstep.** Feature-gate it. Maps onto the Determinate OTel subset (README rec. 19) |
| `metrics` + `metrics-exporter-prometheus` | MIT / "MIT AND Apache-2.0" | 0.25.1 / 0.19.0 | Facade + exporter. Low overhead |
| `prometheus-client` (official) | Apache-2.0 OR MIT | 0.26.0 | OpenMetrics, typed registries. Alternative to `metrics` |
| `prometheus` (tikv) | Apache-2.0 **[unverified]** | 0.14 (harmonia uses it) | Older API |
| `tracing-journald` | MIT | 0.3.2 (2025-11) | Native structured journald fields under systemd |
| `tracing-appender` | MIT | 0.2.6 | Non-blocking rolling-file sink |
| `systemd-journal-logger` | MIT OR Apache | 2.2.2 | `log`-based; not needed with tracing |

**Build logs are a separate, compatibility-bound sink:** `/nix/var/log/nix/drvs/xx/<rest>.bz2` via `bzip2`. Stream them to clients and home from executors (Decision 8). Write this in-house (~200 lines).

**Recommendation:** `tracing` + `tracing-subscriber` (env-filter, json) + `tracing-journald`; `metrics` + `metrics-exporter-prometheus` (or `prometheus-client` if strict OpenMetrics is wanted); OTel behind a cargo feature.

---

## 10. Testing

| Candidate | Licence | Latest | Use |
|---|---|---|---|
| `proptest` (+`proptest-derive`, `test-strategy`) | MIT OR Apache-2.0 | 1.12.0 | Codec round-trips (NAR, protocol types, nix32, narinfo), CDC invariants, GC model tests |
| `insta` | Apache-2.0 | 1.49.0 | Snapshot tests: decoded protocol traces, seccomp BPF disassembly, builder env/`/etc/passwd` |
| `nix-wire` + `nix-wire-recording` (git, numtide) | MIT | pushed 2026-12-21 | Record CppNix sessions, replay them against ekabuild, diff. `.nwscript` expect-assertions as regression tests (Decision 13) |
| `arbitrary` + `cargo-fuzz` / `bolero` | MIT OR Apache / MIT | 1.5.0 / 0.13.7 | Fuzz NAR/ATerm/protocol decoders. Cachix crates already fuzz-test theirs (antithesis) |
| `rstest`, `tempfile` | MIT OR Apache | 0.29.1 / 3.27 | Fixtures |
| Golden vectors | — | — | `nix/src/libstore-tests/data/` (worker-protocol, serve-protocol, derivation, NAR-info JSON) as `include_bytes!` tests |
| `cargo-deny` | MIT OR Apache | 0.22.3 | CI licence/advisory/duplicate policy (start from casita's `deny.toml`) |

---

## Recommended Cargo dependency list

Versions are as of 2026-12-21. `=` marks deliberate pins.

```toml
[workspace.dependencies]
# runtime / IPC
tokio            = { version = "1.55", features = ["rt-multi-thread","net","process","signal","sync","time","io-util","fs","macros"] }
tokio-util       = { version = "0.7", features = ["codec","io"] }
rustix           = { version = "1.1", features = ["fs","net","process","thread","mount","pty","pipe","event","system","param"] }
libc             = "0.2"            # clone3, mount_setattr, personality, SO_PEERPIDFD, seccomp
cap-std          = "4"
cap-fs-ext       = "4"
sd-notify        = "0.5"
bytes            = "1"
futures          = "0.3"
# Nix formats
nix-archive      = "0.6"           # Apache-2.0
nix-derivation   = "0.6"           # Apache-2.0
nix-narinfo      = "0.4"           # Apache-2.0
# harmonia-protocol(+derive,+utils-io): vendored fork in-tree, MIT (EUPL-1.2 OR MIT, MIT elected)
# hashing / crypto
blake3           = { version = "1.8", features = ["rayon"] }
bao-tree         = "0.17"
sha2             = "0.11"
sha1             = "0.11"
md-5             = "0.11"
ed25519-dalek    = "3"
data-encoding    = "2"
# chunking / compression
fastcdc          = "=5.0.0"        # cut-point stability; golden tests
zstd             = "0.14"
zeekstd          = { version = "0.6", optional = true }
async-compression= { version = "0.4", features = ["tokio","zstd","xz","bzip2","brotli","gzip"] }
liblzma          = "0.4"
bzip2            = "0.6"
# metadata
rusqlite         = { version = "0.44", features = ["bundled","backup","blob","functions"] }
rusqlite_migration = "2.9"
roaring          = "0.12"          # GC mark sets
# sandbox
landlock         = "0.4"
caps             = { version = "0.5", optional = true }
# networking
reqwest          = { version = "0.13", default-features = false, features = ["rustls-tls","stream","http2"] }
hyper            = "1"
axum             = { version = "0.8", optional = true }
iroh             = "1.7"
object_store     = { version = "0.14", optional = true, features = ["aws"] }
rustls           = "0.23"           # stable line; avoid 0.24-dev
# observability
tracing          = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter","json"] }
tracing-journald = "0.3"
metrics          = "0.25"
metrics-exporter-prometheus = { version = "0.19", default-features = false }
tracing-opentelemetry = { version = "0.34", optional = true }
opentelemetry    = { version = "0.33", optional = true }
opentelemetry-otlp = { version = "0.33", optional = true }
# general
serde            = { version = "1", features = ["derive"] }
serde_json       = "1"
thiserror        = "2"
anyhow           = "1"              # binaries only
clap             = { version = "4", features = ["derive"] }
bstr             = "1"
memchr           = "2"
rayon            = "1"
# later / optional
composefs        = { version = "0.10", optional = true }   # pulls openssl
fuser            = { version = "=0.23.0", optional = true, features = ["tokio"] }
# dev
proptest = "1.12"; insta = "1.49"; rstest = "0.29"; tempfile = "3"; arbitrary = "1.5"
# nix-wire = { git = "https://github.com/numtide/nix-wire", rev = "<pin>" }  # dev-only
```

Check the `rustls` version: crates.io's newest is `0.24.0-dev.4`; the stable 0.23.x line is assumed **[unverified]**.

**Deliberately not used:**
- sled, turso/limbo, redb (format churn), `seccompiler` (archived; single-arch), `libseccomp` (LGPL C; fallback only);
- `nix-compat`, gorgon `nix-daemon`, `medium`, `hakoniwa`, `pathrs`, `libcontainer` (as a dependency);
- `tonic` (in the core), `aws-sdk-s3`, `ruzstd` (encoder), `zstd-seekable`, `tokio-uring`.

## Components to write in-house

There is no permissive crate for these, or the available ones don't fit. Sizes are rough Rust LoC excluding tests **[inf]**.

| Component | Est. LoC | Notes / starting point |
|---|---|---|
| Worker-protocol server: versions 1.18–1.38, features, stderr/logger, error semantics, all live ops incl. 48–50 | 6–9k (protocol) + 4–6k (op handlers) | Fork `harmonia-protocol` (MIT); cross-check with `nix-wire` |
| `--stdio` mode and serve-protocol subset | 0.5–1k | |
| Unified store-path/hash type glue (Cachix types ↔ protocol) | 0.5–1k | |
| CAS: NAR⇄tree ingest/export, FastCDC+BLAKE3+SHA-256 single pass, packs, compaction | 3–5k | Uses nix-archive events. casita/ekapkgs are design references only |
| Materialiser (dirfd, reflink/copy fallback, canonical metadata, verify-then-publish) | 1.5–2.5k | rustix + cap-std |
| Metadata schema, writer thread, migrations, `db.sqlite` read-only importer | 2–3k | `harmonia-store-db` (MIT) as reference |
| GC: roots discovery (gcroots/profiles/auto/runtime), temproots files + GC socket protocol, in-memory mark, chunk sweep | 3–4k | `harmonia-store-gc` (MIT, 4.4k) as reference; Determinate stop-at-alive |
| Nix lock interop (`flock` big-lock, gc.lock, per-path `.lock`, coexistence detection) | 0.3–0.6k | |
| Sandbox helper binary: namespaces, mount API, pivot_root, `/dev`, `/etc/passwd`, uid maps, PTY, landlock, `lo` up | 2.5–3.5k | youki (Apache) as copyable reference |
| clone3 + `CLONE_INTO_CGROUP` spawn, pidfd supervision | 0.3k | libc syscall |
| seccomp cBPF generator (multi-arch, Nix rule set) | 0.4–0.6k | Oracle: libseccomp in dev only |
| cgroup v2 manager (delegation, limits, kill, stats, PSI) | 0.4–0.6k | |
| pasta supervisor and subuid/newuidmap glue | 0.3–0.5k | External binaries |
| SCM_RIGHTS/peer-pidfd async helpers | 0.15k | rustix |
| Substituter client (nix-cache-info, parallel narinfo, decompression, signature/trust policy, fallback) | 1.5–2k | nix-narinfo + reqwest |
| Peer protocol over iroh (chunk negotiation, bao-verified resumable streams) | 2–3k | bao-tree. Fix ekapkgs's bloom design (README "Issues found") |
| ssh-ng driver (OpenSSH spawn + mux) | 0.3k | |
| Scheduler/orchestrator (token pool, jobserver, memory admission, executors) | 3–5k | See orchestrator.md |
| Build-log sink (Nix layout, bz2, streaming) | 0.2–0.3k | |
| nix32 / Nix hash-format parsing (if not taken from nix-derivation) | 0.2–0.4k | |

**Total in-house: roughly 30–45k LoC [inf]**, with ~10k saved by forking harmonia's protocol and leaning on the Cachix crates.

## Licence risks

1. **harmonia** files say `EUPL-1.2 OR MIT`, and its LICENSE elects MIT. A vendored fork must keep the MIT notice (Helsinki Systems, Brian Olsen/Nix.rs, Thalheim, Obsidian, PDT) and should keep the SPDX lines unchanged. Low risk.
2. **⛔ GPL/LGPL/EUPL to keep out of `Cargo.lock`:**
   - `nix-compat`/snix (GPL-3.0), gorgon `nix-daemon` (EUPL-1.2), `medium`, `nix-hash` (EUPL);
   - `hakoniwa` (LGPL-3), `birdcage`/`syd` (GPL), iets (LGPL).
   - Enforce with `cargo-deny`: deny GPL/LGPL/EUPL/AGPL/OSL.
3. **⚠ MPL-2.0:**
   - `pathrs` (MPL OR LGPL), which is avoided. It is pulled transitively by youki's `libcontainer`, another reason not to depend on it.
   - ekapkgs-cli declares MPL-2.0 workspace-wide with **no LICENSE file**. Before copying any ekapkgs code (bloom, negotiate, signing normaliser) into ekabuild, the owner should relicense those files to MIT/Apache.
   - Remove `MPL-2.0` from the cargo-deny global allow-list and allow it per crate.
4. **LGPL C library:** `libseccomp` only if the fallback is used, dynamically linked. Document it in the NOTICE.
5. **External GPL programs:** pasta/passt (GPL-2.0+) and OpenSSH (BSD-ish) are exec'd, not linked. Shipping them in the same Nix closure is aggregation **[inf; standard view]**.
6. **Apache-2.0-only deps** (Cachix crates, `insta`, `russh`, `opentelemetry`, `libcgroups`) are fine for an MIT/Apache project. The combined binary is effectively Apache-2.0-constrained, which matters only to GPLv2-only downstreams.
7. **Odd SPDX strings to allow in cargo-deny:**
   - `aws-lc-sys` (ISC/Apache/MIT/BSD-3/MIT-0 mix), `metrics-exporter-prometheus` ("MIT AND Apache-2.0");
   - `ring` ("Apache-2.0 AND ISC"), `brotli` ("BSD-3-Clause AND MIT");
   - CC0 (blake3/bao), Unicode-3.0 (icu via url), CDLA-Permissive-2.0 (webpki-roots).
8. **composefs → `openssl`:** Apache-2.0 under OpenSSL 3, so it's compatible. It adds a C dependency and a security-update burden.
9. **Supply-chain churn rather than licence:**
   - pinned crates: `fastcdc` (cut points), `fuser` (6 minors in 5 months), `iroh-blobs`, `turso` (avoided);
   - `redb` 5.0's silent re-encoding hazard;
   - `seccompiler` repo archived.
