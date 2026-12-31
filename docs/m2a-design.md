# M2a design: daemon core

*Scope agreed 2026-12-22. See `research/architecture-roadmap.md` §2.4 and §5, `research/nix-daemon/protocol-and-store.md` (behaviour spec) and `research/conformance-testing.md` §1.3 and §1.8.*

**Exit criterion:** upstream's functional suite runs against `ekabuildd` through the shim. Compared with `conformance/upstream/expectations.toml`:
- every **store-operation test** passes;
- build-dependent tests are recorded as `xfail = "M3: builds"`;
- there are no crashes or hangs.

## Process model

- One tokio process with one task per connection. There is no fork or re-exec: the single global scheduler, and Decision 22, rely on that.
- **Acceptor:**
  - takes `SO_PEERCRED`;
  - decides trust from `trusted-users` and `allowed-users` (group `@` syntax included);
  - honours `--force-trusted` and `--force-untrusted`.
- **`--stdio`** serves one session on stdin/stdout (the `ssh-ng` remote side). When the configured store is itself a daemon socket, it splices raw bytes to the socket instead, as upstream does.
- **Socket activation:** `LISTEN_FDS` via `ekabuild-sys`, the only crate allowed `unsafe` (Decision 24).
- **CLI compatibility:**
  - the binary can be invoked as `nix-daemon [--stdio] [--force-trusted|--force-untrusted] [--process-ops]`;
  - and through the shim as `nix daemon …`;
  - `nix daemon --version` and `nix-daemon --version` print `nix (Nix) 2.37.0`.

## Paths and configuration (`ekabuild-config`)

- **Directories:**
  - the environment follows upstream: `NIX_STORE_DIR`, `NIX_STATE_DIR`, `NIX_LOG_DIR`, `NIX_CONF_DIR`, `NIX_DAEMON_SOCKET_PATH`, `NIX_CONFIG`;
  - ekabuild's own state goes in `$EKABUILD_STATE_DIR`, default `$NIX_STATE_DIR/ekabuild`.
- **`nix.conf` parser:**
  - supports `include` and `!include`, `extra-*` appends, and `NIX_CONFIG`;
  - unknown settings produce a warning, never a failure;
  - it produces typed daemon-relevant settings: `trusted-users`, `allowed-users`, `require-sigs`, `trusted-public-keys`, `secret-key-files`, `max-jobs`, `cores`, `sandbox`, `build-users-group`, `substituters`, `trusted-substituters`, `keep-*`, `min-free`, `max-free`, `narinfo-*`, and log settings.
- **Client overrides** (`SetOptions`) follow upstream's trusted and untrusted rules, except that `max-jobs` and `cores` can only lower the request's share (Decision 22).

## Coexistence

- `--coexistence auto|guest|owner|isolated`, default `auto`.
- The conformance shim passes `isolated`: the test store dir belongs to ekabuild alone. The C++ `db.sqlite` that `nix-store --init` creates in the test state dir is ignored. No fence is taken there, because some tests open the local store directly with the C++ client.

## Store semantics

- "Valid ⇒ materialised": every add is ingested into the CAS and **materialised immediately** into the store dir (hot tier), before the reply.
- Temp roots are in memory per session. The GC interop (temproots files, gc-socket) comes in M2b.
- Logs go under `$NIX_LOG_DIR/drvs/xx/…`, in upstream's layout (`AddBuildLog`).

## Operations in M2a

**Everything except builds, GC and substitution:**
- the handshake (1.18–1.38, with features) and `SetOptions`;
- the validity and info queries;
- references, referrers, `QueryPathFromHashPart`, `QueryDerivationOutputMap`, realisations (`RegisterDrvOutput`/`QueryRealisation`);
- every add op (`AddToStore` both forms, `AddTextToStore`, `AddToStoreNar`, `AddMultipleToStore`), plus `NarFromPath`;
- roots: `AddTempRoot`, `AddTempRoots` (49), `AddIndirectRoot`, `AddPermRoot`, `FindRoots`;
- `AddSignatures`, `AddBuildLog`;
- `QueryPathInfos` (50) and `QueryActiveBuilds` (48, trust-checked, empty in M2a);
- `VerifyStore`, with `repair` refused;
- `OptimiseStore` (a no-op: dedup happens at ingest).

**Error and stub behaviour:**
- `BuildPaths`, `BuildPathsWithResults`, `EnsurePath` and `BuildDerivation` succeed only when every requested output is already valid. Otherwise they return a proper build failure, with the message "building is not implemented yet (M3)".
- `CollectGarbage` returns an error until M2b.
- `QueryMissing` reports every non-valid path as `willBuild`.
- Error framing follows upstream exactly. An error before `startWork` is sent twice and the connection closes; after `startWork` it is `STDERR_ERROR` and the connection stays usable. The stderr logger protocol (`STDERR_NEXT`, activities, results) is used throughout.

## Crates

| Crate | Owns |
|---|---|
| `ekabuild-sys` (new) | The only `unsafe`: `LISTEN_FDS` adoption, `OwnedFd` from inherited fds |
| `ekabuild-config` (new) | Paths from the environment, the `nix.conf` parser, typed settings, client-override rules |
| `ekabuild-wire` | Gains async server-side session machinery: the handshake, op request and response codecs for every op above, the stderr logger, and error framing |
| `ekabuildd` | Acceptor, trust, session dispatch, op handlers over `ekabuild-store`, CLI |
| `conformance/` + `nix/` | Nix package for `ekabuildd`, the shim backend switch, `overrides.sh` (`doClearStore` restarts the daemon), a runner comparing outcomes to `expectations.toml` |

## GC additions (Decision 42 (j))

Post-beta additions to the M2b garbage collector. Each is a daemon-wide setting (clients
cannot override it). With the defaults, every answer a client sees (`nix-store --gc` output,
`--print-dead`/`--print-live`, `--max-freed`, `bytesFreed`) is upstream's.

| Setting | Default | Meaning |
|---|---|---|
| `gc-mark` | `auto` | How a whole-store GC computes liveness: `walk` (upstream's per-candidate walk), `memory` (a DB snapshot and a one-pass mark, the same answers), `auto` (`memory` from 64 store-dir entries) (concerns 13, 431, `ekabuild_gc::mark`). |
| `gc-retention-period` | `0` (off) | Keep dead paths last used (registered, or temp-rooted by a client) less than this ago (`s/m/h/d/w` suffixes) (concern 432, `ekabuild_gc::policy`). |
| `gc-retention-max-size` | `0` (no cap) | Of the paths the period keeps (every dead path when it is `0`), at most this many NAR bytes, most recently used first (an LRU). |
| `gc-retention-unsubstitutable` | `false` | Delete only dead paths a configured substituter or the cold tier can give back. |
| `gc-trash` | `true` | A deleting GC renames dead paths into `<ekabuild state>/gc-trash` and unlinks them in the background once `gc.lock` is released (concern 430, `ekabuild_gc::trash`). |

**Trash.** The store first deletes the path's row (as before), then one `rename(2)` moves the
tree out of the store dir; a path is never valid without its tree, and nothing in the trash
has a row. The trash must be on the store dir's file system (`st_dev`), else trees are deleted
in place. Bytes freed are upstream's `deletePath` estimate over the moved tree, with the links
the run already moved subtracted from each multiply linked file's link count, which gives
exactly upstream's sequential total; the `.links` cleanup uses the same adjustment, so its
lines are upstream's. The next deleting run (and an auto-GC, before it measures free space)
waits until the trash is empty. A crash leaves at most entries in the trash, unlinked at the
next start, also in guest mode. In guest mode ekabuildd runs no GC; the trash lives in its own
state dir, which a C++ GC never reads.

**Mark.** A whole-store run reads the whole graph once (`Store::gc_graph`: rows and
references) and walks it in memory, in store-path order like the per-path walk. Before the
walk, liveness is seeded in one pass: the closure of the roots that are store-dir entries,
which is exactly what the walk would end with whenever each edge `mark_alive` follows is the
reverse of an edge the walk's BFS follows. The seed checks that while marking and is dropped
otherwise (the walk then runs on the snapshot, unseeded). `ekabuild-gc/tests/mark.rs` compares
both on random stores.

**Retention.** The policies run on the snapshot before the walk of a whole-store run: from the
dead paths (valid, outside the closure of the roots) they pick those to keep, and these become
extra roots, so closures stay whole and `--print-dead` predicts `--gc`. A path's last use is
the later of its registration and the last time a client temp-rooted it (the temp-root
registry records it, `<ekabuild state>/gc-last-use` persists it). `nix-store --delete` and
other runs on specific paths ignore the policies. An auto-GC is a whole-store run: the
policies apply and win over its free-space target.

