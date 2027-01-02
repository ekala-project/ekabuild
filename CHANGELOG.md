# Changelog

What each feature adds, newest first. ekabuild has not been released yet (workspace version
`0.0.0`), so everything is under **Unreleased**.

Every change that adds or changes a feature adds a blurb here in the same change: one bullet
under the fitting heading, what it adds and how to use it, with the setting or command name
and the concern or Decision number. Upstream-parity fixes go under **Base**. Where ekabuildd
still differs from upstream is in [DIFFERENCES.md](DIFFERENCES.md), not here.

## Unreleased

### Base: a drop-in `nix-daemon`

Everything a stock Nix client (2.18–2.37) sees when it uses ekabuildd instead of the C++
daemon: `nix build`, `nix-build`, `nix-store`, `nix copy`, `nix-collect-garbage` and the rest
behave as with upstream Nix 2.37. The upstream functional suite passes (224 pass, 26 skip,
3 inherent xfails, `conformance/upstream/expectations.toml`); differential builds against the
C++ daemon give identical outputs apart from upstream's own non-determinism.

- **Worker protocol** 1.18–1.38, with feature negotiation from 1.38 and Determinate's
  `queryActiveBuilds`, `addTempRoots` and `queryPathInfos` (M2a, Decisions 1, 6).
- **Store and database:** upstream store layout, path validity, references, signatures,
  content addresses, `optimise-store`, `verify-store`, repair, read-only stores; ekabuild's own
  metadata DB, with Nix's `db.sqlite` read only (M1, M2).
- **Builds:** the exact builder environment and output registration, input-addressed,
  fixed-output and content-addressed derivations, `--check`, `--repair`, `--keep-failed`,
  build logs, timeouts, `post-build-hook`, `builtin:` builders (fetchurl, buildenv,
  unpack-channel), structured attrs, recursive Nix (M3).
- **Sandbox:** `sandbox = true` builds in an unprivileged namespace sandbox with the same view
  as upstream's (mounts, `/proc`, network, seccomp), `sandbox-fallback` as upstream (M3b).
- **Substitution:** binary caches over HTTP(S), `file://`, `s3://` (SigV4, the AWS credential
  chain incl. SSO, roles and `credential_process`), and stores as substituters; parallel
  queries, signature checks, netrc and `FileHash` verification (M2b, Decision 40 (b)).
- **Garbage collection:** roots, temp roots, `gc-socket`, `keep-outputs`/`keep-derivations`,
  `min-free`/`max-free` auto-GC, `nix-store --gc --print-*`; liveness and races as upstream
  (M2b).
- **Remote builders:** `builders`/`machines` files and `nix.buildMachines`, `ssh://`,
  `ssh-ng://` and stock remote daemons, `builders-use-substitutes`, remote `post-build-hook`
  (M5).
- **Settings:** `nix.conf` and client overrides with upstream's trust rules; `-jN` and
  `--cores` from every client, as upstream (Decision 40 (c)).
- **Daemon command line:** `nix-daemon`/`nix daemon` flags, socket activation, `--stdio`,
  `--force-trusted`/`--force-untrusted`, `--store` (M2a).
- **`external-builders`** (Decision 42 (g), concern 410): with `experimental-features =
  external-builders`, a derivation whose `system` an entry lists is handed to that program as
  upstream 2.37 does: `external-builders = [{"systems": ["aarch64-linux"], "program":
  "/path/to/helper", "args": []}]` runs `program args… <topTmpDir>/build.json` in the build
  directory with the daemon's environment; the JSON (`version` 1) describes the builder, its
  arguments and environment, the build directories, the store and the outputs; the program
  prints `"\2\n"` once set up, then its output is the build log and its exit status the
  builder's. Without the feature such a build fails with upstream's error.
- **GC trash with background unlink** (`gc-trash`, default `true`; Decision 42 (j), concern
  430): a deleting GC renames each dead path into `<ekabuild state>/gc-trash` (same file
  system as the store, else it deletes in place) after invalidating it, releases `gc.lock`,
  replies, and unlinks the trash in parallel in the background. `bytesFreed`, the
  `.links` cleanup and every output line are upstream's; leftovers of a crash are unlinked at
  start; an auto-GC waits for its trash before it measures free space.
- **In-memory whole-store GC mark** (`gc-mark = auto|walk|memory`, default `auto`; Decision
  42 (j), concerns 13, 431): a whole-store GC snapshots the DB's path graph (CSR) under
  `gc.lock` and marks liveness in one pass from the roots, walking only dead candidates, with
  the same answers as upstream's per-candidate walk (`ReturnLive`, `ReturnDead`, deletion
  order, `maxFreed`). `auto` uses it from 64 store-dir entries; `walk` keeps the old walk.
- **`QueryReferrers` of a path that is not valid** returns an empty set, as the C++ daemon
  (`LocalStore::queryReferrers` does no validity check), instead of failing with "path '…'
  is not valid" (concern 280).

- **Error text, activity levels and lock order as upstream** (concerns 165, 274, 275, 391, 471):
  operation errors show paths and hashes in magenta as `HintFmt` does; `AddToStoreNar` and
  `AddMultipleToStore` report a hash mismatch before an invalid reference; `actOptimiseStore`
  starts at level Error and its per-path activities have no parent; and a client's add of a
  path waits for a build producing it (one lock per path, as `<path>.lock`), instead of
  making an unsandboxed build fail.

### Privileges and isolation

- **Unprivileged daemon:** ekabuildd runs as its own user; no `nixbld` users (Decisions 15, 23).
- **Per-build subordinate uids** (`build-uid-broker = subuid`, the module default
  `buildUsers = "subuid"`), via `newuidmap`, with per-user slot locks so daemons sharing a
  range never share a uid (M7a, concerns 195, 200, 239).
- **Landlock:** the abstract-socket scope always; filesystem rules opt-in
  (`sandbox-landlock-filesystem`) (concern 237).
- **`pasta` networking for fixed-output builds** by default (`fod-network`), with proxy ports
  forwarded and private/LAN egress blocked for peers' and leases' builds (Decisions 27, 40 (a),
  concern 196).
- **cgroup v2** per build: `cgroup.kill` teardown, CPU and memory stats, `build-memory-max`
  (M3b).
- **Rootless `systemd --user` unit** (mode C) and an **AppArmor profile** for Ubuntu 24.04's
  user-namespace restriction (M7a).
- **`ekabuild-roots`:** a root-run, read-only reader of other users' GC roots (Decision 37 (a)).
- **Security: build directories** (CVE-2025-52991 class, concern 290). A world-writable
  `build-dir` (or one with a world-writable or symlinked ancestor) is refused with subordinate
  uids, with upstream's `checkNotWorldWritable` error. The `nix-<pid>-<n>` directory is held
  open from creation; writing builder files, the cleanup (chmod and delete, never following a
  symlink), the sandbox helper's chown to the build uid and hand-back, and the `/build` bind
  mount (checked by device and inode) all go through it, so a symlink swapped in by another
  user can no longer redirect them.

### Block content-addressed store (CAS)

- **CAS beside `/nix/store`:** BLAKE3 blobs, FastCDC chunks, `directory.v1` trees, packs;
  `/nix/store` stays authoritative (M1, Decisions 19, 30; `crates/ekacas/FORMATS.md`).
- **Write-behind ingest and a cold tier:** paths can live only in the CAS and are
  materialised on demand (M4, Decision 31, concern 203).
- **Background compaction** after GC (M3c).
- **GC retention policies** (Decision 42 (j), concern 432), all off by default:
  `gc-retention-period` keeps dead paths registered or last used (temp-rooted by a client)
  less than this long ago; `gc-retention-max-size` caps that at N NAR bytes, most recently
  used first (alone: an LRU over every dead path); `gc-retention-unsubstitutable` deletes
  only dead paths a configured substituter or the cold tier can give back. They apply to
  whole-store GCs (`nix-store --gc`, `--print-dead`/`--print-live`, the auto-GC) as extra
  roots, never to `nix-store --delete`.
- **Bounded record decoding:** a pack record can no longer make a reader decompress up to
  4 GiB before its hash check. A directory record is capped at 64 MiB; a zstd blob-index
  record at 2× its stored size plus 4 KiB (real indexes compress by under 2 %; writers store an
  index of repeated chunks raw, so no file is refused); readers compare the requested key
  before decompressing. A path with a directory encoding over 64 MiB can no longer be added
  (concerns 277, 281).

### CAS transfers (ekabuild to ekabuild)

- **CAS substitution and serving:** signed `ekm.v1` manifests, `CASSig`, `EKC1` closure
  listings and a static `cas/v1` layout; `ekabuild push` publishes, and ekabuildd serves an
  HTTP cache endpoint (M4a).
- **Byte deltas** (`delta.v1`, `zstd --patch-from`) between package versions (M4b).
- **`ekm.v2` manifests** relative to a base path, and per-base delta packs: a weekly channel
  bump moves 8.03× fewer bytes than NARs, a rollback 0 bytes (M7c).
- **Single-round-trip sync** (`ekabuild-cas-sync-1`): `CasSync` pulls paths in one request
  with have hints (based `ekm.v2` manifests, deltas, objects in reference order, repairs on a
  second session); `CasStage` stages from home with no round trip before the data, using
  `CASRoot`s now carried in inventories. Older peers fall back unchanged; no new settings
  (Decision 18, `research/cas/single-round-trip-sync.md`).
- **Delta packs on ekabuildd's cache endpoint are garbage-collected:** a pack pushed to
  `push/delta-pack` goes with the CAS compaction after a deleting GC once every delta in it has
  a base or target blob the CAS no longer keeps (neither live nor retained). Optional size cap
  `cas-serve-delta-max-size` (default 0: none) evicts the least recently served packs. Packs
  being served are never cut; the index is rebuilt from `<state>/delta-packs/` at start
  (concern 199).
- **Fix: `CasSync` on version bumps** sent 5.6–6.6× the bytes of the complete sequence: the
  receiver hinted the old version's `.drv` as a base and the sender used it. Delta bases are now
  of the same kind (a `.drv` only for a `.drv`, also for `CasStage`, `CasDeltas`, `ekabuild push
  --delta-base` and CAS substitution), and `CasSync` picks each file's base over all hinted paths
  as `CasDeltas` does. A 16-path bump now moves 2.61 MB (was 16.2 MB; the complete sequence
  2.67 MB) in 1.55 s (concern 301).
- **Durable stream windows and mid-stream commit acks** (`ekabuild-cas-stream-ack-1`):
  every window of a `CasPushStream`, `CasStage` or fetched stream, and every `CasPushPack`, is
  now committed durably (pack fdatasync, then the index rows in a `synchronous=FULL` commit),
  so a power loss on the receiver keeps every window it committed. With the new feature on both
  sides, the receiver acknowledges each durable window while the stream is still arriving (a
  `STDERR_RESULT` of type `0x6b06`); after a cut the sender neither asks about nor re-sends
  acknowledged records (`TransferReport::acked`, `ResumeOptions::on_ack` for progress). Older
  peers negotiate without it and resume by `CasMissing` as before; no new settings (concern 167
  (a), (b); concern 320).
- **Per-phase transfer timings** in the logs of peer fetches, staging and copy-back (dial,
  handshake, grant, negotiation, data, adoption), for §8 of the sync proposal.

### Scheduling

- **One daemon-wide scheduler:** `max-jobs` and `cores` are daemon-wide; a client's `-jN` is a
  weighted share; a derivation several clients want builds once (Decisions 22, 28, 40 (c)).
- **`NIX_BUILD_CORES` from a CPU token pool** at admission (Decision 27).
- **Build-time estimates** (`placement-estimates`, off by default) and **fair-share reservations**
  across orchestrators (`peer-reservations`, off) (M7d).
- **Speculative execution** (`speculative`, `speculative-max-share`; off by default) (M7e).
- **A hedged run has its own log and timeouts:** a speculative second run writes its own log
  file, which replaces the build's log only when its result is the build's (a losing run's log is
  never served by `nix log`), and has its own `max-silent-time`, `timeout` and
  `max-build-log-size` (concern 232).
- **`speculative-critical-slowdown`** (default 1.5): with `speculative = critical-path`, the head
  of the running frontier is hedged only when the second run is expected within this multiple of
  its remaining time; 1.0 hedges only where it is expected to finish first (concern 231).
- **Reservations in `QueryActiveBuilds`:** with `peer-reservations = on`, a builder's active-build
  entries carry a `reservation` key (orchestrator, state, and that orchestrator's weight and
  share); an orchestrator's remote builds placed with a grant carry its token (concern 228).
- **`nix run .#bench-hedge`**: the speculative-execution benchmark in the placement simulator
  (`conformance/bench/hedge/bench.sh`), `speculative = off` against `stragglers` and
  `critical-path` (concern 230).
- **Evaluation priority** (Decision 42 (d)): a build that probably blocks an evaluation (import
  from derivation) is admitted ahead of queued interactive work. There is no setting or protocol
  flag: a `BuildPaths` or `BuildDerivation` of exactly one derivation, in normal mode, from a local
  session that has added store paths or queried validity since its previous build request, gets
  `Priority::Evaluation`. `nix build` (`BuildPathsWithResults`) and builds of several derivations
  are never prioritised; aging still promotes waiting interactive builds after a minute
  (concern 460).
- **Memory admission** (`build-memory-admission`, off by default; `build-memory-headroom`, bytes
  kept free) (Decision 42 (e)): the build history records each local build's peak memory (its
  cgroup's `memory.peak`, with `use-cgroups`), and a build whose estimated peak does not fit in
  free memory, minus the headroom and the unused part of the running builds' estimates, waits.
  Builds without an estimate are admitted as before, and a build always runs when nothing else
  does. Orchestrators also state the estimate in their slot reservations on remote builders
  (concerns 227, 461).

### Remote builds and orchestration

- **Built-in offloading** with placement by wait, ship and run cost; inventories of what each
  builder holds (`InventorySince`) (M5).
- **Signed imports by default** (`builder-trust`, `builder-keys`), and `verified` agreement
  for untrusted builders (Decision 33).
- **CAS staging and copy-back** with ekabuildd builders (`ekabuild-cas-1`), resumable streams
  (M5, M6).
- **Shorter inventory TTL for `ssh://` remotes:** half of `remote-inventory-ttl`
  (concern 164).
- **Deferred substitution** (`remote-defer-substitution = true`, default off; upstream issue
  #13475): an input only a remote job needs is substituted by the machine itself
  (`builders-use-substitutes`), not first at home; home falls back to substituting it when the
  job runs elsewhere or the machine cannot get it (m5-design WP10, concern 310).
- **`QueryMissing` for large closures** (`remote-query-missing-threshold`, default 256 MiB):
  machines with `builders-use-substitutes` are asked what they would substitute; that is
  costed at its download size and substituted by the machine instead of shipped from home
  (m5-design §3.1, concern 311).
- **Builders' own load in placement:** ekabuildd peers are pinged (`Ping`) and a machine full
  with other work or short of disk waits longer in the cost model, and one under CPU/memory/IO
  pressure is expected to run slower (the stall counts in `R`, so it no longer hides the
  staging cost of a machine that lacks the inputs); machines' status shows the last report
  (concerns 169 (b), 312, 370).
- **Bandwidth limits:** `remote-upload-bandwidth` (bytes/s, one token bucket for everything home
  sends to its machines) and the new `peer-bandwidth` (bytes/s, a bucket per peer node and
  direction on the serving daemon); 0, the default, is unlimited (m5-design §3.4, m6-design
  §8.3, concern 313).
- **Per-orchestrator cap on builders** (`remote-orchestrator-max-slots`, default 0 = none): a
  remote orchestrator (peer node) runs at most that many builds at once on this daemon, in
  the reservation grant table with `peer-reservations = on`, by a per-node semaphore
  otherwise (Decision 6, concern 314).
- **Dial-in builders** (Decision 42 (k), `docs/m8-dialin-design.md`, concern 440): builders,
  e.g. in an auto-scaling group, dial a central orchestrator over iroh and hold the
  connection; the orchestrator builds on them as `dialin:<node-id>` machines (in
  `remote/machines.json` and `ekabuild machines`, `"source": "dialin"`). Orchestrator:
  `dialin = true` (needs `peer-listen`), `dialin-heartbeat` (10s) and
  `dialin-heartbeat-misses` (3), and `ekabuild dialin token issue [--for 30d]
  [--max-builders N] [--trust CLASS] [--key NAME:KEY]` / `token list` / `token revoke ID`:
  multi-use `ekadialin1` join tokens (orchestrator address and secret, signed with its node
  key) with expiry, a builder cap, the builders' trust class and pinned signing keys
  (Decision 33); revoking kicks the builders that joined with it. Builder:
  `dialin-token-file` or `ekabuild dialin join TOKEN` (kept across restarts),
  `dialin-max-jobs`, `dialin-speed-factor`; `ekabuild dialin leave` and SIGTERM drain (the
  orchestrator's running builds finish, nothing new is placed, up to `dialin-drain-timeout`,
  1h) then leave; `ekabuild dialin status` on either side. A builder that disconnects or
  misses its pings is removed and its builds are rescheduled. NixOS:
  `services.ekabuild.dialin.{enable,heartbeat,heartbeatMisses,tokenFile,maxJobs,speedFactor,drainTimeout}`.
  A drain also waits while the orchestrator copies home the outputs only that builder holds
  (intermediates that stay remote by default), so the fleet can scale in mid-build; the
  drain reply's new `held` count says how many are left (concern 462). An intermediate whose
  only holder is lost (a killed builder, a failed `keep-intermediates` copy) is rebuilt for
  its consumer instead of failing it with "1 dependency failed" (concern 463).

### Peers and leases

- **iroh peers** (`ekabuild://` machines, `peer.*` settings): node keys, roles,
  `PeerHello`, `Ping`, pushed inventories (`InventoryWatch`) (M6a).
- **Peer-to-peer intermediates:** a builder fetches another builder's output directly under a
  grant from home, with countersigned path infos (M6a).
- **Chunk-level placement:** 1/64 chunk samples estimate the bytes each builder lacks
  (M6c, Decision 35).
- **On-demand peer deltas** (`CasDeltas`, `peer-delta-level`) (M6c).
- **Leases:** lend a machine's build slots with a ticket (`ekabuild lease issue/accept/list/
  revoke/drain`), with quotas and CPU accounting; `ekalease1` interop (M6b).
- **Lease follow-ups:** a CPU-time limit (`ekabuild lease issue --cpu 10h`); drains,
  revocations and `LeaseEnding` reach the borrower at once (long-polled `LeaseStatus`); the
  borrower watches its lease set's inventory instead of probing; CPU usage is persisted as
  builds end (concerns 179, 315).
- **Peer handshake rate limit** per source (IPv4 address, IPv6 /64, node id for relayed
  connections): `peer-handshake-rate` (60/min) and `peer-handshake-burst` (30) (m6-design
  §8.3, concerns 166 (c), 270).

### Determinate Nix compatibility

Determinate Nix's negotiated worker-protocol features (Decision 42 (i)). ekabuildd
advertises each in the 1.38 feature exchange only to a client that offers it, so a stock
Nix reads the same feature set as from upstream's daemon and sees no change at all.

- **`queryActiveBuilds` now reachable:** op 48 (`nix ps`) was served but never advertised,
  so no client could negotiate it; it is now advertised to a client that offers it
  (concern 450).

- **`provenance`** (with `experimental-features = provenance`, as Determinate): an
  unsigned provenance JSON per path, stored in the ekabuild DB (store migration 9), read
  from `AddToStore`/`AddToStoreNar`/`AddMultipleToStore`, sent with every path info, kept by
  `nix copy` to the daemon, served as a `Provenance:` narinfo line by the HTTP cache and
  published by `ekabuild push`. Local builds record a `build` record (`host-name`,
  `build-provenance-tags`, a JSON object of strings as Determinate's, e.g.
  `build-provenance-tags = {"ci": "1"}`) whose `next` is the derivation's provenance;
  substitutions from a binary cache record `copied{from}` around the narinfo's (concerns 420,
  421, 424).
- **`versionedAddToStoreMultiple`:** `AddMultipleToStore`'s path infos at the negotiated
  version, so provenance survives `nix copy` (concern 421).
- **`open-telemetry`:** the client's W3C `traceparent` (once per session, once per
  operation) is read and logged as `trace_id`/`parent_span_id` on the daemon's per-operation
  `tracing` span (`EKABUILD_LOG=ekabuild_wire=debug`); there is no exporter (concern 422).
- **`named-activities` / `stringly-results`:** `STDERR_START_ACTIVITY_STRINGLY` and
  `STDERR_RESULT_STRINGLY` with JSON fields (tag 2): `nix.build.result` (the
  `KeyedBuildResult` JSON, with `error.type` and `error.message` on a failure) as each build
  ends, and Determinate's `CollectGarbage` activity (level Debug, `nix.gc.dry_run`) with
  `nix.gc.alive_paths`, `deleted_paths` or `dead_paths`, and `freed_bytes`; checked against
  Determinate's source (concerns 423, 424).

### Coexistence and deployment

- **Coexistence modes:** `isolated` (a private store), `owner` (takes over `/nix/store` and
  fences C++ Nix out, with an idmapped store view), `guest`, `auto` (Decisions 36, 41).
- **Takeover and rollback:** in-place import of an existing store (`ekabuild-store-check
  import-nix-db`), and `ekabuild rollback --to-nix` back to the C++ daemon (Decision 37 (b)).
- **NixOS module** `services.ekabuild` (`nixosModules.default`) and VM tests.
- **Guest mode publishes temp roots** to C++ Nix's GC (a per-session temp-roots file, and
  `gc-socket` while a GC runs), so a C++ GC sharing the store keeps paths ekabuildd's clients
  hold (concerns 38, 271).
- **Fix: lock detection on btrfs.** Passive detection matched `/proc/locks` against `stat`'s
  `st_dev`, which on a btrfs subvolume (a typical btrfs `/nix`) is an anonymous per-subvolume
  device, while `/proc/locks` prints the superblock's; no `big-lock`, `gc.lock` or
  `temproots/*` holder was ever seen there. Files are now matched by inode and their mount's
  superblock device from `/proc/self/mountinfo` (concern 360).
- **`MALLOC_ARENA_MAX=2` in the units:** the NixOS module's `ekabuild.service` and the user
  unit run ekabuildd with two glibc malloc arenas, which bounds the RSS growth the 2 h smoke
  soak failed on (`services.ekabuild.envVars` can override it; concern 470).

### Evaluator co-design (internal)

- **`ekabuild-trees-1`** (`AddTrees`/`DirRef`): an unchanged source tree re-adds without
  resending it (M7f).
- **Persistent `(root → narHash)` cache and one-pass tree adds:** the hashes the daemon
  computed for a large tree (≥ 256 KiB of NAR) now survive a restart in the store DB
  (`root_hashes`, store migration 8), so an unchanged tree re-added after a restart is
  answered without re-rendering it. Rows exist only while a registered path has the tree,
  are deleted with its last path (GC, delete, repair), and are checked on every read
  (checksum, the path's own narHash); nothing a client sends is stored. A new tree added
  by root is staged while it is hashed and renamed into its computed path, one render
  instead of two (write-behind adds; concerns 204, 213). No setting.
- **gRPC `NixRemote`** (`grpc-listen`, loopback only) (M7f).
- **`services.ekabuild.grpcListen`**: the NixOS module option for `grpc-listen`, e.g.
  `grpcListen = "127.0.0.1:50051";` or `"unix:/run/ekabuild/grpc.sock"`. gRPC stays
  loopback-only (Decision 42 (b), concern 214): the module refuses any other TCP address,
  and ekabuildd keeps its own check.
- **`ekabuild-trees-1` is offered to trusted clients only** (Decision 42 (f), concerns 212,
  216): an untrusted session never negotiates it, and its `TreesMissing`/`TreesPush`/`TreesAdd`
  are refused; untrusted clients use plain `AddToStore` (`ekabuild add-tree` falls back to it).
  Enable with `experimental-features = ekabuild-trees` and list the client in `trusted-users`.

### Tools

- **`ekabuild`**: `push`, `rollback --to-nix`, `lease …`, `machines`, `add-tree`.
- **`ekabuild push` installables, `--store` and `-j`:** `ekabuild push --to CACHE
  /nix/store/…-hello.drv^out` (or `^*`, `^out,dev`) pushes a derivation's already-built
  outputs (nothing is built; flake references are refused with a hint to push the result of
  `nix build`); `--store local?root=DIR` (or `/DIR`, `local`, `daemon`, `unix://SOCKET`,
  `auto`) picks the store to read from, a local one opened read-only; `-j N` (or `-j auto`)
  decomposes N paths at once and keeps N pack uploads in flight to an HTTP cache, publishing
  the same bytes as `-j 1` (concerns 119, 340).
- **`ekabuild-store-check`**: `check`, `import`, `import-nix-db`, `export-validity`,
  `compact`, `stats`.
- **Differential testing** against the C++ daemon (`nix run .#difftest`, the nixpkgs sample and
  the stdenv bootstrap chain).
- **Random op-sequence differential testing:** `ekabuild-difftest ops` (`nix run
  .#difftest-ops -- --cases N --seed S`) runs random worker-op sequences on the C++ daemon and
  ekabuildd, compares them step by step and shrinks a divergence to a replayable minimal
  sequence (`--replay FILE`) (conformance-testing §2.4 5(b); first findings concerns 272–275).
- **Dial-in fleet simulation:** `conformance/dialin-sim/sim.py` runs an orchestrator
  (`max-jobs = 0`) and an auto-scaling fleet of ephemeral dial-in builders on relocated
  stores: instances join with one token, are replaced after `--lifetime` seconds (drain, then
  leave), are spot-killed every `--spot-every` seconds, and scale to zero at the end, while a
  stock `nix-build -j0` builds a package DAG whose chained digest checks every intermediate
  (`--workers`, `--width`, `--depth`, `--keep-intermediates`, `--seed`; concerns 462, 463).
- **Protocol record/replay:** `ekabuild-difftest record` (a transparent recording proxy,
  `--listen SOCK --upstream SOCK --out FILE`, or `--backend cpp --root DIR --script FILE`
  around a fresh daemon) writes client sessions cut per worker op; `ekabuild-difftest replay
  FILE…` (`nix run .#difftest-replay`, checks `replay-control` and `replay-ekabuild`) replays
  them on a fresh C++ daemon or ekabuildd, compares every answer field by field with volatile
  fields normalised, and fails on any difference not in the divergence registry
  `conformance/difftest/divergences.toml`. Sample recordings of stock `nix` add, build, copy
  and gc sessions are generated by `conformance/difftest/replay/record.sh` (Decision 42 (a);
  concerns 390, 391).
- **Upstream conformance** gate (`ekabuild-conformance`, `conformance/run.sh`).
- **Release readiness:** the soak (`nix run .#soak`), upgrade tests, owner-mode VM rehearsals.
- **Decoder fuzzing:** proptest properties for every untrusted-input decoder (NAR parse,
  restore and ingest, ATerm, worker and private ops, narinfo, every ekacas format):
  arbitrary and mutated bytes never panic, accepted input re-encodes canonically.
  `PROPTEST_CASES=N` for longer runs (Decision 13; findings concerns 276, 277).
- **Coverage-guided fuzzing (cargo-fuzz):** the separate `fuzz/` workspace has 24 libFuzzer
  targets for the same decoders: NAR parse, restore and ingest, ATerm, narinfo, worker
  requests and sessions, private-op bodies, record streams, every ekacas format, and the
  `CasSync`/`CasStage` codecs (request, sync stream, stage results). The proptest suite now
  covers those codecs too (`ekabuild-wire` `tests/fuzz_cas_sync.rs`). Run
  `nix run .#fuzz -- TARGET` (or `list`, `all SECONDS`, `replay TARGET FILE`), or
  `cd fuzz && cargo fuzz run TARGET` with a nightly toolchain. Seed corpora are generated by
  ekabuild's own encoders (`gen-corpus`). `scripts/check.sh` doesn't build the workspace.
  See `docs/fuzzing.md` (Decision 42 (a); findings from concern 380).
- **Peer latency VM test:** `nix build .#vmTests.x86_64-linux.peer-latency` measures peer
  fetches and staging (W1 and version bumps) under `tc netem` RTT of 0/20/80/150 ms at
  20 Mbit/s and 1 Gbit/s, with `CasSync`/`CasStage` and without them. It records phase
  timings, wire bytes and job wall clock in `latency.json` and `latency.md` (about 30 min).
  `checks.*.vm-peer-latency` runs one point (80 ms, 20 Mbit/s) in both modes. Results and the
  §8 verdict are in `research/cas/single-round-trip-sync.md` §12 (concerns 300–303).
