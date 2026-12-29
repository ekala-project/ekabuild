# M5 design: orchestrator (a)

*Proposed 2026-12-24. Inputs: `research/README.md` (Decisions 3, 6–10, 22, 23, 26–28, 30–32), `research/orchestrator.md` (cited as **OR §n**, with its §7 decisions), `research/architecture-roadmap.md` (M5 row), `docs/m3-design.md` §3 (the executor seam), `docs/m4-design.md` (CAS transfer), `docs/concerns.md`, the code in `crates/ekabuild-sched` (`executor.rs`, `pool.rs`, `nodes.rs`), `crates/ekabuild-build/src/local.rs`, `crates/ekabuildd/src/build_ops.rs`, `crates/ekabuild-cli/src/client.rs`, and upstream Nix 2.37.0 (`nix:src/libstore/machines.cc`, `nix:src/nix/build-remote/build-remote.cc`, `nix:src/libstore/daemon.cc`, `nix:src/libstore/ssh-store.cc`, `nix:tests/functional/build-remote*.sh`, `nix:tests/nixos/remote-builds{,-ssh-ng}.nix`). Design only; nothing is implemented. Items for the user are marked **DECISION NEEDED** and collected in §10.*

## 0. Summary

- **Adds:** in-daemon remote executors under the one global scheduler (Decision 6, mode 1/3), replacing the build hook: `ssh-ng://`, `ssh://`, `unix://` and local-path machines in upstream syntax; stock remotes driven with existing ops only; ekabuildd remotes that also move CAS deltas (M4 formats).
- **Placement:** path-level inventories, `max(wait, ship) + run + copy-back + penalties` (OR §3.4), bounded-load anti-herding. **Data:** lazy copy-back (Decision 8). **Trust:** per-executor classes (Decision 7); every import is signature- or CA-checked.
- **Not in M5:** iroh, `lease`, chunk-sample affinity, direct builder-to-builder transfer (M6); reservations, fair share, hedging (M7).

## 1. Scope and exit criteria

### 1.1 The `builders` compatibility contract

ekabuild ports `Machine::parseConfig` exactly (`nix:src/libstore/machines.cc`), gated by upstream's `src/libstore-tests/machines.cc` cases, ported as Rust tests that read `$EKABUILD_NIX_SRC/src/libstore-tests/data/machines/*` at test time:

| Column | Meaning | ekabuild |
|---|---|---|
| 1 store URI | schemeless host ⇒ `ssh://host`; also `ssh-ng://`, `unix://`, `daemon`, absolute path / `local?root=` | see the URI table below |
| 2 systems | comma list; `-` ⇒ `thisSystem` | eligibility; `builtin` is always supported (`systemSupported`) |
| 3 ssh key | `-i` | passed to `ssh`; must be readable by the daemon user (Decision 23) |
| 4 max jobs | default 1 | the executor's `TokenPool` slots |
| 5 speed factor | default 1, `0` ⇒ 1, `<0` is an error | prior for `speed(e)` until measured |
| 6 supported features | | `allSupported`: required ⊆ supported ∪ mandatory |
| 7 mandatory features | | `mandatoryMet`: mandatory ⊆ required |
| 8 host key | base64 | `UserKnownHostsFile` written per machine; strict checking when set |

The rest of the format is matched too: `;` and newlines as separators, `#` comments, nested `@file` with missing files ignored, and the `system-features` param appended to the store URI (`completeStoreReference`). Today `effective_builders` in `build_ops.rs` only joins lines; it is replaced by the port.

| URI | Executor | Notes |
|---|---|---|
| `ssh-ng://[user@]host[:port]?remote-program=…&remote-store=…` | `WorkerExecutor` over `ssh … <remote-program> --stdio` | default program `nix-daemon`; `remote-store` ⇒ `--store` |
| `ssh://…` (and schemeless) | `ServeExecutor` over `nix-store --serve --write` | the default protocol of NixOS `nix.buildMachines` and of `remote-builds.nix`, so it is in scope |
| `unix://path`, `daemon` | `WorkerExecutor` over the socket | |
| `/path`, `local?root=` | `WorkerExecutor` over a child `ekabuildd --stdio --store <root>` | upstream opens the chroot store in-process; ekabuild never opens a second store in-process |
| anything else (`http`, `s3`, `mounted-ssh-ng`, …) | refused at parse time with a warning | the upstream hook would fail at connect |

**Behaviour kept from the hook and the goal:**
- `preferLocalBuild` with local capability never goes remote (`derivation-building-goal.cc`, `tryBuildHook`).
- Client `max-jobs = 0` removes the local executor for that request (Decisions 22 and 28).
- With nothing eligible: the hook's "Failed to find a machine for remote build!" text at `lvlWarn` (`lvlChatty` if local could build), then the existing `InputRejected` message (`msg::reject`).
- `builders-use-substitutes` lets remotes substitute inputs themselves (§4.1).
- The remote `--keep-failed` warning text is upstream's: `build-remote.sh` greps "The failed build directory was kept on the remote builder due to".
- Remote failures are reported as `build of '<drv>' on '<uri>' failed: <remote message>`. Unlike the hook, the remote's status is passed through (§6).

### 1.2 In and out of scope

**In:**
- the four executor kinds above, with persistent pooled connections;
- the stock-remote protocol matrix: worker 1.18–1.38 and serve 2.5–2.8;
- ekabuildd-aware CAS transfer over the same stdio stream (§2.4);
- path inventories, the cost model and decision logging;
- lazy copy-back and `keep-intermediates`;
- trust classes and signature-checked import;
- failure handling and the machine circuit breaker;
- the VM tests and the benchmark.

**Out:** iroh, `lease` and push inventories (M6); hedging and races, multi-orchestrator reservations and fair share (M7); `nix-store --serve` *serving* by ekabuildd (the remote side of `ssh://`; stock `nix-store` stays the serve side); Lix remotes (Decision 10).

### 1.3 Exit criteria

**DECISION NEEDED (D1): what "beats `nix build --builders` on a 3-machine fleet" means.** Proposal: measure against the C++ daemon of the pin with the same machines file, on the §8.3 fleet:

| Workload (§8.3) | Metric | Target |
|---|---|---|
| W1 "pipeline": chains with 200 MB intermediates | median wall clock | **≥ 1.3× faster** |
| W1 | bytes over the home link | **≥ 2× fewer** |
| W2 "second generation": W1 again after a source change | wall clock | ≥ 1.3× faster |
| W3 "fan-out": 200 tiny independent builds | wall clock | ≥ 1.2× faster (persistent connections, no hook process per build) |
| W4 "cold big inputs": 1 GB input closure, one build | wall clock | no regression (≤ 1.05×) |
| All workloads | imports without a valid signature or CA | **0** (counted by a daemon counter and asserted) |

Options:
- (a) the table above;
- (b) a single aggregate (geometric mean ≥ 1.25×);
- (c) "faster on every workload" with no thresholds.

**Recommendation: (a).** It names where the win must come from: no ping-pong copies, affinity, and connection reuse.

### 1.4 Gates

1. **The upstream functional tests stay green as they are.** `build-remote-*` and `build-remote-trustless-*` run the *client* as a C++ chroot store (`--store $TEST_ROOT/machine0`), so ekabuildd only appears as the `--stdio` remote. They keep gating the remote side, unchanged.
2. **New orchestrator-side functional ports** (`conformance/remote/*.sh`, sourcing upstream's `common.sh`). Each upstream `build-remote*.sh` runs once more, with `--store $TEST_ROOT/machine0` replaced by the test daemon, so ekabuildd is the orchestrator. Its machines are:
   - `ssh-ng://localhost?remote-store=…`, against the C++ `nix-daemon --stdio` and against ekabuildd;
   - `ssh://localhost`, against C++ `nix-store --serve`;
   - local-path machines.

   Assertions are upstream's (per-machine placement by feature, `nix log`, keep-failed text). A builder key is configured, plus:
   - the should-fail case;
   - an **unsigned-output case that must fail**;
   - a lazy-copy-back case: an intermediate is *not* valid at home, and becomes valid with `keep-intermediates = all`.
3. **VM tests** (`nix/tests/remote-builds*.nix`, §8.1): ports of `remote-builds{,-ssh-ng}.nix` with the client running `services.ekabuild`, crossed with the client and builder matrix (§8.2).
4. **Benchmark** (§8.3): the D1 thresholds, recorded in `docs/m5-results.md`.

## 2. Executors

### 2.1 Trait changes (`ekabuild-sched::executor`)

```rust
pub enum TrustClass { Trusted, Verified, Untrusted }           // Decision 7
pub struct JobShape { /* existing fields */ pub is_fod: bool, pub trusted_only: bool,
                      pub input_closure: Arc<[StorePath]>, pub est: Option<Duration> }
pub struct BuildJob { /* existing fields */ pub staging: Option<StagingPlan> }  // from placement (§3.3)

pub enum RunOutcome {
    Registered(BuiltOutputs, BuildTimings),                     // local; unchanged
    BuiltRemote(RemoteOutputs, BuildTimings),                   // new: valid on the executor, not at home
    Failed(RunFailure, BuildTimings),
    Lost(LostAt),                                               // now says where: Connect | Staging | Running | AfterBuild
}
pub struct RemoteOutput { pub path: StorePath, pub info: UnkeyedValidPathInfo /* narHash, size, refs, ca, sigs */,
                          pub realisation: Option<Realisation> }

pub trait Executor: Send + Sync + 'static {
    fn id(&self) -> ExecutorId;
    fn class(&self) -> TrustClass;                              // Local is Trusted
    fn eligible(&self, job: &JobShape) -> Result<(), Rejection>;
    fn pool(&self) -> &TokenPool;
    fn remote(&self) -> Option<&dyn RemoteExecutor> { None }    // None for LocalExecutor
    fn run(&self, job: BuildJob, grant: Grant, events: EventSink) -> BoxFuture<'static, RunOutcome>;
}

pub trait RemoteExecutor: Send + Sync {
    fn inventory(&self) -> &PathInventory;                      // §3.1, shared, lock-free reads
    fn probe(&self, paths: Vec<StorePath>) -> BoxFuture<'static, Result<BTreeSet<StorePath>, Lost>>;
    fn stage(&self, plan: StagingPlan, events: EventSink) -> BoxFuture<'static, Result<(), Lost>>;
    fn fetch(&self, paths: Vec<StorePath>, sink: Arc<dyn ImportSink>) -> BoxFuture<'static, Result<(), FetchError>>;
    fn pin(&self, paths: &[StorePath]);                         // §4.4
    fn stats(&self) -> ExecStats;                               // EWMAs for the cost model
}
```

- `ekabuild-sched` stays free of I/O. `PathInventory`, `StagingPlan`, `ExecStats` and the cost model are plain data in the new `sched::place` module. `ImportSink` is implemented by ekabuildd over its existing `NarIngest`/`CasSink` (`ekabuildd/src/subst.rs`), with the trust check of §5.
- **The run contract changes.** "Inputs are valid locally" becomes "inputs are valid at home *or* at a holder named in the plan". Dropping the future still kills the build; the grant is still dropped at builder exit (since Decision 38 the scheduler keeps the slot until the run's outcome is in; see `Executor::run`).
- **The scheduler holds a set of executors.** `Inner.executor: Arc<dyn Executor>` becomes an `ExecutorSet`: the local executor plus the daemon's machines, plus per-request machine sets (D3). `RequestOptions.builders` stops being a warning (Decision 27 ends; `msg::BUILDERS_IGNORED` is removed).

### 2.2 Connection layer (`ekabuild-peer::remote`)

- **One async client.** `ekabuild-cli/src/client.rs` moves into `ekabuild-wire::client` and is generalised over `AsyncRead + AsyncWrite`. It gains the ops M5 needs:
  - `QueryValidPaths`, `QueryPathInfo(s)`, `QueryMissing`, `AddTempRoots`;
  - `AddMultipleToStore`, `NarFromPath`, `BuildDerivation`, `BuildPathsWithResults`;
  - `SetOptions`, `QueryRealisation`, and the feature-set handshake.

  A `serve` client covers `QueryValidPaths`, `QueryPathInfos`, `ImportPaths`/`AddToStoreNar`, `DumpStorePath` and `BuildDerivation`.
- **Transport.** `ssh` runs as a child of the daemon user with `ControlMaster=auto`, `ControlPath=<state>/ekabuild/ssh/%C`, `ControlPersist=60` (one TCP session per machine, like upstream's `SSHMaster`), `ServerAliveInterval=15`, `ServerAliveCountMax=3`, `BatchMode=yes`, `-i` and the per-machine known-hosts file. Local-path machines spawn `ekabuildd --stdio --store <root>`; `unix://` connects directly.
- **Remote command line.** `<remote-program> --stdio --option builders '' --option substitute <b>`, plus the per-job limits (`max-silent-time`, `timeout`, `max-build-log-size`, `cores`) as `--option`. Upstream's ssh-ng never sends `SetOptions` (`ssh-store.cc:92-98`), and a proxying remote daemon would otherwise offload in a loop (OR §1.3). ekabuild also sends `SetOptions` on each connection; it is honoured where the remote trusts us.
- **Pool per machine:** one *control* connection (probes, pins, metadata); up to `maxJobs` *job* connections (`BuildDerivation` blocks its connection); up to `remote-transfer-connections` (default 2) *transfer* connections. Created lazily, idle for `remote-idle-timeout` (5 min), health-checked with `QueryValidPaths([])` before reuse.
- **Remote trust detection.** Handshake ≥ 1.35 reports `isTrustedClient`; older or `ssh://` remotes are assumed trusted, as upstream does (`build-remote.cc:334-340`).

### 2.3 `WorkerExecutor` (stock or ekabuildd remote, worker protocol)

`run` with a `StagingPlan` from placement:

1. **Pin** the input closure on the control connection: `AddTempRoots`, using the pin generations of §4.4.
2. **Stage** (§4.1). Exact re-probe with `QueryValidPaths(substitute = false)`. Then:
   - with `builders-use-substitutes`, `QueryValidPaths(subset, substitute = true)` for the paths the plan assigns to self-substitution;
   - then one streamed `AddMultipleToStore` per source, references first. The `Waiting` event says "copying N paths (X MiB) to M".
3. **Build** on a job connection:
   - **trusted remote, or a CA derivation:** `BuildDerivation(drvPath, resolved BasicDerivation, mode)`. The inputs are hijacked to the input closure exactly as `build-remote.cc:349-378` does, which keeps CA output ids stable.
   - **untrusted remote with an IA derivation:** upload the `.drv` closure, then `BuildPathsWithResults([drv^*])`, upstream's fallback (`build-remote.cc:392-401`). The remote then rejects unsigned IA inputs (`daemon.cc:547,990`; the should-fail-0 test) unless they carry signatures it trusts (§4.1).
4. **Stream** `STDERR_*` frames into `BuildEvent`s:
   - `resBuildLogLine` becomes `Log`;
   - `resSetPhase` becomes `Phase`, so the log *file* gets `@nix {"action":"setPhase",…}` lines and the client's terminal does not (`remote-builds-ssh-ng.nix` checks both);
   - `startActivity(actBuild)` becomes `Started { machine: uri }`.
5. **Result.**
   - On success, `QueryPathInfo` for every built output and every realisation; outputs are then added to the executor's inventory as *built*. The result is `BuiltRemote`.
   - On failure, the remote `BuildResult` is mapped (§6).
   - Determinate status 15 becomes `OutputRejected`; 16 becomes `Lost`. Neither 15 nor 16 is ever sent to clients.

### 2.4 ekabuildd-aware remotes: CAS transfer over the same stream

ekabuildd advertises the worker feature `ekabuild-cas-1` (1.38 feature sets; stock daemons ignore it). When both sides have it, these private ops become available. Their numbers come from a private range (`0x6b00+`) that the C++ client never sends.

| Op | Request | Response | Reuses |
|---|---|---|---|
| `CasMissing` | object digests (chunks, blob indexes, dirs) | the missing subset (exact, no filter) | M4's `/cas/v1/push/missing` logic |
| `CasPushPack` | one M4 wire pack stream (D2 of M4: wire pack = local pack) | ack per 64 MiB commit | `ObjectStore::ingest_records` |
| `CasAdoptPaths` | `ValidPathInfo` + `ekm.v1` manifest per path, topological | per-path ok/err | `Store::adopt_tree` (narHash re-rendered and verified) |
| `CasManifests` | store paths | `ekm.v1` manifests + `CASSig`s | `Store::path_manifest` |
| `CasFetch` | (pack-free) object digests | a wire pack of those objects | the §5.5 endpoint's object reader |
| `InventorySince` | epoch, seq | the delta, or a full sorted list of hash parts with a new epoch | new: a registration/GC journal in the store DB |

- **Staging to an ekabuildd remote:** send the manifests of the missing paths, ask `CasMissing` for the union of their objects, push one pack, then `CasAdoptPaths`.
- **Copy-back:** `CasManifests`, a local diff (`ObjectStore::contains`), `CasFetch`, then a local `adopt_tree` through the import trust check.
- A delta transfer costs about the bytes of the new objects. This gives ekabuild remotes M4's update-delta behaviour for remote builds, at path level of placement; chunk-*aware placement* is M6.
- Without the feature, the same executor falls back to NARs.
- An ekabuildd builder signs what it builds with its `secret-key-files`, as upstream LocalStore does. With a key configured it also adds `CASSig`.

### 2.5 `ServeExecutor` (`ssh://`)

The legacy serve protocol has no temp roots, no trust query and no `QueryMissing`, so it is reduced to:
- probes with `QueryValidPaths(lock = false, substitute = false)`;
- staging with `AddToStoreNar` (serve ≥ 2.5) or `ImportPaths`;
- `BuildDerivation` with `BuildOptions` (timeouts, log size, `nrRepeats` = 0);
- copy-back with `QueryPathInfos` + `DumpStorePath`.

Without pins, a remote GC can race staging. That is detected as a missing-input failure and retried once (§6). Its inventory TTL is halved.

## 3. Affinity placement (`ekabuild-sched::place`)

### 3.1 Path inventories

Per executor: `present: HashMap<[u8; 20], Observed { at, source: Probe | Staged | Built | Delta }>`, plus a negative cache `absent: HashMap<[u8; 20], Instant>` (OR §6(a)). Global: `holders: HashMap<StorePath, SmallVec<ExecutorId>>`, plus `PathMeta { nar_size, refs }` from home or the holder's path info.

- **Pull (stock remotes).** Each scheduling tick, for each eligible candidate of each ready job, batch the closure paths whose entry is unknown or older than `remote-inventory-ttl` (default 10 min; 5 min for `ssh://`) into **one `QueryValidPaths(substitute = false)` per executor per tick**. `substitute = true` would make the remote fetch them (`daemon.cc:378-382`).
  - **Hot-set refresh:** when idle, every TTL, re-probe the union of the last hour's input closures.
  - `QueryMissing` is asked only for closures above `remote-query-missing-threshold` (256 MiB) when `builders-use-substitutes` is on. Its `willSubstitute` and `downloadSize` feed `S`.
- **Pull with epochs (ekabuildd remotes).** `InventorySince` on connect and every TTL. A full snapshot is about 2 MB for 100k paths (OR §3.2). Bloom and xor filters are rejected: they answer membership, not bytes, and staging always negotiates exactly anyway (OR takeaway 4).
- **Optimistic updates.** Staging marks the closure present; a build marks its outputs present. Without this, the same transfer is sent to several builders in turn (OR §3.3).
- **Invalidation:**
  - a lost connection or a new remote epoch makes entries *unknown*, costed at a 50% prior, without purging them;
  - a failed staging re-probe overwrites;
  - nothing is trusted for correctness: staging always re-queries.
- **No persistence in M5.** Inventories are rebuilt after a restart, at the cost of the first tick's probes.

### 3.2 Cost model (seconds throughout; OR §3.4 restricted to M5's signals)

```
T(j,e) = max(W, S) + R + B + Π
W = 0 if e has a free slot; else the earliest expected end among e's running jobs, plus queued placed work / slots
S = c_fixed(e) + n_missing · c_path(e) + Σ_src bytes(src→e) / bw(src→e)
      stock:     bytes = narSize / link_compression; paths e can substitute use bw(cache→e) when it is known
      ekabuildd: bytes = narSize × (1 − ρ(e)), where ρ(e) is the EWMA of measured CAS dedup on past stagings to e
R = est(j) / speed(e) × crowding(e)
      est: history keyed by (pname, system) in the store DB (`build_history` table: duration, peak RSS, cpu)
      speed: EWMA of est/actual per executor; machine speedFactor is only the prior; local starts at 1.0
      crowding: (running cores charged / cores) above 1.0, measured for local, assumed 1.0 for remotes
B = (j has requested outputs and lies on the critical path) ? out_bytes_est / bw(e→home) : 0
Π = (1/p_success(e) − 1) · R  +  λ · max(0, share(e) − (1+ε)/n_eligible) · R     (ε = 0.25, λ = 1)
```

- **Calibration.** `c_fixed`, `c_path` and `bw` are EWMAs per (source, executor), learned from every staging and copy-back. Priors: 0.3 s, 10 ms/path (5 ms for `ssh-ng` batch), 100 Mbit/s.
- **Path-level blindness.** On a nixpkgs bump, path overlap is ~0, so `S` degenerates to load balancing. That is acceptable for M5. The ekabuildd `ρ(e)` term is a cheap proxy until M6's chunk samples.

### 3.3 Selection: wait + ship + run

1. **One global ready queue.** It is ordered exactly as `TokenPool` orders waiters today (priority class, aging, then critical-path rank, then FIFO); the ordering function is shared, not duplicated.
2. **Tick.** A tick runs on any slot release, inventory change or new ready job, debounced to 50 ms. For each queued job in order: filter eligible executors (§3.4, §5), compute `T`, and take the argmin. Near-ties within 5% go to power-of-two random choice, weighted by free slots.
3. **Late binding.**
   - If the argmin has a free slot, the job takes it (`TokenPool::try_acquire`), builds its `StagingPlan` and starts.
   - Otherwise the job is *tentatively* assigned and may **stage during the wait** (the `max(W, S)` term), using the executor's transfer connections rather than a slot.
   - Tentative assignments are re-evaluated every tick, until a slot is granted.
4. **Delay cap.** If the chosen `W` exceeds `max(2 × T(runner-up), remote-max-delay = 10 min)`, take the runner-up.
5. **Batched placement at bursts.** When more than 4 × total slots become ready at once, place them in slot-sized batches, so later batches see earlier optimistic inventory updates (OR §3.5).
6. **Decision log.** Every decision is logged at `debug` as one line:

   ```
   place <drv> -> <exec> T=… [W=… S=… R=… B=… Π=…] alt=<exec2> T2=…
   ```

   `ekabuild-bench` replays these logs in a simulator (WP9).

### 3.4 Eligibility and fairness with Decision 22's pool

- **Eligibility.** An executor qualifies only if all of these hold:
  - the upstream `Machine` predicates are met;
  - the local executor uses `thisSystem`, `extra-platforms` and `system-features`;
  - the machine is not quarantined;
  - its trust class admits the job (§5.1);
  - `preferLocalBuild` jobs that local can build are pinned to local;
  - recursive-Nix (nested) builds stay local (`acquire_nested`).
- **Pools.** Each executor keeps its own `TokenPool`:
  - local is Decision 22's daemon-wide pool (`max-jobs` and `build-cpus`);
  - each machine has `maxJobs` slots and `cpus = maxJobs`;
  - `cores` for a remote job is the request's effective `cores` (0 means the remote decides), passed as `--option cores`.
  - Upstream's `max-jobs` likewise limits only local builds.
- **Client limits.** A client's `max-jobs` other than 0 is ignored (Decision 28; since 2026-12-28 Decision 40 (c): a trusted client's N is its request's share of the *local* pool only, never of a remote machine's slots). `max-jobs = 0` removes local only. The Decision 22 guarantee therefore holds unchanged: no client can oversubscribe any machine.
- **Fairness.**
  - Within one daemon, every request's jobs share one queue order, so a large request cannot starve an interactive one on remote slots either.
  - Across several orchestrators sharing a stock builder there is no arbitration in M5: the builder's own `max-jobs` queues the surplus. ekabuildd builders apply Decision 6's simple policy: local clients first, FIFO across remote orchestrators, `remote-orchestrator-max-slots` cap.
- **Transfer back-pressure.** `remote-transfer-connections` per machine, plus a daemon-wide `remote-upload-bandwidth` token bucket (0 = unlimited) on the home uplink.

## 4. Data movement

### 4.1 Shipping inputs

The `StagingPlan` lists, per missing path, a **source**:
1. `Self_` (the remote substitutes it), when `builders-use-substitutes` is set and `QueryMissing` or the cost model prefers it;
2. `Home` (valid locally);
3. `Relay(e')` (only valid on another executor).

How each source moves:
- `Home → stock remote`: one streamed `AddMultipleToStore` per batch, references first, NARs rendered from the local store. Existing `Sig`s are forwarded.
- `Home → ekabuildd remote`: the CAS delta of §2.4.
- `Relay(e') → e`: stream `NarFromPath` from `e'` into `AddMultipleToStore` on `e`, through home **without registering** at home. With both sides ekabuildd: `CasManifests`/`CasFetch`, then `CasMissing`/`CasPushPack`. The objects pass through home's CAS as a pending lease (not made valid), so a second relay of the same objects is free; they are dropped by compaction later. Direct `e' → e` is M6.
- **Upload signatures.** A trusted session needs none. For an untrusted remote, `remote-upload-secret-key-file` (optional) signs uploaded IA paths with a fleet key the builders trust (OR §4.3). This works without `trusted-users` on the builder. Without the key, untrusted remotes get only CA derivations and paths that are already signed.

### 4.2 Lazy copy-back (Decision 8)

A remote output is fetched home when, and only when, there is **home demand**:
- (a) it is a target of a request: `BuildPaths*` must return with the outputs valid locally, which is the client contract;
- (b) a consumer is placed on the local executor;
- (c) `keep-intermediates` asks for it;
- (d) the build's requester set a `post-build-hook`: upstream runs the hook at home for a remote build only after `build-remote` copied the outputs back, with `DRV_PATH`, `OUT_PATHS` and the hook's environment as for a local build (`nix:src/libstore/build/derivation-building-goal.cc:990-1017`), so the hook may read them. With a hook, the scheduler copies the build's outputs (and their remote-only references) home as soon as the remote's result is in, then runs the hook (`Executor::post_build_hook`, asked of the local executor, which owns the hook settings): **a hook turns lazy copy-back off for the builds it runs for** (correctness over transfer savings, Decision 39). The slots are free by then (Decision 38: the machine's slot is released when the remote's path infos are in), and the outputs are valid before the hook runs, so a hook that asks the daemon for `$DRV_PATH^*` is answered at once (`already_valid`, concern 236). A failing hook fails the build as for a local build (upstream throws from `runPostBuildHook`); its outputs stay valid. A copy-back that loses the build's own outputs is a run lost after the build (re-placed), one that loses a remote-only reference rebuilds its producer, and a refused import fails the build with the check's reason.

| `keep-intermediates` | Behaviour |
|---|---|
| `none` (default) | only (a), (b) and (d) |
| `small` | also every output with `narSize ≤ keep-intermediates-max-size` (default 16 MiB), in the background |
| `all` | every remote output, in the background (upstream-like local store contents, without the critical-path cost) |

- **Pipelining.** Copy-back does not hold the executor's slot; demand (a) blocks only that request's result, as registration does today; background copies run at `Batch` priority on transfer connections.
- **Import path.** Everything goes through ekabuildd's `ImportSink` (`NarIngest` for NARs, `adopt_tree` for CAS), with §5's check **before** anything becomes valid.
- **Remote-only outputs.** An `OutputNode` not valid at home but with a live holder resolves to `AvailableRemote` instead of rebuilding. A later request that *targets* it triggers a copy-back reported as `Substituted` (1); `QueryMissing` reports it as `willSubstitute` with `narSize` as the download size.
- **Logs** stream home as they happen (the scheduler owns the sink), so `nix log` works wherever a derivation was built; `max-build-log-size` and the `log-lines` tail are enforced locally.

### 4.3 Holder lifetime and remote GC

- **Stock remotes:** the control connection holds `AddTempRoots` for running jobs' input closures and every remote output with outstanding demand (unfinished consumer, pending copy-back, `keep-intermediates`). Temp roots cannot be removed singly, so every `remote-pin-rotate` (30 min) a new pin connection re-pins the live set and the old one closes.
- **ekabuildd remotes** keep a connection's temp roots as a lease for `remote-pin-lease` (15 min) after a disconnect.
- An output without demand is unpinned at the next rotation and stays in `holders` as *unpinned*: usable only after an exact re-probe. Home GC is unaffected (holders are not roots).

## 5. Trust and signatures (Decision 7)

### 5.1 Classes

| Class | Configured by | Eligible jobs | Import rule |
|---|---|---|---|
| `trusted` (default for daemon-side machines) | §7 | all | IA outputs: a signature valid under the machine's keys (§5.2). CA outputs: content-address verified on ingest |
| `verified` | §7 | derivations not marked `trusted_only` and not impure/`__noChroot` | outputs quarantined (pinned remotely, not used by consumers elsewhere, not imported) until a **second executor of a different machine** produces the same narHash for every output. A mismatch marks the derivation non-deterministic and reruns it on a `trusted` executor. Costs about 2× CPU; it is used only when placement finds a second slot (the second run is a placement with `trusted_or_verified ∖ {e}`) |
| `untrusted` | §7 | **fixed-output derivations only** (plus `--check` runs whose outputs are discarded) | the FOD hash is verified on import. Inputs must not include `trusted_only` paths |

`trusted_only` jobs:
- FODs that use `impureEnvVars` (credentials such as netrc);
- `__noChroot`;
- derivations whose name matches `remote-trusted-only` (a glob list, default empty).

`trusted_only` input paths stay on `trusted` executors (Decision 7, "secret-adjacent").

### 5.2 Signature check on import ("no unsigned imports")

- **Content is always checked.** narHash and narSize are recomputed on ingest (existing ingest behaviour), and the references come from the signed fingerprint.
- **Input-addressed outputs** need a `Sig` on the `1;` fingerprint by a key in the machine's `builder-keys`. Without per-machine keys, a key in `trusted-public-keys` is accepted (§7, D2).
  - Stock builders produce these signatures when `secret-key-files` is set: LocalStore signs what it builds, and `QueryPathInfo` returns the signatures.
  - ekabuildd builders sign as well (§2.4).
- **CA outputs** are self-verifying: a FOD's declared hash, or a floating CA path recomputed from content. They need no signature, as for substitution.
- **Floating-CA realisations** (`drvOutput → path`) are claims. They are accepted only from `trusted` executors, or after `verified` agreement.
- **`require-sigs` does not relax the import check.** `require-sigs = false` governs client `AddToStore`/substitution, as upstream. Builder imports are a separate rule with its own explicit opt-out per machine (D2).
- **A failed check** rejects the import, quarantines the machine (§6) and reschedules elsewhere. With no alternative left, the result is `MiscFailure` with "output of '<drv>' built on '<uri>' lacks a valid signature by a key trusted for that machine".
- **Counter.** A `remote/imports` counter (verified by sig / by CA / by agreement / rejected) is written to the stats file, and the benchmark asserts it.

## 6. Failure handling

| Failure | Detection | Action |
|---|---|---|
| Connect/handshake fails | ssh exit, 30 s handshake timeout | `Lost(Connect)`: re-place excluding `e` for this job; machine `consecutive_failures++`, `disabled_until = now + 15 s·2^n` (cap 10 min). Upstream disables for the hook's lifetime |
| Lost during staging | stream error, ssh keepalive | `Lost(Staging)`. Paths already committed remotely stay; inventory is re-probed on the next attempt, so a retry resumes. CAS pushes are idempotent and resume exactly |
| Lost while running | keepalive, EOF | `Lost(Running)`: re-place with `p_success(e)` lowered. Dropping the connection kills the remote build (`MonitorFdHup`; SIGTERM to the remote `nix-daemon --stdio`) |
| Lost after build, before copy-back | fetch error | retry the fetch from `e` up to 3 times with backoff, then from any other holder. Otherwise **re-open the producer `BuildNode`**: its outputs are marked lost and it is rebuilt (nodes gain a `Rebuild` transition, bounded by `max_lost_retries`) |
| Partial copy-back | stream error mid-NAR or mid-pack | nothing is valid until `commit`/`adopt_tree`; objects already ingested stay as leased CAS objects, and the retry fetches only what is missing |
| Input vanished on the remote (GC race, `ssh://`) | `BuildDerivation` missing-input error | re-stage once, as infrastructure failure; then `Lost(Staging)` |
| Timeouts | scheduler-owned `max-silent-time`/`timeout`, plus remote `--option` backstops | `TimedOut` (8), and the remote is cancelled by dropping the job connection |
| Log limit | local byte count | `LogLimitExceeded` (11), cancelled the same way |
| Remote build failure | remote `BuildResult` | pass the status through (3, 5, 6, 8, 11, 12) with upstream's hook message prefix (§1.1) and the **locally kept** log tail. `PermanentFailure` is never retried elsewhere |
| Remote `TransientFailure` | status 6 | retry on another eligible executor, up to `remote-transient-retries` (2); then report 6 |
| Infrastructure retries exhausted | `lost > max_lost_retries` (existing) | `TransientFailure` (6) with the machine names (OR §5) |
| Signature failure | §5.2 | quarantine the machine for `remote-quarantine` (1 h); reschedule elsewhere |
| ekabuildd restart | — | stock remotes: sessions drop, builds die (Nix semantics). ekabuildd remotes: pinned outputs survive the lease; inventory re-probe finds them |

`Lost` changes behaviour: today `nodes.rs` retries on the only executor. M5 re-runs placement with the failed executor penalised, and counts both per job (`max_lost_retries`) and per machine.

## 7. Configuration and CLI

| Setting (daemon-side unless noted) | Default | Meaning |
|---|---|---|
| `builders` | `@<conf_dir>/machines` (as today) | upstream syntax (§1.1). Re-read on SIGHUP and when the file's mtime changes; connections of removed machines drain |
| `builders-use-substitutes` | false | upstream; enables `Self_` sources |
| `builder-keys` | empty | `uri-or-host=keyname:base64 …`: per-machine output keys (§5.2) |
| `builder-trust` | empty | `uri-or-host=trusted\|verified\|untrusted\|trusted-unsigned`; unspecified ⇒ `trusted` |
| `keep-intermediates`, `keep-intermediates-max-size` | `none`, 16 MiB | §4.2 |
| `remote-upload-secret-key-file` | empty | §4.1 |
| `remote-inventory-ttl`, `remote-max-delay`, `remote-transfer-connections`, `remote-upload-bandwidth`, `remote-pin-rotate`, `remote-pin-lease`, `remote-transient-retries`, `remote-quarantine`, `remote-trusted-only`, `remote-orchestrator-max-slots` | §3–§6 | daemon-only; clients cannot override them (like the `cas-*` settings) |

- **Machines file location.** The NixOS module sets `builders = @/etc/nix/machines` when `nix.buildMachines` is non-empty, so `nix.distributedBuilds` configurations work unchanged.
- **ssh as the daemon user.** The module also gives the `ekabuild` user an `~/.ssh`, and documents that ssh keys must be readable by that user, since the daemon is not root (Decision 23).
- **Status.** The active-builds JSON (op 48, `active_builds_json`) gains `machine`, plus a per-machine section: slots, health, quarantine, inventory size, bandwidth EWMAs. `ekabuild machines` (in `ekabuild-cli`) prints it.

**DECISION NEEDED (D3): client-supplied `builders`.** Today untrusted clients may only set it to `""` (`ekabuild-config/src/client.rs:136-142`), as upstream.
- (a) **Upstream semantics.** A trusted client's non-empty `builders` *replaces* the daemon's machine set for its request: a request-scoped `ExecutorSet`, pooled by URI so identical machines share connections and slots. `""` means local only. These machines default to `trusted` class, with the import check under the *daemon's* keys.
- (b) Merge the client's machines with the daemon's.
- (c) Ignore the client's machines (warn), keeping only `""`.

**Recommendation: (a).** `build-remote*.sh` and `nix build --builders …` rely on it, and the import check still guards the store. Two caveats: ssh runs as the daemon user (not the client), so per-user ssh keys do not apply; and a client-named machine without a key match fails its first import unless it is marked `trusted-unsigned` daemon-side.

## 8. Test plan

### 8.1 VM tests (KVM present)

1. `vm-remote-builds`: the port of `remote-builds.nix`, with ekabuildd on the client (`services.ekabuild`, owner mode) and two stock builders over `ssh://`. It keeps upstream's assertions:
   - output on builder1;
   - two concurrent builds spread across both builders;
   - the failing build fails;
   - `builder1.block()` ⇒ the build succeeds on builder2, our `Lost(Connect)` path.

   Builders get `secret-key-files`, and the client `builder-keys`. A variant without keys must fail with the §5.2 message.
2. `vm-remote-builds-ssh-ng`: the same over `ssh-ng`. It also checks that `@nix` setPhase lines are in `nix-store --read-log` and not on stderr.
3. `vm-remote-ekabuild`: builders run ekabuildd. It checks:
   - CAS staging and copy-back (byte counters);
   - an intermediate stays remote and is not valid at home;
   - `keep-intermediates = all` brings it home;
   - a `verified` pair agrees;
   - a mismatch (a builder whose output differs) is rejected.
4. `vm-remote-faults`, by fault injection (`iptables DROP` mid-stage, mid-build and mid-copy-back; remote `nix-collect-garbage` between probe and build): every build completes or fails with the expected status, and no partial path is valid.

### 8.2 Client × builder matrix

The client is always a C++ client talking to ekabuildd; the builder is a stock daemon or ekabuildd.

| | Builder 2.37 (pin) | Builder 2.34 | Builder 2.18 | Builder DetNix |
|---|---|---|---|---|
| Client 2.37 | offline | offline (2.34.9 is in the local store) | network | network |
| Client 2.34 | offline | offline | — | — |
| Client 2.18 | network | — | — | — |

**DECISION NEEDED (D4): network for the matrix.** Only 2.34 and 2.37 are in the local store.
- (a) **Offline only** (2.37 × 2.34, both directions).
- (b) **Also fetch once from cache.nixos.org** `nixVersions.nix_2_18` (nixpkgs 23.11; worker protocol 1.35, the oldest with `isTrustedClient`) and `nix_2_24`, like upstream's `otherNixes`.
- (c) (b) plus Determinate Nix from its flake.

**Recommendation: (b).** The worker client must handle 1.35-era remotes, and a one-time ~150 MiB fetch matches the conformance-control precedent. DetNix (c) is optional: its builder-side divergences (status 15/16, op 48) are covered by unit tests on the mapping.

### 8.3 Benchmark (`conformance/bench/remote/`, offline)

- **Fleet:** 3 VMs, home (2 vCPU, also builds) and two builders (2 vCPU each); links shaped with `tc tbf` + `netem` (home uplink 100 Mbit/s, 10 ms RTT).
- **Workloads** W1–W4 (§1.3), synthetic from static busybox: run time is `sleep` (the shared host's CPU does not skew it), bytes from a seeded generator.
- **Method:** alternating rounds of `nix build --builders @machines` via the C++ daemon of the pin vs ekabuildd, fresh stores, medians of 5, bytes per link from nftables counters.
- **Ablations.** ekabuildd with eager copy-home (`keep-intermediates = all`, on the critical path) and with placement replaced by upstream's `load/speedFactor` rule, so the report can attribute the win.
- **Simulator.** Replays the decision logs to tune `ε`, `λ` and the delay cap without VMs (WP9).

### 8.4 Unit and property tests

- `machines` golden data;
- wire-client codecs against upstream golden data (`$EKABUILD_NIX_SRC/src/libstore-tests/data/{worker,serve}-protocol`);
- cost-model invariants: monotone in `W` and `S`, and the bounded-load cap holds under adversarial arrival orders;
- a property test that a sequence of `Lost`s never yields a client-visible `Lost` or a double registration;
- the import trust matrix (class × CA/IA × signature).

## 9. Work packages

| WP | Content | Files (ownership) | Depends on |
|---|---|---|---|
| 1 | Async worker and serve clients; move `ekabuild-cli`'s client | `ekabuild-wire/src/client/{mod,worker,serve}.rs`; `ekabuild-cli/src/client.rs` (now a thin wrapper) | — |
| 2 | `machines` parser port, settings, reload | `ekabuild-config/src/{machines.rs,settings.rs}`; `ekabuildd/src/build_ops.rs` (drop `effective_builders`) | — |
| 3 | Trait changes, `ExecutorSet`, `place` module (inventory types, cost model, ready queue, decision log), `Lost` re-placement, `AvailableRemote`/`Rebuild` node states | `ekabuild-sched/src/{executor,place/*,nodes,pool,msg,lib}.rs` | — |
| 4 | Transport (ssh/ControlMaster/known-hosts, child `--stdio`, unix), connection pools, `WorkerExecutor`, `ServeExecutor`, staging and copy-back over NARs, pins | `ekabuild-peer/src/remote/{ssh,pool,worker,serve,stage,fetch,pin}.rs` (crate description updated: "remote executors (M5); iroh peers, lease (M6)") | 1, 3 |
| 5 | Import trust: `ImportSink`, per-machine keys and classes, `verified` agreement, counters | `ekabuildd/src/remote_import.rs` (new), `ekabuildd/src/keys.rs`, `ekabuildd/src/subst.rs` (sink reuse) | 3 |
| 6 | Daemon wiring: executor set from config, request-scoped sets (D3), status JSON, `ekabuild machines`; NixOS module options | `ekabuildd/src/{build_ops,state}.rs`, `ekabuild-cli/src/machines.rs`, `nix/module.nix` | 2, 4, 5 |
| 7 | `ekabuild-cas-1` ops (server and client), inventory journal, remote leases | `ekabuild-wire/src/daemon/ops.rs` (private range), `ekabuildd/src/cas_ops.rs` (new), `ekabuild-store/src/inventory.rs` (new, with migration v4), `ekabuild-peer/src/remote/cas.rs` | 4, M4 store APIs |
| 8 | Functional ports and expectations | `conformance/remote/*.sh`, `conformance/upstream/{shim.nix,overrides.sh}`, `nix/conformance.nix` | 6 |
| 9 | VM tests, matrix, benchmark, simulator; `docs/m5-results.md` | `nix/tests/remote-*.nix`, `conformance/bench/remote/`, `crates/ekabuild-bench/src/placesim.rs`, `flake.nix` | 6 (7 for `vm-remote-ekabuild`) |
| 10 | Deferred substitution: a `PathNode` needed only as input to a remote job is not substituted home when the remote can substitute it (#13475) | `ekabuild-sched/src/nodes.rs`, `place/*` | 3, 4; behind `remote-defer-substitution`, not part of the exit |

**Order.** 1, 2 and 3 run in parallel. Then 4 and 5. Then 6, followed by 8 (first gate: the functional ports pass with stock remotes). 7 starts after 4 and can run alongside 8. 9 comes last; 10 is optional.

**Risks:**
- **Scheduler surgery (WP3)** touches the hottest M3 code. Mitigation: land the trait and `ExecutorSet` with only the local executor first, under the full conformance and difftest suites, before any remote executor exists.
- **Lazy copy-back versus client expectations.** Tools that assume intermediates are local, such as `nix-store -qR` on a drv output closure or `nix copy` of intermediates, see them missing. Mitigations: `keep-intermediates`, the `Substituted` fetch on demand, and documentation.
- **Stock-remote quirks** (proxying `--stdio` offload loops, unknown pre-1.35 trust, `ssh://` without pins): `--option builders ''`, assume trusted, re-stage; covered by the matrix.
- **The unprivileged daemon and ssh.** Keys, agent and known_hosts belong to the `ekabuild` user, a migration trap for `nix.buildMachines` users who have root keys. The module must make this explicit.
- **Single-host VM benchmarks are noisy.** Mitigations: `sleep`-based work, shaped links, alternating rounds and medians. If the noise still hides the D1 margins, results are reported with spread, and the user decides.
- **Path-level affinity is weak after mass rebuilds** (OR §3.1). The M5 win comes mostly from removing ping-pong and from connection reuse; M6's chunk samples address the rest.

## 10. Decisions needed

| # | Question | Options | Recommendation |
|---|---|---|---|
| D1 | What "beats `nix build --builders`" means (§1.3) | (a) per-workload thresholds; (b) one aggregate; (c) "faster everywhere" | **(a)**: W1/W2 ≥ 1.3×, W3 ≥ 1.2×, W4 no regression, W1 home bytes ≥ 2× fewer, zero unchecked imports |
| D2 | Strictness and key source for "no unsigned imports" (§5.2) | (a) strict: IA outputs need a signature by a per-machine `builder-keys` key or, absent one, any `trusted-public-keys` key; the only escape is an explicit daemon-side `builder-trust = host=trusted-unsigned`, logged as a warning per import; (b) as (a), but daemon-side machines default to `trusted-unsigned` (upstream hook parity, `NoCheckSigs`) and only client-supplied machines must sign; (c) per-machine keys mandatory, `trusted-public-keys` never used for builders | **(a)**. It meets the exit criterion by default; stock builders need only `secret-key-files`, and the upstream VM-test ports add keys. Migration cost: NixOS users with `nix.buildMachines` must set a key on each builder, or opt out per machine |
| D3 | Client-supplied `builders` (§7) | (a) a trusted client's value replaces the daemon's set for its request; (b) merge; (c) ignore | **(a)**: upstream semantics, needed by the functional ports |
| D4 | Network for the version matrix (§8.2) | (a) offline 2.37 × 2.34; (b) plus 2.18 and 2.24 fetched once; (c) plus Determinate | **(b)** |

Settled here without the user, following earlier decisions:
- `ssh://` is in scope, because the gate test and NixOS default use it.
- `keep-intermediates = none` by default (Decision 8).
- Untrusted executors get FODs only (Decision 7).
- Direct builder-to-builder transfer waits for M6; M5 relays through home without registering.
- Remote executors live in `ekabuild-peer`.
