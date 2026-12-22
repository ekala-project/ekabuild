# nix-daemon build execution: behaviour specification

| | |
|---|---|
| Source | upstream Nix, shallow clone at `/tmp/ekabuild-src/nix` |
| Version / commit | 2.37.0, `2984107c252701cd23103cdc6b8ac2b229ebe7a9` (2026-12-20) |
| Scope | How the daemon schedules and executes builds and substitutions: the goal scheduler, derivation semantics, the Linux sandbox, output registration, Darwin and FreeBSD in brief, substitution, remote builds, logging. |
| Out of scope | The daemon process model, worker protocol framing, the SQLite store DB and GC, which are covered in sibling documents. This one touches them only where build execution depends on them. |
| Citation style | `path:line`, relative to the repository root. Line numbers refer to this commit. |
| Marking | **INFERENCE:** marks a conclusion drawn from reading code that the code does not state outright. Doc/code mismatches are called out explicitly. In those cases the code is what a reimplementation must match. |

Nix 2.37 is substantially different from the 2.1x/2.2x code that most existing write-ups describe. Goals are Boost.Asio C++20 coroutines. `DerivationGoal` is now per-output. Realisations are being renamed to the "build trace". A `SubmitStore` / `builder-rpc-v0` mechanism exists, as do external builders, FreeBSD jails and a rootless `nix-nswrapper`. Do not port behaviour from memory of older versions.

---

## 0. Key takeaways for ekabuild

1. **There is no daemon-global scheduler.** Each client connection gets its own re-exec'd worker process (`src/nix/unix/daemon.cc:436-474`). Within that process, `LocalBuilder` creates a fresh `Worker` per `buildPaths`/`buildDerivation` call (`src/libstore/include/nix/store/build/worker.hh:172-179`), and each `Worker` gets its own `max-jobs` and `max-substitution-jobs` semaphores (`src/libstore/build/worker.cc:28-29`). `max-jobs` therefore limits builds per client request, not per machine. Concurrent builds are coordinated across processes only by `flock` files: output-path locks, build-user/UID-slot locks, and the remote-builder slot files. A Rust daemon with one global scheduler would be a behavioural improvement, as long as it keeps the lock-file protocol so it interoperates with any C++ Nix that still runs against the same store.
2. **The scheduler is a single-threaded event loop.** All goals for a request run on one `asio::strand` over an `io_context` run on the calling thread (`worker.hh:201-206`, `worker.cc:262`). Only substitution work goes to a thread pool (`worker.cc:199-205`). Several things block that loop for every other build in the request: sandbox setup and `fork`/`clone`, the synchronous build-hook handshake (which includes an SSH connect), the whole of `registerOutputs` (hashing, NAR rewriting, copying, SQLite), cgroup teardown with `sleep_for`, and blocking `flock` for floating-CA outputs. This is the largest performance opportunity.
3. **Goal graph.** The goal types are `DerivationTrampolineGoal`, `DerivationGoal` (one per wanted output), `DerivationResolutionGoal`, `DerivedOutputGoal`, `BuildTraceTrampolineGoal`, `BuildTraceEntrySubstitutionGoal`, `DerivationBuildingGoal` and `StoreObjectSubstitutionGoal`. They are deduplicated per `Worker` by key and joined with all-or-cancel semantics unless `--keep-going` is set (§1).
4. **Order of operations per output:** substitute the output, then resolve if needed (CA/deferred/dynamic), then obtain the inputs, then build. The building goal takes output locks, re-checks validity, and then tries the hook before local building, unless `preferLocalBuild` is set or the mode is check/repair (§1.4).
5. **The builder-visible contract is exact and order-sensitive.** This covers environment variables (§2.4), structured attrs and `passAsFile` files (§2.5), the `/build` layout, `/etc/passwd` contents, `/dev` nodes, UID 1000/GID 100 (or 0/0 with `uid-range`), hostname `localhost`, the seccomp rules, `ADDR_NO_RANDOMIZE`, and the PTY-based stdout/stderr (§3). Reproducibility-sensitive packages depend on all of it.
6. **Output registration is the subtle part.** It covers scratch paths and hash rewriting (`rewrite:` fallback paths), masked self-reference hashing for CA outputs, a copy that breaks smuggled file descriptors for FOD and impure outputs (CVE-2024-27297), registering a wrong-hash FOD output anyway under its real CA path, `.check` directories, and realisation registration (§4).
7. **The `BuildResult` wire statuses are a fixed table, values 0–14** (`src/libstore/common-protocol.cc:94-110`). `HashMismatch` is internal-only and is sent as `OutputRejected`. Failures from a remote (hook) build are always `MiscFailure`. Cancelled goals are omitted from `buildPathsWithResults`, so the reply can be shorter than the request (`src/libstore/build/entry-points.cc:105-115`).
8. **Doc/code mismatch.** The `max-jobs` docs say `preferLocalBuild` derivations are always built locally even when `max-jobs = 0`. The code rejects local building whenever `max-jobs == 0` (`src/libstore/build/derivation-building-goal.cc:577-609`). Match the code.
9. **FOD networking.** Fixed-output derivations simply do not get a `CLONE_NEWNET`, so they share the host network namespace. There is no pasta or slirp. A Landlock "abstract unix socket" scope is applied on a best-effort basis (§3.7). An ekabuild network-isolated FOD mode would be new behaviour.
10. **Remote builds go through an external hook process** (`nix __build-remote`) that speaks a stdio protocol (§7.3):
    - The hook connects over SSH *before* it answers `# accept`, and the daemon reads that answer with a blocking `readLine`.
    - The hook copies outputs back by writing **directly into the local store DB**. It bypasses the daemon's output locks through `locksHeld`, and it skips signature checks.
    - Failures collapse to `MiscFailure`.
    - Load balancing is done with `flock` slot files in `/nix/var/nix/current-load`.

    To keep that hook unchanged, a Rust daemon must preserve all of this. The alternative is to absorb remote building into the daemon.
11. **Substitution is depth-serialised.** A path's NAR is fetched only after all of its references are valid. Substituters are queried one after another for each path. `FileHash` is never verified. A failure moves on to the next substituter instead of retrying the same one (§6).

---

## 1. Scheduler

### 1.1 Process and Worker lifetime

| Layer | Behaviour | Cite |
|---|---|---|
| Connection | The acceptor re-execs itself as `nix-daemon.worker-<pid>` with `--stdio --force-(un)trusted --process-ops`, one process per client connection. | `src/nix/unix/daemon.cc:436-474` |
| Per request | `LocalBuilder::getWorker()` makes a new `Worker` for every `buildPaths`, `buildPathsWithResults`, `buildDerivation`, `ensurePath` and `repairPath` call. The comment says this is "to avoid reusing a worker between calls". | `src/libstore/include/nix/store/build/worker.hh:172-179`, `src/libstore/build/entry-points.cc:11-43` |
| Event loop | `asio::io_context ioContext` plus `asio::strand ex`. `Worker::run` calls `ioContext.run()` on the caller's thread. | `worker.hh:201-206`, `src/libstore/build/worker.cc:215-267` |
| Blocking pool | `substitutionThreadPool`, an `asio::thread_pool` with `max(max-substitution-jobs,1)` threads, created lazily. | `worker.cc:199-205` |
| Interrupt | SIGINT triggers a `terminal` cancellation of the top-level join and cancels both semaphores. | `worker.cc:227-234` |
| Background GC | A coroutine calls `LocalStore::autoGC(false)` every 10 s while goals run (`min-free`). | `worker.cc:239-254` |
| Recursive Nix | Each recursive-Nix connection from a builder gets a fresh `Worker` on a daemon thread, which is a separate scheduling domain. | `src/libstore/build/derivation-building-goal.cc:1136-1154` |

### 1.2 Goals as coroutines

- `Goal::Co<T>` is `asio::awaitable<T>` (`src/libstore/include/nix/store/build/goal.hh:53-54`). Each goal's constructor stores its top-level coroutine. The coroutine is `co_spawn`ed lazily the first time something joins the goal (`src/libstore/build/goal.cc:29-53`).
- **Failure as a value.** A `BuildError` thrown by the top coroutine is caught and turned into `BuildResult{.inner = error}` (`goal.cc:40-47`). Any other exception is stored in `Goal::error` and re-thrown into every waiter (`goal.cc:61-67, 166-167`). Such an error aborts the whole request (`worker.cc:256-266`).
- **Deduplication.** `Worker` keeps `weak_ptr` maps keyed by derivation path, output, `DrvOutput` and `SingleDerivedPath` (`worker.hh:223-231`). `initGoalIfNeeded` returns the live goal if there is one (`worker.cc:53-61`). `removeGoal` erases an entry only if it still points at that goal (`worker.cc:149-197`).
- **`finish`** (`goal.cc:55-100`):
  1. Store the result.
  2. Log the failure, unless the status is `NoSubstituters`, the goal is top-level, or `preserveFailure` is set. In those cases log at debug level.
  3. Post completions to the waiters.
  4. Post the finalizers *after* the waiter notifications, so a released build slot cannot be granted to a sibling that is about to be cancelled (`goal.hh:150-163`).
- **`join(goal)`** counts waiters. When the last waiter leaves a goal that has not finished, the goal is cancelled with `cancellation_type::terminal` and removed (`goal.cc:112-132`). Cancelling a building goal destroys its frame, and the `DerivationBuilderUnique` deleter then kills the child and cleans up (`src/libstore/unix/build/unix-derivation-builder.cc:1032-1043`).
- **`join(goals, keepGoing)`** runs a `make_parallel_group`. Without keep-going, the first waitee that fails (any status except `NoSubstituters`) or throws cancels all the others (`goal.cc:172-218`). `await()` returns the number of waitees that *finished* with a failure. Cancelled waitees are not counted (`goal.cc:220-231`).
- **`waitForAWhile()`** sleeps `build-poll-interval` seconds (default 5) on a steady timer (`goal.cc:233-239`, `src/libstore/include/nix/store/worker-settings.hh:325`). It is used when polling for locks, build users and postponed hooks.
- **`preserveFailure`.** A "trampoline" parent sets this on a child whose failure the parent will report itself (`goal.hh:175-184`).

### 1.3 Goal types

| Goal | Key (dedup) | Created by | Job | Cite |
|---|---|---|---|---|
| `DerivationTrampolineGoal` | (`SingleDerivedPath` drvReq, `OutputsSpec`) | `makeGoal(DerivedPath::Built)`, `buildDerivation` | Obtain the `.drv` if needed, which may mean building it (dynamic derivations). Then fan out one `DerivationGoal` per wanted output and aggregate. | `src/libstore/build/derivation-trampoline-goal.cc:52-238` |
| `DerivationGoal` | (drvPath, one output name) | trampoline, resolution, repair | Check validity, then substitute, then resolve, then obtain inputs, then delegate to `DerivationBuildingGoal`. Reports only its own output. | `src/libstore/build/derivation-goal.cc:46-382` |
| `DerivationResolutionGoal` | drvPath | `DerivationGoal`, `BuildTraceTrampolineGoal` | Realise each `Built` input via a `DerivedOutputGoal`, then `tryResolve` into a `BasicDerivation` and compute the resolved drv path. | `src/libstore/build/derivation-resolution-goal.cc:74-112` |
| `DerivedOutputGoal` | `SingleDerivedPath::Built` | resolution | Learn an input's output *path*, from a static path or the build trace, without fetching contents. Fall back to building. | `src/libstore/build/derived-output-goal.cc:19-65` |
| `BuildTraceTrampolineGoal` | `SingleDerivedPath::Built` | `DerivedOutputGoal` | Resolve a dynamic drv path, then a static output path, otherwise (resolve and) look the output up in the build trace via substitution. | `src/libstore/build/build-trace-trampoline-goal.cc:21-143` |
| `BuildTraceEntrySubstitutionGoal` | `DrvOutput` | `DerivationGoal`, trampoline | Fetch a realisation (build-trace entry) from substituters. See §6. | `src/libstore/build/build-trace-entry-substitution-goal.cc` |
| `StoreObjectSubstitutionGoal` | `StorePath` | many places | Substitute one store object, references first. See §6. | `src/libstore/build/store-object-substitution-goal.cc` |
| `DerivationBuildingGoal` | drvPath | `DerivationGoal` | Actually build all outputs of a `BasicDerivation`, locally or through the hook. No substitution of outputs. | `src/libstore/build/derivation-building-goal.cc:330-1333` |

Top-level requests map as follows: `DerivedPath::Built` becomes a `DerivationTrampolineGoal`, and `DerivedPath::Opaque` becomes a `StoreObjectSubstitutionGoal`, with `Repair` iff `bmRepair` (`worker.cc:135-147`). `buildPaths` deduplicates identical requests (`entry-points.cc:47-52`).

### 1.4 State machines

**DerivationTrampolineGoal** (`derivation-trampoline-goal.cc`)
1. Loading the derivation (`:58-131`). In `bmNormal`, if `resolveDerivedPath` succeeds, add a temp root first and then check validity in the eval store or the main store (`:68-88`). Otherwise await `makeGoal(DerivedPath::fromSingle(drvReq))`, i.e. substitute the `.drv` or build it (`:93-97`). A failure gives `DependencyFailed: "failed to obtain derivation of '%s'"` (`:101-106`). Read the `.drv` from the eval store, then the main store (`:121-128`).
2. Fan-out (`:133-165`). Expand `OutputsSpec::All` to every output. Make one `DerivationGoal(storeDerivation=false)` per output with `preserveFailure=true`.
3. Aggregation (`:169-237`):
   - On any failure, return the first failing child's whole `BuildResult`, including its timings.
   - Otherwise union the `builtOutputs`. The status is the minimum over `Built < Substituted < AlreadyValid < ResolvesToAlreadyValid`. The timings come from the child with the largest `timesBuilt`.

**DerivationGoal** (`derivation-goal.cc:46-382`)
1. If the wanted output is not in `drv.outputs`, fail with `MiscFailure` (`:53-58`). Parse `DerivationOptions` (`:60-68`). Require `ca-derivations` if the output paths are not statically known (`:70-71`). Add temp roots for all known output paths (`:73-75`).
2. **Impure derivations** (`Xp::ImpureDerivations`) skip steps 3 to 5 (`:79-80`).
3. `checkPathValidity()` (`:475-530`):
   - The static output path or, with `ca-derivations`, a realisation found in the eval or main store gives the candidate.
   - The status is `Absent`, `Valid` or `Corrupt`. The contents are hashed only in `bmRepair`, via `Worker::pathContentsGood`, which is cached (`worker.cc:269-286`).
   - With `ca-derivations`, a valid static output that has no realisation gets one registered on the spot (`:511-525`).
   - If the output is `Valid` and the mode is `bmNormal`, return `AlreadyValid` (`:86-88`).
4. **Substitution**, if `substitute=true` and the derivation allows it (`allowSubstitutes` or `always-allow-substitutes`, `src/libstore/derivation/options.cc:353`) (`:100-127`):
   - Path statically known: await `StoreObjectSubstitutionGoal(outPath, Repair?, ca)`.
   - Path unknown (floating CA): await `BuildTraceEntrySubstitutionGoal(drvPath,out)`, then substitute the path it names.
   - If any substitution goal failed with a status other than `NoSubstituters` and `fallback=false`, fail with `TransientFailure` and the message "some substitutes for the outputs of derivation '%s' failed (usually happens due to networking issues); try '--fallback' to build derivation from source " (`:137-147`).
   - Re-check validity. `bmNormal` plus valid gives `Substituted`. `bmRepair` plus valid runs `repairClosure()`. `bmCheck` plus not valid throws "some outputs of '%s' are not valid, so checking is not possible" (`:149-164`).
5. **Resolution**, if `shouldResolve(drv)` (§2.2) (`:167-228`). Await a `DerivationResolutionGoal`. Then await a new `DerivationGoal` for the *resolved* drv path with `storeDerivation=true` and `inputOrigins`. Map its success to ours, with `AlreadyValid` becoming `ResolvesToAlreadyValid`. Map its failure to `DependencyFailed "build of resolved derivation '%s' failed"`, keeping its timings.
6. **Projection to `BasicDerivation`** (`:235-268`). Each `Built` input becomes the store path from `queryDerivationOutputMap`, and `inputOrigins` remembers where it came from.
7. **Obtaining inputs with an origin** (`:277-320`). Each input that is not valid and has an origin gets `makeGoal(origin)`, which substitutes it or else builds it. If any fail, return `dependenciesFailed` ("Cannot build '%s'.\nReason: N dependencies failed." plus the known output paths, `derivation-building-goal.cc:80-94`).
8. If `storeDerivation` is set, copy the input sources from the eval store and then `writeDerivation(resolved)` (`:322-338`).
9. Await `DerivationBuildingGoal(drvPath, basicDrv)` (`:340-345`):
   - In `bmCheck`, `builtOutputs` is re-read from the store (`:353-357`).
   - Otherwise it is filtered to the wanted output, with a "BUG!" workaround if that output is missing (`:358-378`).

**repairClosure** (`derivation-goal.cc:384-473`). Compute the FS closure of the output and map each path to its deriver through the `.drv` closure's output maps. Hash-check every path, which the code itself notes is slow. A corrupt path with no known deriver gets a `StoreObjectSubstitutionGoal(Repair)`. A corrupt path whose deriver is known gets a rebuild of that deriver's `All` outputs in `bmRepair`.

**DerivationResolutionGoal** (`derivation-resolution-goal.cc:74-112`). Await one `DerivedOutputGoal` per `Built` input, in `bmRepair` if we are repairing. On failure return `dependenciesFailed`. Then `tryResolve`, `computeStorePath(unresolve(resolved))`, and emit an `actBuildWaiting` activity "resolved derivation: 'a' -> 'b'" (`:59-69`). Its own result is always `AlreadyValid`.

**DerivedOutputGoal** (`derived-output-goal.cc:19-65`). Await a `BuildTraceTrampolineGoal`. If it yields a path, report `Substituted` *without fetching contents*, unless we are repairing and the path is invalid. Otherwise build via `makeGoal(DerivedPath::fromSingle(id))`.

**BuildTraceTrampolineGoal** (`build-trace-trampoline-goal.cc:21-143`):
1. For a dynamic drvPath, recurse.
2. If the `.drv` is present and the output path is static, return it (`AlreadyValid`).
3. Impure derivations fail with `NoSubstituters` (`:100-102`).
4. If `shouldResolve`, resolve first and look up the resolved drv's entry (`:116-131`).
5. Await a `BuildTraceEntrySubstitutionGoal(key)`.

**DerivationBuildingGoal** (`derivation-building-goal.cc`). The state flow is:

```
init ─► tryToBuild
  realiseInputs (:478-511)       copyClosure evalStore→store; substitute every missing input
                                 (error if substitute=false: "dependency '%s' of '%s' does not exist, and substitution is disabled")
  nrFailed>0 ─► dependenciesFailed (:519-521)
  inputPaths = computeFSClosure(drv.inputs) (:528-529)
  drvOptions = optionsFromStructuredAttrs (:537-544)
  initialOutputs: impure ⇒ StorePath::random(name) Absent (:556-566); checkPathValidity (:571, :1506-1573)
  localBuildResult = Capability | Rejection (:574-611)
  loop (:793-816):
     bmRepair/bmCheck        → tryBuildLocally only
     preferLocalBuild        → tryBuildLocally, else tryHookLoop
     default                 → tryHookLoop, else tryBuildLocally
     local == NeedsSlot      → loop again (slot is now held)
  no capability             → reject() ⇒ InputRejected (:430-476, :818-822)

acquireResources (:623-700)   lock output paths (non-blocking; poll every build-poll-interval)
                              re-check validity ⇒ AlreadyValid "someone beat us to it" (:678-685)
                              delete present-but-invalid outputs (:689-697)
tryHookLoop (:702-774)        acquireResources ► tryBuildHook(amWilling = slotHeld || canAcquireNow)
                              accept ⇒ drop local slot, buildWithHook
                              decline ⇒ return nullopt (go local)
                              postpone ⇒ "waiting for a machine" activity; loop {waitForAWhile; acquireResources; try}
tryBuildLocally (:776-789)    acquireResources ► buildLocally
buildLocally (:1033-1333)     slot: tryAcquire, else (max-jobs==0 ⇒ error) unlock, asyncAcquire, return NeedsSlot
                              construct DerivationBuilder (once) ► startBuild() (empty fd ⇒ no build user: wait+retry)
                              readBuilderLog with timeouts ► unprepareBuild ► registerOutputs / checkSubmittedOutputs
                              ► cleanupBuild(true) ► post-build-hook ► unlock+delete lock files ► Built
```

### 1.5 Slot accounting

| Resource | Mechanism | Count | Notes / cite |
|---|---|---|---|
| Local build slot | `AsyncSemaphore buildSemaphore`, an asio channel pre-filled with tokens | `max-jobs` (default **1**, `auto` = #CPUs; `0` disables local builds) | `worker.cc:28`, `worker-settings.hh:56-74`. A slot is acquired only in `buildLocally` (`:1082-1103`). It is held across `NeedsSlot` retries and released through `addFinalizer` after the goal finishes (`:613-621`). It is held through output registration **and** the post-build hook. |
| Substitution slot | `substitutionSemaphore` | `max(max-substitution-jobs,1)` (default 16) | `worker.cc:29`. See §6 for the acquisition points. |
| Remote (hook) builds | **No daemon-side slot.** On `accept` the local slot is released (`:713-717`). | unbounded per Worker | Concurrency is bounded only by the hook's machine slot locks (§7). The `amWilling` flag sent to the hook is `buildSlot \|\| buildSemaphore.canAcquireNow()` (`:711, :746`). |
| `cores` | **Not accounted.** It only sets `NIX_BUILD_CORES` (0 means `getDefaultCores()`, which honours cgroup `cpu.max`). | — | `src/libstore/unix/build/unix-derivation-builder.cc:596-598`, `src/libstore/globals.cc:184-193`, `src/libutil/current-process.cc:35-55` |
| Build users | `flock` on `<state>/userpool/<uid>` or `<state>/userpool2/slot-N` | number of `nixbld` members, or `id-count/65536` slots (default 128) | A miss gives an empty fd from `startBuild`, then the activity "waiting for a free build user ID", then poll (`derivation-building-goal.cc:1219-1229`). See §3.8. |

Waiters on a semaphore are served FIFO in the order goals asked for them (`goal.hh:37-42`). **INFERENCE:** there is no priority, no memory or CPU awareness, and no notion of the critical path.

**Client control of these knobs.** `SetOptions` has fixed fields that the daemon applies for **every** client, trusted or not (`src/libstore/daemon.cc:236-246`): `keep-failed`, `keep-going`, `fallback`, `max-jobs`, `max-silent-time`, `cores`, `substitute` and verbosity. An untrusted client therefore picks its own `max-jobs` and `cores`. Among the free-form overrides, untrusted clients may set only `timeout`, `max-silent-time`, `build-poll-interval`, `connect-timeout`, `builders=""` and a filtered `substituters` (`daemon.cc:297-312`, §6.1).

### 1.6 Failure propagation and BuildResult

**Keep-going.** Without `--keep-going` (`worker-settings.hh:35-36`), every `await()` cancels sibling waitees when one fails, and the top-level join cancels all top-level goals (`goal.cc:196-208`, `worker.cc:207-213`). `NoSubstituters` never counts as a stop-worthy failure (`goal.cc:186-191`).

**Status table.** The wire values come from `src/libstore/common-protocol.cc:94-110` and the enums from `src/libstore/include/nix/store/build-result.hh`.

| Wire | Status | Kind | Produced when (2.37 code) |
|---|---|---|---|
| 0 | `Built` | success | Local or hook build completed (`derivation-building-goal.cc:1030, 1328`). |
| 1 | `Substituted` | success | Outputs became valid after substitution (`derivation-goal.cc:153-155`). `DerivedOutputGoal` also uses it when the path is known from the build trace. |
| 2 | `AlreadyValid` | success | Valid before starting, or "someone beat us to it" after taking locks. |
| 3 | `PermanentFailure` | fail | A sandboxed (input-addressed or floating-CA) builder exited non-zero and the disk was not full (`derivation-building-goal.cc:1266-1276`). |
| 4 | `InputRejected` | fail | Cannot build locally (wrong platform, missing features, `max-jobs=0`, non-local store) and the hook declined (`:430-476`). |
| 5 | `OutputRejected` | fail | Missing output, bad permissions or ownership, ref cycle, `outputChecks` violations, CA method or algo mismatch (§4). Also the wire form of `HashMismatch`. |
| 6 | `TransientFailure` | fail | A non-sandboxed (FOD or impure) builder failed, or the disk was nearly full (< 8 MiB free on the store or tmp FS, `unix-derivation-builder.cc:177-196`). Also: a substituter failed with `fallback=false`. |
| 7 | `CachedFailure` | fail | "no longer used". |
| 8 | `TimedOut` | fail | `max-silent-time` or `timeout` exceeded: "timed out after N seconds" (`goal.cc:12-16`). |
| 9 | `MiscFailure` | fail | Wanted output missing, **any remote (hook) build failure** (`derivation-building-goal.cc:978-986`, a TODO references issue #12641), non-`BuildError` exceptions in `buildDerivation` (`entry-points.cc:128-134`). |
| 10 | `DependencyFailed` | fail | One or more input goals failed. |
| 11 | `LogLimitExceeded` | fail | "%s killed after writing more than %d bytes of log output" (`:1481-1488`). |
| 12 | `NotDeterministic` | fail | `--check` produced a different NAR hash (§4.3). `isNonDeterministic=true`. |
| 13 | `ResolvesToAlreadyValid` | success | The resolved CA derivation's outputs were already valid. |
| 14 | `NoSubstituters` | fail | No substituter had the object. It is a soft failure that callers treat as "go build". |
| — | `HashMismatch` | fail (internal) | FOD hash mismatch, or an FOD with references. Serialised as `OutputRejected` (`common-protocol.cc:127-134`). |

`BuildResult` also carries `BuildTimings{timesBuilt, startTime, stopTime, cpuUser?, cpuSystem?}` (`build-result.hh`). CPU times are filled only when a cgroup was used (§3.9).

**Process exit code** (`src/libstore/build-result.cc:9-57`). The code is a bitmask over the base `0b1100000` (96):
- `|4` for a build failure, which is a permanent failure, a timeout or a hash mismatch. `PermanentFailure` and `InputRejected` count as permanent.
- `|1` for a timeout.
- `|2` for a hash mismatch.
- `|8` for not-deterministic.

Results:
- A plain build failure exits 100.
- A timeout exits 101.
- A hash mismatch exits 102.
- A check mismatch alone exits 104.
- Any other failure exits 1.

**Reporting.** `Worker::buildPaths` throws the single failure's `BuildError` (with the exit status) when exactly one request failed. Otherwise it throws `"build of %s failed"`, after logging every failure except the first (`entry-points.cc:56-81`). `buildPathsWithResults` **omits** goals that were cancelled or never ran (`entry-points.cc:105-115`).

**Builder-failure message format** (`derivation-building-goal.cc:1335-1366`):

```
Cannot build '<drv>'.
Reason: builder <statusToString>.
Output paths:
  <path>…
Last <n> log lines:            ← only if !verbose and the tail is non-empty; n ≤ log-lines (default 25)
> <line>…
For full logs, run:
  nix log <drv>                 ← "nix-store -l" if the nix-command experimental feature is disabled
<extraMsgAfter>                 ← e.g. "\nnote: build failure may have been caused by lack of free disk space"
```

### 1.7 Timeouts and log limits

| Setting | Default | Enforcement | Cite |
|---|---|---|---|
| `max-silent-time` | 0 (off) | Deadline = `lastOutput + limit`. A read that has not completed by then is cancelled, `TimedOut` is thrown, and `killChild()` runs. Local builds only. | `worker-settings.hh:87-102`, `derivation-building-goal.cc:176-273, 1238-1252` |
| `timeout` | 0 (off) | Deadline = `start + limit`, enforced the same way, taking the nearest of the two deadlines. | same |
| `max-build-log-size` | 0 (off) | Byte count of the raw PTY stream. Exceeding it gives `LogLimitExceeded`. Enforced for local **and** hook builds. | `:381-399, 938` |
| `log-lines` | 25 | Size of the tail kept for error messages. | `worker-settings.hh:49-54`, `src/libstore/build/build-log.cc:39-54` |

Hook builds read the builder log with `timeouts = nullptr` (`derivation-building-goal.cc:938-939`). The silent-time and overall timeouts are therefore the remote side's job (§7).

**INFERENCE:** while the event loop is blocked (see §9), a pending read's timer and the read's readiness can both be due when the loop resumes. A build that was producing output could then be timed out spuriously if the stall lasted longer than `max-silent-time`.

### 1.8 Build modes

`enum BuildMode { bmNormal, bmRepair, bmCheck }` (`src/libstore/include/nix/store/store-api.hh:57`). `nix build --rebuild`, `nix-build --check` and `nix-store --check` all map to `bmCheck` (`src/nix/build.cc:116-118`, `src/nix/nix-build/nix-build.cc:248`).

| Mode | Behaviour |
|---|---|
| `bmNormal` | As described above. |
| `bmRepair` | Untrusted clients may not use it (`src/libstore/daemon.cc:620-625`). Validity checks hash the contents. Substitution runs with `Repair`. The build is always local. Existing outputs go to fallback scratch paths when rewriting is needed and are then swapped in with `replaceValidPath` (move old aside to `.old`, move new in, delete old) (`src/libstore/build/derivation-builder-impl.cc:73-106, 564-567`). `repairClosure` repairs the rest of the closure. |
| `bmCheck` | Outputs must already be valid (`derivation-goal.cc:159-164`). The build is always local and registers nothing. The NAR hash is compared with the registered one (§4.3). The post-build hook still runs, per issue #14287 (`derivation-building-goal.cc:1299-1319`). |

### 1.9 Locking and concurrent clients

| Lock | Path | Semantics | Cite |
|---|---|---|---|
| Output lock (known path) | `<realStore>/<hash>-<name>.lock` | `flock(LOCK_EX\|LOCK_NB)` over all outputs in sorted order. On failure release everything, show the `actBuildWaiting` "waiting for lock on …", and retry every `build-poll-interval`. | `derivation-building-goal.cc:623-670`, `src/libstore/unix/pathlocks.cc:73-131` |
| Output lock (floating CA) | `<realStore>/<drvhash>-<name>.drv.<output>.lock` | The same. A FIXME notes it does not lock "the drv itself". | `derivation-building-goal.cc:639-653` |
| Final CA path lock | `<realStore>/<final>.lock` | Taken in `registerOutputs`. It is **blocking** for floating CA and non-blocking for a hash-mismatched FOD, to avoid deadlocking against a correct build of the same path. | `derivation-builder-impl.cc:537-560` |
| Stale lock detection | — | The holder writes `"d"` to the file and unlinks it on success with `setDeletion(true)`. A locker that sees `st_size != 0` retries. | `pathlocks.cc:28-38, 113-121`, `derivation-building-goal.cc:1023, 1326` |
| Temp roots | GC temp-roots file | The drv is rooted before its validity is checked, and so are known output paths and the building goal's drv (which protects `.chroot`). | `derivation-trampoline-goal.cc:78-86`, `derivation-goal.cc:73-75`, `derivation-building-goal.cc:52-54` |

**Protocol for a second client building the same derivation.**
1. Its substitution attempt fails or misses.
2. `DerivationBuildingGoal` substitutes the inputs.
3. `acquireResources` fails, so it polls.
4. Once it holds the lock it re-runs `checkPathValidity`, and if all outputs are valid it returns `AlreadyValid` (`:671-685`).

Outputs that are present but invalid are deleted before building (`:689-697`). Within one `Worker`, identical goals are shared (§1.2). Across workers, only the lock files coordinate.

---

## 2. Derivation semantics a builder must honour

### 2.1 Derivation types

From `derivation::type()` (`src/libstore/derivations.cc:166-226`) and the predicates (`:26-83`):

| Type | Outputs | `isSandboxed` (network ns) | Known paths | Must resolve | Notes |
|---|---|---|---|---|---|
| Input-addressed | `InputAddressed` | yes | yes | only if a dynamic input exists | — |
| Deferred IA | `Deferred` | yes | no | yes | Becomes IA after resolution. |
| CA fixed (FOD) | single `CAFixed`, named `out` | **no** | yes | optional; only with `ca-derivations` | "only one fixed output is allowed" (`:180`). Gets `NIX_OUTPUT_CHECKED=1` and impure env vars. |
| CA floating | `CAFloating`, all with the same hash algo | yes | no | yes | Requires `ca-derivations`. `ca-derivations` is added to `requiredSystemFeatures` (`src/libstore/derivation/options.cc:338-347`). |
| Impure | `Impure` | **no** | no (a random path per build) | yes | Requires `impure-derivations`. Never cached or substituted, no realisation registered (`derivation-builder-impl.cc:707`). |

Output types cannot be mixed (`derivations.cc:177`).

### 2.2 Input resolution and the input closure

- `Derivation.inputs` is a unified `std::set<SingleDerivedPath>` of `Opaque` sources and `Built{drvPath, output}` edges, where `drvPath` may itself be `Built` (a dynamic derivation).
- `shouldResolve` returns true iff there is a `Built` input and one of the following holds (`src/libstore/derivation/resolution.cc:24-56`): the type is deferred IA, the type is floating CA, the type is impure, the type is fixed CA with `ca-derivations` on, or there is any dynamic-derivation input.
- `tryResolve` (`resolution.cc:72-125`):
  1. Replace each `Built` input with its realised path.
  2. With `ca-derivations`, also rewrite every occurrence of its `DownstreamPlaceholder::render()` (`/` plus nix32 of sha256 of `nix-upstream-output:<drvhash>:<outname>`, or of `nix-computed-output:` for dynamic derivations) to the real path, in all fields (`applyRewrites`).
  3. Then `fillInOutputPaths`.
  - Placeholder definitions: `src/libstore/downstream-placeholder.cc:7-34`.
- Without resolution, `DerivationGoal` projects `Built` inputs to `queryDerivationOutputMap` paths (`derivation-goal.cc:235-268`).
- **Input closure** = `computeFSClosure(drv.inputs)` after inputs are realised (`derivation-building-goal.cc:528-529`). This is exactly the set exposed in the sandbox (§3.5), used as the reference-scan candidate set (§4.1), and sent to the hook as "inputs to copy" (`:854`).
- If an eval store differs from the build store, the input sources are `copyClosure`d first (`:482-490`). The build hook is skipped when the `.drv` is not valid in the build store (`:1374-1375`), for example for a `wopBuildDerivation` of an in-memory `BasicDerivation`.

**Untrusted `wopBuildDerivation`:** only CA derivations are allowed, and the drv path is recomputed (`src/libstore/daemon.cc:636-700`). This is the protocol agent's area, but it determines which derivations reach the builder.

### 2.3 Output placeholders and scratch paths

- `hashPlaceholder(out)` = `"/" + nix32(sha256("nix-output:" + out))` (`derivations.cc:269-275`). It is mapped to the scratch path for that output (`unix-derivation-builder.cc:307`).
- **Scratch path selection** (`unix-derivation-builder.cc:277-331`):
  - Path unknown (floating CA): `makeFallbackPath(outputName)`.
  - Sandboxed (`needsHashRewrite()==false`): the real path.
  - Unsandboxed and the path is not present: the real path.
  - Present but corrupt and not repairing: the real path, which is deleted.
  - Otherwise: `makeFallbackPath(path)`, and `inputRewrites[finalHash] = scratchHash`.
  - Fallback paths are `makeStorePath("rewrite:<drvPath>:name:<out>" | "rewrite:<drvPath>:<path>", sha256(zeros), name)` (`:1002-1024`).
- `inputRewrites` is applied to `args`, to every env string (`:921-927`), and to the contents of the extra files (`:607-610`).

### 2.4 Builder environment (exact, in order of assignment)

`initEnv()` (`unix-derivation-builder.cc:572-664`) builds a fresh map. Later assignments win. Some assignments come from elsewhere: `NIX_REMOTE` is set later by `startDaemon` (`:680`), and every value has `inputRewrites` applied at exec time (`:922-927`).

| # | Variable | Value | Overridable by drv? |
|---|---|---|---|
| 1 | `PATH` | `/path-not-set` | yes (set before drv env) |
| 2 | `HOME` | `/homeless-shelter` | yes |
| 3 | `NIX_STORE` | store dir (`/nix/store`) | yes |
| 4 | `NIX_BUILD_CORES` | `cores`, or `getDefaultCores()` if 0 | yes |
| 5 | *drv env* | Non-structured mode: every `env` entry not in `passAsFile`, plus `<name>Path` for `passAsFile` entries. Structured mode: **only** `NIX_ATTRS_SH_FILE` and `NIX_ATTRS_JSON_FILE`. Values flagged `prependBuildDirectory` get `<tmpDirInSandbox>/` prepended. | — |
| 6 | `NIX_BUILD_TOP` | `tmpDirInSandbox()`: `/build` (`sandbox-build-dir`) when sandboxed, the host temp dir otherwise | **no** |
| 7 | `TMPDIR`, `TEMPDIR`, `TMP`, `TEMP` | same | no |
| 8 | `PWD` | same | no |
| 9 | `NIX_OUTPUT_CHECKED` | `1`, only for FODs | no |
| 10 | each `impureEnvVars` name | Only when `!isSandboxed` (FOD or impure). Taken from `impure-env` if set there (requires `configurable-impure-env`), else from the daemon's own environment, else `""`. | no |
| 11 | `NIX_LOG_FD` | `2` | no |
| 12 | `TERM` | `xterm-256color` | no |
| 13 | `NIX_REMOTE` | `unix://<tmpDirInSandbox>/.nix-socket`, only with `recursive-nix` or `builder-rpc-v0` | no |

Doc cross-check: `doc/manual/source/store/building.md:143-171` lists a subset of these and does not mention `NIX_BUILD_CORES`, `NIX_LOG_FD`, `TERM`, `PWD` or `NIX_OUTPUT_CHECKED`. The code is authoritative.

Process state at exec (`unix-derivation-builder.cc:835-935`, `src/libstore/unix/build/child.cc:13-34`):
- new session (`setsid`); stdout dup'ed from stderr (the PTY slave, raw mode, `:479-498`); stdin `/dev/null`
- all other fds closed; `RLIMIT_CORE` soft limit 0; `umask 0022`; cwd = `tmpDirInSandbox()`
- `argv[0] = basename(builder)`; `execve(builder)`.

### 2.5 Structured attrs, `passAsFile`, `exportReferencesGraph`

`DesugaredEnv::create` (`src/libstore/build/derivation-env-desugar.cc:20-60`) handles both modes.

**Structured mode** (`__json` is extracted into `drv.structuredAttrs`, `src/libstore/derivation/structured-attrs.cc:41-51`):
- JSON = the attrs, plus `outputs: {name: hashPlaceholder(name)}`, plus, for each `exportReferencesGraph` key, an array of `{narHash (nix32 with algo prefix), narSize, references[], ca?, path, valid:true, closureSize}` (`structured-attrs.cc:80-143`).
- The code comment says this format "must not change - not even extend".
- Written to `.attrs.json`. `.attrs.sh` renders each top-level key that matches `[A-Za-z_][A-Za-z0-9_]*` as follows (`:145-215`):
  - strings: `declare k='…'` (always quoted)
  - whole-number values: their integer form
  - null: `''`
  - bool: `1` or empty
  - homogeneous arrays of simple values: `declare -a`
  - objects of simple values: `declare -A k=(['k2']=v …)`
  - anything else is skipped.
- Both files are written with `inputRewrites` applied (placeholders become scratch paths), owned by the build user, created with `openat`-beneath-no-symlink and `O_EXCL` (`unix-derivation-builder.cc:824-833`).

**Non-structured mode:**
- `passAsFile` (whitespace-separated) values go to `.attr-<nix32(sha256(name))>`, and `<name>Path` is set to the absolute in-sandbox path.
- `exportReferencesGraph = "file1 path1 file2 path2 …"` (an even token count; file names must match `[A-Za-z_][A-Za-z0-9_.-]*`) writes `makeValidityRegistration(exportReferences(paths), false, false)` to `<file>` (`options.cc:306-320`, `derivation-env-desugar.cc:51-56`).
- In structured mode, `passAsFile` is ignored with a warning (`options.cc:272-287`).

### 2.6 Derivation options (`DerivationOptions`)

These are parsed in `src/libstore/derivation/options.cc:155-335`. Each attribute is read from structured attrs if present, otherwise from env (a space-separated string, or `"1"` for true).

| Attribute | Default | Semantics | Cite |
|---|---|---|---|
| `outputChecks` (structured) | per-output `{maxSize, maxClosureSize, allowedReferences, disallowedReferences, allowedRequisites, disallowedRequisites}` | `ignoreSelfRefs=false` | `options.cc:195-232` |
| `allowedReferences` etc. (legacy, top level) | all outputs | `ignoreSelfRefs=true`. Ignored with a warning in structured mode. | `:163-189, 236-251` |
| `unsafeDiscardReferences` | `{}` | Structured only, `{output: bool}`. Skips the reference scan. | `:256-271`, `derivation-builder-impl.cc:213-227` |
| `__sandboxProfile` | `""` | Appended to the Darwin profile. Only allowed when `sandbox=relaxed`. | `:325`, `unix-derivation-builder.cc:1063-1068` |
| `__noChroot` | false | Unsandboxed under `relaxed`. Error under `sandbox=true`. | `:326`, `unix-derivation-builder.cc:1058-1075` |
| `__impureHostDeps` | `{}` | Bind-mounted as *optional* paths. Each must be under `allowed-impure-host-deps`. | `:327`, `unix-derivation-builder.cc:410-438` |
| `impureEnvVars` | `{}` | Only honoured for unsandboxed types (§2.4). | `:328` |
| `__darwinAllowLocalNetworking` | false | Darwin profile `_ALLOW_LOCAL_NETWORKING`. | `:329` |
| `requiredSystemFeatures` | `{}` | Must be a subset of the store's `system-features` to build locally. `uid-range`, `recursive-nix` and `builder-rpc-v0` change builder behaviour. | `:330-331`, `derivation-building-goal.cc:602-606` |
| `preferLocalBuild` | false | Try local before the hook. | `:332`, `derivation-building-goal.cc:799-804` |
| `allowSubstitutes` | true | Overridden by `always-allow-substitutes`. Affects only *this* drv's outputs, not its inputs. | `:333, 353` |

### 2.7 Output checks

These run in `checkOutputs` after all outputs are processed (`src/libstore/build/derivation-check.cc:82-260`):
- **Unknown output:** "builder for '%s' submitted unknown output '%s'". **Name mismatch:** `outputPathName(drv.name, out)` must equal the path name. Both are `OutputRejected`.
- `checkCAOutput` (`derivation-check.cc:12-80`). For FODs:
  - A wrong hash fails with `HashMismatch` and the message `hash mismatch in fixed-output derivation '%s':\n  specified: %s\n     got:    %s`, with both hashes in SRI form.
  - Any references fail with `HashMismatch` and "fixed-output derivations must not reference store paths …".
  - For floating CA, the output must be CA with the expected method and algo, else `OutputRejected`.
- **`maxSize`:** compared against `narSize`.
- **`maxClosureSize`:** BFS over references, using the infos of the not-yet-registered outputs (`:125-151`).
- **Reference specs:** entries are store paths or output names. `allowed*` sets are whitelists, so an empty set means nothing is allowed. `*Requisites` checks the closure, and `ignoreSelfRefs` removes self from the closure only (`:173-246`). The error message is "output '%s' is not allowed to refer to the following paths:\n  …".

### 2.8 Builtin builders

A builder of the form `builtin:<name>` (`derivations.cc:85-89`) skips the platform check (`derivation-building-goal.cc:597-599`). It runs **inside the forked child after full sandbox setup and `setUser`**, with `logger` replaced by a JSON logger on stderr. Then `_exit(0/1)` (`unix-derivation-builder.cc:897-915`). Output paths come from `ctx.outputs`, which are the scratch paths.

| Builtin | Behaviour | Cite |
|---|---|---|
| `fetchurl` | Must be FOD or impure, with an `out` output. Env: `url`, `unpack` (`"1"` means parse the download as a NAR, xz-decompressed if the URL ends in `.xz`), `executable` (`"1"` means chmod 0755). For flat FODs it tries each `hashed-mirrors` entry, at `<mirror>/<algo>/<base16>`, before `url`. The parent pre-reads `netrc-file` and `ssl-cert-file` and writes them as `<build>/netrc` and `<build>/ca-certificates.crt` (mode 0600). It uses a fresh `FileTransfer` (curl) in the child, with S3 credentials pre-resolved in the parent. | `src/libstore/builtins/fetchurl.cc:10-91`, `unix-derivation-builder.cc:849-869, 502-525` |
| `buildenv` | Reads env `derivations` (tokens: `active priority nOutputs path…`) and `manifest`. Builds a symlink forest with collision and priority rules and symlinks `manifest.nix`. | `src/libstore/builtins/buildenv.cc:172-210` |
| `unpack-channel` | Reads env `channelName` (no `/`) and `src` (a tarball). Unpacks it and requires exactly one top-level entry, which is renamed to `channelName`. | `src/libstore/builtins/unpack-channel.cc:7-45` |

Temp dirs of builtin builds are never kept, because they may hold netrc data (`unix-derivation-builder.cc:991`).

### 2.9 Local-build eligibility and external builders

The local capability is computed in `derivation-building-goal.cc:574-611`:
1. The store must be a `LocalStore`. Otherwise `InputRejected` "Unable to build with a primary store that isn't a local store…".
2. If an `external-builders` entry lists `drv.platform` (requires `Xp::ExternalBuilders`), that builder is used and the platform and feature checks are skipped.
3. Otherwise the following give a rejection with a detailed message (`:430-476`): `platform ∉ {system} ∪ extra-platforms` (unless builtin), any required feature missing from the store's `system-features`, or `max-jobs == 0`.

`system-features` defaults to `{nixos-test, benchmark, big-parallel}`. On Linux it adds `uid-range`, and `kvm` if `/dev/kvm` is rw. On Darwin it adds `apple-virt` (`src/libstore/globals.cc:219-241`). `extra-platforms` defaults to `i686-linux` on x86_64 (not WSL1), the x86-64-vN levels, and `x86_64-darwin` with Rosetta (`globals.cc:243-268`).

**External builders** (`src/libstore/unix/build/external-derivation-builder.cc:39-115`):
- The daemon writes `<topTmpDir>/build.json` (version 1, with `builder`, `args`, `env`, `topTmpDir`, `tmpDir`, `tmpDirInSandbox="/build"`, `storeDir`, `realStoreDir`, `system`, `inputPaths`, `outputs`).
- It execs `program args… build.json` as the build user, in `tmpDir`.
- The program **must print `"\2\n"` on stderr** when its setup is done (`tests/functional/external-builders.sh:37`).
- `recursive-nix` is unsupported. Output registration is the normal one.

### 2.10 Recursive Nix and `builder-rpc-v0`

- `recursive-nix` and `builder-rpc-v0` start an in-process daemon. It listens on `<tmpDir>/.nix-socket` (mode 0600, chowned to the build user) with one thread per connection, speaks the worker protocol through a `RestrictedStore`, and uses a fresh `Worker` per connection (`unix-derivation-builder.cc:666-781`, `derivation-building-goal.cc:1136-1154`).
- Paths added this way become referenceable (`derivation-builder-impl.cc:125-126`). On Linux they are bind-mounted into the running sandbox by `setns` into the saved mount and user namespaces (`src/libstore/linux/build/linux-derivation-builder.cc:1036-1072`).
- **`builder-rpc-v0`** (`derivations.hh:24`) applies to CA derivations only, and is gated by the `dynamic-derivations` experimental feature (`unix-derivation-builder.cc:346-354, 666-671`).
  - The builder calls `SubmitStore::submitOutput(path, output)`, which accepts opaque paths only, at most once per output (`:783-805`).
  - The daemon then **skips `registerOutputs`**. `checkSubmittedOutputs` runs `checkOutputs` on the submitted path infos, requires every output to be submitted, and registers a signed realisation per output (`derivation-builder-impl.cc:717-783`, `derivation-building-goal.cc:1281-1285`).
  - The interface also has `addToStoreScanning`, which adds content with a reference scan against the allowed set (`src/libstore/include/nix/store/submit-store.hh:20-47`). See §7 for where `SubmitStore` is implemented.

---

## 3. Linux sandbox

### 3.1 Whether a build is sandboxed

`makeDerivationBuilder` (`unix-derivation-builder.cc:1045-1130`):

| `sandbox` | IA / floating CA | FOD / impure | `__noChroot` |
|---|---|---|---|
| `true` (default on Linux and FreeBSD, `src/libstore/include/nix/store/local-settings.hh:354-388`) | chroot | chroot (but shares the host netns, §3.7) | **error** |
| `relaxed` | chroot | **no chroot** | no chroot |
| `false` | no chroot | no chroot | no chroot |

Overrides:
- A relocated store (`storeDir != realStoreDir`) forces the sandbox (`:1078-1085`).
- If the kernel lacks mount and PID namespaces: with `sandbox-fallback=true` (the default) the sandbox is disabled with a one-time warning; otherwise it is an error (`:1088-1105`).
- `uid-range` requires the sandbox (`:1108-1109`).
- On Linux the result is a `ChrootLinuxDerivationBuilder` (sandboxed) or a `LinuxDerivationBuilder` (`:1113-1117`).

### 3.2 Host-side layout

| Item | Path / mode | Cite |
|---|---|---|
| `build-dir` | Global setting, else per-store `build-dir`, else `<stateDir>/builds` = `/nix/var/nix/builds`. It no longer defaults to `$TMPDIR` (2.30). With build users, it must not be world-writable or a symlink anywhere up to `/`. | `src/libstore/local-store.cc:88-94`, `unix-derivation-builder.cc:228-261`, `doc/manual/source/release-notes/rl-2.30.md:5-11` |
| `topTmpDir` | `<build-dir>/nix-<daemonpid>-<counter>`, mode 0700. The derivation name was removed in 2.32. | `unix-derivation-builder.cc:265`, `src/libutil/file-system.cc:547-554` |
| `tmpDir` | Sandboxed: `topTmpDir/build`, 0700, chowned to the build user and bind-mounted at `/build`. This addresses CVE-2024-38531, where the parent is root-only. Unsandboxed: `topTmpDir` itself. | `src/libstore/unix/build/chroot-derivation-builder.cc:9-27`, `unix-derivation-builder.cc:266-275` |
| chroot | `<realStore>/<drvhash>-<name>.drv.chroot/` (0700, root), containing `root/`. `root/` is 0750, owned root:nixbld (0755 and owned by the build UID with `uid-range`). It lives in the store so outputs can be `rename`d out. | `chroot-derivation-builder.cc:34-49`, `src/libstore/unix/build/chroot.cc:12-76` |
| chroot `/tmp` | `root/tmp`, mode 01777 (a real dir, not a tmpfs) | `chroot.cc:41-43` |
| chroot store dir | `root/nix/store`, mode 01775, owned root:nixbld. Outputs are written **here** (a real directory), and inputs are bind-mounted in individually. | `chroot.cc:68-73`, `chroot-derivation-builder.cc:54-72, 81-86` |

### 3.3 Process creation sequence (sandboxed)

**Parent, `startBuild`** (`unix-derivation-builder.cc:241-396`):
1. Acquire a build user, or return an empty fd if none is free.
2. `prepareUser`: set up the cgroup and kill stragglers (§3.8, §3.9).
3. Create the temp dirs.
4. Compute scratch paths and `initEnv`.
5. `prepareSandbox`: chroot skeleton, cgroup mkdir, `getPathsInSandbox` (which runs `pre-build-hook`).
6. Start the recursive daemon if needed. Open the log file.
7. `posix_openpt`. The slave is chmod 0600 and chowned to the build UID.
8. `startChild`. Read sandbox setup messages until `"\2"`. A `"\1"` is followed by a serialised `Error` (`:541-570`).

**`ChrootLinuxDerivationBuilder::startChild`** (`linux-derivation-builder.cc:572-748`):
1. Fork a helper. The helper opens the PTY slave before `CLONE_NEWUSER`, then calls `setgroups(0,0)`. On `EPERM` this is fatal only if `require-drop-supplementary-groups` is set (default: true when root).
2. The helper `clone`s with `CLONE_NEWPID|CLONE_NEWNS|CLONE_NEWIPC|CLONE_NEWUTS|CLONE_PARENT|SIGCHLD`, adding `CLONE_NEWNET` iff `isSandboxed` and `CLONE_NEWUSER` iff user namespaces are supported. It sends the pid back and exits (`:629-655`).
3. The parent writes `uid_map` = `"<sandboxUid> <hostUid> <nrIds>"`. It writes `setgroups=deny` unless the build user has a UID range. It writes `gid_map` likewise (`:690-703`).
   - Without a user namespace a build user is mandatory (`:704-708`).
   - `sandboxUid`/`sandboxGid` are **1000/100** for a single UID and **0/0** for `uid-range`. Without userns they are the host IDs (`:497-506`).
4. The parent writes `/etc/passwd` and `/etc/group` (`:712-726`), with `<sandbox-build-dir>` as the home field:
   ```
   root:x:0:0:Nix build user:<sandbox-build-dir>:/noshell
   nixbld:x:<sandboxUid>:<sandboxGid>:Nix build user:<sandbox-build-dir>:/noshell
   nobody:x:65534:65534:Nobody:/:/noshell
   ---
   root:x:0:
   nixbld:!:<sandboxGid>:
   nogroup:x:65534:
   ```
5. Open `/proc/<pid>/ns/{mnt,user}` for later `addDependency` calls. Write the pid to `cgroup.procs`. Write `"1\n"` on the sync pipe (`:728-747`).

**Child, `runChild`.** It runs `commonChildInit`, then `enterChroot` (§3.4), then `chdir(/build)`, closes fds, sets `RLIMIT_CORE=0` and `umask 022`, runs `setUser` (`setgid(sandboxGid)`, `setuid(sandboxUid)` with the parent-death signal preserved, `:999-1010`, `unix-derivation-builder.cc:71-100`), writes `"\2\n"`, and then execs.

### 3.4 `enterChroot` steps (child, `linux-derivation-builder.cc:750-997`)

1. Wait for `"1"` from the parent.
2. If sandboxed, bring up `lo` (`IFF_UP|IFF_LOOPBACK|IFF_RUNNING`) (`:756-771`).
3. Set the hostname to `localhost` and the domainname to `(none)`.
4. `mount("/", MS_PRIVATE|MS_REC)`. Bind the chroot root onto itself. Bind the chroot store onto itself and make it `MS_SHARED`, so later bind mounts propagate (`:790-812`).
5. Set up `/dev`, unless `/dev` is in `sandbox-paths`.
6. For FODs and impure builds (`:845-863`): write `/etc/nsswitch.conf`. Bind `/etc/resolv.conf`, `/etc/services` and `/etc/hosts` if they exist. Bind `ssl-cert-file` as `/etc/ssl/certs/ca-certificates.crt` (optional).
7. Bind every `pathsInChroot` entry via `doBind` (`:275-458`):
   - New mount API: `open_tree(OPEN_TREE_CLONE|AT_RECURSIVE)`, `mount_setattr`, `move_mount`. The fallback is `/proc/self/fd` bind mounts.
   - Directory components are created with `openat(O_NOFOLLOW)`. `..` escapes are rejected.
   - Symlinks are recreated, not bound.
   - Files get an empty file created and then a bind mount.
   - **Targets inside the store dir are mounted `MOUNT_ATTR_RDONLY|MOUNT_ATTR_NOSUID`** (kernel ≥ 5.12, silently skipped on `ENOSYS`) (`:895-906`).
   - The special source `__embedded_sandbox_shell__` is written as a 0555 file (`:884-893`).
8. Mount a new `proc` at `/proc`. Mount `sysfs` at `/sys` **only with `uid-range`** (`:910-920`).
9. Mount a `tmpfs` at `/dev/shm` with `size=<sandbox-dev-shm-size>` (default `50%`) (`:924-932`).
10. Mount `devpts` at `/dev/pts` with `newinstance,mode=0620`, symlink `/dev/ptmx` to `/dev/pts/ptmx`, chmod 0666. On `EINVAL`, fall back to binding the host's `/dev/pts` and `/dev/ptmx` (`:937-951`).
11. `chmod /etc 0555`, unless `uid-range` (`:955-956`).
12. `unshare(CLONE_NEWNS)`, so that `addDependency` can still see the host store, then `unshare(CLONE_NEWCGROUP)` if a cgroup is used (`:968-975`).
13. `pivot_root(".", "real-root")`, `chroot(".")`, `umount2(real-root, MNT_DETACH)`, `rmdir` (`:977-994`).
14. `LinuxDerivationBuilder::enterChroot()` (`:462-495`):
    - `PR_SET_NO_NEW_PRIVS` unless `allow-new-privileges`.
    - Seccomp (§3.6).
    - Landlock `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` if ABI ≥ 6, best effort. `EPERM` is only a warning (`:230-270`).
    - `setPersonality`: `PER_LINUX32` for i686 on an x86_64 host or armv5/6/7l, and **always `ADDR_NO_RANDOMIZE`** (`src/libstore/linux/personality.cc:13-34`).
    - **Unsandboxed Linux builds run this step too.** There is no `uname` release spoofing in 2.37.

### 3.5 Sandbox contents

| Path in sandbox | Source | Condition |
|---|---|---|
| each path in the input closure | bind (ro, nosuid) of `<realStore>/<path>` | always (`chroot-derivation-builder.cc:54-57`) |
| `sandbox-paths` / `extra-sandbox-paths` entries | bind, `target=source`; a trailing `?` makes it optional. The store closure of in-store sources is added too. | always (`src/libstore/globals.cc:380-403`, `derivation-building-goal.cc:1161-1176`) |
| `/bin/sh` | `SANDBOX_SHELL` (build-time constant), possibly embedded | default `sandbox-paths` when configured (`globals.cc:91-93`) |
| `pre-build-hook` output | `extra-sandbox-paths` block (lines of `target[=source]`, ended by an empty line). The hook gets `argv = [drvPath, chrootRootDir]`. | if the hook is set (`unix-derivation-builder.cc:441-467`, `chroot-derivation-builder.cc:75-79`) |
| `__impureHostDeps` | optional bind | must be under `allowed-impure-host-deps` |
| output paths | removed from `pathsInChroot` (written into the chroot store dir) | `chroot-derivation-builder.cc:64-72` |
| `/build` (`sandbox-build-dir`, must not be under the store) | bind of `tmpDir` | `unix-derivation-builder.cc:404-406` |
| `/dev/{full,null,random,tty,urandom,zero}`, `/dev/kvm` (if the `kvm` feature is set and the device exists) | bind | `linux-derivation-builder.cc:816-834` |
| `/dev/fd`, `/dev/std{in,out,err}` | symlinks into `/proc/self/fd` | `:836-839` |
| `/dev/shm`, `/dev/pts`, `/proc`, `/sys` (`uid-range` only) | fresh mounts | §3.4 |
| `/etc/passwd`, `/etc/group`, `/etc/hosts` (`127.0.0.1 localhost` / `::1 localhost`, sandboxed types only) | generated | `chroot.cc:57-59` |
| `/etc/nsswitch.conf`, `/etc/resolv.conf`, `/etc/services`, `/etc/hosts`, `/etc/ssl/certs/ca-certificates.crt` | generated or bind | FOD and impure only |
| `/tmp` | real dir, 01777, in the chroot | always |

### 3.6 Seccomp filter

`setupSeccomp` (`linux-derivation-builder.cc:108-208`). It is skipped if `filter-syscalls=false`. Without libseccomp it is a hard error.

| Rule | Action |
|---|---|
| Extra architectures: x86 and x32 on x86_64, ARM on aarch64, MIPS variants | added |
| `chmod`, `fchmod` (arg1), `fchmodat`, `fchmodat2` (arg2; syscall number from `src/libstore/linux/fchmodat2-compat.hh`) with the `S_ISUID` or `S_ISGID` bit set | `EPERM` |
| `{,l,f}listxattr`, `{,l,f}getxattr`, `{,l,f}setxattr` | `ENOTSUP` (listxattr was added in 2.35) |
| `SCMP_FLTATR_CTL_NNP` | set to `!allow-new-privileges` |
| everything else | allow |

**INFERENCE:** `removexattr` is not filtered, although the 2.35 release notes say it is (`rl-2.35.md:123-126`). Setting xattrs is blocked, so nothing exists to remove. Neither ACL syscalls nor `ioctl`s are filtered.

### 3.7 Network

- **Sandboxed types** (IA, floating CA) get a new netns with only `lo` up.
- **FODs and impure derivations get no `CLONE_NEWNET`**, so they share the daemon's network namespace (`:642-643`). There is no pasta or slirp: grepping for `pasta` or `slirp` in `src/` and `doc/` finds nothing.
- The mitigation for FOD-to-FOD abstract-socket fd passing (CVE-2024-27297) is twofold: Landlock socket scoping, and copying FOD outputs before hashing (§4.1).
- The `ssl-cert-file` and `netrc` handling for `builtin:fetchurl` is in §2.8.

### 3.8 Build users

| Mode | Selection | Lock | IDs | Cite |
|---|---|---|---|---|
| `build-users-group` (default `nixbld` when root) | First member of the group whose lock is free | `<stateDir>/userpool/<uid>` (flock) | uid = member, gid = group. Supplementary groups (e.g. `kvm`) are kept outside the sandbox. Error if the daemon's own uid is a member. | `src/libstore/unix/user-lock.cc:75-137`, `src/libstore/globals.cc:76-78` |
| `auto-allocate-uids` (`Xp::AutoAllocateUids`) | First free slot `i < id-count/65536` | `<stateDir>/userpool2/slot-<i>` | `firstUid = start-id + i·65536`. Default `start-id` = 0x34000000 (872415232). Default `id-count` = 128·65536. gid = uid when using userns. `nrIds` = 65536 with `uid-range`, else 1. Error if `getpwuid(firstUid)` exists. | `user-lock.cc:169-222`, `local-settings.hh:131-166` |

Build users are used iff (`build-users-group != ""` or `auto-allocate-uids`) and the daemon runs as root (`user-lock.cc:241-252`). Otherwise the build runs as the daemon's UID, mapped to 1000 inside the userns.

Before each build, `killUser(uid)` (fork, setuid, `kill(-1)`) kills stragglers, or the cgroup is destroyed (`unix-derivation-builder.cc:106-113`, `linux-derivation-builder.cc:1020-1034`). The same happens again after the build, so that processes left behind cannot modify outputs after they are chowned (`unix-derivation-builder.cc:150-155`).

**`uid-range`** (requires the sandbox and `auto-allocate-uids`):
- the sandbox runs as root (0) mapped onto 65536 host IDs
- a cgroup is mandatory, and `/sys` is mounted
- `/etc` stays writable, and the chroot root is owned by the build UID (`chroot.cc:30-55`, `linux-derivation-builder.cc:514-555, 916-920, 955-956`).

### 3.9 cgroups

- **When used:** `use-cgroups=true` (requires `Xp::Cgroups`), or a UID range.
- **Path:** `<cgroupfs>/<daemon root cgroup>/nix-build@<drvhash>-<uid|pid>`. The current cgroup path is recorded in `<stateDir>/cgroups/<uid>`, and a previous one is destroyed first (`linux-derivation-builder.cc:514-555`).
- **Setup:** created with mode 0755. `cgroup.procs` and `cgroup.threads` are chowned to the builder. The builder pid is written in. The builder gets its own cgroup namespace (`:558-570, 742-743, 974`).
- **Teardown:** `destroyCgroup` writes `cgroup.kill` if present, recursively kills sub-cgroups, then SIGKILLs listed pids for up to 20 rounds with `sleep_for(2^round ms)` (this blocks), reads stats, and runs `rmdir` (`src/libutil/linux/cgroup.cc:82-154`).
- **Stats:** CPU user and system time go to `BuildResult.timings.cpuUser/cpuSystem` (`linux-derivation-builder.cc:1020-1031`). No other stats are reported: no memory peak, no IO.

### 3.10 Unsandboxed Linux builds

`LinuxDerivationBuilder` runs no namespaces or chroot, but still applies NNP, seccomp, Landlock and personality. Env paths point at the host `tmpDir`. Outputs that already exist get fallback paths and hash rewriting. The build aborts if `/homeless-shelter` exists (`unix-derivation-builder.cc:337-340`).

### 3.11 Cleanup, `keep-failed`, hardening

**`cleanupBuild(force)`** (`unix-derivation-builder.cc:971-1000`, `chroot-derivation-builder.cc:88-107`):
1. If `force` (success), delete unused redirected (fallback) outputs.
2. **`chmod(topTmpDir, 0000)` first.** This hardens against an attacker holding an fd into the build dir.
3. If `keep-failed`, not success, and not builtin: print "note: keeping build directory %s" and chmod `topTmpDir` and `tmpDir` to 0755. Otherwise `deletePath(topTmpDir)`.
4. Kept files stay owned by the build UID. **INFERENCE:** they are readable by anyone who can traverse `build-dir`, since it is created with default permissions.
5. Chroot builds, on failure in `bmNormal`: move partial outputs from the chroot into `<realStore>/<out>`, unregistered, "for easier debugging", then delete the chroot dir.

The diff hook also receives `tmpDir` (§4.3).

**Hardening visible in the code:**
- `build-dir` moved off `/tmp` (2.30).
- Root-only parent dir (CVE-2024-38531).
- `checkNotWorldWritable` on the `build-dir` ancestry.
- Builder files are created with `openat`, `O_NOFOLLOW` and `O_EXCL`.
- `chmod 0000` before deletion.
- The rewrite temp dir is created in a store temp dir inaccessible to the builder (`derivation-builder-impl.cc:330-339`).
- Output ownership and permission checks (§4.1).
- FOD outputs are copied to break stale fds, and Landlock is applied (CVE-2024-27297).
- The listxattr block (2.35).
- In-store bind mounts are read-only and nosuid.

### 3.12 `nix-nswrapper` (rootless daemon)

`src/nswrapper/nswrapper.cc` is used as `nix-nswrapper first_uid num_uids cmd…`. It forks a helper that runs `newuidmap` and `newgidmap` to map 0 to the caller and `[first, first+num)` 1:1. Then it calls `unshare(CLONE_NEWUSER|CLONE_NEWNS)`, `setresuid(0)`, `setresgid(0)` and `setgroups(0)`, mounts a fresh `devpts` (so it can chown PTYs for build users), and execs the daemon. This lets a non-root daemon use build users and full sandboxing (`rl-2.34.md:128-130`).

---

## 4. Output registration

### 4.1 `registerOutputs` pipeline

The function is `derivation-builder-impl.cc:108-715`. It runs synchronously on the event loop. It runs after `unprepareBuild`, which kills the process group, the build user's processes or the cgroup, and the recursive daemon (`unix-derivation-builder.cc:133-175`).

**First pass, for each output we want.** An output is wanted if it is not already valid, or if the mode is `bmCheck` (`:160-240`).
1. `lstat` the scratch path, which is in the chroot for sandboxed builds. If it is missing: `OutputRejected` "builder for '%s' failed to produce output path for output '%s' at %s".
2. Reject the output if it is group- or world-writable (non-symlink), or **not owned by the build UID**: "suspicious ownership or permission …" (`:187-198`).
3. `canonicalisePathMetaData` with the build UID range (`src/libstore/posix-fs-canonicalise.cc`):
   - mode becomes 0444 or 0555 (dirs and executables 0555)
   - mtime becomes 1
   - owner becomes the daemon euid
   - xattrs and ACLs are removed except `ignored-acls`
   - a file owned outside the UID range is rejected unless it is a hard link already seen.
4. Scan for references unless `unsafeDiscardReferences[out]`. The scan looks for hash parts of the candidates = input closure ∪ scratch outputs ∪ recursive-Nix-added paths (`:116-127, 216-227`).

**Topological sort of the outputs** by inter-output references. A cycle gives `OutputRejected` "cycle detected in build of '%s' in the references of output '%s' from output '%s'" (`:245-273`).

**Second pass, per output in dependency order** (`:275-664`):

| Output type | Processing |
|---|---|
| `InputAddressed` | If `scratch ≠ final`, add the rewrite `scratchHash→finalHash`. `rewriteOutput(outputRewrites)` does a full NAR dump through a `RewritingSink`, then a `parseDump` into a store temp dir, then replaces the original and re-canonicalises. Then `hashPath` (NAR sha256) gives `narHash` and `narSize`. References are rewritten through `outputRewrites`, and a self-reference uses the final path (`:466-487`). |
| `CAFixed` | `moveOutputToTempDir()`: **copy** (reflink where possible) into a store temp dir "to break stale file descriptors" (`:445-464, 488-496`). Then proceed as for floating. |
| `CAFloating` | Flat ingestion requires a regular non-executable file (`:388-396`). Apply `rewriteOutput(outputRewrites)` from earlier outputs. Hash with `MaskedHashSink(algo, oldHashPart)` (self-references masked), or `git::dumpHash` for git ingestion. `makeFromCA(name, CA + rewritten refs + self flag)` gives the final path. If that differs from the scratch path, rewrite the self-references (another full pass). Finally compute `narHash` (`:381-443`). |
| `Impure` | Copy to a temp dir, then as for floating (`:506-513`). |
| `Deferred` | unreachable (resolved earlier) |

After that, for each output:
1. Canonicalise again.
2. **Lock the final path** if it differs from the statically expected path. This happens for floating CA (blocking) and for a hash-mismatched FOD (non-blocking; on failure, delete the output and raise the hash mismatch) (`:537-560`).
3. **Move** (`:563-580`):

   | Mode / state | Action |
   |---|---|
   | repair | `replaceValidPath` |
   | check | leave the output in place |
   | the CA path is already valid | delete our copy |
   | otherwise | `deletePath(dest)`, then `movePath(actual, dest)`; for chroot builds this is a `rename` from `.chroot/root/nix/store` |

4. In non-check mode:
   - `optimisePath` (only if `auto-optimise-store`)
   - set `deriver = drvPath` and `ultimate = true`
   - `signPathInfo` (`secret-key-files`)
   - **CA outputs are registered valid immediately**, so a wrong-hash FOD result is kept in the store under its real CA path and a re-download can be avoided (`:631-660`).

**After the loop:**
1. `checkOutputs` (§2.7).
2. `registerValidPaths(all infos)`, which is one transaction in the store layer (sibling doc).
3. With `ca-derivations` and a non-impure type, sign and `registerDrvOutput` a `Realisation{outPath, DrvOutput{drvPath, out}}` per output. The `drvPath` here is the resolved drv for resolved builds. The upper `DerivationGoal` of the unresolved drv does **not** register a separate realisation in 2.37 (`:690-713`).
   - **INFERENCE:** this changes from ≤2.2x, which registered realisations under the unresolved drv hash as well. Lookups now resolve first (§1.4 `BuildTraceTrampolineGoal`).
   - Realisations are also back-filled for valid static outputs (`derivation-goal.cc:511-525`, `derivation-building-goal.cc:1532-1545`).

### 4.2 Multiple outputs and partial validity

- Already-valid outputs are not registered again. They act as leaves in the topological sort, and their final paths are used for rewrites (`:166-174, 300-309`).
- In unsandboxed builds, already-valid outputs still get built to fallback paths, and the redirected copies are deleted on success (`unix-derivation-builder.cc:973-977`).
- `DerivationGoal` filters `builtOutputs` down to its own output (§1.4).

### 4.3 `--check` determinism

1. The new output stays at its scratch location: in the chroot when sandboxed, at the fallback path otherwise.
2. If `narHash` differs from the registered info:
   - If `diff-hook` (which requires `run-diff-hook`) or `keep-failed` is set: move the output to `<storepath>.check`. Run the diff hook as the build user's uid and gid, with `cwd /` and args `(storePath, storePath.check, drvPath, tmpDir)`. Its stdout and stderr go to the daemon log, and its failure is only logged. Then throw `NotDeterministic` "derivation '%s' may not be deterministic: output %s differs from %s".
   - Otherwise throw "…output %s differs".
3. If the hashes match and the old info was not `ultimate`, mark it ultimate, re-sign and re-register (`derivation-builder-impl.cc:582-626, 36-71`).
4. Check mode returns an empty `builtOutputs`. `DerivationGoal` fills it in from the store (`derivation-goal.cc:353-357`).

### 4.4 Post-build hook

`runPostBuildHook` (`derivation-building-goal.cc:281-327`) runs after successful registration, for local **and** hook builds and in check mode. It does not run for substitutions.

- **Program:** `post-build-hook`, looked up on PATH, with no args.
- **Environment:** the daemon's environment plus `DRV_PATH`, `OUT_PATHS` (space-separated, sorted set) and `NIX_CONFIG = globalConfig.toKeyValue()`.
- **I/O:** stdin is `/dev/null`. stdout and stderr go to one pipe, streamed as `resPostBuildLogLine` results on an `actPostBuildHook` activity (fields `[drvPath]`).
- **Runs as** the daemon user.
- **Waiting:** the output is drained asynchronously, then `waitpid` blocks (marked "TODO: Make this asynchronous").
- **Locks held:** the output locks **and the local build slot** stay held throughout (`:613-621, 1316-1327`).
- **Failure** throws a plain `Error`, not a `BuildError`. The goal ends with an exception, which aborts the whole request, but the outputs are already registered. This matches the documented "the build succeeds but no further builds execute" (`worker-settings.hh:327-372`).
- **INFERENCE:** the documented claim that it "blocks other builds from progressing" is only partly true in 2.37. Other goals on the event loop continue, but the build slot is not released, so with `max-jobs=1` nothing else builds locally.

### 4.5 Hook-built outputs

After the hook exits 0 (`derivation-building-goal.cc:960-1030`):
1. `checkPathValidity` must find all outputs valid, because the hook imported them. Otherwise `Error "some outputs are unexpectedly invalid"`.
2. No local reference scan, canonicalisation or output checks run. The importing `copyPaths` trusts the remote's path info, imported with `NoCheckSigs`.
3. Run the post-build hook, then delete the locks.
4. A non-zero exit gives `MiscFailure` with the log tail.

---

## 5. Darwin and FreeBSD

### 5.1 macOS (`src/libstore/darwin/build/`)

- **No chroot and no namespaces.** It uses `sandbox_init_with_parameters` with a generated SBPL profile, applied in the child after `setUser` (`darwin-derivation-builder.cc:61-230`).
  - `sandbox` defaults to **false** on macOS. Even unsandboxed builds get `sandbox-minimal.sb` (`(allow default)(deny file-write-setugid)`).
  - `tmpDirInSandbox` is the real host temp dir. `needsHashRewrite` is true, so fallback paths are used for existing outputs.
- **Full profile:**
  - `(deny default (with no-log))`, or a logged `(deny default)` if `darwin-log-sandbox-violations` is set.
  - `sandbox-defaults.sb`: process-fork, sysctl-read, posix and sysv IPC, `/dev` nodes, pty, `$TMPDIR`/`/tmp`/build-top rw, zoneinfo and locale read, Rosetta paths; optional local networking.
  - `sandbox-network.sb` for FODs and impure builds: all network, resolv.conf, mDNSResponder, trustd.
  - rwx on the scratch outputs.
  - Input closure paths **bucketed into 32 `(require-all (prefix "/nix/store/<c>") (require-any …))` groups** by the first hash char. This works around the 64 KiB per-pattern-table limit (issue #4119). About 10k inputs fit before "profile too large".
  - Ancestors get `file-read*` (literal).
  - `__sandboxProfile` is appended last.
  - Strings are quoted with `sbplQuote`. A comment references "CVE-2026-110451" next to the non-store-path clause (`:178`).
- **Default `sandbox-paths`:** `/System/Library/Frameworks`, `/System/Library/PrivateFrameworks`, `/bin/sh`, `/bin/bash`, `/private/tmp`, `/private/var/tmp`, `/usr/lib`. **Default `allowed-impure-host-deps`:** `/System/Library`, `/usr/lib`, `/dev`, `/bin/sh` (`globals.cc:95-108`). Mismatched `target=source` mappings are not supported (`:132-138`).
- **Exec:** `posix_spawn(POSIX_SPAWN_SETEXEC)` with a CPU binary preference (arm64 or x86_64). It unsets `kern.curproc_arch_affinity` to escape Rosetta (`:241-264`).
- **Cleanup:** `killSandbox` also removes the build user's leftover SysV shm, msg and sem objects, since there are no IPC namespaces (`:266-370`).
- **Unsupported:** `uid-range` and a diverted store (`unix-derivation-builder.cc:1080-1086`, `:458-462`).

### 5.2 FreeBSD (`src/libstore/freebsd/build/`, new in 2.35)

The design is a chroot plus a `jail_setv(JAIL_CREATE, persist, path=chrootRoot, host.hostname=localhost, …)` (`freebsd-derivation-builder.cc:360-470`).
- **Sandboxed types:** `vnet=new`. A helper configures `lo0` as 127.0.0.1/8 over netlink.
- **FODs:** `ip4=inherit ip6=inherit allow.raw_sockets=true devfs_ruleset=4`.
- **Mounts:** devfs for `/dev`, and **nullfs mounts per sandbox path**, with no mount namespace to hide them from the host (`:246-318`). The builder then calls `jail_attach`.
- **Settings and features:** `sandbox-build-dir` applies, and `sandbox` defaults to true. There is no seccomp equivalent and no `uid-range` support.

**INFERENCE for scoping:** a Rust daemon can share §2 and §4 across platforms. §3 is Linux-only. Darwin needs an SBPL generator with the bucketing trick. FreeBSD needs libjail, nmount and netlink.

---

## 6. Substitution

**Citation shorthand for §6:**
- Bare file names (`store-api.cc`, `binary-cache-store.cc`, `local-store.cc`, `nar-info.cc`, `filetransfer.cc`, …) are under `src/libstore/`.
- Bare headers (`globals.hh`, `store-api.hh`, `filetransfer.hh`, …) are under `src/libstore/include/nix/store/`.
- `build/…` is `src/libstore/build/…`.
- `libutil/…` is `src/libutil/…`.

There are three headline changes from older Nix:
1. The "incomplete closure" logic, i.e. `nrIncompleteClosure`, `nrNoSubstituters` and the `IncompleteClosure` status, is **gone** (`doc/manual/source/release-notes/rl-2.30.md:83-93`).
2. Realisations live under `build-trace-v2/` in binary caches (`binary-cache-store.hh:118`).
3. Iteration over substituters is the generic coroutine `findFromSubstituters` (`build/substituters.hh:49-90`).

### 6.1 Settings and the substituter list

| Setting (aliases) | Default | Defined at | Effect |
|---|---|---|---|
| `substitute` (`build-use-substitutes`) | true | `worker-settings.hh:282-291` | When false, `Worker::getSubstituters` returns `[]` (`build/worker.cc:35-38`). It is a fixed `SetOptions` field, so **any** client can set it (`daemon.cc:245`). |
| `substituters` (`binary-caches`) | `https://cache.nixos.org/` | `worker-settings.hh:293-312` | A whitespace-separated list of store URLs. |
| `trusted-substituters` | empty | `globals.hh:363-373` | URLs an untrusted client may ask for (see below). |
| `trusted-public-keys` | `cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=` | `globals.hh:240-256` | Keys that may sign paths and build-trace entries. The public halves of `secret-key-files` are trusted too (`keys.cc:25-35`). |
| `require-sigs` | true | `globals.hh:270-286`, `local-store.hh:104-108` | When false, nothing is ever "untrusted" (`local-store.cc:1074-1082`). |
| `fallback` | false | `worker-settings.hh:38-47` | Covered in §6.4.4. A fixed `SetOptions` field. |
| `max-substitution-jobs` | 16 | `worker-settings.hh:76-85` | Semaphore size and thread-pool size, both `max(n,1)` (`build/worker.cc:29, 199-205`). |
| `narinfo-cache-negative-ttl` / `-positive-ttl` / `-meta-ttl` | 3600 s / 30 days / 7 days | `globals.hh:56-98` | TTLs for the disk cache (§6.6). |
| per-store `?priority=` | 0 (`nix-cache-info` `Priority:` only sets the default) | `store-api.hh:299-306`, `binary-cache-store.cc:75-76` | Lower is tried first. |
| per-store `?want-mass-query=` | false | `store-api.hh:308-314` | Only used by `querySubstitutablePaths`. |
| per-store `?trusted=` | false | `store-api.hh:288-297` | Skip signature checks (`NoCheckSigs`). |
| HTTP `?retry-attempts= ?retry-delay= ?retry-delay-rate-limited= ?retry-max-delay= ?tls-certificate= ?tls-private-key=` | unset | `http-binary-cache-store.hh:48-76` | Per-cache transfer overrides. |

**Building the list.** `getDefaultSubstituters()` is a process-wide static (`store-registration.cc:117-160`):
1. Duplicates are removed (first one wins).
2. All stores are opened in parallel.
3. A store that fails to open (e.g. `nix-cache-info` unreachable, or a `StoreDir` mismatch) is **logged and dropped for the life of the process**.
4. The list is sorted with a stable sort by `priority`.

Since each connection is its own worker process (§1.1), the list is effectively per connection, computed after that connection's `SetOptions`.

**Opening an HTTP cache.**
- It uses the cached `BinaryCaches` row if it is younger than the meta TTL. Otherwise it GETs `nix-cache-info`.
- On a 404 it tries to **PUT** a fresh `nix-cache-info`. If that fails too, the error is "does not appear to be a binary cache" (`http-binary-cache-store.cc:71-90`, `binary-cache-store.cc:54-80`).
- `nix-cache-info` keys:
  - `StoreDir` must equal the local store dir.
  - `WantMassQuery: 1`.
  - `Priority: <int>`, parsed with `std::stoi`. UNVERIFIED how a non-integer value is handled: the exception is not an `Error`.
  - Unknown keys are ignored.

**Untrusted clients.**
- Only these overrides are honoured: `timeout`, `max-silent-time`, `build-poll-interval`, `connect-timeout`, `builders=""`, and a filtered `substituters` (`daemon.cc:297-312`).
- In the filtered `substituters`, each URL is kept only if it is in `trusted-substituters` ∪ the daemon's own `substituters`. Matching uses exact `StoreReference` equality including params, with one retry after appending a trailing `/` (`daemon.cc:251-282`). Rejected URLs get the warning "ignoring untrusted substituter '%s', you are not a trusted user."
- The client sends the *merged* value under the canonical name `substituters`, never `extra-substituters` (`remote-store.cc:144-160`).

### 6.2 Signatures

- **Format.** Keys and signatures are `<name>:<base64>`.
  - Public keys are 32 bytes. Secret keys are 64 bytes (the seed followed by the public key). Signatures are 64 bytes.
  - The algorithm is **Ed25519 via OpenSSL EVP**; libsodium is no longer used (`libutil/signature/local-keys.cc:22-148, 180-228`).
- **Lookup.** `verifyDetached` looks the key up by name. An unknown name returns false. A known name with a signature of the wrong length **throws** (`local-keys.cc:197-198, 221-228`).
- **Key-set construction.** When building the set, the first key with a given name wins (`keys.cc:13-18`).
- **Store-object fingerprint** (`path-info.cc:50-57`):
  ```
  1;<full store path>;<narHash "sha256:"+nix32>;<narSize decimal>;<comma-joined full reference paths, sorted>
  ```
  - `narSize == 0` throws.
  - URL, Compression, FileHash, FileSize, Deriver and CA are **not** signed.
- **CA bypass.** `checkSignatures` returns "enough" without looking at the signatures when `isContentAddressed()` holds, i.e. when the path recomputed from (name, CA, refs) equals the actual path (`path-info.cc:109-136`).
- **Where signatures are checked:**
  1. Early in the goal, which logs a warning ("ignoring substitute … not signed by any of the keys in 'trusted-public-keys'") and moves to the next substituter. This does **not** count as a failure (`build/store-object-substitution-goal.cc:120-129`).
  2. Again in `LocalStore::addToStore`, which throws "lacks a signature by a trusted key" (`local-store.cc:1086-1087`).
  - The narinfo's signatures are stored, and `ultimate` is cleared.
- **Build-trace (realisation) fingerprint:** the compact, key-sorted JSON of `{"key":{"drvPath":"<base>","outputName":"out"},"value":{…}}` with the signatures removed. There is **no** CA bypass (`realisation.cc:36-72`).

### 6.3 Binary cache wire format

| Item | Path |
|---|---|
| metadata | `nix-cache-info` |
| path info | `<hashPart>.narinfo` (`binary-cache-store.cc:127-130`) |
| NAR | The narinfo `URL`, resolved relative to `<cache>/` (absolute URLs and query strings are allowed). Nix itself writes `nar/<fileHash nix32>.nar[.xz\|.bz2\|.zst\|.lzip\|.lz4\|.br]` (`http-binary-cache-store.cc:248-260`, `binary-cache-store.cc:182-189`). |
| build-trace entry | `build-trace-v2/<drvPath basename>/<output>.doi`, containing `{"outPath":…,"signatures":[…]}` (`binary-cache-store.cc:646-691`). The old `realisations/<hash>!<out>.doi` layout is gone. |
| build log | `log/<drv basename>` (`binary-cache-store.cc:723-740`) |

**narinfo** (parser `nar-info.cc:10-111`, writer `:113-142`, docs `doc/manual/source/protocols/binary-cache/narinfo.md`):

| Field | Required | Notes |
|---|---|---|
| `StorePath` | yes | Full path; must be under the local store dir. |
| `URL` | yes, non-empty | |
| `Compression` | no | Missing **or empty** means `bzip2`. |
| `FileHash`, `FileSize` | no | Used **only** for progress and size estimates; never verified. |
| `NarHash` | yes | Any prefixed or SRI format. |
| `NarSize` | yes, ≠ 0 | |
| `References` | no | Space-separated basenames, which may include self. A second non-empty line makes the narinfo "corrupt". |
| `Deriver` | no | `unknown-deriver` means none. |
| `Sig` | no, may repeat | One bad entry makes the whole narinfo corrupt. |
| `CA` | no, at most one | |
| `System` and other keys | — | Silently ignored. |

Parser quirks:
- Lines are `Key: Value\n`. The value starts at colon+2.
- A missing final newline makes the narinfo "corrupt".
- A narinfo whose path does not match the requested hash and name is treated as absent (`store-api.cc:601-605`).

### 6.4 `StoreObjectSubstitutionGoal`

#### 6.4.1 Flow (`build/store-object-substitution-goal.cc`)

Goals are deduplicated per path, so a later requester's `repair` or `ca` is ignored (`build/worker.cc:113-117`).

1. `addTempRoot`. If the path is valid and we are not repairing, return `AlreadyValid` (`:54-59`). If the store is read-only, throw a plain `Error` (`:61-63`).
2. `findFromSubstituters` tries substituters **sequentially in priority order**. The first truthy result wins (`build/substituters.hh:67-81`). Each `attempt(sub)` (`:67-173`):
   1. **Path to ask for.** With `ca`, ask for the path recomputed under `sub`'s store dir (`makeFixedOutputPathFromCA`). Otherwise skip substituters whose `storeDir` differs.
   2. **Query.** `co_await sub->queryPathInfo` (narinfo). `InvalidPath` means "not here".
   3. **Path mismatch.** Accept a different path only if it is CA with no references. Otherwise log "asked … but got …" and skip.
   4. **Signature pre-check** (§6.2).
   5. **References first.** Create a goal per non-self reference and await them all **in parallel** (`:131-140`). If any failed, return `NoSubstituters` when every failure was `NoSubstituters`, else `DependencyFailed` "some references of path '%s' could not be realised". This result is truthy, so **no other substituter is tried** (`:140-155`).
   6. **Download** (`tryToRun`, `:209-290`):
      - Re-check that all references are valid.
      - `co_await substitutionSemaphore.asyncAcquire()`.
      - Run `copyStorePath(sub → store, CheckSigs unless sub.trusted)` on the substitution thread pool under an `actSubstitute` activity, fields `[storePath, substituterURI]` (`:239-253`).
      - On success, `markContentsGood`: the result is `Substituted`.
3. Nothing found:
   - If anything failed (`someFailed`), the result is `TransientFailure` "some substituters failed to provide path …".
   - Otherwise it is `NoSubstituters` "path '%s' is required, but there is no substituter that can build it" (`:177-204`).

#### 6.4.2 Event handling

| Event | Handling |
|---|---|
| narinfo 404/403 | Treated as absent. Negative-cached. Next substituter (`http-binary-cache-store.cc:328-330`). |
| narinfo transport error, 5xx after retries, or corrupt narinfo | Sets `someFailed`. The error is logged when the next substituter is tried. At the end it is **rethrown raw** if `fallback=false`, or logged if `fallback=true` (`build/substituters.hh:71-87`). |
| unsigned | Warning, next substituter; not a failure. |
| NAR 404/403 (`SubstituteGone`) | Warning, next substituter; not a failure (`:254-258`). |
| NAR hash, size or CA mismatch; transfer error; `addToStore` signature failure | `printError`, then `SubstituterFailed`, then the next substituter. The cached narinfo is **not** invalidated (`:259-263`). |

`DerivationGoal` turns a non-`NoSubstituters` substitution failure into `TransientFailure` "… try '--fallback' …" unless `fallback` is set (§1.4).

#### 6.4.3 Data path

The data path streams end to end; there is no temp file for the compressed NAR. The chain is: curl, then the consumer thread, then decompression, then NAR parse, then restore into a temp dir in the store.

1. `copyStorePath` (`store-api.cc:959-1021`). It returns early if the path is valid. Otherwise it wraps `narFromPath` in `sinkToSource` (a coroutine) and passes the result to `LocalStore::addToStore`.
2. `BinaryCacheStore::narFromPath`. It sets up `makeDecompressionSink(compression)`. Brotli is native; other formats go through libarchive (`binary-cache-store.cc:547-566`, `libutil/compression.cc:305-316`).
3. HTTP backpressure:
   - The curl thread appends to a shared buffer.
   - Once the buffer exceeds `download-buffer-size` (1 MiB), the transfer is paused.
   - The consumer thread drains the buffer and calls the sink outside the lock (`filetransfer.cc:1402-1515`).
4. `LocalStore::addToStore` (`local-store.cc:1084-1225`):
   1. Signature check and `addTempRoot`.
   2. A **blocking** `PathLocks` on `<path>.lock`, unless the path is in `locksHeld`.
   3. Uncached re-check of validity.
   4. `createTempDirInStore`, then `parseDump` into a canonicalising `RestoreSink`, while a tee hashes SHA-256.
   5. **After the full restore,** compare `narHash` and `narSize`.
   6. For CA paths, re-hash the tree against `ca`.
   7. Move into place, with a copy fallback on `EXDEV`.
   8. `autoGC`, `optimisePath` (if enabled), optional fsync, then `registerValidPath`.

#### 6.4.4 Concurrency and `fallback`

- The substitution slot covers only `tryToRun`: download, decompress, restore, hash, CA re-hash, optimise, fsync and DB write.
- narinfo and build-trace queries and waiting for references are **not** slot-limited.
- The blocking work runs on an `asio::thread_pool` of `max(max-substitution-jobs,1)` threads. Cancellation sets the interrupt flag inside that pool (`libutil/include/nix/util/async.hh:115-140`).
- The read-only daemon queries (`QuerySubstitutablePathInfos`, `QuerySubstitutablePaths`, `QueryMissing`) share the store-dir and CA rewrite and the `fallback` rethrow rule, but do **no** signature check (`misc.cc:90-330`, `store-api.cc:510-542`).

### 6.5 Build-trace (CA realisation) substitution

- Requires `ca-derivations`. Without it, `queryRealisation` returns null (`store-api.cc:680-688`).
- Lookup order: the disk-cache `BuildTrace` row, then a GET of `build-trace-v2/<drv>/<out>.doi`. A 404/403 means absent. Both outcomes are cached.
- **`BuildTraceEntrySubstitutionGoal`** (`build/build-trace-entry-substitution-goal.cc`):
  1. If the entry is already local, return `AlreadyValid`.
  2. Otherwise run `findFromSubstituters(queryRealisation)`. Entries that fail `realisationIsUntrusted` are rejected unless the substituter is `trusted`.
  3. On success, `registerDrvOutput(…, CheckSigs)` and return `Substituted`.
  4. Otherwise return `TransientFailure` or `NoSubstituters`.
  - The NAR itself is substituted separately by the caller (`build/derivation-goal.cc:101-114`).
  - **Likely bug (INFERENCE):** an entry from a `trusted=true` substituter skips the signature pre-check (`:38`) but is then registered with `CheckSigs` (`:52`). With `require-sigs` on, an unsigned entry therefore throws.
- **`BuildTraceTrampolineGoal`**: §1.4.

### 6.6 narinfo disk cache (`nar-info-disk-cache.cc`)

- **Location.** `$NIX_CACHE_HOME`, else `$XDG_CACHE_HOME/nix`, else `~/.cache/nix`, then `/binary-cache-v8.sqlite` (`:95`, `libutil/users.cc:13-23`). For the root daemon that is `/root/.cache/nix/…`. Only HTTP and S3 stores attach the cache.
- **Schema** (`:15-66`):
  - `BinaryCaches(id INTEGER PK AUTOINCREMENT, url TEXT UNIQUE, timestamp, storeDir, wantMassQuery, priority)`
  - `NARs(cache FK→BinaryCaches ON DELETE CASCADE, hashPart, namePart, url, compression, fileHash, fileSize, narHash, narSize, refs, deriver, sigs, ca, timestamp, present, PK(cache,hashPart))`
    - `refs` and `sigs` are space-joined.
    - A negative row is `present=0` with only `hashPart` and `timestamp` set.
  - `BuildTrace(cache, drvPath, outputName, outputPath NULL if absent, sigs JSON, timestamp, PK(cache,drvPath,outputName))`
  - `LastPurge(dummy PK, value)`
- **TTLs.** A row is valid if `timestamp > now − ttl`, with the TTL picked by `present`. Rows are purged every 24 h (`:112-176, 270-274`). Cache rows are keyed by the URL **without** params (`store-api.cc:554`).
- **Concurrency.**
  - One process-wide singleton holds one SQLite connection behind a mutex (`:82-90, 425-429`), with `synchronous=off`, `journal_mode=wal` and a 1 h busy timeout (`sqlite.cc:113, 134-138`).
  - Above it sits a per-store in-memory LRU, `path-info-cache-size` (default 65536), with the same TTLs (`store-api.cc:437-443, 607-638`).

### 6.7 File transfer (`filetransfer.cc`, settings in `filetransfer.hh`)

**Architecture.**
- One `curlFileTransfer` per process. A single worker thread runs `curl_multi_perform`/`poll` (`:1094-1231`).
- Requests wait in a priority queue ordered by retry embargo (`:1018-1028`).
- At most `http-connections×5` easy handles are active. `CURLMOPT_MAX_TOTAL_CONNECTIONS = http-connections`, with multiplexing on (`:1059-1072`).

**Per-handle options** (`:621-780`):
- `Accept-Encoding: ""` (all encodings).
- Redirects are followed, at most 10.
- HTTP/3 if `http3` is set, else HTTP/2 over TLS if `http2`, else HTTP/1.1.
- TCP keepalive 30 s. Connections older than 90 s are not reused.
- `LOW_SPEED_LIMIT=1 B/s` for `stalled-download-timeout`.
- User-Agent `curl/<v> Nix/<v>[ suffix]`.
- `s3://` URLs are rewritten to HTTPS and signed with SigV4.

| Setting (aliases) | Default |
|---|---|
| `http2` / `http3` | true / false |
| `http-connections` (`binary-caches-parallel-connections`) | 25 (0 = unlimited) |
| `connect-timeout` | 15 s |
| `stalled-download-timeout` | 300 s |
| `filetransfer-retry-attempts` (`download-attempts`) | 5 total |
| `filetransfer-retry-delay` / `-rate-limited` / `-max-delay` / `-jitter` | 100 ms / 5000 ms / 60000 ms / true |
| `download-buffer-size` | 1 MiB |
| `download-speed` | 0 (KiB/s cap) |
| `netrc-file` | `$NIX_CONF_DIR/netrc` |
| `ssl-cert-file` | `$NIX_SSL_CERT_FILE` / `$SSL_CERT_FILE` / system bundle (`filetransfer.cc:89-133`) |

**Error classification** (`:785-871`):
- **Not retried:** `CURLE_OPERATION_TIMEDOUT`, write errors, bad content encoding and too many redirects.
- **Transient:** S3 `SlowDown`/`InternalError`/`RequestTimeout`, 408, 429, 5xx except 501/505/511, and connection errors.
- **Unauthorized:** 401 and 407. **Forbidden:** 403. **NotFound:** 404 and 410.

**Retry** (`:948-1015`, `filetransfer-impl.hh:23-28`):
- Only Transient errors are retried.
- After bytes have reached the sink, a retry is possible only if the server sent `Accept-Ranges: bytes` and the response had no `Content-Encoding`. The retry resumes with `RESUME_FROM`.
- Backoff is `base<<(attempt-1)`, capped at the max delay, with jitter. `Retry-After` is a hard floor.

**Cache disabling.** Any error other than 404/403 from an HTTP cache **disables that cache for 60 s process-wide**. Later calls rethrow the stored cause (`http-binary-cache-store.cc:148-186`). narinfo and `.doi` bodies are buffered whole; NARs stream.

### 6.8 Substitution weaknesses (INFERENCE)

1. **Depth-serialised closure fetch.** A NAR starts downloading only after every one of its references is valid, and each level costs a narinfo round trip. Fix: prefetch the closure's narinfos breadth-first, download and unpack into staging concurrently, and register in topological order.
2. **Sequential search across substituters per path.** A miss in a high-priority cache costs one round trip per path, and the negative TTL is only 1 h. Fix: hedged parallel queries, choosing the result by priority.
3. **Mixed work under one slot.** The slot covers the network transfer, single-threaded xz decompression, restore, two hashes and SQLite. There is no parallel file write within a NAR, and one curl thread serves all transfers.
4. **`FileHash` is ignored**, so corruption is detected only after the full download and unpack. Cached narinfos are not invalidated on a mismatch.
5. **Gaps in transfer control.** If the sink throws, the transfer is not aborted (`filetransfer.cc:1424-1435`, FIXME). Timeouts are not retried. A resumed request answered with 200 is not reset, which ends in a hash mismatch (`:434-443`).
6. **Nothing is shared across connections.** The substituter list, curl pool, 60 s disable state, disk-cache connection and LRU are all per process, and a failed open drops a substituter for the process lifetime.
7. **The local path lock blocks a pool thread.** `LocalStore::addToStore` takes a blocking lock on `<path>.lock`. That is the same lock a build holds on that output (§1.9), so a concurrent build of the same path stalls the substitution thread until the build finishes.

---

## 7. Remote builds

**Citation shorthand for §7:**

| tag | path |
|---|---|
| `dbg.cc` | `src/libstore/build/derivation-building-goal.cc` |
| `build-remote.cc` | `src/nix/build-remote/build-remote.cc` |
| `hook-instance.cc` | `src/libstore/unix/build/hook-instance.cc` (header `src/libstore/unix/include/nix/store/build/hook-instance.hh`) |
| `machines.cc` | `src/libstore/machines.cc` |
| `legacy-ssh-store.cc` | `src/libstore/legacy-ssh-store.cc` |
| `ssh-store.cc` | `src/libstore/ssh-store.cc` |
| `ssh.cc` | `src/libstore/ssh.cc` |
| `remote-store.cc` | `src/libstore/remote-store.cc` |
| `daemon.cc` | `src/libstore/daemon.cc` |
| `nix-store.cc` | `src/nix/nix-store/nix-store.cc` |
| `serve-protocol*.cc` | `src/libstore/serve-protocol{,-connection}.cc` |
| `ws.hh` | `src/libstore/include/nix/store/worker-settings.hh` |
| `restricted-store.cc` | `src/libstore/restricted-store.cc` |
| `main.cc` | `src/nix/main.cc` |

### 7.1 Daemon side (summary; full flow in §1.4)

- **Order of attempts.** The hook is tried first unless `preferLocalBuild` is set or the mode is check/repair.
- **`amWilling`** = "a local slot is held or free now" (`dbg.cc:711, 746`).
- **Accept** gives up the local slot. Remote builds have no daemon-side cap.
- **Postpone** means: release the output locks, wait `build-poll-interval` (5 s, no backoff, no wake-up), re-lock, re-check validity, ask again (`dbg.cc:728-763`).
- **When the hook is skipped:** `build-hook` is empty, an earlier `decline-permanently` was received, or the `.drv` is not valid in the build store (`dbg.cc:1375`). The last case means a `wopBuildDerivation` of an unregistered `BasicDerivation` is never chained to another remote.

### 7.2 Hook process lifecycle

- **Program.** `build-hook` defaults to `["nix","__build-remote"]`. At startup it is replaced with the absolute path of the running `nix` binary (`ws.hh:120-133`, `main.cc:396-400`).
- **argv** = `build-hook[1..] ++ [str(verbosity)]` (`hook-instance.cc:30-35`).
- **Spawn options.** Environment inherited from the daemon, `chdir /`, `setsid` (no tty, so ssh cannot prompt), `restoreMounts=false`, its own process group. Kill is SIGTERM, then SIGKILL after `build-hook-kill-timeout` (500 ms) (`hook-instance.cc:47-83`). The hook unsets `DISPLAY` and `SSH_ASKPASS` (`build-remote.cc:83-84`).
- **File descriptors** (`hook-instance.cc:62-75`):

| fd in hook | wired to | use |
|---|---|---|
| 0 | `toHook` read side | daemon → hook requests (Nix wire format: u64 LE, padded strings) |
| 1, 2 | `fromHook` write side (2 = dup of 1) | Reply lines and `@nix` JSON log lines. The hook's logger is a JSON logger on stderr (`build-remote.cc:80`). |
| 4 | `builderOut` write side | Builder log. For `ssh://`, the ssh process's stderr is sent here (`log-fd=4`, `machines.cc:67-70`). |
| 5 | `builderOut` read side | Lets the hook drain the ssh stderr to quote connect errors (`build-remote.cc:266`). |

- **Reuse.**
  - Each `Worker` keeps at most one idle "decision" hook (`src/libstore/include/nix/store/build/worker.hh:274-276`). It can answer any number of `try` requests that end in decline or postpone.
  - **On accept, the goal takes that process** (`std::move(worker.hook)`, `dbg.cc:839`). The process serves exactly one build and exits. The next `try` spawns a new hook, which receives the settings again and re-parses `builders`.
  - A new `Worker` is created per client request (§1.1), so there is a new hook per request too.
  - There is no "hook busy" state in 2.37.

### 7.3 Hook wire protocol

1. **Settings handshake** (daemon → hook, at spawn time) (`hook-instance.cc:87-92`):
   - For every global setting: `1, name, value`. Then `0`.
   - The hook calls `settings.set` for each pair. Only libstore `Settings` names apply. Others, such as `experimental-features` and file-transfer settings, are **silently dropped**, and the hook takes those from its own config and environment (`build-remote.cc:100-111`).
   - The hook saves `max-jobs` (for "could build locally"), forces its own `max-jobs=1`, opens the `store` setting directly, and parses `builders` with `Machine::parseConfig({system}, builders)`.
   - If there are **zero machines**, it writes `# decline-permanently` immediately (`build-remote.cc:123-129`).
2. **Request** (daemon → hook): `"try"`, `amWilling` (0/1), `neededSystem` (`drv.platform`), `drvPath`, `requiredFeatures` (a string set that includes the implicit `ca-derivations`) (`dbg.cc:1385-1387`, `build-remote.cc:137-147`). Anything other than `try` (or EOF) makes an idle hook exit 0.
3. **Reply** (hook → daemon). The daemon reads lines in a **blocking** loop (`dbg.cc:1392-1410`):
   - `@nix {…}` lines are log messages, handled with `trusted=true`.
   - `# <word>` lines carry the reply.
   - Any other line is echoed to the *daemon's* stderr.

| reply | hook condition (`build-remote.cc`) | daemon reaction (`dbg.cc`) |
|---|---|---|
| `# accept\n<storeUri>\n` | A slot was locked **and** `openStore()` + `connect()` succeeded (`:258-281`) | `buildWithHook` |
| `# decline` | No free slot, and either no machine has the right type or `amWilling && couldBuildLocally` (`:213-246`) | build locally (`:1414-1415`) |
| `# decline-permanently` | `builders` is empty | `worker.tryBuildHook=false`, drop the hook, decline (`:1416-1419`) |
| `# postpone` | A right-type machine exists but all its slots are busy, and the build cannot be done locally | poll again (§7.1) |
| other | — | `Error "bad hook reply '%s'"` |
| EPIPE | the hook died | "build hook died unexpectedly: …", drop the hook, decline (`:1425-1430`) |

   `couldBuildLocally` = `max-jobs > 0` ∧ (`neededSystem == system` ∨ `neededSystem ∈ extra-platforms`) ∧ required features ⊆ the store's `system-features` (`build-remote.cc:52-58, 151-156`).

4. **After accept** (`dbg.cc:839-870`):
   1. The daemon `readLine`s the machine URI.
   2. It writes the `StorePathSet` of the **full input closure** and the `StringSet` of missing outputs (all outputs in check mode).
   3. It closes `toHook`.
5. **Running.**
   - The daemon opens the log file and starts `actBuild` "building '<drv>' on '<uri>'".
   - It reads, concurrently, (a) fd 4 through `readBuilderLog`, which enforces `max-build-log-size` but **no timeouts**, and (b) the hook's JSON lines. The `resBuildLogLine` and `resSetPhase` messages are also written to the local log file (`dbg.cc:899-944`).
   - Non-JSON hook lines are dropped in this phase.
6. **Completion.**
   - `hook->pid.kill()` (SIGTERM if the hook is still alive), then wait. A non-zero exit gives `MiscFailure` with the tail of the log. The remote failure kind is lost (issue #12641).
   - On exit 0 the daemon itself imports **nothing**. It only re-checks validity, runs the post-build hook and unlocks (`dbg.cc:960-1030`).

### 7.4 `builders` and the machines file

- **Parsing** (`machines.cc:100-194`):
  - Split on newlines and strip `#` comments, then split on `;`, then trim.
  - `@path` includes a file recursively. A missing file is silently skipped. Relative paths are accepted, although the docs say absolute. There is no cycle guard, so a cycle recurses forever (INFERENCE).
  - Within an entry, fields are separated by whitespace. A field of `-` or a missing field means the default.
- **Who may set it.** Untrusted clients may set `builders` only to `""` (`daemon.cc:301`). `max-jobs` is a fixed `SetOptions` field that any client may set (`daemon.cc:241`), so `-j0` from an untrusted user forces remote-only builds.

| # | field | parse | default |
|---|---|---|---|
| 1 | store URI | Required. A schemeless value with no `/` (other than `auto`, `daemon` or `local`) gets `ssh://`. Any store type is accepted. | — |
| 2 | systems | comma list | `{system}` only, **not** `extra-platforms` |
| 3 | ssh identity file | → store param `ssh-key` | ssh default |
| 4 | maxJobs | unsigned | 1 |
| 5 | speedFactor | float; `<0` is an error, `0` becomes 1 | 1.0 |
| 6 | supportedFeatures | comma list | ∅ |
| 7 | mandatoryFeatures | comma list | ∅ |
| 8 | public host key | base64 → `base64-ssh-public-host-key` | `known_hosts` |

- **Store parameters added** (`machines.cc:61-93`):
  - `ssh://` gets `max-connections=1` and `log-fd=4`.
  - `ssh` and `ssh-ng` get `ssh-key` and the host key.
  - Every machine gets `system-features = supported ∪ mandatory`.
- **Matching** (`machines.cc:42-59`): the system is `builtin` or listed; required ⊆ supported ∪ mandatory; mandatory ⊆ required.

### 7.5 Machine selection (`build-remote.cc:115-281`)

| Lock file in `<stateDir>/current-load/` (dir mode 0777) | Held | Purpose |
|---|---|---|
| `main-lock` | Exclusive and **blocking**, from the start of selection until a slot is chosen | Serialises selection across **all** hooks on the host. |
| `<uri with / replaced by _>-<n>`, for n in `[0,maxJobs)` | Tried non-blocking. The winner's fd lives until the hook exits. | The load database: load = number of locked slots. The chosen file is touched with `futimens`. |
| `<escaped uri>.upload-lock` (MD5-base64 of the URI if too long) | Blocking, with a 15 min `alarm`, from after accept until the inputs are uploaded. On timeout: "somebody is hogging the upload lock…, continuing". | Serialises uploads to one machine (`:294-328`). |

**Selection.**
- Among enabled, right-type machines that have a free slot, pick the minimum `load/speedFactor`. Ties go to the higher `speedFactor`, then the lower load, then file order.
- A machine with `maxJobs=0` is always "right type but busy", which causes endless `postpone` unless a local build is possible (INFERENCE).

**Connect failure.** Print "cannot build on …" with the drained ssh stderr, disable that machine for this hook process, and reselect (`:258-270`).

The SSH connect happens **before** `# accept` is written. The daemon is meanwhile blocked in `readLine`, so its whole event loop stalls (INFERENCE).

### 7.6 `ssh://` vs `ssh-ng://`

| Aspect | `ssh://` (LegacySSHStore, serve protocol) | `ssh-ng://` (SSHStore, worker protocol) |
|---|---|---|
| Remote command | `nix-store --serve --write [--store …]` (`remote-program`) | `nix-daemon --stdio [--store …]` |
| Handshake | `SERVE_MAGIC`; remote ≥ 2.5 | Worker protocol. `SetOptions` is **not** sent (`ssh-store.cc:92-99`). |
| Trust | Treated as trusted (`legacy-ssh-store.cc:464-467`) | Uses the remote's `remoteTrustsUs` |
| Upload | `copyPaths(local→remote, NoCheckSigs, substitute=builders-use-substitutes)`: `QueryValidPaths`, then **one `AddToStoreNar` round trip per path** over 1 connection | `AddTempRoots`, `QueryValidPaths(substitute)`, then one streamed `AddMultipleToStore` |
| Build call | `BuildDerivation(drvPath, BasicDerivation, options)` | Trusted or CA: `BuildDerivation`. Untrusted and IA: `copyClosure(.drv)` + `BuildPathsWithResults([drv^*])`, whose failure is **not** checked; it surfaces later as a copy-back error (`build-remote.cc:392-401`). |
| Options forwarded | `maxSilentTime`, `buildTimeout`, `maxLogSize`, `nrRepeats=0`, `enforceDeterminism=0`, `keepFailed` (`legacy-ssh-store.cc:237-247`). The remote forces `substitute=false` and `keepLog=false` (`nix-store.cc:913-947`). | **None.** The remote's own `nix.conf` applies. |
| Logs | Remote stderr → ssh stderr → fd 4. Counted against `max-build-log-size` and the log tail. | Remote `STDERR_*` → the hook's logger → `@nix` JSON → `fromHook`. **Not** counted against the log limit or tail (INFERENCE). |
| CA realisations | From `BuildResult.builtOutputs` | From the worker-protocol `BuildResult` |
| SSH multiplexing | `max-connections=1` is forced, so no ControlMaster | Default 1 connection, so no master unless the URI sets more |

Both use the common ssh command line `ssh <host> -x $NIX_SSHOPTS [-i key] [-oUserKnownHostsFile=<tmp>] [-C] [-p port] -oPermitLocalCommand=yes -oLocalCommand='echo started' -- <cmd>`, waiting for `started`. The host `localhost` runs the command locally without ssh (`ssh.cc:69-231`).

**`BasicDerivation` sent.** If the drv has `Built` inputs, `inputSrcs` is replaced by the whole input closure. Otherwise the opaque sources are kept, because changing them would alter CA output ids (`build-remote.cc:347-379`).

### 7.7 Copy-back

- **What is copied** (`build-remote.cc:403-444`).
  - Floating CA: the outputs that lack a local realisation.
  - Otherwise: every output that is not valid locally, which may include outputs nobody asked for.
- **How.** `copyPaths(remote→local, NoCheckSigs, NoSubstitute)`. The **hook writes directly into the local store DB** (as root, through the `store` it opened), not through the daemon. The daemon goal still holds the output locks, so the hook first inserts those paths into `LocalStore::locksHeld` (`/* FIXME: ugly */`) to bypass them.
- **Realisations** are then registered with `NoCheckSigs`.
- **Trust.** Remote outputs are accepted unsigned, so every machine in `builders` is fully trusted. The comment at `dbg.cc:637-641` notes that using the daemon itself as the hook's store would deadlock.
- **Implication for ekabuild.** Reusing the C++ `nix __build-remote` unchanged means the Rust daemon must:
  - speak §7.3 exactly;
  - provide fds 4 and 5;
  - send a `store` setting the hook can open directly;
  - tolerate the hook writing into the same SQLite DB concurrently, bypassing locks;
  - share `<stateDir>/current-load`.

  The alternative is to reimplement the hook in-process.

### 7.8 `SubmitStore` (new): recursive Nix and `builder-rpc-v0` only

- **Interface** (`src/libstore/include/nix/store/submit-store.hh:20-47`): `submitOutput(SingleDerivedPath, OutputName)` and `addToStoreScanning(dump, name, method, hashMethod, algo)`. The second adds content and scans it for references against the currently allowed paths.
- **Client side.** `RemoteStore` sends the worker ops `SubmitOutput` / `AddToStoreScanning`, but only when the features `submit-output` / `add-to-store-scanning` were negotiated (`remote-store.cc:525-563`).
- **Server side.** `RestrictedStore` (`restricted-store.cc:289-305`): `submitOutput` forwards to the builder; `addToStoreScanning` uses `references = queryAllValidPaths()` (the input closure plus added paths).
- **Daemon gating.**
  - `SubmitOutput` works only on `RecursiveSubmitted` connections. `AddToStoreScanning` works on `Recursive` or `RecursiveSubmitted`.
  - Both need `dynamic-derivations` (`daemon.cc:349-356, 1081-1128`).
  - A `RecursiveSubmitted` connection is limited to an allowlist of ops (Add*, SubmitOutput, AddTempRoot, IsValidPath) and a fixed protocol version (`daemon.cc:329-347, 1169-1177`).
  - The in-builder tools are `nix store submit-output` and `nix store add --scan`.
- **No role in remote building.** `build-remote.cc` never uses it, and an outer (non-recursive) daemon rejects both ops. The only overlap is that `recursive-nix` and `builder-rpc-v0` are ordinary required features, so a remote must advertise them to be selected.
- **Effect on the build.** It replaces `registerOutputs` with `checkSubmittedOutputs` for such builds (§2.10).

### 7.9 Remote-build weaknesses (INFERENCE)

1. **Synchronous decisions.** The daemon blocks in `readLine` while the hook waits on the host-wide `main-lock` and performs the SSH connect and handshake. One slow builder stalls every goal of that client request.
2. **Weak load model.** A host-wide blocking `main-lock` serialises selection, and each pass does O(Σ maxJobs) `open`+`flock` calls. Load is just the count of locked slot files per URI string. There is no remote feedback (CPU, disk, queue), no view across hosts, no affinity for "builder already has the inputs", and `speedFactor` is static.
3. **Polling.** Postpone is a 5 s poll that redoes the full round trip, with no notification when a slot frees and no fairness.
4. **One hook process and one SSH session per build.** Connections are not reused across derivations, and a failed machine is disabled only for the lifetime of one hook.
5. **Copy throughput.** Uploads are serialised per machine. `ssh://` does one round trip per path. Outputs are copied back only after the build, path by path. `ssh://` takes no temp roots on the remote for inputs that are already valid there.
6. **Lost semantics.**
   - Every failure becomes `MiscFailure`.
   - The daemon enforces neither timeout for hook builds. `ssh-ng` forwards neither the timeouts nor `keep-failed`, and its build logs escape `max-build-log-size` and the failure tail.
   - Per-client overrides of settings outside libstore are not passed to the hook.
   - `extra-platforms` is ignored when matching machines.
7. **Trust.** Remote outputs are imported with `NoCheckSigs`. The untrusted `ssh-ng` input-addressed path copies the whole `.drv` closure and lets the remote reschedule dependencies.

---

## 8. Logging

### 8.1 Capture path (local builds)

1. The builder's stdout and stderr both go to a **PTY slave** in raw mode. The daemon reads the master asynchronously in 4 KiB chunks (`unix-derivation-builder.cc:363-387, 479-498`, `derivation-building-goal.cc:381-399`). A PTY is used so tools colourise output and `isatty` succeeds. The PTY also limits buffering: a builder blocks on write when the daemon is not reading.
2. Each chunk:
   - is counted against `max-build-log-size`
   - goes to `BuildLog`, which splits it into lines. `\r` without a following `\n` resets the column, and `\r\n` is a line terminator (`build-log.cc:11-31`).
   - is written raw to the log file.
3. For each line, `BuildLog::flushLine` (`build-log.cc:39-54`):
   - A line starting with `@nix ` (`src/libutil/logging.cc:440-450`) is parsed as JSON by `handleJSONLogMessage(trusted=false)` (`logging.cc:452-519`). The line is consumed and does not go into the tail. The handled actions are:
     - `start`: only `actFileTransfer` activities are created from untrusted builders
     - `stop`
     - `result`: for those activities
     - `setPhase`: becomes `resSetPhase` on the build activity
     - `msg`: logged at the given level
   - Any other line becomes `act.result(resBuildLogLine, line)` and is pushed to the `log-lines` tail.
4. `NIX_LOG_FD=2` tells builders where to write `@nix` messages.
5. **Sandbox setup protocol** on the same PTY, before exec: free-form lines are debug-logged, `\1` is followed by a serialised error, and `\2` means "ready" (`unix-derivation-builder.cc:541-570`).
6. Builtin builders log JSON (`makeJSONLogger`) on stderr (`:899`).

### 8.2 Log store layout

- **Path:** `<logDir>/drvs/<first 2 chars of drv basename>/<rest of basename>[.bz2]`. `logDir` defaults to `NIX_LOG_DIR`, i.e. `/nix/var/log/nix` (`derivation-building-goal.cc:1438-1468`, `src/libstore/local-fs-store.cc:205`, `src/libstore/include/nix/store/local-fs-store.hh:54-63`).
- **Settings:** `keep-build-log` (default true) and `compress-build-log` (default true, bzip2, streaming) (`src/libstore/include/nix/store/globals.hh:26-50`).
- **File handling:** opened 0666, truncating, and **following symlinks** (with a FIXME). Compression runs synchronously on the event loop thread.
- **Content:** the log file contains the raw bytes, `@nix` lines included.
- **Hook builds:**
  - The hook's builder-output fd is logged the same way.
  - JSON messages on the hook's stderr are handled with `trusted=true`.
  - For `ssh-ng`, `resBuildLogLine` results are also appended to the log file, and `resSetPhase` is re-synthesised as an `@nix {"action":"setPhase","phase":…}` line so `nix log` matches (`derivation-building-goal.cc:899-934`).

### 8.3 Activities and results emitted

Enums: `src/libutil/include/nix/util/logging.hh:20-62`. The daemon forwards these to the client over the worker protocol's stderr channel (sibling doc). `--log-format` (`bar`, `bar-with-logs`, `raw`, `internal-json`, `multiline`) is purely client-side rendering of these events.

| Activity (id) | Emitted by | Fields |
|---|---|---|
| `actRealise` (102) | `Worker::act` | `setExpected(actFileTransfer, bytes)`, `setExpected(actCopyPath, narBytes)` (`worker.hh:380-387`) |
| `actBuilds` (104) | `Worker::actDerivations` | `resProgress [done, expected+done, running, failed]` |
| `actCopyPaths` (103) | `Worker::actSubstitutions` | `resProgress` for substitutions |
| `actBuild` (105) | each build | `[drvPath, machineName ("" if local), curRound=1, nrRounds=1]`. Text: "building '%s'", "repairing outputs of '%s'" or "checking outputs of '%s'", plus " on '<machine>'" for hook builds (`derivation-building-goal.cc:880-893, 1053-1065`). Results: `resBuildLogLine [line]`, `resSetPhase [phase]`. |
| `actBuildWaiting` (111) | lock wait, machine wait, build-user wait, resolution notice | text only. The resolution notice has fields `[drvPath, resolvedDrvPath]` (`derivation-resolution-goal.cc:59-69`). |
| `actPostBuildHook` (110) | post-build hook | `[drvPath]`, `resPostBuildLogLine [line]` |
| `actSubstitute` (108) | each NAR substitution | `[storePath, substituterURI]` (`src/libstore/build/store-object-substitution-goal.cc:245-250`). It contains `actCopyPath` (100) and `actFileTransfer` (101) child activities from `copyStorePath`/curl; `actQueryPathInfo` (109) is used for narinfo lookups. See §6. |

Result type ids: `resFileLinked` 100, `resBuildLogLine` 101, `resUntrustedPath` 102, `resCorruptedPath` 103, `resSetPhase` 104, `resProgress` 105, `resSetExpected` 106, `resPostBuildLogLine` 107, `resFetchStatus` 108, `resFetchToStore` 109.

---

## 9. Weaknesses and opportunities

Every item in this section is **INFERENCE** from the code unless it cites an explicit comment or release note.

### 9.1 Scheduling and concurrency

1. **No machine-wide scheduler.** `max-jobs`, `max-substitution-jobs` and the hook machine view are per client request (§0.1). N concurrent clients can run N×`max-jobs` builds and N×16 substitutions. Duplicate work is prevented only by output lock files, polled every 5 s. A global Rust scheduler with real fairness and dedup across clients would be a strict improvement.
2. **Single-threaded event loop with many blocking calls**:
   - `startBuild` (mkdirs, chroot setup, a `pre-build-hook` `runProgram`, and `fork` of a large process, which the 2.35 notes call out explicitly: "blocks the builder event loop for the duration of the fork", `rl-2.35.md:279`)
   - `processSandboxSetupMessages` (blocking `readLine`)
   - `tryBuildHook` (blocking `readLine` while the hook may be doing an **SSH connect**)
   - all of `registerOutputs` (multiple full reads per output, NAR rewrite round-trips, FOD copies, SQLite writes)
   - `destroyCgroup` (`sleep_for` backoff)
   - blocking `flock` for floating-CA final paths
   - `LogFile` bzip2 compression
   - `pid.wait()` for the post-build hook
   - While any of these runs, every other build's log stops being read: builders stall on PTY writes and timeouts can misfire (§1.7).
3. **Polling instead of notification.** Lock waits, build-user waits and hook postpones all sleep `build-poll-interval` (5 s) and retry. With inotify or a central lock manager, waiters could be woken immediately.
4. **No resource-aware scheduling.** `cores` is advisory (`NIX_BUILD_CORES`). There is no memory, IO or disk accounting, no critical-path or priority ordering (only FIFO), no `requiredSystemFeatures`-based local queues, and no job-server integration across builds.
5. **The slot is held during post-processing.** The local slot covers `registerOutputs` and the post-build hook. A pipeline that released the CPU slot when the builder exits and ran registration on a separate bounded pool would raise throughput.
6. **Remote and local interplay.**
   - Hook builds consume no local slot and have no daemon-side cap.
   - The single per-`Worker` `HookInstance` is consumed on every accept, so a new hook process (with config re-sent) is spawned for each remote build.
   - Decisions are serialised through it.
   - Remote failures collapse to `MiscFailure` (§7).
7. **Goal overhead.** Each output of each derivation has its own `DerivationGoal`, and the trampolines add more. The 2.35 notes record quadratic behaviour and large memory use being fixed (`rl-2.35.md:271-279`), which shows scale has been a problem.

### 9.2 Sandbox and builder

8. **One bind mount per input-closure path** (§3.5). Large closures cost thousands of `open_tree`/`move_mount` calls per build. Alternatives:
   - an overlay or idmapped view of the store with a path allow-list (e.g. a FUSE or Landlock-based store view)
   - a single read-only bind of the store plus Landlock path rules
   - reuse of prepared sandboxes.
9. **The chroot `/tmp` is a real directory** under `<drv>.chroot`, not a size-limited tmpfs, so builds can fill the store FS.
10. **FOD networking** is the host namespace (§3.7). There is no per-build network isolation, no egress filtering, and no `pasta`-style userspace networking. This is a clear opportunity.
11. **`keep-failed` permissions:** dirs are chmod 0755 under a `build-dir` with default permissions. Hardening options: keep them 0700 and chown to the requesting user, or expose them through a daemon op.
12. **Failed outputs are moved into the real store** (unregistered) on chroot build failure (`chroot-derivation-builder.cc:92-104`). This pollutes the store until GC.

### 9.3 Output registration and substitution

13. **Repeated full-tree passes per output:** canonicalise ×2–3, reference scan, possible NAR rewrite (dump plus restore), CA hash, possible self-reference rewrite, NAR hash, and `optimisePath`. The code itself has FIXMEs: "combine with scanForReferences()" and "set proper permissions in restorePath()". A single-pass walker that hashes, scans and canonicalises could do the work of all of these, and parallelising across outputs and files is open.
14. **The FOD and impure copy** (`moveOutputToTempDir`) always copies, with reflink if available, to break smuggled fds. An alternative is to verify that no other process holds fds, which cgroup and namespace teardown already guarantees, or to use `O_PATH`-free rename after the cgroup is dead.
15. **Post-build hook:** synchronous with respect to the build slot, and its failure aborts the whole request. An async queue with retries (e.g. for cache uploads) is the common user need.
16. **Substitution:** see §6.8 (depth-serialised fetch, sequential substituter search, unverified `FileHash`, per-process caches). **Remote builds:** see §7.9 (synchronous hook handshake, `flock`-based load model, one SSH session per build, lost failure kinds, unsigned imports).

### 9.4 Protocol and behaviour hazards for a reimplementation

17. `buildPathsWithResults` may return fewer results than requested (cancelled goals).
18. The `max-jobs=0` plus `preferLocalBuild` doc/code mismatch (§0.8).
19. Statuses depend on context:
    - a builder failure is `TransientFailure` vs `PermanentFailure` depending on whether the type is sandboxed and on an 8 MiB free-space heuristic
    - hook failure is `MiscFailure`
    - `HashMismatch` is sent as `OutputRejected` on the wire.
20. A wrong-hash FOD output **is registered valid**, under its actual CA path.
21. Realisations are registered under the *resolved* drv path only.
22. The order of env-variable assignment decides which variables the derivation may override (§2.4).
23. Builders rely on the `"\2\n"` readiness byte, including external builders.

---

## Appendix A: Settings consulted by build execution

| Setting | Default | Defined at |
|---|---|---|
| `max-jobs` (`-j`) | 1 (`auto` = #CPU) | `src/libstore/include/nix/store/worker-settings.hh:56-74` |
| `max-substitution-jobs` | 16 (minimum 1) | `worker-settings.hh:76-85` |
| `cores` | 0 (means detect, honouring cgroup `cpu.max`) | `src/libstore/include/nix/store/local-settings.hh:206-227` |
| `keep-going` (`-k`) | false | `worker-settings.hh:35-36` |
| `fallback` | false | `worker-settings.hh:38-47` |
| `max-silent-time`, `timeout` | 0, 0 | `worker-settings.hh:87-118` |
| `max-build-log-size` | 0 | `worker-settings.hh:314-323` |
| `log-lines` | 25 | `worker-settings.hh:49-54` |
| `build-poll-interval` | 5 s | `worker-settings.hh:325` |
| `build-hook` | `["nix","__build-remote"]` | `worker-settings.hh:120-133` |
| `build-hook-kill-timeout` | 500 ms | `worker-settings.hh:135-139` |
| `builders` | `@/etc/nix/machines` | `worker-settings.hh:141-261` |
| `builders-use-substitutes` | false | `worker-settings.hh:271-280` |
| `substitute`, `substituters`, `always-allow-substitutes` | true, `https://cache.nixos.org/`, false | `worker-settings.hh:263-312` |
| `post-build-hook` | "" | `worker-settings.hh:327-372` |
| `sandbox` | true (Linux, FreeBSD), false (others) | `local-settings.hh:354-388` |
| `sandbox-paths` (`extra-sandbox-paths`) | `/bin/sh=<SANDBOX_SHELL>` if configured | `local-settings.hh:390-409`, `src/libstore/globals.cc:91-93` |
| `sandbox-fallback` | true | `local-settings.hh:411-412` |
| `sandbox-build-dir` | `/build` | `local-settings.hh:452-464` |
| `sandbox-dev-shm-size` | `50%` | `local-settings.hh:437-450` |
| `build-dir` | `<state>/builds` | `local-settings.hh:466-474`, `src/libstore/local-store.cc:88-94` |
| `build-users-group` | `nixbld` if root | `local-settings.hh:286-324`, `globals.cc:76-78` |
| `auto-allocate-uids`, `start-id`, `id-count` | false, 0x34000000, 128·65536 | `local-settings.hh:131-166, 326-338` |
| `use-cgroups` | false (needs `Xp::Cgroups`) | `local-settings.hh:340-352` |
| `require-drop-supplementary-groups` | true if root | `local-settings.hh:414-435` |
| `filter-syscalls`, `allow-new-privileges` | true, false | `local-settings.hh:571-597` |
| `allowed-impure-host-deps` | {} (Darwin: see §5.1) | `local-settings.hh:476-480` |
| `impure-env` | {} (needs `Xp::ConfigurableImpureEnv`) | `local-settings.hh:613-632` |
| `pre-build-hook` | "" | `local-settings.hh:550-569` |
| `run-diff-hook`, `diff-hook` | false, unset | `local-settings.hh:490-547` |
| `hashed-mirrors` | {} | `local-settings.hh:634-658` |
| `external-builders` | [] (needs `Xp::ExternalBuilders`) | `local-settings.hh:660-731` |
| `keep-failed` (`-K`) | false | `src/libstore/include/nix/store/globals.hh:198` |
| `keep-build-log`, `compress-build-log` | true, true | `globals.hh:26-50` |
| `system`, `extra-platforms`, `system-features` | build host, see §2.9 | `globals.hh:211-345` |
| `auto-optimise-store`, `fsync-store-paths` | false, false | `local-settings.hh:240-266` |
