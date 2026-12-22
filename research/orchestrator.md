# ekabuild as a build orchestrator: placement, builder affinity, and chunk-aware transfer

*Research compiled 2026-12-21. Read-only research; nothing was implemented.*

**Conventions.**
- **[inference]** marks my reasoning, as opposed to something a source states.
- **[rec]** marks a recommendation, which is judgement.
- Code citations give the repository and commit where they matter.

**Builds on:**
- [nix-daemon/build-execution.md](nix-daemon/build-execution.md): §1 scheduler, §1.6 `BuildResult`, §7 build hook.
- [upstream/nixos-nix-build-sandbox.md](upstream/nixos-nix-build-sandbox.md): recommendations 6–7, §4.5–4.6.
- [cas/design-space.md](cas/design-space.md).
- [upstream/determinate-nix.md](upstream/determinate-nix.md).

Those reports are not repeated here.

**Sources examined for this report:**

| Source | Version / date | What was read |
|---|---|---|
| NixOS/hydra | `c99e487b`, 2026-12-21 | Rust `hydra-queue-runner` + `hydra-builder` + gRPC proto, files fetched individually |
| cramt/triskaidekaphile | pushed 2026-12-16 | README, `docs/explanation/{executors,scheduling}.md` |
| snix | `a05e4a25`, existing clone | `snix/build` |
| ekapkgs-cli | local checkout | `commands/lease/*`, README |
| NixOS/nix | 2.37.0 @ `2984107c`, local checkout | — |
| buildbuddy-io/buildbuddy | — | `task_router.go` |
| TraceMachina/nativelink | — | Scheduler config and docs |
| Buildbarn | — | README and ADRs #3, #10, #11 |
| mozilla/sccache | — | `sccache-dist` |
| icecream | — | `scheduler.cpp` |
| Lix | 2.96 release notes | — |
| Products | — | nixbuild.net, Garnix, Hercules CI, buildbot-nix, nix-fast-build docs |

---

## Key takeaways for ekabuild

1. **Nobody in the Nix ecosystem places builds by data locality using an inventory of what the builder holds, except one brand-new prototype.**
   - Upstream's hook, legacy and Rust Hydra, Hercules, buildbot-nix and nix-fast-build all place by system/features plus speed and load.
   - Garnix and nixbuild.net avoid the problem with one shared store or cache per tenant.
   - The exception is **triskaidekaphile** (Dec 2026, 0 stars). Its placement costs `wait + ship + run` per executor, and `ship` comes from one `QueryValidPaths` per executor plus path/byte transfer terms. It beat `nix build` by 1.3–1.9× on 2–3 home machines. Most of that came from load and run-time modelling, not from affinity.
   - Upstream itself names the gap. NixOS/nix#15533 says a multiplexing "builder store" "may not know ahead of time what machine to query for `queryValidPaths`".
2. **Outside Nix, locality is handled in three ways.** ekabuild needs a blend of all three:
   - **(a) Inventory/bytes-based.** Dask picks the worker with the earliest start, counting occupancy plus missing-dependency bytes divided by bandwidth. Ray prefers the node with the most argument bytes local. Quincy and delay scheduling are the academic forms.
   - **(b) Learned stickiness.** BuildBuddy keeps an MRU table from an affinity key to hosts with a 7-day TTL, deliberately capped below the probe count so load balancing survives. EngFlow has `engflow:affinity`.
   - **(c) Making locality matter less.** Buildbarn lazily loads inputs through FUSE/NFSv4 plus a Bloom-filter "file system access cache". Buildfarm uses a worker-sharded CAS that peers fetch from.
3. **The right affinity metric for ekabuild is "estimated time to make the inputs present", not "fraction of paths present".**
   - Against stock ssh-ng builders, cost = per-path round trips + NAR bytes of missing paths (optionally minus what the builder can substitute itself).
   - Against ekabuild peers, cost = **compressed bytes of missing chunks**.
   - This is where the CAS pays off for daily/weekly updates. After a nixpkgs bump almost every input path is new, so path-level overlap is ~0% on every builder. But a builder holding the previous generation already has most of the chunks (casita measured ~10.6% new bytes per rebuild). **Path-level affinity is blind to exactly the case the user cares about; chunk-level affinity sees it** [inference].
4. **Use cheap, honest estimators.**
   - **Exact path sets** per builder are small (~100k × 20-byte hash parts ≈ 2 MB) and are the right path-level structure.
   - **Chunk inventories** are too big to mirror exactly (millions of 32-byte ids per builder). Use a **hash-threshold sample** (keep chunk ids whose BLAKE3 prefix is below 2⁶⁴/k, with their sizes). Because both sides sample the same ids, it gives an unbiased **byte-weighted containment** estimate.
   - Bloom/xor filters answer membership, not "how many bytes". HLL and MinHash estimate cardinality and Jaccard, which is the wrong quantity, because builder stores are much larger than one closure.
   - **Always do an exact have/want negotiation at staging time.** Never trust a lossy filter for correctness; that is the ekapkgs defect.
5. **Stock nix-daemons can be driven well over ssh-ng with no extensions:**
   - `QueryValidPaths(substitute=false)` for inventory. With `substitute=true`, the daemon *substitutes the paths as a side effect*: `daemon.cc:370-386`.
   - `QueryMissing` for "what could it substitute itself, and how big is it".
   - `AddTempRoots` to pin, and a streamed `AddMultipleToStore` for upload.
   - `BuildDerivation` with timeouts passed on the remote command line. ssh-ng forwards none of them.
   - Cancellation by dropping the connection.
   - Load must be inferred from ekabuild's own bookkeeping. The exception is DetNix's op 48 (`QueryActiveBuilds`).
6. **ekabuild↔ekabuild needs a small extra protocol.** It covers:
   - inventory snapshots and deltas with epochs;
   - load and pressure pings;
   - reservations (late binding);
   - chunk negotiation and transfer, including peer-to-peer "fetch from X";
   - input pinning, typed build results with builder signatures, log streaming, and explicit cancel.

   Hydra's new gRPC builder protocol (`OpenTunnel` bidi stream, `Ping` with PSI, `BuildLog`, `FetchPaths`, `HasPath`, `Abort`) is the closest Nix-native template. iroh/QUIC from `ekapkgs lease` is a ready transport.
7. **Keep one scheduler** (existing rec): the orchestrator *is* the daemon's global scheduler, with "local" as one executor.
   - With several orchestrators (a peer mesh), builders must own admission through **reservations granted by the builder**, so two orchestrators cannot double-book a slot. This is Sparrow-style late binding.
8. **Anti-herding is mandatory.** Two mechanisms:
   - The affinity bonus is self-limiting, because putting the cost model's queue-wait term in the same units as transfer time stops a builder winning once it is busy.
   - Add bounded-load caps and power-of-d-choices among near-ties.
   Speculative duplicates are worth it only for the critical-path head and stragglers (triskaidekaphile, BuildBuddy, MapReduce backup tasks). Losers are cancelled by connection drop.
9. **Fix the hook's failure semantics.**
   - Map remote statuses faithfully instead of the hook's blanket `MiscFailure`.
   - Report infrastructure failures that exhaust their retries as `TransientFailure` **[rec]**.
   - Never emit DetNix's 15/16 to clients.
   - Accept remote outputs only with a signature from a key trusted for that builder. Stock builders can do this today with `secret-key-files` set on the builder. The hook imports everything `NoCheckSigs`.
10. **Phasing:**
    - **(a)** An in-daemon placement engine over ssh-ng builders: path inventory, `wait+ship+run` cost, no eager copy-home.
    - **(b)** An ekabuild peer protocol with chunk-aware staging and copy-back.
    - **(c)** Orchestrator mode: reservations, multi-orchestrator fairness, peer-to-peer staging, hedging, and an ekapkgs-lease-style dynamic membership.

---

## 1. Prior art in the Nix ecosystem

### 1.1 Comparison table

| System | Who places | Placement signal | Data locality / affinity | Input data path | Failure handling | Notes |
|---|---|---|---|---|---|---|
| **Upstream Nix build hook** (`machines`, `builders-use-substitutes`) | Per-request hook process | Free slot (flock files), min `load/speedFactor` | **None** | Client pushes the input closure (ssh: one round trip per path; ssh-ng: one `AddMultipleToStore`). With `builders-use-substitutes` the builder first tries its own substituters (`build-remote.cc:321`) | Machine disabled for the hook's lifetime; every failure is `MiscFailure` | Details in build-execution §7. #15533 asks for "builder stores" and names the `queryValidPaths` problem |
| **Hydra, legacy C++ queue runner** | Central | Machine sort by speed/load; steps by priority/global order | None | Pushes closure over `nix-store --serve` | Retries with backoff; machine disable | Superseded |
| **Hydra, Rust queue runner + `hydra-builder`** (NixOS/hydra master) | Central queue runner; builders **dial in** over gRPC | Per-system machine lists sorted by `BogomipsWithSpeedFactor` (default) / `CpuCoreCountWithSpeedFactor` / `SpeedFactorOnly`; then `least_loaded` (`current_jobs/max_jobs`). `MachineFreeFn::{Static (default), Dynamic, DynamicWithMaxJobLimit}`: dynamic gating by **PSI** cpu/mem/io thresholds or load1, plus free-disk thresholds. Steps sorted by `StepSortFn::{Legacy, WithRdeps (default), WithCriticalPath}` | **None.** No inventory in placement | **Pull**: the builder filters missing inputs, substitutes from caches if `use_substitutes`, then `FetchPaths` (NAR stream) from the queue runner. Optional presigned S3 uploads make the cache the hub | Per-step retry `retry_interval × retry_backoff^(tries-1)`; per-machine `consecutive_failures`, `disabled_until` | Proto: `OpenTunnel` bidi stream, `Ping{load, PSI, free %, substituting/uploading counts}`, `BuildLog`, `BuildResult`, `HasPath`, `FetchRequisites`, `FetchPaths`, `Abort`. Now has resolved `BasicDerivation` in `BuildMessage` |
| **nixbuild.net** | Service-side (hidden) | Per-derivation; CPU/memory sized from history | Avoids the problem: per-account **shared distributed store**, so inputs are uploaded once | Client pushes only what the account store lacks | — | Speaks the ssh / ssh-ng builder protocol and fakes a per-build store and DB in a KVM sandbox. Server-side scheduling is why ssh-ng mattered |
| **Garnix** | Service | Not published | Builders keep `/nix/store` between runs; the cache *is* their store | — | — | "Incremental" builds via impure intermediates (opt-in) |
| **Hercules CI agent** | Hercules service → agents | System/platform, `concurrentTasks` | None documented. Docs: "better to have a double-size machine than two machines… because of extra downloads" | Agents substitute from caches | — | The docs' advice is itself a locality lesson |
| **buildbot-nix** | Buildbot master per attribute | Buildbot worker availability; Nix's own hook underneath | None | Nix hook / caches | Buildbot retries | Uses nix-eval-jobs; per-attribute jobs |
| **nix-fast-build** | Client | nix-eval-jobs output; `--skip-cached` | None. `--remote` moves *the whole pipeline* to one host to avoid transfer | Remote substitutes | — | Sidesteps placement entirely |
| **Lix** | Build hook (now a Cap'n Proto RPC server; Rust remote-builder config in 2.96) | Same as upstream in spirit | None found | ssh-ng; `ssh://` removed in 2.97; untrusted users **cannot copy unsigned outputs** over ssh-ng (2.96) | — | `daemon-trust-override` removed in 2.96. That affects `ekapkgs lease` (below) |
| **snix-build `BuildService`** | Caller | — | Not applicable: a single gRPC endpoint, `DoBuild(BuildRequest) → stream BuildUpdate` | Inputs are **castore `Entry` digests**. The builder fetches blobs lazily or eagerly from castore (FUSE). Outputs come back as castore nodes plus refscan needles | `BuildFailure{NonzeroExitCode, MissingOutput, Other}` | Nix-agnostic request. The best model for a *chunk-native* peer build request |
| **ekapkgs `lease`** | Borrower's Nix hook | Static `builders` line (`unix://…sock systems - jobs 1 features -`) | None | iroh QUIC stream per Nix daemon session, byte-for-byte worker protocol, to `nix daemon --stdio --force-untrusted --process-ops` | Lease expiry closes the connection | One-time ticket; only the redeeming endpoint id may reconnect. Session cap `2·jobs+2` |
| **triskaidekaphile** (prototype, Dec 2026) | Client-side scheduler over several daemons | Per executor `wait + ship + run × speed × crowding`, critical path first, resource vectors learned from history (pname/"shape") | **Yes, path-level.** `ship` = fixed per-host staging cost + 5 ms/missing path (ssh) + bytes to copy + bytes to substitute. One `QueryValidPaths` per executor at start, then tracked | No eager copy-home. `QueryValidPaths(substitute)` on the executor, then `AddMultipleToStore` from the holder (756 paths/81 MB: 7.9 s vs 24 s per-path) | **Races**: critical-path head hedged; stragglers (>2× expected and +30 s) raced; loser cancelled by dropping the connection. Lost machine: re-place | Best Nix-specific evidence; see §1.3 |

### 1.2 Hydra's Rust rewrite (the closest production template)

- **Status.**
  - Started as `helsinki-systems/hydra-queue-runner`, now archived (2026-10).
  - Lives in NixOS/hydra under `subprojects/hydra-queue-runner`, `subprojects/hydra-builder` and `subprojects/proto/v1/streaming.proto`.
  - Open follow-ups: gRPC keepalive and reconnection (#1675), "fail faster on infrastructure errors" (#1748), "multiple builders on the same node" (#2146), and dynamic-derivation scheduling (#1836).
- **Topology is inverted relative to Nix's hook.** Builders open a long-lived bidirectional `OpenTunnel` stream and send `JoinMessage`, which carries:
  - systems, cpu count, bogomips, speed factor, max jobs;
  - PSI and disk thresholds, total memory;
  - supported and mandatory features, cgroups;
  - substituters and `use_substitutes`, nix version.

  Builders then send periodic `PingMessage`s with load1/5/15, memory, a full PSI state, free percentages and in-flight transfer counts. The runner pushes `BuildMessage` / `AbortMessage` / `ConfigUpdate` down the same stream.
  - **Lesson:** builders dialling in solves NAT and discovery and gives a natural liveness signal.
- **Capacity is gated, not scored.** The `CapacityLimit` enum is `{BuildDirSpace, StoreSpace, CpuPressure, MemPressure, IoPressure, Load1, MaxJobs}`.
  - A machine past any checked threshold gets no new jobs.
  - Among machines with capacity, the order is: machines pre-sorted by score, then `least_loaded` (`current_jobs × other.max_jobs` comparison) (`state/machine.rs:278-305, 421-456`).
- **No locality.** Placement never consults inputs. The data plane assumes a fast cache hub:
  1. builders substitute what caches have;
  2. builders pull the rest from the queue runner;
  3. outputs go up via presigned S3 URLs.

  **[inference]** This is fine for a datacentre with S3 next door. It is wrong for a home/office fleet on asymmetric links, which is ekabuild's likely environment.
- **Reusable ideas:**
  - PSI-based admission.
  - Critical-path step ordering (`WithCriticalPath`).
  - Per-machine consecutive-failure backoff.
  - Resolved `BasicDerivation` in the build message, which avoids shipping the `.drv` closure.
  - Transfer counts in pings, which expose back-pressure.

### 1.3 triskaidekaphile (new, small, but directly on-topic)

A client-side scheduler that drives several real Nix daemons over the worker protocol, one daemon request per graph node. What it found:

- **Validity is per store.** Staging makes inputs valid on the chosen executor:
  1. Ask the executor to substitute (`QueryValidPaths` with substitute=true).
  2. Copy only what it could not get, from whichever store holds it, as one `AddMultipleToStore` per holder.
  3. Never copy outputs home eagerly. They move when a consumer is placed elsewhere, and roots move home at the end.

  This is exactly the "lazy copy-back" ekabuild should adopt.
- **Per-path round trips dominate on typical nixpkgs closures.**
  - About 32 ms/path into an empty store over ssh.
  - The staging fixed cost had a median 0.2 s even for <1 MiB, so they learn it per host.
  - **Weight cost by both path count and bytes.**
- **Machine speed must be measured.** Concrete cases:
  - A machine that probed faster crawled because of I/O pressure from other tenants.
  - Nix's static `speedFactor` put both long builds on one machine every round.
  - The fix was history keyed by derivation "shape", plus hedging and races.
- **Cancellation** = drop the connection. The remote daemon's `MonitorFdHup` kills the build and releases its output lock, so the winning copy can be imported immediately.
  - Over ssh the remote `nix-daemon --stdio` receives SIGTERM, which Nix turns into an interrupt. SIGKILL would leave a local daemon's builder running.
- **Pitfall: offload loops.** A user-level `nix-daemon --stdio` is a *client of the host daemon*, so `builders = ""` sent via `SetOptions` stayed in that proxy. The host daemon then offloaded to the next machine, which offloaded back.
  - Fix: start remote daemons with `--option builders ''`, and pass `substitute`/`cores` on the command line, because ssh-ng does not send `SetOptions`.
  - **ekabuild must do the same against stock builders.**
- **Not done:** subtree placement to cut fewer edges, `BuildDerivation` inline, and chunk awareness.

### 1.4 Upstream Nix

- **`builders-use-substitutes`** makes the hook copy with `Substitute`. The remote is asked `QueryValidPaths(substitute=true)`, which **triggers substitution on the remote** before upload (`daemon.cc:378-382`). The orchestrator can use this to move cost from the client's uplink to the builder's downlink.
  - #13475 (2025): copying a multi-GB CUDA toolkit over a slow uplink when the VPS builder could substitute or even rebuild it faster.
  - #8101: confusion about when it applies.
- **The machines format is "pushed to its limit"** (#14466 discussion). Upstream is moving remote builds in-process (#16587, #16894) and toward builder stores (#15533). None of these add locality.
- **Existing-report conclusions still hold:** no hook, persistent connections, local as a machine, per-machine queues.

### 1.5 snix-build

- The `BuildRequest` is a sandbox spec:
  - inputs as castore `Entry`s, plus command, env, scratch paths and an `inputs_dir`;
  - outputs with `refscan_needles`;
  - constraints `{system, min_memory, available_ro_paths, network_access, provide_bin_sh}`, plus additional files.
- `DoBuild` streams stdout and stderr chunks, produced outputs (castore nodes plus found needles) and a typed failure.
- There is no multi-builder scheduler. The bwrap and OCI backends cap concurrency with a CPU-count semaphore.
- **Lesson for ekabuild↔ekabuild:**
  - Describe inputs by *CAS root digests*, so the receiver can compute missing chunks itself and fetch from anywhere.
  - Return outputs as CAS trees plus reference-scan results, so only new chunks travel back.

  Licensing: the snix protos are MIT, `castore.proto` is OSL/MIT/Apache, and the code is GPL (see prior-art.md).

### 1.6 ekapkgs-cli `lease`

- **Mechanism.**
  - The lender's `grant` prints an `ekalease1…` ticket: base64url JSON of the iroh `EndpointAddr`, a 32-byte secret, the expiry, systems, features and jobs.
  - The borrower's `connect` redeems the ticket over ALPN `ekapkgs/lease/1`: the control stream carries `EKLEASE1` + secret, and the reply is a status byte + expiry.
  - Only the redeeming endpoint id may reconnect.
  - Each further bidirectional stream is spliced byte-for-byte to `nix daemon --stdio --force-untrusted --process-ops` on the lender.
  - On the borrower, the lease appears as a `unix://` socket in `builders`, with `builders-use-substitutes = true` (`lease/{wire,ticket,grant,connect}.rs`).
- **What transfers to ekabuild:**
  - The ticket model for **ad-hoc, time-boxed executors**, where a laptop lends itself for 4 hours.
  - NAT traversal via iroh relays.
  - Identity = endpoint public key.
  - Sessions multiplexed on one QUIC connection.

  An ekabuild orchestrator could accept a lease ticket as a dynamic executor and get a persistent multiplexed connection that the hook never had.
- **Limits:**
  - **Trust.** The lender runs the borrower untrusted (good for the lender). The borrower, though, must be in `trusted-users` locally, and imports the lender's outputs unsigned. The borrower trusts the lender completely.
  - **Portability.** `--force-untrusted` sits behind `daemon-trust-override`, which **Lix 2.96 removed**, so it is not portable to Lix lenders.
  - **No placement intelligence.** It is just a `builders` line.

---

## 2. Prior art outside Nix (what transfers)

### 2.1 REAPI and implementations

- **The REAPI model**:
  - An `Action` = command digest + **input root digest** (a Merkle `Directory` tree) + platform properties.
  - CAS ops: `FindMissingBlobs` (exact have/want), batch and ByteStream transfer.
  - An `ActionCache`, and `Execute` streaming operations.

  Locality is not part of the API. It is a scheduler and worker implementation detail.

| Implementation | Scheduling | Worker cache / locality |
|---|---|---|
| **Buildbarn** | One `bb_scheduler`, platform queues, **size classes** learned from history (initial size class analyzer) | Workers keep local CAS caches and expose inputs via hardlinks or a **virtual FS (FUSE/NFSv4) that fetches on access**. ADR #10 "File System Access Cache": the profile of files an action read is stored as a **Bloom filter (~14 bits/path)** keyed by a reduced action digest, and used to **prefetch** next time. False negatives are fetched on demand; false positives waste bandwidth. Storage is sharded with **rendezvous hashing** (ADR #11) for minimal disruption on reshard. *No locality-aware placement: they make locality cheap instead.* Lazy FUSE ran at >95% of native speed in aggregate, but suffers on high-latency links. |
| **BuildBuddy** | Sparrow-style: each task is enqueued on up to 3 executors ("probes"); executors claim tasks; work stealing; speculative re-execution after a threshold; measured task sizing; custom resources | **Affinity routing** (`task_router.go`): key = first output / package / target (also persistent-worker key, recyclable runner). A Redis MRU list of host ids per key, TTL 7 days. **Preferred node limit = 1 (default) or 2, deliberately below the 3 probes "for load balancing purposes"**. `MarkFailed` clears the entry. Remaining nodes go in a CPU-weighted shuffle. |
| **NativeLink** (Rust) | Simple scheduler: platform property matching `{Minimum, Exact, Priority, Ignore}`; first-fit over an LRU of workers; allocation strategy `LeastRecentlyUsed` / `MostRecentlyUsed` / fewest running; in-flight action merging | Worker "fast/slow" stores (local filesystem in front of the remote CAS). No input-aware placement found. |
| **EngFlow** (proprietary) | Affinity scheduling on by default since v1.18; key from platform and Docker options; `engflow:affinity` hint; "route to the executor that previously executed a similar action (best effort)" (v2.170, 2026-07) | Workers cache files; distributed CAS where workers serve each other (can be disabled) |
| **Buildfarm** | Redis-backed queue; any matching worker takes the next operation | **Worker-sharded CAS**: Redis maps blob digest → set of workers holding it (`casPrefix`, TTL 7 days refreshed on read). Workers **fetch missing inputs from peer workers**. No locality-aware placement. |

**What transfers:**
1. Exact `FindMissingBlobs`-style negotiation at staging.
2. A **blob → holders index** so a builder can pull from the nearest peer (Buildfarm). Holders entries need a TTL or refresh.
3. Learned stickiness as a *cheap complement* to inventory: "this pname last built on X" approximates "X has its build deps" (BuildBuddy, EngFlow).
4. Never let affinity consume all choices. Keep at least one load-balancing candidate (BuildBuddy).
5. Access-profile prefetch is relevant only if ekabuild later does lazy (FUSE) inputs on builders (design-space M4/M5).

### 2.2 Data-locality scheduling literature

- **Delay scheduling** (Zaharia et al., EuroSys 2010).
  - When the head-of-line job has no local slot, skip it for a bounded time D, waiting for a local slot.
  - Small D achieved near-100% locality on Hadoop clusters because slots free often.
  - **Transfer** [inference]: in a `wait + ship` cost model, delay scheduling falls out automatically. Waiting on the affine builder beats shipping exactly when expected wait < ship time.
  - Still cap waiting (D) so misestimates cannot starve a job.
- **Quincy** (Isard et al., SOSP 2009).
  - Models scheduling as **min-cost flow**: edge costs encode data-transfer cost per machine/rack, fairness and preemption cost.
  - It re-solves globally rather than greedily.
  - **Transfer**: per-node greedy is fine at ekabuild's scale (tens of machines). The useful idea is to express locality, fairness and preemption in **one cost unit**, which here is seconds.
- **Sparrow** (Ousterhout et al., SOSP 2013).
  - Decentralised: probe d·m workers for m tasks (batch sampling, power of two choices).
  - **Late binding**: workers request a task when a slot actually frees, so the queue-length guess is never committed early.
  - Constraints are handled by restricting probes to eligible or data-holding workers.
  - **Transfer**: the reservation model for multi-orchestrator meshes (§4.4).
- **Power of d choices** (Mitzenmacher 2001): with d ≥ 2 random choices, max load drops exponentially. Use it to break near-ties among affine builders.
- **Consistent hashing with bounded loads** (Mirrokni, Thorup, Zadimoghaddam, SODA 2018): sticky routing where no bin exceeds ⌈(1+ε)·average⌉; overflow walks to the next bin.
- **Rendezvous (HRW) hashing** (Thaler & Ravishankar 1998): `argmax_node h(key, node)·weight`, with minimal disruption when nodes join or leave.
  - **Transfer**: if ekabuild wants deterministic stickiness without inventory (e.g. "the stdenv bootstrap chain for system S prefers builder X"), HRW over (pname, system) with a bounded-load cap gives it cheaply. This is the same trick Presto "soft affinity" uses [from search summary].
- **Dask** (`decide_worker`): candidates are workers holding ≥1 dependency (plus least-busy if none).
  - Objective = occupancy (queued runtime) + missing-dependency bytes / measured bandwidth.
  - Ties go to the worker storing fewest bytes.
  - Root tasks use queuing to avoid oversaturation.
  - Their note: "**occupancy usually dominates**", i.e. data moves when that lets the task start earlier.
  - **This is the closest published analogue of the cost model recommended here.**
- **Ray**: prefers the node with the most object-argument bytes local, ahead of the default strategy. Issue #49258 shows the tension: locality versus idle workers elsewhere.
- **Stragglers**:
  - MapReduce backup tasks (Dean & Ghemawat 2004).
  - LATE (Zaharia et al., OSDI 2008): speculate on tasks with the longest estimated time *left*, only on fast nodes, with a cap on speculative copies.
  - "The Tail at Scale" (Dean & Barroso 2013): hedged requests after the p95 latency.

### 2.3 distcc / icecream / sccache / Buck2

- **distcc**:
  - The client picks from a static `DISTCC_HOSTS` list using **lock-file slots on the client**. This is the same design as Nix's `current-load/` directory, with the same weaknesses: no global view, no remote feedback.
  - Pump mode ships headers once and caches them on the server.
- **icecream**: a central scheduler (`pick_server_fastest`):
  - Filters ineligible and overloaded hosts.
  - Prefers **servers that already have the compiler environment installed**: `best` (env present) always wins over `bestui` (needs the env transferred).
  - Among those, it picks the earliest projected finish via measured speed (output size / compile time), scaled by `(1000 - load)/1000`.
  - New hosts get jobs first to gather stats.
  - Mild preference for the submitter.

  **The "environment present" preference is the original binary affinity.** It is lexicographic rather than costed, which is crude but robust.
- **sccache-dist**: the scheduler picks the server with the lowest `jobs/cpus` load. Only *afterwards* does the server say `need_toolchain`, and the toolchain is uploaded. There is no affinity.
  - **Lesson:** toolchain-sized transfers should be costed before placement, not discovered after.
- **Buck2**: a hybrid executor **races local and remote** execution and takes the first result.
  - `use_limited_hybrid` restricts racing.
  - `prefer_local` / `prefer_remote` disable concurrency.
  - `allow_hybrid_fallbacks_on_failure` retries locally after a remote *build* failure.
  - **Transfer:** local is just another executor, and racing local against remote is the cheapest form of hedging, because local has zero transfer.

---

## 3. Affinity design

### 3.1 What "affinity" must measure

For job *j* (a derivation whose inputs are now all realised somewhere) and executor *e*, the quantity that matters is **the time to make `inputClosure(j)` valid on e**:

```
ship(j, e) = c_fixed(e)                                       # connection, negotiation RTTs
           + n_missing_paths(j, e) · c_path(e)                # per-path registration/RTT (stock: ~5–30 ms)
           + Σ_{src} bytes_to_move(j, e, src) / bw(src → e)   # bytes actually crossing a link
           + substitute_bytes(j, e) / bw(cache → e)           # what e can fetch itself
```

`bytes_to_move` depends on the executor type:

| Executor type | Bytes to move for a missing path p |
|---|---|
| Stock nix-daemon (ssh-ng, unix, lease) | `narSize(p)`, divided by link compression if any (`ssh -C`; zstd over the ekabuild transport). Chunk knowledge does not help, because the wire unit is the NAR |
| ekabuild peer | `Σ compressedSize(c)` over chunks `c ∈ chunks(p)` not present on e, from the CAS tier *or* the materialised tier |

**Why bytes, not path counts, for the bandwidth term** [inference]:
- Nix closures are heavy-tailed. A stdenv closure is ~hundreds of small paths plus a few large ones (gcc, glibc, llvm, cuda).
- Two builders each "missing 5% of paths" can differ by GBs.
- Path count still matters, but for the RTT term (triskaidekaphile's 32 ms/path).

**Why chunks for ekabuild peers.** This is the user's update-cadence case.
- After a nixpkgs bump, nearly all input paths are new hashes, so **path overlap is ~0 everywhere** and path-level affinity degenerates to "random".
- But the builder that built or fetched yesterday's generation holds most of today's chunks. casita reports ~10.6% new bytes per NixOS rebuild at 256 KiB chunks. Our dedup experiments show CDC dedup 57–88% within a store.
- Hash-only mass rebuilds are worse unless reference masking is added (design-space §3). **Chunk affinity's value is bounded by how many chunks survive a rebuild, so re-measure on a staging pair before tuning** [inference].

### 3.2 Representations compared

Sizes are for a builder store of ~100k paths and ~2–5 M chunks/blobs. **[inference]**: rough figures from the dedup experiment scale, not measured on a fleet.

| Structure | Answers | Size per builder | Deletes (GC) | Byte-weighted? | Verdict |
|---|---|---|---|---|---|
| **Exact path set** (20-byte hash parts in a hash set) | membership; overlap with a closure; exact missing list | ~2–3 MB | yes | yes, joined with local `narSize` | **[rec] Use for path level** |
| Exact chunk set | exact missing chunk bytes | 64–160 MB | yes | yes | Too big to mirror per peer. Use only *at staging*, via negotiation |
| Bloom filter (paths or chunks) | probabilistic membership | ~1.2 B/entry at 1% FPR (chunks: 2.5–6 MB) | **no** (rebuild) | only by enumerating the needed set and summing hit sizes; biased up by FPR | OK as a transport encoding; ekapkgs used it without repair, which is a correctness bug |
| Counting Bloom / cuckoo filter (Fan et al. 2014) | membership with deletes | ~1–1.5 B/entry | yes | as Bloom | Viable for incremental chunk deltas; adds complexity |
| Xor / binary fuse filter (Graf & Lemire 2020/2022) | static membership, ~9 bits/entry at 1/256 FPR | ~2–5 MB | no (immutable; rebuild per epoch) | as Bloom | Good for **snapshot** shipping of chunk membership if exact estimation is needed |
| HyperLogLog | cardinality of a set and of unions | ~KB | no | **no** | Wrong question: containment via inclusion–exclusion has huge error when the closure ≪ the store |
| MinHash / bottom-k | Jaccard similarity | ~KB | no | weighted variants exist | Wrong quantity: Jaccard(closure, store) is tiny even at full containment |
| **Hash-threshold sample** (keep chunk ids with `prefix64(id) < 2⁶⁴/k`, with sizes) | **byte-weighted containment estimate** of any needed set | (N/k)·(32+8) B; k=64 gives ~1.5–3 MB | yes (just delete the entry) | **yes**, unbiased | **[rec] Use for chunk-level estimation** |

**The sampling trick.**
- Chunk ids are BLAKE3 outputs, so they are uniformly random.
- Every party samples the *same* ids: those with the top bits below the threshold. This is "content-defined sampling", as used in dedup-ratio estimation.
- To estimate byte-weighted containment of needed chunk set `N` in builder `B`, take only sampled chunks:

```
est_present_bytes(N, B) = Σ_{c ∈ N ∩ S, c ∈ B_sample} size(c)  ×  k
est_missing_bytes(N, B) = Σ_{c ∈ N ∩ S, c ∉ B_sample} csize(c) ×  k
```

- The orchestrator knows `N` exactly from its own CAS index (the chunk lists of the input paths).
- Relative error shrinks like 1/√(#sampled needed chunks).
  - A 2 GB closure at 64 KiB average chunks has ~32k chunks, which gives ~500 samples at k=64: plenty.
  - A tiny closure gives few samples. Then fall back to the path-level estimate, or ask exactly (a cheap RPC).
- Heavy-tailed chunk sizes (FastCDC is bounded min/max) keep the variance modest [inference].

**Path-implied chunks.** A builder holding path P holds all of P's chunks. So for peers, *add* the path set to the chunk estimate:
- A needed chunk shared with any path in the builder's exact path set counts as present, even if not sampled.
- This needs the orchestrator's index of chunk → paths. It is cheap for small closures and optional [inference].

### 3.3 Freshness: push vs pull, and GC staleness

| Executor | Update mechanism | Staleness handling |
|---|---|---|
| Stock (ssh-ng / unix / lease) | **Pull.** (1) At placement: `QueryValidPaths(paths, substitute=false)` for each candidate's missing-unknown inputs, in one batched RPC per candidate. (2) Background refresh of a "hot set": union of recent input closures plus stdenvs per system, every few minutes or on idle. (3) Learned from our own actions: paths we copied there, outputs it built | Entries carry `observed_at`. Anything older than the TTL is "unknown", costed at a prior such as 50% present [rec]. **At staging always re-query and then `AddTempRoots`** on the persistent connection, so the builder's GC cannot remove inputs for the job's lifetime (upstream #1970 is exactly this race) |
| **QueryMissing** on stock | Pull, at placement for large closures | Returns `willSubstitute` plus `downloadSize`/`narSize` from the builder's *own* substituters. This lets the cost model choose "builder substitutes" vs "we push" without triggering a download |
| ekabuild peer | **Push.** A snapshot on connect `{epoch, path set, cas-only path set, chunk sample}`, then deltas `{seq, +paths, −paths, +samples, −samples}` streamed as they happen (registration, GC, CAS eviction) | A sequence gap or epoch change triggers a resnapshot. GC on the peer emits `−paths` **before** deletion completes. The peer honours orchestrator **pins** (temp roots with a lease TTL) for placed jobs |
| Learned stickiness (both kinds) | Implicit: "pname/system last built on e" table, BuildBuddy-style, TTL ~7 days | Cleared on failure. Used only as a tie-breaker or a prior when inventory is unknown |

**Push vs pull.**
- Push is cheaper and fresher, but only peers can do it.
- Pull costs one RTT per candidate per decision. Batch decisions per scheduling tick, cache answers, and only query candidates that pass the eligibility filter.

**Herd effect on staleness** [inference]. Every placement *changes* the inventory: after staging, e holds the closure. The orchestrator must update its view optimistically at staging time, not wait for a refresh, or it will keep sending the same transfer to different builders.

**ekabuild's two tiers.** A peer's `cas-only` paths are not "valid" to Nix clients (design-space §2), but for affinity they are nearly as good. Materialising costs local CPU and disk, not network. Advertise them separately and cost them at `materialise_bw` instead of the network bandwidth.

### 3.4 Cost model

**Per (job, executor)** [rec]:

```
T(j, e) = max( W(j, e), S(j, e) )         # stage while waiting (pin + prefetch during wait)
        + R(j, e)                         # run
        + B(j, e)                         # expected copy-back on the critical path
        + Π(j, e)                         # penalties (reliability, anti-herding)

W  = expected time until e has a free slot/resources for j's charge
     = from e's running jobs' expected remaining times and its reservation queue; 0 if free now
     (for stock builders: from our own bookkeeping; DetNix op 48 / Hydra-style pings refine it)

S  = ship(j, e) from §3.1, using:
       stock: missing = closure − validSet(e);  bytes = Σ narSize / link_compression
              minus paths e can substitute (QueryMissing), costed at e's own download bandwidth
       peer:  missing_bytes = est_missing_bytes(chunks(missing paths), e)  [sample estimate]
              path term uses cas-only at materialise speed
       plus a source-selection term: for each missing path pick the cheapest holder
              (home, another peer, a cache), not always home

R  = est_duration(j) / speed(e) × crowding(e)
       est_duration: history keyed by (pname, system) then by "shape" (triskaidekaphile), else prior;
       speed(e): measured EWMA per host (speedFactor only as the initial prior);
       crowding: >1 when the charged cores exceed ~1.5× physical, or PSI io/mem is high

B  = P(next consumer not on e) × out_bytes(j) / bw(e → consumer-site)
       (0 for intermediate outputs consumed on e; for requested outputs, copy-back to home is
        mandatory but can overlap with other work: count it only if j is on the critical path)

Π  = (1/p_success(e) − 1) × R          # flaky builders cost more
   + λ_hot × max(0, share(e) − (1+ε)/n) × R   # bounded-load penalty (anti-herding)
```

**Eligibility filter, applied first.** Keep only executors where:
- `system ∈ systems(e)` (include `extra-platforms` — the hook ignores it);
- `required ⊆ supported ∪ mandatory` and `mandatory ⊆ required`;
- resource fit (memory, GPU, KVM counts, as in the #14466 resource model);
- e is not quarantined, and has trust class ≥ the job's need (for example, FODs or secrets-adjacent builds only on trusted builders).

**Selection.**
1. Order ready jobs by **critical-path rank** (Hydra `WithCriticalPath`, triskaidekaphile).
2. For each job, compute T over eligible executors and take the argmin.
3. Treat near-ties (within ~5%) with **power-of-two choices** at random, weighted by free capacity.
4. **Delay cap:** if the argmin has `W > D_max` (e.g. 2× the runner-up's T, or an absolute 10 min), take the runner-up. Delay scheduling with a bound.
5. Re-evaluate *queued* (not yet started) jobs each tick. Late binding: commit only at reservation grant.

**Calibration.**
- Every term is in seconds. Learn `c_fixed`, `c_path` and `bw` per host-pair from actual stagings (EWMA, as triskaidekaphile does).
- Learn `speed` from build-time ratios on derivations built on several hosts.
- Log every decision with all terms (triskaidekaphile's `place … wait+ship+run` lines are an excellent debugging UX) and replay logs in a simulator for tuning.

### 3.5 Avoiding herding and hot spots

- **The queue-wait term is the primary brake.** Once the affine builder is busy, W grows and other builders win. Dask reports occupancy "usually dominates".
- **The affinity advantage decays as it is used.** Staging to builder B2 makes B2 affine too. Update inventories optimistically (§3.3), so after one transfer the "stdenv advantage" spreads.
- **Bounded-load cap** (consistent hashing with bounded loads): no executor takes more than ⌈(1+ε)·fair share⌉ of the currently placed work in its system class, except when it is the only eligible one.
- **Keep a load-balancing slot**, as BuildBuddy does with preferred-node limit < probes. When ranking candidates for reservations, at most `d−1` slots may be filled by affinity choices and at least one by "least loaded".
- **Anti-stampede at startup.** When a fresh evaluation lands thousands of ready jobs at once, place in batches, so the second batch sees the inventory and W effects of the first. This is Dask's root-task queuing.
- **Transfer concurrency limits per link**, so ten placements to one builder don't saturate its uplink at once. Hydra caps `max_concurrent_downloads` and reports in-flight transfer counts.

### 3.6 Speculative / duplicate execution

[rec] Adopt triskaidekaphile's and LATE's limited form:

1. **Hedge the critical-path head.** A job within ~3% of the top rank gets a second run if a second executor has idle room *and* is expected to finish within 1.5× the first.
2. **Race stragglers.** Once a run exceeds 2× expected and +30 s, start a run elsewhere if it would finish in under half the remaining expected time.
3. **Local racing** à la Buck2 for short jobs whose remote ship cost is uncertain.
4. **Idle-capacity racing only.** Never pre-empt real work for a speculative copy. Cap speculative runs at ~10% of slots.

**Correctness constraints:**
- **Input-addressed outputs.** Two runs produce two NARs for the *same* store path. Accept exactly one, the first to *commit* at home or at the consumer site. Cancel the other by dropping its connection (Nix `MonitorFdHup`) or by an explicit `Cancel` to peers.
  - The loser's output may still be registered on the loser builder. That is harmless but makes its inventory "has a different NAR for path P".
  - For `--check`/`--rebuild` semantics, *never* hedge: the comparison must be against a single designated build.
- **CA derivations.** Different outputs mean different paths. Pick the first and drop the other's realisation.
- **Impure, FOD and network builds.** Hedging duplicates network side effects and fetches. Allow it, but count it against the network budget (triskaidekaphile charges network and CPU separately).

---

## 4. Protocol and topology

### 4.1 Driving stock nix-daemons (ssh-ng, unix, lease)

Yes, with only existing worker-protocol ops. The per-executor connection pool is persistent and multiplexed: several ssh-ng sessions, or iroh streams for lease. The sequence per job:

| Step | Op(s) | Notes |
|---|---|---|
| Inventory probe | `QueryValidPaths(paths, substitute=false)` | **Must be `false`.** With `true` the daemon *substitutes them first* (`daemon.cc:378-382`). Untrusted clients may call it |
| Substitutability | `QueryMissing(DerivedPath::Opaque…)` → `willSubstitute`, `downloadSize`, `narSize` | Tells the cost model what the builder can fetch itself without fetching it |
| Pin | `AddTempRoots(closure)` | Lives as long as the connection: hold one connection per placed job, or a pinning connection per executor |
| Let builder substitute | `QueryValidPaths(subset, substitute=true)` | Only for paths the cost model chose to have the builder fetch |
| Upload | `AddMultipleToStore` (one stream, references first) | **Untrusted** sessions reject unsigned IA paths (`daemon.cc:547, 990`), and Lix 2.96 forbids untrusted unsigned copies. So either be trusted on the builder, or sign the inputs with an orchestrator key the builder trusts (`trusted-public-keys`), or fall back to `.drv` closure + `BuildPathsWithResults`, which lets the remote re-schedule dependencies (bad) |
| Build | `BuildDerivation(drvPath, BasicDerivation, mode)` | Resolved inputs like the hook and Hydra's `resolved_drv`; avoids shipping the `.drv` closure. ssh-ng does **not** send `SetOptions`, so pass `--option builders '' --option substitute false --option max-silent-time … --option timeout … --option max-build-log-size … --option cores …` on the remote program command line (triskaidekaphile's lesson) |
| Logs | `STDERR_*` frames on the same connection | Enforce `max-build-log-size` and keep the failure tail **locally**. The hook doesn't for ssh-ng |
| Copy back | `QueryPathInfo` + `NarFromPath` **only for outputs needed at home or at the next consumer** | No eager copy-home of intermediates. Check signatures (§4.3) |
| Cancel | Close the session (or send SIGTERM to the remote program) | The remote kills the build via `MonitorFdHup` |
| Load | Own bookkeeping (running jobs, slot count) | DetNix builders: op 48 `QueryActiveBuilds` gives per-build CPU/RSS, but it is ungated on DetNix, so don't rely on it being allowed elsewhere |

**Affinity from stock builders.** A periodic `QueryValidPaths` over a hot set is cheap: 10k paths ≈ 0.5–1 MB per request [inference]. Combined with optimistic updates from our own staging and builds, this gives good path-level inventories. **Chunk-level affinity is impossible and pointless for stock builders**, because the wire unit is the NAR.

**One exception worth exploiting** [inference]. A stock builder's *own* substituters might include an ekabuild peer's binary-cache endpoint. If ekabuild serves `narinfo`/NAR over HTTP from its CAS, `builders-use-substitutes` lets stock builders pull from a nearby ekabuild instead of the client's uplink. The orchestrator then chooses the source by choosing what to pre-place. This is Hydra's "cache as hub" in local form.

### 4.2 ekabuild↔ekabuild protocol (new)

[rec] A versioned `ekabuild-peer/1` protocol over QUIC (iroh, reusing `ekapkgs lease`'s transport, tickets and relays) with an ssh-stdio fallback. Peers **also** serve the plain worker protocol, so stock Nix can use them as ssh-ng builders.

| Message / stream | Purpose |
|---|---|
| `Hello{node_id, version, systems, extra_platforms, features{supported,mandatory}, resources{cores, mem, gpus, kvm}, chunker_params, hash_algos, store_dir, trust_keys}` | Capability negotiation. **Chunker params must match** for chunk-level dedup across peers; mismatches degrade to blob/NAR level |
| `InventorySnapshot{epoch, paths, cas_only_paths, chunk_sample{k, ids+sizes}}` / `InventoryDelta{epoch, seq, ±paths, ±cas_only, ±samples}` | §3.3 push freshness |
| `Ping{load, PSI cpu/mem/io, free disk store/build, running, transfers in flight}` | Hydra-style; drives W and admission |
| `Reserve{job_id, charge, ttl}` → `Granted{slot_id, deadline}` / `Queued{position, eta}` / `Denied{reason}` | **Late binding**: the builder owns admission, so several orchestrators cannot double-book |
| `Pin{job_id, paths, lease_ttl}` / `Unpin` | Temp roots that survive reconnects (lease-bounded) |
| `Negotiate{root digests or paths}` → `Missing{chunk ids, blob ids, dir ids}` | Exact have/want (REAPI `FindMissingBlobs` / ekapkgs `Negotiate`, *with* a repair round, no lossy filter) |
| `ChunkPush` (stream) / `FetchFrom{peer, ids}` | Orchestrator pushes, or tells the builder to pull from a third peer (Buildfarm-style). Batched, resumable, content-verified |
| `PathCommit{path, narHash, narSize, refs, ca, sigs, root_digest}` | Atomic per path after the root and its chunks are present. The receiver re-renders and verifies narHash (design-space §3) |
| `Build{job_id, drv (BasicDerivation + drvPath), options{timeouts, max_log, cores, check/repair, keep_failed}, input roots}` | Inputs referenced by CAS root (snix-style), so the receiver can verify completeness |
| `Log` stream `{raw bytes, phase, activity}` | PTY bytes stored raw; coalesced progress |
| `Result{BuildResult{status 0–16, errorMsg, timesBuilt, isNonDeterministic, start/stop, cpu}, outputs{root_digest, narHash, refs, sigs}, realisations, measured{cpu, peak_rss, io}}` | Full fidelity (no `MiscFailure` collapse); measurements feed history |
| `FetchOutputs{paths}` | Chunk-aware copy-back, lazily, to wherever the consumer runs |
| `Cancel{job_id, reason}` | Explicit; connection loss also cancels jobs bound to that connection after a grace period |
| `KeepFailed` artefact stream | The `.tar` of the build dir on failure (upstream #9338) |

### 4.3 Discovery, trust and signing

- **Discovery** [rec]:
  1. Static config: a JSON machines file, as upstream is moving toward (#14466), naming peers by **public key** + address hints.
  2. Lease tickets for ad-hoc executors.
  3. Optionally, builders dial in to an orchestrator (the Hydra model), which works across NAT.

  Avoid mDNS-style auto-trust.
- **Identity:** iroh endpoint keys (ed25519) or ssh host keys pinned in config. The machines file has a host-key field (upstream #4421).
- **Two independent trust relations:**
  1. **Output trust:** "I import outputs that e built." It requires a signature by a key listed for e (`trusted-builder-keys`, scoped per builder).
  2. **Serving trust:** "e may fetch chunks or paths from me." Chunk ids are capabilities only for high-entropy content; small chunks are guessable, so authenticate serving.
- **Signing remotely built outputs:**
  - **ekabuild peers** sign the narinfo fingerprint (path, narHash, narSize, refs) with their node key on registration. The orchestrator verifies against that builder's key before `registerValidPath`. CA realisations are signed likewise.
  - **Stock builders:** set `secret-key-files` on the builder. LocalStore signs paths it builds, and the signature arrives with `QueryPathInfo`. The orchestrator copies back *with* `CheckSigs` against a per-builder key.
  - The hook's `NoCheckSigs` import is the behaviour to stop. Offer `trust-unsigned-builders = [names]` only as an explicit opt-in [rec].
- **Optional verification:** sample-rebuild a fraction of remote outputs on a second builder (determinism cross-check, `NotDeterministic` semantics), or require agreement of two builders for low-trust classes such as lease borrowers [inference].
- **Input signing:** stock builders reject unsigned IA inputs from untrusted sessions. The orchestrator can **sign inputs it uploads** with a fleet key the builders trust. That needs no builder-side `trusted-users` and works on Lix 2.96 [inference: check that `AddMultipleToStore` with valid sigs from an untrusted client passes on both CppNix and Lix].

### 4.4 Where the scheduler sits

```
            unmodified C++ clients (worker protocol)
                         │
   ┌─────────────── ekabuild daemon (one per machine) ───────────────┐
   │  goal graph ──► GLOBAL SCHEDULER (one per daemon, all clients)   │
   │                  ├─ executor: local (sandbox; speed, slots, PSI) │
   │                  ├─ executor: ssh-ng://builder1 (stock)          │
   │                  ├─ executor: peer://B (ekabuild, push inventory)│
   │                  └─ executor: lease://… (ad hoc, low trust)      │
   │  placement = argmin T(j,e)   │   data plane: CAS staging/copy    │
   └──────────────────────────────┴───────────────────────────────────┘
```

- **Mode 1, "orchestrator for my own clients".** This is the existing rec: one global scheduler per daemon, with remote machines as executors.
  - Phase (a) and (b) need nothing more.
  - When ekabuild is itself an executor for another orchestrator, its local scheduler still owns its slots. Remote work arrives as a `Reserve` and competes with local client work under a policy (e.g. local first, or weighted fair share).
- **Mode 2, peer mesh** (several orchestrators sharing builders): builders must arbitrate.
  - **Sparrow late binding:** orchestrators send reservations to d builders; the builder grants when a slot frees; the orchestrator binds the job to the first grant and cancels the others.
  - **Fairness** across orchestrators is a builder policy (DRF or weighted fair share per orchestrator key).
  - No global consensus is needed.
- **Mode 3, central orchestrator** (Hydra-like fleet): one daemon runs the scheduler; the others are pure executors that dial in.
  - Simplest to reason about.
  - Same protocol, with only one orchestrator key granted.

**Interaction with client settings.** A trusted client's `builders` and `max-jobs` today configure the hook per request. [rec] Treat client `builders` as an *additional executor set scoped to that request* (or ignore it, configurable). Treat `max-jobs=0` as "no local executor for this request", so the scheduler stays global.

---

## 5. Failure handling

| Failure | Detection | Action |
|---|---|---|
| Builder lost mid-build | QUIC/ssh keepalive (Hydra #1675 added gRPC keepalive), missed `Ping`s, connection reset | Mark the run lost (not failed). Re-place the job with exponential backoff. If a hedge is running elsewhere, just drop this run. Builder health: `consecutive_failures++`, `disabled_until = now + base·2^n` (Hydra) |
| Builder lost after build, before copy-back | Same | If any other holder has the outputs (unlikely), fetch from it. Else rebuild. Inventory: drop the builder's entries until it reconnects and resnapshots |
| Partial upload | Stream error | Worker protocol: `AddMultipleToStore` registers path by path, so already-committed paths stay valid **[inference: verify per-path atomicity on the receiver]**. Re-query and resend the rest. ekabuild peers: chunks are idempotent and content-addressed; re-`Negotiate` resumes exactly. `PathCommit` happens only after verification |
| Input GC'd on builder between probe and build | `BuildDerivation` fails with a missing-input error | Prevent with `AddTempRoots`/`Pin` at staging. If it still happens, treat it as an infra failure: re-stage and retry once |
| Timeouts | `max-silent-time`/`timeout` enforced **both** remotely (command-line options or the peer `Build.options`) and locally (log-stream silence; wall clock + grace) | `TimedOut` (8). A local enforcement fire also cancels the remote |
| Log limit | Local byte count on the streamed log | `LogLimitExceeded` (11); cancel the remote |
| Deterministic build failure | Remote `PermanentFailure` | **Don't retry elsewhere** (it wastes capacity). Report as-is. Optionally retry once on a different builder **only** when the log tail matches infra signatures (OOM-kill, ENOSPC, SIGBUS) — an inference-based heuristic |
| Remote `TransientFailure` (FOD network, disk nearly full) | Status 6 | Retry on another builder with backoff, up to N; then report `TransientFailure` |
| Flaky builder | Per-builder EWMA of (infra failures, lost runs, "fails here but passes elsewhere") | Quarantine with backoff (circuit breaker). Enter `p_success(e)` in the cost model. Expose state in status |
| Signature missing or invalid on output | Copy-back check | Reject the output. Do not report `OutputRejected` (that means the build's output was bad). [rec] Treat it as an infra/trust failure: quarantine the builder and rebuild elsewhere. Final status `MiscFailure` with a clear message if no alternative remains |
| Orchestrator restart | — | In-flight remote builds: peers keep running jobs for `lease_ttl` with outputs pinned. On reconnect the orchestrator re-attaches by `job_id` and avoids rebuilds. Stock builders: the session drops and the build is killed (Nix semantics) |

**BuildResult toward the C++ client** (statuses 0–14 only; see build-execution §1.6):
- Success: `Built` (0) for builds done remotely or locally. `timesBuilt`, `startTime`, `stopTime` are taken from the run that won; `cpuUser`/`cpuSystem` from remote cgroup measurements if available. `Substituted` (1) when the builder fetched it and we only copied. `AlreadyValid` (2) / `ResolvesToAlreadyValid` (13) as usual.
- Remote build failures: pass **the remote status through** (3, 5, 6, 8, 11, 12) with the remote error message and the **locally kept log tail**, in the standard "Cannot build … Reason: … Last n log lines" format. The machine name goes in the message (upstream #1572, #15599 machine origin).
- Infrastructure failures after retries: `TransientFailure` (6) [rec], which keeps exit code 1 and tells Hydra-like callers that retry is sensible. Upstream would say `MiscFailure` (9); both are within the client's table.
- No eligible executor: `InputRejected` (4) with the system/features mismatch spelled out.
- Remote DetNix builders may answer `Cancelled` (16) or `HashMismatch` (15). Map 15 → `OutputRejected` (5), and treat 16 as a lost run (retry or omit). **Never forward 15/16.**
- Cancelled hedged runs never surface. Goals cancelled by a sibling failure are omitted from `buildPathsWithResults`, as upstream does.

---

## 6. Recommendations for ekabuild (phased)

### Phase (a): affinity-aware placement over stock builders (ssh-ng / unix / lease)

Scope:
- An in-daemon executor pool and no hook.
- Persistent multiplexed connections.
- A path-level inventory.
- The `wait+ship+run` cost model.
- No eager copy-home.
- Signature-checked copy-back.

Data structures (Rust-ish sketch):

```rust
struct Executor {
    id: ExecId, kind: ExecKind /* Local | SshNg{uri, remote_program_opts} | Unix | Lease{ticket} | Peer */,
    systems: SmallVec<[System; 4]>, features: Features /* supported, mandatory */,
    capacity: Resources /* slots, cores, mem, gpu, kvm */,
    trust: TrustClass, output_keys: Vec<PublicKey>,
    // learned
    speed: Ewma, rtt: Ewma, c_fixed: Ewma, c_path: Ewma,
    bw_in: Ewma, bw_out: Ewma, link_compression: f32,
    health: Health { consecutive_failures: u32, disabled_until: Instant, infra_fail_ewma: Ewma },
    running: Vec<RunHandle>,           // expected_end, charge, job
    inventory: PathInventory,
}

struct PathInventory {
    epoch: u64,
    present: HashMap<StorePathHash /*[u8;20]*/, Observed /* at: Instant, source: Probe|Staged|Built|Delta */>,
    cas_only: HashSet<StorePathHash>,  // peers only
    chunk_sample: Option<ChunkSample>, // peers only (phase b)
    absent_recent: HashMap<StorePathHash, Instant>, // negative cache from probes
}

struct PathMeta { nar_size: u64, refs: SmallVec<[PathIdx; 8]>, chunks: Option<ChunkListRef>, csize: u64 }

// global
holders: HashMap<StorePathHash, SmallVec<[ExecId; 4]>>  // inverse index for source selection
history: HashMap<(Pname, System), DurationStats>, shape_history: HashMap<ShapeHash, DurationStats>
```

Placement loop, per scheduling tick:
1. Take ready jobs in critical-path order.
2. Filter eligible executors.
3. For candidates with stale or unknown inventory for this closure, run a batched `QueryValidPaths(false)`.
4. Compute T, pick the argmin with near-tie randomisation and the bounded-load penalty.
5. `Reserve` (local bookkeeping).
6. Pin with `AddTempRoots` and stage during the wait.
7. Send `BuildDerivation`.
8. Stream logs.
9. On success, mark the outputs present on e. Copy back only what is requested or needed by a consumer placed elsewhere. Verify sigs.

Also in phase (a):
- Timeout and log-limit enforcement on both sides.
- Remote command-line options (`builders=''`, `substitute`, timeouts).
- The status mapping from §5.
- Decision logging.
- A replay simulator fed from logs. triskaidekaphile's simulator reached within 2–10% of real rounds, which makes tuning tractable.

### Phase (b): ekabuild↔ekabuild chunk-aware transfer

- `ekabuild-peer/1`: Hello, inventory snapshot and delta with chunk sample, Ping, Negotiate, chunk streams, PathCommit, Build, Log, Result, FetchOutputs, Cancel.
- Inputs referenced by CAS root digests; outputs returned as CAS trees. Only missing chunks move, in both directions.
- Cost model `S` switches to `est_missing_bytes` from the chunk sample, plus exact negotiation at staging.
- **Source selection:** a missing chunk can come from any holder. Initially home or the builder that produced the path; later any peer (Buildfarm-style `FetchFrom`).
- casita-style sliced deltas for remote-builder copies are the strongest published byte reduction (design-space §6). Consider them as a transfer codec under `ChunkPush`.
- Peers sign outputs. The orchestrator verifies them against per-builder keys.

### Phase (c): full orchestrator mode

- Builder-side admission via `Reserve`/`Granted` (late binding), so several orchestrators can share builders. Fairness per orchestrator key.
- Builders dialling in (Hydra model) for NAT and central fleets; lease tickets for ad-hoc capacity.
- Hedging and racing (§3.6), quarantine and circuit breakers, restart-safe job re-attachment.
- Pinned shared hot sets per system (stdenv bootstrap). HRW-with-bounded-load as a deterministic prior for "which builders keep warm copies of which toolchains", so not every builder keeps every toolchain.
- Subtree placement (to cut fewer graph edges), when traces show greedy cuts hurt.
- Optional: ekabuild serves its CAS as a binary cache (narinfo/NAR) so stock builders with `builders-use-substitutes` pull from the nearest ekabuild rather than the client's uplink.

### Worked example (inference, illustrative numbers)

A daily nixpkgs bump rebuilds `firefox` (input closure 3.2 GB NAR, 2 400 paths; all paths new because of hash changes). Two candidates:

| | B1: ekabuild peer, built yesterday's firefox | B2: stock ssh-ng, idle, faster CPU |
|---|---|---|
| Missing paths | 2 400 (path-level: 0% present) | 2 400 |
| Bytes to move | chunk sample says 91% of chunk bytes present, so ~290 MB raw, ~110 MB compressed | 3.2 GB NAR, ~1.1 GB with zstd |
| ship at 100 Mbit/s | ~9 s + 2 400×0.5 ms ≈ 10 s | ~90 s + 2 400×10 ms ≈ 114 s |
| W | 60 s (one job finishing) | 0 |
| R | 1 800 s | 1 800 s / 1.2 = 1 500 s |
| T = max(W, S) + R | 1 860 s | 1 614 s |

- B2 still wins because its run time dominates. **Affinity is a tie-breaker for long builds and decisive for short ones.**
- For a 60 s build with the same inputs, B1 wins (120 s vs 164 s). Without chunk-level inventory, both look equally "0% affine".

### Open questions for the user

1. **Topology.** Which mode matters first?
   - One orchestrator, your own fleet (Mode 1/3).
   - A peer mesh where every ekabuild lends and borrows (Mode 2).

   Mode 2 forces builder-side reservations and fair-share policy early.
2. **Trust model.** Are all builders fully trusted (fleet key, output signatures by builder key), or must lease/borrowed builders be low-trust? Low-trust means double-build verification or restricting them to non-critical jobs.
3. **Stock-builder access.** Will you be `trusted-users` on stock builders, or should the orchestrator sign uploaded inputs with a fleet key the builders trust? The second works on Lix 2.96 too.
4. **Client `builders` semantics.** Honour a trusted client's per-request `builders`, ignore it, or merge it with the daemon's pool?
5. **Copy-home policy.** Copy intermediates home lazily (best for throughput), or keep today's "everything built is valid locally" for users who expect `nix-store -q` to see intermediates?
6. **Chunk parameters across the fleet.** Chunk-level affinity and dedup require identical chunker params on all peers. Freeze them fleet-wide (design-space §3 says benchmark first)?
7. **Reference masking** (design-space §3): its value for *cross-generation chunk affinity* may differ from its storage value. Measure the chunk survival rate across a staging mass rebuild before relying on chunk affinity for daily updates.
8. **Lix.** Lix plans to drop the classic protocol (prior-art.md). Is driving Lix builders over ssh-ng required long-term, or only CppNix and DetNix builders?
9. **ekapkgs lease.** Should `lease` become an ekabuild executor type (ticket → peer), and should the lender side run ekabuild's peer protocol instead of an untrusted `nix daemon --stdio`?

---

## 7. Follow-up: user decisions and answers (2026-12-21)

**Decisions:** the three recommendations below (§7.1 single protocol, §7.2 per-executor trust classes, §7.3 lazy copy-back) were **accepted** by the user. Also decided:
- **Q9:** `lease` becomes an ekabuild executor type, with the lender running the ekabuild peer protocol.
- **Q8:** driving Lix builders is not a requirement.

### 7.1 Topology: central orchestrator vs peer mesh

| | Central orchestrator (Mode 1/3) | Peer mesh (Mode 2) |
|---|---|---|
| **Placement quality** | One scheduler sees all load and all queues, so placement can be globally good. No two schedulers fight over the same slot | Each orchestrator sees only its own jobs and stale load from builders. Contention leads to herding, rejected reservations and churn. Mitigated by late binding (Sparrow), not eliminated |
| **Builder arbitration** | Not needed: one owner per slot | Required from day one: reservations, late binding, fair share across orchestrators (DRF / weighted), cancellation of unused reservations |
| **Failure domain** | The orchestrator is a single point of failure for distributed builds (local builds still work). Restarting it loses the queue unless it is persisted | No single point of failure: each machine keeps working and borrows what is reachable |
| **Data locality** | The orchestrator's store tends to become the copy hub, unless outputs move peer-to-peer (lazy copy-back, §7.3) | Each user's own machine is "home" for their builds; locality falls out naturally |
| **Inventory/affinity state** | Builders push inventory deltas to one place: O(N) | Every orchestrator wants every builder's inventory: O(N²) gossip, or pull-on-demand probes |
| **Trust** | Simple: builders trust one orchestrator key | Every peer is both client and server. Needs per-peer keys and policy in both directions |
| **Workstations as builders** | Usually excluded (dedicated fleet) | The point of a mesh. Needs local-first policy, cgroup caps and niceness so lending doesn't hurt the owner's work |
| **Debuggability** | One decision log | Decisions spread over many logs. Needs correlation IDs/tracing |
| **Fit with `lease`** | Lease is an ad-hoc executor added to the orchestrator | Natural: lease *is* a mesh edge |

**[rec] Do not choose. Build one protocol where Mode 1 is the degenerate mesh.**
- Every ekabuild daemon orchestrates its own clients' builds over its configured executors (local, ssh-ng, peers, leases). Every daemon can also *serve* as an executor.
- From the start, the builder side accepts reservations from several orchestrators, using a deliberately simple policy:
  - local clients first;
  - FIFO across remote orchestrators;
  - a per-orchestrator slot cap.
- Fair-share and late binding come later, when real contention shows up.
- A "central orchestrator" is then just configuration: a fleet where only one daemon has clients and the others accept reservations only from its key.

So you get Mode 3 now with no extra code, and a path to the mesh.

### 7.2 Mixed trust: fully trusted fleet + low-trust leases

**Yes, both work.** Trust is a property of each executor, not a global mode. The scheduler's eligibility filter (§3.4) already takes a trust class. There are three classes:

| Class | Example | Outputs | Inputs sent to it | Eligible jobs |
|---|---|---|---|---|
| `trusted` | Own fleet, fleet key | Import when signed by the builder's key (`trusted-builder-keys`) | Anything | All |
| `verified` | Friend's machine via lease | Import only after a **second, independent builder produces the same narHash**, or keep in quarantine until then | Anything not marked secret | Reproducible derivations; the critical path only if a trusted builder is also free to cross-check |
| `untrusted` | Anonymous/borrowed capacity | Only for self-verifying outputs | No secrets | **Fixed-output derivations** (their content hash is checked locally, so a lying builder can't forge them; Nix trusts FOD outputs this way already), check/test-only jobs whose outputs are not consumed |

Notes:
- **Trust runs in both directions.** A low-trust builder also sees your inputs, so mark derivations or inputs as secret-adjacent and keep them on `trusted` executors.
- **The lender protects itself** with the existing sandbox plus "builds from borrowers run as an untrusted client" (what `lease grant` does today). The ekabuild peer protocol should keep that: remote reservations never get trusted-user powers on the lender.
- **Double-build verification costs about 2× the CPU** for those jobs, and fails on non-reproducible derivations (treat those as `trusted`-only). It also yields free reproducibility data, which is useful in its own right.

### 7.3 Copy-home policy, explained

When the orchestrator sends derivation D to builder B, B ends up with D's outputs in *B's* store. The question is when, or whether, those outputs are also copied to the orchestrator's own store ("home").

- **Eager copy-home (what upstream Nix does today).** Upstream's build hook copies *every* output of *every* remotely built derivation back to the local store as soon as it finishes, and registers it valid locally.
  - Example: building `firefox` remotely. All the intermediate libraries B built along the way are downloaded to your machine, even though you only asked for `firefox`.
  - Worse, if the next step then runs on builder C, those intermediates go B → home → C ("ping-pong").
  - *Pros:* your local store holds everything that was built. `nix path-info`, `nix-store -q`, rebuilds after the remote machine garbage-collects, and offline work all just work. It is also simple.
  - *Cons:* wasted bandwidth and disk on intermediates you will never use locally. The copies sit on the critical path, delaying the final result, and home's uplink becomes the bottleneck for the whole fleet.
- **Lazy copy-back (recommended; triskaidekaphile and Hydra-style).** Outputs stay where they were built.
  - Only the outputs the *client actually asked for* are copied home. The C++ client requires those to be valid locally when `BuildPaths` returns, so that is non-negotiable.
  - Intermediates move only when a consumer elsewhere needs them, directly builder-to-builder (B → C, chunk-aware), with no stop at home.
  - *Pros:* minimal transfer, shorter critical path, and home's network stops being a bottleneck. It combines well with affinity: placing the next step on B means nothing moves.
  - *Cons:*
    - Intermediates aren't in your local store. If you later need one (debugging, `nix log`, a rebuild after B garbage-collects it), it must be fetched or rebuilt.
    - Builders must keep temp roots on outputs until all consumers have them, which needs a lease/expiry so a lost orchestrator doesn't pin them forever.
    - Remote build logs need to be fetched or streamed home explicitly.
- **[rec] Lazy by default, plus two knobs:**
  1. `keep-intermediates = none | small | all`: background copy-home after the build finishes, off the critical path, optionally only below a size threshold.
  2. Always stream build logs home, so `nix log` works for every derivation regardless of where it was built.

## Sources

**Nix ecosystem**
- NixOS/hydra @ `c99e487b` (2026-12-21):
  - `subprojects/proto/v1/streaming.proto`
  - `subprojects/hydra-queue-runner/src/state/{machine,queue,mod}.rs`
  - `subprojects/hydra-queue-runner/src/config.rs`
  - `subprojects/hydra-builder/src/{grpc,state}.rs`
  - PRs/issues #1675, #1748, #1836, #2146: https://github.com/NixOS/hydra
- helsinki-systems/hydra-queue-runner (archived): https://github.com/helsinki-systems/hydra-queue-runner
- NixOS/nix 2.37.0 @ `2984107c`:
  - `src/libstore/daemon.cc:370-386, 547, 720-735, 990, 1028-1038`
  - `src/nix/build-remote/build-remote.cc:321`
  - `src/libstore/include/nix/store/worker-settings.hh:258-275`
- NixOS/nix issues:
  - [#15533 builder stores](https://github.com/NixOS/nix/issues/15533)
  - [#13475 avoid copying IO derivations](https://github.com/NixOS/nix/issues/13475)
  - [#8101 builders-use-substitutes](https://github.com/NixOS/nix/issues/8101)
  - [#8499 keepalive](https://github.com/NixOS/nix/issues/8499)
  - [#1970](https://github.com/NixOS/nix/issues/1970)
  - [#14466](https://github.com/NixOS/nix/pull/14466)
- triskaidekaphile: https://github.com/cramt/triskaidekaphile (README, `docs/explanation/executors.md`, `docs/explanation/scheduling.md`)
- nixbuild.net:
  - https://nixbuild.net/
  - https://blog.nixbuild.net/posts/2020-02-18-introducing-nixbuild-net.html
  - https://discourse.nixos.org/t/announcing-nixbuild-net-nix-build-as-a-service/5391
- Garnix:
  - https://garnix.io/blog/incremental-builds/
  - https://garnix.io/docs/ci/incremental-builds/
  - https://zimbatm.com/notes/garnix-is-so-good-its-suprising-its-not-the-default-ci-for-all-new-nix-projects/
- Hercules CI:
  - https://docs.hercules-ci.com/hercules-ci-agent/agent-config/
  - https://docs.hercules-ci.com/hercules-ci-agent/nixos-module.html
- buildbot-nix: https://github.com/nix-community/buildbot-nix (README)
- nix-fast-build: https://github.com/Mic92/nix-fast-build (README)
- Lix:
  - https://lix.systems/blog/2026-10-13-lix-2.96-release/
  - https://docs.lix.systems/manual/lix/stable/advanced-topics/distributed-builds.html
- snix (`a05e4a25`): `snix/build/protos/{build,rpc_build}.proto`, `snix/build/src/buildservice/*`
- ekapkgs-cli: `crates/ekapkgs/src/commands/lease/{mod,ticket,wire,grant,connect}.rs`, `README.md` §"Build leases"

**REAPI and build systems**
- Buildbarn:
  - https://github.com/buildbarn/bb-remote-execution
  - ADR #10 File System Access Cache: https://github.com/buildbarn/bb-adrs/blob/main/0010-file-system-access-cache.md
  - ADR #11 Rendezvous hashing: https://github.com/buildbarn/bb-adrs/blob/main/0011-rendezvous-hashing.md
- BuildBuddy:
  - `enterprise/server/scheduling/task_router/task_router.go`: https://github.com/buildbuddy-io/buildbuddy
  - https://www.buildbuddy.io/blog/action-merging/
  - https://www.buildbuddy.io/docs/config-all-options/
  - https://blogsystem5.substack.com/p/bazelcon-2025-recap
- NativeLink:
  - `nativelink-config/src/schedulers.rs`, `web/apps/docs/content/docs/explanations/scheduler-internals.mdx`: https://github.com/TraceMachina/nativelink
- EngFlow:
  - https://docs.engflow.com/re/client/platform-options-reference.html
  - https://docs.engflow.com/CHANGELOG.html
- Buildfarm:
  - https://buildfarm.github.io/buildfarm/docs/configuration/configuration/
  - https://deepwiki.com/buildfarm/buildfarm (auto-generated summary; lower confidence)
- icecream: https://github.com/icecc/icecream/blob/master/scheduler/scheduler.cpp
- sccache-dist: `src/bin/sccache-dist/main.rs` (`handle_alloc_job`, `need_toolchain`): https://github.com/mozilla/sccache
- Buck2:
  - https://buck2.build/docs/api/build/CommandExecutorConfig/
  - https://buck2.build/docs/users/remote_execution/
- Dask: https://distributed.dask.org/en/stable/scheduling-policies.html
- Ray:
  - https://docs.ray.io/en/latest/ray-core/scheduling/index.html
  - https://github.com/ray-project/ray/issues/49258

**Literature (cited from knowledge; not re-fetched)**
- M. Zaharia et al., "Delay Scheduling: A Simple Technique for Achieving Locality and Fairness in Cluster Scheduling", EuroSys 2010.
- M. Isard et al., "Quincy: Fair Scheduling for Distributed Computing Clusters", SOSP 2009.
- K. Ousterhout et al., "Sparrow: Distributed, Low Latency Scheduling", SOSP 2013.
- M. Mitzenmacher, "The Power of Two Choices in Randomized Load Balancing", IEEE TPDS 2001.
- V. Mirrokni, M. Thorup, M. Zadimoghaddam, "Consistent Hashing with Bounded Loads", SODA 2018.
- D. Thaler, C. Ravishankar, "Using Name-Based Mappings to Increase Hit Rates" (rendezvous hashing), IEEE/ACM ToN 1998.
- J. Dean, S. Ghemawat, "MapReduce", OSDI 2004 (backup tasks).
- M. Zaharia et al., "Improving MapReduce Performance in Heterogeneous Environments" (LATE), OSDI 2008.
- J. Dean, L. Barroso, "The Tail at Scale", CACM 2013.
- B. Fan et al., "Cuckoo Filter: Practically Better Than Bloom", CoNEXT 2014.
- T. Graf, D. Lemire, "Xor Filters", JEA 2020; "Binary Fuse Filters", JEA 2022.
- P. Flajolet et al., "HyperLogLog", AofA 2007.
- A. Broder, "On the resemblance and containment of documents" (MinHash), 1997.
- D. Harnik et al., "Estimation of Deduplication Ratios in Large Data Sets", FAST 2013 (sampling-based dedup estimation).
