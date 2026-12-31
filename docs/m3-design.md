# M3 design: builds

*Proposed 2026-12-22. Inputs: `research/nix-daemon/build-execution.md` (the behaviour spec, cited as **BE §n**), `research/privilege-model.md` (**PM**), `research/orchestrator.md` (**OR**), `research/upstream/*.md`, `docs/m2a-design.md`, `docs/concerns.md`. Upstream citations are `nix:<path>:<lines>` at 2.37.0 `2984107c`. Every point that needs the user is marked **DECISION NEEDED**; §10 collects them.*

## 1. Scope, split and exit criteria

M3 turns `BuildPaths`, `BuildPathsWithResults`, `BuildDerivation`, `EnsurePath` and the real `QueryMissing` on, through one global scheduler (Decision 22), on an unprivileged daemon (Decision 23).

**Key fact for the split.** Upstream's functional suite runs with `sandbox = false` (`nix:tests/functional/common/init.sh:49`), and only a few tests opt in with `--option sandbox true` or chroot stores. So the conformance gate and the sandbox can be built and gated separately, as M2 was split.

**DECISION NEEDED (D1): split M3 into three milestones.**

| Milestone | Scope | Exit criterion |
|---|---|---|
| **M3a: builds** | Derivation model; scheduler and token pool; a local executor running builders unsandboxed through the exec helper (personality, NNP, seccomp, Landlock still applied, as upstream does for unsandboxed Linux builds, BE §3.10); output registration (IA, FOD incl. git hashing, floating CA, impure); logs and activities; `post-build-hook`; `--check`, `diff-hook`, repair; builtins | **93 of the 108** current `M3:` xfails pass (groups G1–G5 below); there are no unexpected results; the control run stays 218/26/0 |
| **M3b: sandbox** | The unprivileged Linux sandbox (§4); cgroups; `pre-build-hook`; `--stdio` serving a chroot store (concern 16); the differential test; the NixOS module | 4 more tests pass (G6); the builder-contract probes are byte-identical to the C++ daemon; the nixpkgs differential sample has identical narHashes (§8); ekabuildd replaces nix-daemon on a dev machine |
| **M3c: dynamic** | Dynamic derivations, text-hashed outputs, `builder-rpc-v0` (`SubmitStore`), recursive Nix (Decision 14, RFC 203) | The last 11 tests pass (G7) |

The roadmap's exit criterion for M3 ("rebuild of a NixOS system closure matches C++ narHashes") becomes M3b's exit. Recommendation: split as above. M3a unblocks real use (eval with IFD, `nix-build`, CI without a sandbox); M3b is the security-critical part and deserves its own review.

**Test groups.** There are 108 `M3:` xfails today (107 at M2a close; recount when work starts).

| Group | Tests | Needs |
|---|---|---|
| G1 core IA builds and CLI | main: `simple build build-dry build-delete nix-build dependencies symlinks multiple-outputs readfile-context filter-source formatter cli-characterisation repl nix-shell shell import-from-derivation export nar-access path-from-hash-part why-depends binary-cache-compression compression-levels make-content-addressed fetchClosure signing nix-copy-ssh nix-copy-ssh-ng build-remote-with-mounted-ssh-ng`; `libstoreconsumer`; all 14 `flakes/*` | Scheduler, IA registration, logs |
| G2 builder contract | `build-cores pass-as-file structured-attrs placeholders export-graph check-refs check-reqs output-normalization add-scanning impure-env restricted secure-drv-outputs logging post-hook` | §2.4 env, output checks, hooks |
| G3 FODs and builtins | `fixed`, `git-hashing/fixed`, `fetchurl tarball nix-channel user-envs nix-profile remote-store` | FOD registration, `builtin:{fetchurl,buildenv,unpack-channel}` |
| G4 CA and impure | `ca/*` except `recursive` (18), `ca-old-daemon impure-derivations` | Resolution, realisations, masked hashing |
| G5 GC after builds | `gc gc-closure gc-concurrent gc-runtime nix-collect-garbage-d delete-no-keep selfref-gc optimise-store` | Also **M2b** GC wiring |
| G6 (M3b) | `fixed-slow-vs-bad` (passes `sandbox true`), `build-remote-trustless-should-{fail-0,pass-2,pass-3}` (remote `nix-daemon --stdio` on a relocated chroot store, which forces the sandbox, `nix:src/libstore/unix/build/unix-derivation-builder.cc:1078-1085`) | §4, chroot-store `--stdio` |
| G7 (M3c) | `dyn-drv/*` (9), `recursive`, `ca/recursive` | §2.6 |

**Deferred out of M3 entirely.**
- **The build hook and `builders`.** Remote builds become executors in M5 (Decision 6, OR §4.4). None of the 108 tests needs a daemon-side hook: `build-remote-*` drive the hook from the *client* on a local `--store`, and already pass.
- `external-builders` (skipped through the daemon; implemented later, Decision 42 (g), concern 410), `uid-range` (§4.6), Darwin/FreeBSD (Decision 4), and background `min-free` GC (`gc-auto` is skipped through the daemon).

**DECISION NEEDED (D6): `builders` in M3.**
- Options: (a) ignore a daemon or trusted-client `builders` with a warning and build locally; (b) port the `nix __build-remote` hook protocol (BE §7.3) as a stopgap.
- **Recommend (a).** (b) is throwaway work with known deadlock and trust defects (BE §7.9). Users with remote builders keep the C++ daemon until M5.

## 2. Derivation model

### 2.1 Where it lives

- **`ekabuild-core::derivation`** (new module; pure, upstream-exact, no I/O):
  - types: `Derivation<Inputs>`, where inputs are either `DerivedPathMap` (full) or a `StorePathSet` (`BasicDerivation`); `DerivationOutput` = `InputAddressed{path} | CAFixed{ca} | CAFloating{method, algo} | Deferred | Impure{method, algo}`; `DerivationType` with `isSandboxed`/`isFixed`/`isImpure` (`nix:src/libstore/derivations.cc:26-83,166-226`);
  - ATerm parse and print, byte-exact, including the dynamic-derivation `inputDrvs` form and the Windows-store-dir variant (`nix:src/libstore/derivation/aterm.cc`);
  - JSON parse and print (`nix:src/libstore/derivation/json.cc`). The daemon needs JSON only for tooling and golden parity (the store holds ATerm; `BuildDerivation` uses the wire `BasicDerivation`), so it is the lowest priority here;
  - masked hashing, upstream's renamed `hashDerivationModulo` (`nix:src/libstore/derivation/masked.cc:140-271`): `hashInput` gives `DrvHash | CaOutputHashes | Deferred`; the fixed-output pre-image `fixed:out:<method:algo>:<base16>:<path>`; `fullyMaskDerivation` blanks the output paths in `outputs` and in their env vars;
  - output paths: `makeOutputPath` from the masked hash, `fillInOutputPaths`, and `checkInvariants`, which closes concern 19 (`nix:src/libstore/derivations.cc:340-460,564-625`);
  - placeholders: `hashPlaceholder(out) = "/" + nix32(sha256("nix-output:" + out))` (`derivations.cc:269-275`); `DownstreamPlaceholder::{unknownCaOutput, unknownDerivation}.render()` (`nix:src/libstore/downstream-placeholder.cc:7-45`);
  - `DerivationOptions` parsed from env or structured attrs (BE §2.6, `nix:src/libstore/derivation/options.cc:155-353`); `StructuredAttrs` plus the `.attrs.json`/`.attrs.sh` renderers (`nix:src/libstore/derivation/structured-attrs.cc:41-215`);
  - resolution: `shouldResolve` and `tryResolve` with placeholder rewriting (`nix:src/libstore/derivation/resolution.cc:24-125`).

  Golden data comes from `$EKABUILD_NIX_SRC/src/libstore-tests/data/derivation/{*.drv,*.json,ca,ia,masked,try-resolve,invariants}`, read at test time.
- **`outputHashMode`** maps to `ContentAddressMethod` (already in core): `flat` (a regular, non-executable file, `derivation-builder-impl.cc:388-396`), `recursive` (NAR), `text`, and `git` (needs git tree hashing; add `ekabuild-nar::git`).
- **New crate `ekabuild-build`** holds everything that touches files or processes: env construction, the build directory, the local executor, log capture, output registration and builtins. `ekabuild-sched` stays free of I/O (§3).

### 2.2 Builder environment (in `ekabuild-build::env`)

- Reproduce `initEnv` exactly, in assignment order: `PATH HOME NIX_STORE NIX_BUILD_CORES` <drv env> `NIX_BUILD_TOP TMPDIR TEMPDIR TMP TEMP PWD NIX_OUTPUT_CHECKED` <impure vars> `NIX_LOG_FD TERM [NIX_REMOTE]` (BE §2.4, `nix:src/libstore/unix/build/unix-derivation-builder.cc:572-664`).
- Apply `inputRewrites` to args, env and the contents of extra files.
- `DesugaredEnv` covers `passAsFile` (`.attr-<nix32(sha256(name))>`), `exportReferencesGraph`, and structured mode (only `NIX_ATTRS_{SH,JSON}_FILE`) (`nix:src/libstore/build/derivation-env-desugar.cc:20-60`).
- `.attrs.json` must be byte-identical to nlohmann's `dump()`: sorted keys, compact, the same string escaping and number formatting. Gate this with a property test against upstream's test data plus differential probes. Risk: float formatting.
- Scratch paths (BE §2.3): the real path when sandboxed; `makeFallbackPath` for floating CA and for unsandboxed builds of present outputs (`unix-derivation-builder.cc:277-331,1002-1024`).

## 3. Scheduler (`ekabuild-sched`) and the executor seam

### 3.1 Goal graph

There is one graph per daemon, shared by all sessions. Nodes are deduplicated by key and are `Shared` futures with an *interest set* of requests. A node is cancelled only when its last interested request detaches: a non-keep-going sibling failure, or a client disconnect.

| Node | Key | Upstream analogue | Job |
|---|---|---|---|
| `PathNode` | `StorePath` | `StoreObjectSubstitutionGoal` | Valid? Otherwise substitute through the `Substitution` service (the M2b `ekabuild-subst` behind a trait), or `NoSubstituters` |
| `OutputNode` | `(drvPath, output)` | `DerivationGoal` | Valid ⇒ `AlreadyValid`; then substitute if `allowSubstitutes`; then resolve; then realise inputs; then `BuildNode` (`nix:src/libstore/build/derivation-goal.cc:46-382`) |
| `TrampolineNode` | `(SingleDerivedPath, OutputsSpec)` | `DerivationTrampolineGoal` | Obtain the `.drv` (substitute or build it: dynamic, M3c); fan out; aggregate status by the minimum over `Built < Substituted < AlreadyValid < ResolvesToAlreadyValid` (`derivation-trampoline-goal.cc:169-237`) |
| `ResolveNode`, `TraceNode` | drvPath, `DrvOutput` | resolution and build-trace goals | CA: learn input output paths from the build trace without fetching contents |
| `BuildNode` | `(drvPath, BuildMode)` | `DerivationBuildingGoal` | Local capability check → admission → `Executor::run` → registration → post-build hook. `bmCheck` and `bmRepair` never share with `bmNormal` |

**Per-request semantics on shared nodes:**
- `keep-going` decides only whether *this request* detaches from its other nodes on the first failure (`NoSubstituters` never counts, `nix:src/libstore/build/goal.cc:172-218`).
- `fallback`: a substitution failure other than `NoSubstituters` gives requests with `fallback = false` `TransientFailure` with upstream's exact message (`derivation-goal.cc:137-147`). The node still builds if any interested request has `fallback = true`.
- `max-jobs = 0`: the request contributes no local executor. If no interested request allows one, the result is `InputRejected` with the exact "local builds are disabled (max-jobs = 0)" text (`nix:src/libstore/build/derivation-building-goal.cc:430-476`, tested in `build.sh:294-300`). This matches the code, not the docs, for `preferLocalBuild` (BE §0.8).
- Timeouts are the most permissive among current requesters (0 = unlimited), re-evaluated when one detaches.
- Results: cancelled goals are omitted from `BuildPathsWithResults` (`entry-points.cc:105-115`). A single failure re-throws its `BuildError`; several give "build of … failed" (`entry-points.cc:56-81`).

**Locks.** Output locks are in memory, keyed by the output path (and the final CA path), and the graph wakes waiters immediately instead of polling every `build-poll-interval`. No `.lock` files are written: in `owner`/`isolated` mode the fence (Decision 18) excludes C++ writers, and `guest` mode refuses builds (concern 22). The "someone beat us to it" re-check after taking a lock is kept (`derivation-building-goal.cc:671-685`), as is deleting present-but-invalid outputs.

**Temp roots.** The scheduler holds its own root set (drvs, known outputs, input closures of running builds) registered with the M2b GC registry, so GC never collects a live build's inputs.

### 3.2 Token pool (Decision 22)

- `TokenPool { slots: max-jobs, cpu: build-cpus }`, daemon-wide. `build-cpus` is a new ekabuild setting, default `nproc` honouring the cgroup `cpu.max`.
- Admission order: priority classes (requests blocking an evaluation, i.e. IFD, first; then interactive; then batch), then the longest remaining dependency chain, then FIFO with aging. `actBuildWaiting` carries a "why not placed" text (waiting for a slot, for CPU tokens, or for a lock).
- The slot is held through output registration, as upstream (`nix:src/libstore/build/derivation-building-goal.cc:613-621`), and released before the post-build hook (Decision 38, concern 245; this replaces the original plan of releasing it at builder exit, which let the next build start before a registration failure such as an FOD hash mismatch was known). Upstream also holds the slot through the hook; ekabuild does not, so that a hook which builds through the daemon (`nix copy $DRV_PATH^*`) cannot wait for the daemon-wide slot its own build holds. That is the remaining divergence; the request still waits for the hook. A failed build keeps its slot until the failure has reached the goals waiting for it and, without `keep-going`, cancelled the others, as upstream releases the slot only behind its posted notifications (`goal.cc:88-96`): `ekabuild-sched` latches every grant (`Grant::latched`) and passes the latch along the failure (`graph.rs` "Slot holds"); a hold let go of frees the slot only once the tasks of the cancelled goals have stopped (an abort takes effect only at a task's next yield).
- **Request shares (Decision 40 (c), replaces Decision 28).** A client's `max-jobs` N (the fixed `SetOptions` field, trusted or not, as upstream applies it for every client, `nix:src/libstore/daemon.cc:241`; the overrides-map entry only from trusted clients) is its request's share of the local pool: at most N of the builds attributed to the request run at once (N ≤ the daemon's `max-jobs`; `auto` and requests without a client value use the daemon's), and when requests contend for slots a free slot goes, within a priority class, to the waiter whose request has the lowest `used / N` (weighted fair share), then by rank and FIFO. A shared node is charged to the interested request below its N with the lowest `used / N` (ties: larger N, then older request) until its slot is released. `-j0` contributes no local executor (above). Remote machines keep only their own `max-jobs`; nested (recursive-Nix) admissions and speculative runs are not charged.
- `max-substitution-jobs` is a separate daemon-wide semaphore, already in `ekabuild-subst`.

**DECISION NEEDED (D4): what `cores` a builder gets.** The effective request `cores` is already clamped by `ekabuild-config` (`min(client, daemon)`, 0 = all). `build-cores.sh` requires `--cores 4` ⇒ `NIX_BUILD_CORES=4`, and `--cores 0` ⇒ a value > 0.
- (a) **Static**, as upstream: `NIX_BUILD_CORES` = effective cores; the pool limits only jobs. Simple, but oversubscribes (`max-jobs × cores`).
- (b) **Dynamic share at admission**: the build reserves `w = min(effective cores or build-cpus, max(1, free_cpu / (1 + ready builds waiting)))` tokens and gets `NIX_BUILD_CORES = w`. No oversubscription; a lone build still gets everything.
- (c) (b) plus a GNU make jobserver FIFO (`MAKEFLAGS=--jobserver-auth=fifo:…`, bind-mounted) so builds can borrow idle tokens dynamically. This changes the exact env contract, and stdenv's explicit `-j` overrides it anyway.
- **Recommend (b) now, (c) as an opt-in setting later.** The `jobserver` crate is cached, but a FIFO with N bytes needs no crate.
- *Clarified 2026-12-30 (user):* (c) is **opt-in per derivation**, not a change for every build. `NIX_BUILD_CORES` stays (b)'s rough share, the heuristic that keeps most builds from oversubscribing; only builds that opt in draw tokens from the jobserver. The daemon must not put `MAKEFLAGS=--jobserver-auth=…` into every builder's environment: GNU make honours an inherited jobserver even without `-j`, which would parallelise builds that run make serially on purpose (`enableParallelBuilding = false`). So the FIFO is bind-mounted and its path exposed (e.g. `NIX_JOBSERVER_FIFO`) only for a derivation that asks for it, and the derivation's setup hook sets `MAKEFLAGS` and drops its own `-j`. Builds that do not opt in see exactly today's environment. One FIFO per build, topped up from and drained back to the daemon-wide pool, with every token reclaimed when the build's cgroup exits (the lost-token concern of NixOS/nix#14556). Behind a daemon setting that is off by default.
- *Abandoned 2026-12-31 (user):* (c) will not be built. `NIX_BUILD_CORES` from (b)'s dynamic share is the whole contract; no jobserver FIFO, opt-in or otherwise.

### 3.3 Executor trait (the seam for M5)

```rust
pub trait Executor: Send + Sync + 'static {
    fn id(&self) -> ExecutorId;
    /// system/features/trust-class eligibility (Decision 7); Err carries the InputRejected detail.
    fn eligible(&self, job: &JobShape) -> Result<(), Rejection>;
    fn pool(&self) -> &TokenPool;                       // local: max-jobs/build-cpus; remote: its slots
    /// Inputs are valid locally; a remote executor stages them. Dropping the future kills the build.
    fn run(&self, job: BuildJob, grant: Grant, events: EventSink) -> BoxFuture<'static, RunOutcome>;
}
pub enum BuildEvent { Started { machine: String }, Log(Bytes), Phase(String), Json(LogJson), Waiting(String) }
pub enum RunOutcome { Registered(Vec<OutputInfo>, BuildTimings), Failed(BuildFailure, BuildTimings), Lost(String) }
```

- The **scheduler, not the executor**, owns the log sink, `max-silent-time`, `timeout`, `max-build-log-size` and the `log-lines` tail. Remote executors in M5 then get identical enforcement (OR §5), and "logs always stream home" (Decision 8) falls out.
- `LocalExecutor` (in `ekabuild-build`) registers its outputs itself. A remote executor's `Registered` comes from signature-checked copy-back. `Lost` is retried; it never reaches clients.
- `JobShape` = (system, required features, `preferLocalBuild`, trust needs, closure size), the placement input from OR §6(a). In M3 there is one executor, so placement is trivial.

## 4. The unprivileged Linux sandbox (`ekabuild-sandbox`, M3b)

### 4.1 Model: mirror upstream's non-root single-user sandbox

Upstream without build users (a non-root daemon or single-user mode) does the following (`nix:src/libstore/linux/build/linux-derivation-builder.cc:497-506,572-748`):
1. A helper `clone`s the builder with `CLONE_NEWUSER|NEWPID|NEWNS|NEWIPC|NEWUTS` (plus `NEWNET` iff `isSandboxed`).
2. The parent writes `uid_map = "1000 <own uid> 1"`, `setgroups = deny`, `gid_map = "100 <own gid> 1"`.
3. The child, root-capable in its userns, builds the chroot and execs as 1000/100, losing its capabilities at `execve`.

ekabuild does exactly this. Every build runs as the daemon's uid mapped to **1000/100**, in its **own** user, mount, PID, IPC, UTS and (non-FOD) network namespaces.

### 4.2 Process structure: no `fork` in the tokio process, no `pre_exec`

`unshare(CLONE_NEWUSER)` fails with `EINVAL` in a multithreaded process, and `fork` in one is unsound. So the daemon only ever calls `std::process::Command` (safe) on a small single-threaded binary, `ekabuild-sandbox`, which unshares *itself*:

**Stage 1** (`ekabuild-sandbox`, host uid D):
1. stdin is a pipe carrying the `SandboxSpec` (serde JSON: mounts, env, args, flags); stdout/stderr are the PTY slave.
2. The daemon has already written the stage-1 pid into the build's cgroup (if any) before sending the spec.
3. `PR_SET_PDEATHSIG(SIGKILL)`, then `unshare(USER|NS|PID|IPC|UTS|CGROUP[|NET])`.
4. Write its own `setgroups = deny`, `uid_map = 1000 D 1`, `gid_map = 100 G 1`. An unprivileged process may map one id onto its own euid; this is what `unshare --map-user` does. The result is uid 1000 inside, with full capabilities in the new userns.
5. Raise the needed capabilities to inheritable+ambient (rustix `set_capabilities`, `configure_capability_in_ambient_set`), so they survive the next `execve` although the uid is not 0.
6. Spawn stage 2 (`/proc/self/exe --stage2`) with `Command`. It becomes **PID 1** of the new PID namespace.
7. Wait for it, then relay its exit: same exit code, or re-raise the same signal on itself. The daemon sees the builder's real status.

**Stage 2** (PID 1, uid 1000/gid 100, ambient capabilities):
1. `setsid`; bring up `lo` over an rtnetlink socket (raw `RTM_NEWLINK` bytes through rustix; this replaces the `SIOCSIFFLAGS` ioctl, `:756-771`); hostname `localhost`, domainname `(none)`.
2. Mounts, as in `enterChroot` (BE §3.4):
   - make `/` rprivate;
   - bind the chroot root;
   - bind every input-closure path read-only and nosuid (rustix `mount_bind` plus `mount_remount(BIND|RDONLY|NOSUID)`), using `openat2(RESOLVE_BENEATH|NO_SYMLINKS)` for every target (CVE-2026-39860 class);
   - bind `/dev/{full,null,random,tty,urandom,zero}` and `/dev/kvm` (when the `kvm` feature is set and the device exists), and the `/dev/fd` and `/dev/std*` symlinks;
   - a fresh `proc`; a `tmpfs` on `/dev/shm` with `sandbox-dev-shm-size`; a `devpts newinstance` with the `ptmx` symlink;
   - `sandbox-paths`, `extra-sandbox-paths` and `pre-build-hook` paths (an optional `?` suffix, closure of in-store sources);
   - FODs and impure derivations also get the `/etc/{resolv.conf,services,hosts,nsswitch.conf}` and CA-bundle handling;
   - `chmod /etc 0555`; `pivot_root`, `chroot`, detach the old root.
3. Clear the ambient set. The `execve` then drops every capability, exactly as upstream's builder ends up.
4. Apply `PR_SET_NO_NEW_PRIVS` (unless `allow-new-privileges`), the seccomp filter (§4.4), Landlock `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` best-effort (the cached `landlock` 0.4.7 crate supports scopes), personality `ADDR_NO_RANDOMIZE` (plus `PER_LINUX32` for i686 on x86_64), `RLIMIT_CORE = 0` and `umask 022`.
5. Write `"\2\n"` to the PTY; setup errors go out as `"\1"` plus the message, keeping upstream's protocol (BE §8.1 item 5).
6. `CommandExt::exec(builder)`: `arg0 = basename`, cleared env, cwd `/build`, stdin `/dev/null`, stdout = stderr = PTY. Every fd the helper opened is `CLOEXEC`.

What this buys:
- The builder is PID 1, as upstream's.
- `/proc/self/uid_map` reads `1000 D 1`, as upstream's single-user mode.
- **Killing stage 1 kills the whole build**: PDEATHSIG kills stage 2, and the death of PID 1 tears down the PID namespace. That is reliable teardown without cgroups.
- `sandbox = false` and `relaxed` builds use the same binary in "no-namespaces" mode. That mode does only step 4 of stage 2 before exec, as upstream does (BE §3.10).

**Host-side layout** (daemon, all through dirfds):
- `build-dir` (default `<state>/builds`) with 0700 daemon-owned parents (CVE-2024-38531); `topTmpDir = nix-<pid>-<n>`; `/build` bound from `topTmpDir/build`.
- The chroot in `<realStore>/<drvhash>-<name>.drv.chroot/root`, so outputs `rename` out (`nix:src/libstore/unix/build/chroot.cc:12-76`).
- The daemon writes `/etc/passwd` and `/etc/group` (uid 1000/gid 100, home `/build`), `/etc/hosts` and the `/nix/store` dir (01775) before stage 1 starts.
- Cleanup: `chmod 0000` before deletion (BE §3.11).

### 4.3 `unsafe` (Decision 24)

Everything above is safe Rust through rustix (`pivot_root`, `chroot`, mount, fsopen, `openpt`, capabilities, `setsid`, `sethostname`, pidfd) except three syscalls:
- rustix 1.1 makes `unshare` `unsafe` (`unshare_unsafe`, because of `CLONE_FILES`; the safe one is deprecated);
- rustix has no `personality`;
- nothing cached installs a seccomp filter: `seccompiler` and `libseccomp` are not in the offline cache. `seccompiler` would also kill i686 builds, because it cannot add the secondary x86/x32 arches upstream adds (BE §3.6).

**DECISION NEEDED (D2): `unsafe` for sandbox entry.**
- (a) **Extend Decision 24** with a second narrow category: "syscalls of the single-threaded sandbox helper", in `ekabuild-sys::sandbox`, about 60 lines with `SAFETY` comments:
  - `unshare(flags)`, asserting that `CLONE_FILES` and `CLONE_VM` are absent;
  - `personality(u32)`;
  - `seccomp(SECCOMP_SET_MODE_FILTER, &sock_fprog)` over a `&[SockFilter]` built by an in-house, safe, multi-arch BPF generator in `ekabuild-sandbox`.
- (b) Use the cached `nix` 0.29 crate for `unshare`/`personality` (safe API, but a second large syscall crate) and still extend Decision 24 for the seccomp install only.
- (c) No new `unsafe`: deprecated rustix `unshare`, `nix` for `personality`, and **no seccomp**. That forces `filter-syscalls = false`, which diverges from the builder contract (setuid `chmod` and xattr calls behave differently).
- **Recommend (a).** It is the smallest audited surface, adds no dependency, and keeps the builder contract exact. The `unsafe` is confined to a crate that the daemon only uses from a single-threaded exec'd process.

### 4.4 Seccomp, network, cgroups, settings

- **Seccomp** does not need root. Installing a filter needs `NO_NEW_PRIVS` *or* `CAP_SYS_ADMIN` in the caller's userns; upstream sets NNP (`linux-derivation-builder.cc:108-208`). The rules, exactly:
  - deny `chmod`/`fchmod`/`fchmodat`/`fchmodat2` with `S_ISUID|S_ISGID` with `EPERM`;
  - `{,l,f}{get,set,list}xattr` return `ENOTSUP`;
  - add the native arch plus x86/x32 on x86_64, and arm on aarch64.
- **Network:**
  - IA and floating CA get a private netns with `lo` only;
  - FODs and impure derivations share the host netns in upstream (BE §3.7). An unprivileged daemon can give each FOD its own netns plus rootless `pasta` (PM §2.3).
  - **DECISION NEEDED (D5):** (a) host netns plus Landlock scope (parity; the differential test stays simple); (b) `pasta` per FOD by default. **Recommend:** a `fod-network = host | pasta` setting, default `host` in M3b, flipped to `pasta` once the differential sample is green with it.
- **cgroups**, if the daemon's cgroup is delegated (systemd `Delegate=yes`, `DelegateSubgroup=supervisor`):
  - one cgroup per build;
  - `cgroup.kill` for teardown, with pidfd waits instead of `sleep_for` back-off;
  - `cpu.stat` into `BuildResult.cpuUser`/`cpuSystem`; `memory.peak` for active builds; an optional `memory.max`.
  - Without delegation: PID-namespace teardown, and process-group kill for unsandboxed builds; warn once.
  - `CLONE_INTO_CGROUP` is not available through `Command`; the daemon writes the stage-1 pid before releasing it, which is equivalent for us.
  - *Implemented (M3b, 2026-12-24):* with `use-cgroups = true` (the NixOS module's default), `ekabuild-build::cgroup`; the optional limit is the ekabuild setting `build-memory-max`. Divergences and the builds-root layout: concern 97.
- **Settings:**
  - `sandbox = true | relaxed | false` and `__noChroot`, per upstream's table (BE §3.1);
  - a relocated store forces the sandbox;
  - `sandbox-build-dir`, `sandbox-paths`, `allowed-impure-host-deps`, `sandbox-dev-shm-size`, `filter-syscalls`, `allow-new-privileges`;
  - the default `/bin/sh` comes from a build-time `EKABUILD_SANDBOX_SHELL`, like `SANDBOX_SHELL`.
- **Kernel probe at startup:**
  - checks: userns, mounting `proc` inside it (fails in Docker and with Ubuntu's AppArmor restriction), mount and PID namespaces, Landlock ABI, cgroup delegation;
  - the result is shown in `QueryActiveBuilds`/status;
  - `sandbox-fallback` keeps upstream's meaning (`unix-derivation-builder.cc:1088-1105`).
  - **DECISION NEEDED (D7):** a silent fallback contradicts research recommendation C.15 ("fail loudly"). Options: keep upstream's default `true` with a loud startup and per-build warning, or default `false`. **Recommend** the upstream default plus warnings, because NixOS and CI configs assume it.

### 4.5 What is impossible without root or subuids, and the behaviour then

| Upstream root feature | Unprivileged ekabuild |
|---|---|
| Per-build host uid (`nixbld*`, `auto-allocate-uids`) | **All builds share the daemon uid** (as 1000 inside). Concurrent builds are isolated by namespaces only: separate PID, mount, IPC and net namespaces, so they cannot see or signal each other, and inputs are read-only binds. **A sandbox escape (a kernel bug) yields the store owner**, where upstream's root mode yields only `nixbld`. Landlock, seccomp and NNP narrow this; they do not close it |
| `chown` of outputs to the daemon | Not needed: outputs are already owned by the daemon uid. The upstream check "owned by the build uid" becomes "owned by the daemon uid". Hard-linking inputs into outputs fails with `EXDEV` across the read-only bind mounts |
| Drop supplementary groups (`setgroups(0)`) | `EPERM`, which upstream tolerates when `require-drop-supplementary-groups = false` (the default for non-root). The daemon user's groups (e.g. `kvm`) stay effective in builds. Document: run the daemon with only the groups builds may have |
| `uid-range` system feature (65536 ids, root in the sandbox) | Unavailable. It is removed from the default `system-features`, so such derivations get `InputRejected` |
| Multi-user isolation between clients | Client trust is unchanged (the acceptor stays in the init userns, PM §1.2). But one client's build can, through a sandbox escape, tamper with another client's outputs |
| `keep-failed` dirs readable by the requesting user | Upstream chmods them 0755; we do the same, under a traversable `build-dir`. Files are owned by the daemon uid, not by the client |

**DECISION NEEDED (D3): build-uid isolation in M3.**
- (a) single uid as above, upstream single-user parity;
- (b) mode C: per-build subuids via the setuid `newuidmap`, spawned with `Command`. Stage 1 maps `{0 → D, 1000 → subuid(slot)}`; after the build a short process in that userns `fchown`s the outputs back to D. This gives real uid separation between builds, but needs `/etc/subuid` and a canonicalise-in-userns step;
- (c) the root `ekabuild-privhelper` (model B), which Decision 23 defers.
- **Recommend (a) for M3b's exit, with a `UidBroker` trait in `ekabuild-build` (implementations `SingleUid`, later `NewUidMap` and `PrivHelper`). Do (b) as the first M3b follow-up, before recommending ekabuild on shared multi-user machines.**

## 5. Output registration (`ekabuild-build::register`)

**Order, per build:**
1. The builder exits (or is killed); wait for the PID namespace and cgroup to be empty. No build process may survive registration.
2. **Pass 1, per output** (`openat2` beneath, no symlinks), in one walk:
   - `lstat` checks: missing gives `OutputRejected` "builder for '%s' failed to produce output path…"; group- or world-writable or a foreign owner gives "suspicious ownership or permission" (`derivation-builder-impl.cc:160-240`);
   - **canonicalise in place**: mode 0444/0555, mtime 1 with `AT_SYMLINK_NOFOLLOW`, xattrs and ACLs removed except `ignored-acls` (`nix:src/libstore/posix-fs-canonicalise.cc:20-200`). A `scopeguard` canonicalises on failure paths too (CVE-2025-52992);
   - stream the NAR serialisation through a **reference scanner** over the hash parts of the input closure ∪ the scratch outputs (`nix:src/libstore/references.cc:42-104`, the same 32-char nix32 window semantics on the NAR byte stream), unless `unsafeDiscardReferences`;
   - for floating CA, the same stream feeds `MaskedHashSink(algo, scratchHashPart)` (`references.cc:105-130`, including the #15837 position fix; this also fixes concern 18's masking gap for adds).
   - The scanner records *which files* contain each hash. That is the CAS-aware part: rewrites only touch those files.
3. Topologically sort the outputs by inter-output references; a cycle gives `OutputRejected` with upstream's text (`:245-273`).
4. **Per output, in order** (BE §4.1 second pass):
   - IA with `scratch ≠ final` (unsandboxed only): rewrite the hash in the recorded files (in place, temp-and-rename per file), then re-canonicalise;
   - floating CA: compute the final path with `makeFromCA`; if it differs, rewrite self-references in the recorded files;
   - FOD and impure: compare against the fixed hash. A mismatch gives `HashMismatch` (sent as `OutputRejected`) with the exact SRI message, **and the output is still registered under its real CA path** (`:631-660`); references in an FOD give the same error.
   - Git-method outputs are hashed with `ekabuild-nar::git`.
5. **Move:**
   - sandboxed outputs are `rename`d from `<chroot>/root/nix/store` into the store dir; they are on the same filesystem, so nothing is copied;
   - **FOD and impure outputs are not renamed**: they are ingested into the CAS and then *materialised from the CAS* (verify-then-publish). That copy is upstream's fd-smuggling defence (CVE-2024-27297, `:445-464`) and costs nothing extra here, because the CAS ingest reads the files anyway.
6. **Ingest in place, then one commit.** This needs a new `ekabuild-store` API:

   ```rust
   /// Ingest an already canonical, already materialised tree at <store>/<path>
   /// into the CAS (blobs fsynced, no metadata), returning narHash/narSize; `tap`
   /// sees the NAR stream (reference scan / masked hash for the 1-pass case).
   fn ingest_in_place(&self, path: &StorePath, tap: Option<&mut dyn NarTap>) -> Result<Ingested>;
   /// One transaction: all outputs valid + materialised, deriver, sigs, CA, realisations.
   fn commit_outputs(&self, outs: Vec<(ValidPathInfo, Ingested)>, realisations: Vec<Realisation>) -> Result<()>;
   ```

   - For a sandboxed IA output (the common case), passes 1 and 6 merge: canonicalise first, then one read of each file computes SHA-256, BLAKE3 and chunks, and scans for references.
   - "Valid ⇒ materialised" holds because the tree is in place before the commit. A crash before the commit leaves a present-but-invalid path, which the next build deletes (upstream behaviour) and GC removes.
7. `checkOutputs` (`nix:src/libstore/build/derivation-check.cc:82-260`):
   - unknown or misnamed output;
   - `checkCAOutput`;
   - `maxSize`/`maxClosureSize` over the not-yet-registered infos;
   - `allowed`/`disallowed` `References`/`Requisites`, with `ignoreSelfRefs` for the legacy top-level form;
   - exact messages.
8. Sign with `secret-key-files`; register realisations for CA outputs under the **resolved** drv path only (BE §4.1 item 3); back-fill realisations for valid static outputs.

**`--check` (`bmCheck`):**
- Build to scratch, compare narHashes, register nothing.
- On a mismatch with `keep-failed` or `run-diff-hook`, move the output to `<path>.check` (unregistered), run `diff-hook`, and return `NotDeterministic` with upstream's messages (`derivation-builder-impl.cc:36-71,582-626`).
- If the hashes match and the old info was not `ultimate`, mark it ultimate and re-sign.

**Repair (`bmRepair`, trusted only):**
- First try the CAS: if the path's CAS objects verify, re-materialise without rebuilding. This is a CAS win that upstream cannot have.
- Otherwise rebuild and `replaceValidPath`.

**`keep-failed`:** keep `topTmpDir` (0755, as upstream). Failed partial outputs are **deleted**, not moved into the real store as upstream does (BE §9.2 item 12). This is an accepted divergence; record it in `concerns.md`.

## 6. Logs and activities

**Capture.** The PTY comes from rustix `openpt`/`grantpt`/`unlockpt`/`ptsname` (safe), in raw mode. The daemon reads the master asynchronously; the PTY also gives builders back-pressure.

**`BuildLog` semantics** (`nix:src/libstore/build/build-log.cc:11-54`):
- `\r` handling; lines starting with `@nix ` are parsed with `trusted = false`. Only `setPhase` (becomes `resSetPhase`), `msg`, and `start`/`stop`/`result` for `actFileTransfer` are honoured (`nix:src/libutil/logging.cc:440-519`);
- every other line becomes `resBuildLogLine` and enters the `log-lines` tail used by the "Cannot build … Last n log lines" message (`derivation-building-goal.cc:1335-1366`).

**Activities per request**, through `ekabuild-wire`'s `Logger`, with upstream's verbosity filtering (`nix:src/libstore/daemon.cc:103-190`):
- `actRealise` (`setExpected`), `actBuilds` (`resProgress [done, expected, running, failed]`), `actCopyPaths`;
- per build, `actBuild` with fields `[drvPath, "", 1, 1]` and text "building '%s'", "checking outputs of '%s'" or "repairing outputs of '%s'";
- `actBuildWaiting` (slot, tokens, lock, resolution notice `[drv, resolvedDrv]`);
- `actPostBuildHook`/`resPostBuildLogLine`;
- `actSubstitute` with child `actCopyPath`/`actFileTransfer` from M2b.
- A build shared by several requests **fans out** its events to each attached session. A late joiner gets `actBuild` start and subsequent lines (no replay).

**Storage.**
- `<logDir>/drvs/xx/<rest>.bz2`, streaming bzip2 (the cached pure-Rust `bzip2` 0.6, as M2a's `AddBuildLog`), on a blocking thread, never on the async loop.
- Files 0644 and opened `O_NOFOLLOW` (upstream follows symlinks, a FIXME).
- `keep-build-log` and `compress-build-log` are honoured. C++ `nix log` reads these files directly, so the layout is load-bearing.

**Limits.** `max-build-log-size` counts raw bytes (`LogLimitExceeded`, "%s killed after writing more than %d bytes of log output"); `max-silent-time` and `timeout` give `TimedOut` "timed out after N seconds" (`goal.cc:12-16`). Both are enforced by the scheduler's event consumer (§3.3), which then drops the run future, killing stage 1.

**`QueryActiveBuilds` (op 48)** is filled from the scheduler: drv, start, pid, cgroup stats, waiting reason. Concern 10 still applies.

## 7. Hooks

| Hook | Milestone | Behaviour |
|---|---|---|
| `post-build-hook` | **M3a** (`post-hook`, `ca/post-hook`) | Exact env: daemon env plus `DRV_PATH`, `OUT_PATHS` (sorted, space-separated), `NIX_CONFIG`. stdin `/dev/null`; output streamed as `resPostBuildLogLine`; runs as the daemon user, also in check mode, never for substitutions. A failure aborts the request with a plain `Error`, after the outputs are registered (`derivation-building-goal.cc:281-327`). Improvement: the build slot is released before the hook (after registration, Decision 38), while the request still waits |
| `diff-hook` (`run-diff-hook`) | **M3a**, with `--check` | Args `(path, path.check, drvPath, tmpDir)`, cwd `/`; failure only logged. Runs as the daemon uid (the build uid, here) |
| `pre-build-hook` | **M3b** | `argv = [drvPath, chrootRoot]`; parses the `extra-sandbox-paths` block (`unix-derivation-builder.cc:441-467`). Meaningless without a chroot |

## 8. Test plan

1. **Unit / golden (`cargo test`):**
   - derivation ATerm/JSON round-trips, masked hashes, output paths, `checkInvariants`, `tryResolve`, placeholders, all from `$EKABUILD_NIX_SRC/src/libstore-tests/data/derivation/**`;
   - `.attrs.sh`/`.attrs.json` renderers;
   - reference scanner property tests against a naive search;
   - `MaskedHashSink` vectors;
   - the seccomp BPF generator (decode and check against an interpreter);
   - token pool and graph semantics with a fake `Executor` (keep-going, fallback, cancellation on detach, shared nodes, `max-jobs = 0`, timeouts and log limits);
   - output-check messages.
2. **Integration (`ekabuild-build/tests`, Linux only, skipped when userns is unavailable):**
   - real builds of tiny drvs through `ekabuild-sandbox` with busybox: env dump, uid/gid, `/proc/self/uid_map`, mounts, hostname, PID 1, `lo` only, `chmod +s` gives `EPERM`, `setxattr` gives `ENOTSUP`, read-only inputs, FOD network;
   - crash and kill tests: kill stage 1 mid-build ⇒ no surviving process; daemon SIGKILL during registration ⇒ store invariants hold (extend the M1 crash loop).
3. **Conformance:**
   - M3a: flip the G1–G5 entries in `expectations.toml` to `pass`;
   - the harness sets a daemon-wide `max-jobs ≥ 2`: a client's `--max-jobs 2` is only a share of the daemon-wide value (Decisions 22, 40 (c); `fixed-slow-vs-bad.sh:47` relies on two concurrent builds), so a test daemon at the default of 1 would deadlock it;
   - M3b: G6; M3c: G7.
4. **CVE regressions** (conformance-testing phases 4–5): rows for CVE-2024-27297, 2024-38531, 2025-46415, 2025-46416, 2025-52991/2/3, 2026-39860 and 2026-64846 (M3c), as small hostile drvs in a NixOS VM test.
5. **Differential test** (new `ekabuild-difftest`, M3b exit):
   - The same `.drv`s are built by the C++ daemon of the pin and by ekabuildd. Both run **unprivileged** (C++ as single-user/`nix-nswrapper`-free, so both map to 1000/100), with `sandbox = true`, fixed `cores`, `substitute = false` and the same `sandbox-paths`.
   - Corpus:
     - (a) **builder-contract probes**: one drv per contract item (env and order, `/build`, passwd/group/hosts, `/dev`, `/proc/self/{uid_map,status}` capability lines, personality, rlimits, umask, fds, PTY `isatty`, seccomp and xattr errnos). The output must be **byte-identical**;
     - (b) a nixpkgs sample: the stdenv bootstrap chain plus ~200 leaf packages. Output narHashes must be identical outside a checked-in known-non-reproducible list;
       *as run for the M3b exit (2026-12-24):* `conformance/difftest/nixpkgs-sample.nix`, leaf packages of the flake's nixpkgs built on fresh relocated stores with their inputs substituted from cache.nixos.org, not the bootstrap chain (`nix run .#difftest-nixpkgs`, concern 99);
     - (c) error cases: hash mismatch, output checks, timeouts, log limit. Status, message and exit code must match.
   - The same harness later drives M5 executors.

## 9. Milestone plan

### 9.1 Crates

| Crate | Change |
|---|---|
| `ekabuild-core` | `derivation` module (§2.1) |
| `ekabuild-nar` | `git` tree hashing; NAR serialisation from a dirfd walk with a tap |
| `ekabuild-store` | `ingest_in_place`, `commit_outputs`, CAS-first repair, present-but-invalid recovery |
| `ekabuild-sched` | Graph, token pool, `Executor` trait, request semantics; no I/O, tokio only |
| **`ekabuild-build`** (new) | Env and desugaring, build dir, `LocalExecutor`, PTY/`BuildLog`/log files, registration, hooks, `UidBroker` |
| `ekabuild-sandbox` | Binary with stages 1 and 2, `SandboxSpec`, seccomp generator, netlink `lo`, Landlock (`landlock` 0.4.7, cached) |
| `ekabuild-builtins` (new bin) | `builtin:fetchurl` (reuses `ekabuild-subst::transfer`, xz/bz2 decoders), `buildenv`, `unpack-channel` (in-house ustar reader; `tar` is not cached). Exec'd *as the builder* inside the same sandbox, so builtins get identical isolation; never keeps its temp dir (netrc) |
| `ekabuild-sys` | `sandbox` module if D2 (a) |
| `ekabuildd` | Build ops, real `QueryMissing`, activities, op 48, scheduler wiring, settings |
| `ekabuild-config` | `build-cpus`, `fod-network`, the sandbox settings, `system-features` defaults without `uid-range` |

No new external crates: rustix gains the `thread`, `mount`, `pty` and `termios` features; `landlock` and `enumflags2` are cached.

### 9.2 Work packages

Each package has an exclusive file-ownership boundary.

| WP | Owner files | Depends on | Notes |
|---|---|---|---|
| **WP1** derivation model | `crates/ekabuild-core/src/derivation/**` | — | Publish the types on day 1 so WP2, WP4 and WP5 can start |
| **WP2** env and options | `crates/ekabuild-build/src/env/**` | WP1 types | Includes the attrs renderers' byte-exactness |
| **WP3** sandbox helper | `crates/ekabuild-sandbox/**`, `crates/ekabuild-sys/src/sandbox.rs` | D2 | Independent; testable with a hand-written spec. No-namespace mode first (M3a), then full (M3b) |
| **WP4** registration | `crates/ekabuild-build/src/register/**`, `crates/ekabuild-nar/src/{git,tap}.rs` | WP1 | Scanner, canonicaliser, rewrite, CA, checks |
| **WP4s** store API | `crates/ekabuild-store/src/{ingest,store}.rs` (new fns only) | **M2b agent done with ekabuild-store** | Coordinate; the only cross-boundary package |
| **WP5** scheduler | `crates/ekabuild-sched/**` | WP1 types | Fake executor for tests |
| **WP6** local executor and logs | `crates/ekabuild-build/src/{local,log,builddir,hooks}.rs` | WP2, WP3, WP4 | PTY, BuildLog, bz2, timeouts plumbing |
| **WP7** daemon integration | `crates/ekabuildd/src/build_ops.rs` (new), small edits in `session.rs` | WP5, WP6, **M2b wiring merged** | Activities, `QueryMissing`, op 48, settings |
| **WP8** builtins | `crates/ekabuild-builtins/**` | WP3 spec | |
| **WP9** harness | `conformance/**`, `nix/**`, `crates/ekabuild-difftest/**` | — | Probes drvs, expectations, VM tests |
| **WP10** (M3c) | dyn-drv/`SubmitStore`/recursive in `ekabuild-sched` and `ekabuild-build` | M3a | Recursive Nix reuses the session code over a `RestrictedStore` view on `<build>/.nix-socket` |

**Order.**
1. WP1, WP3 (no-namespace mode), WP5 and WP9 in parallel.
2. Then WP2, WP4, WP8 and, once M2b releases the crates, WP4s.
3. Then WP6, then WP7, which reaches the M3a gate.
4. M3b: WP3 full sandbox, cgroups, chroot-store `--stdio`, then the difftest.
5. M3c: WP10.

### 9.3 Risks

| Risk | Mitigation |
|---|---|
| Concurrent M2b edits to `ekabuildd` and `ekabuild-store` | WP4s and WP7 start only after M2b wiring merges; until then WP4/WP6 code against a `trait OutputSink` |
| Builder-contract drift (env order, `.attrs.json` formatting, `/etc` contents) silently breaks reproducibility | Probe drvs byte-diffed against C++ (§8 item 5a) in CI from the first sandbox commit |
| Kernel/distro variance (AppArmor userns, Docker masked `/proc`, missing delegation) | Startup probe, precise errors, `sandbox-fallback` warnings, a CI matrix including an Ubuntu 24.04 VM |
| Sandbox escape ⇒ store owner (§4.5) | Landlock, seccomp, NNP now; D3 (b) subuids next; document clearly |
| Ingest CPU on every output delays the next build | Single-pass IA path. The slot is held through registration, as upstream (Decision 38: releasing it at builder exit let the next build start before a registration failure was known, concern 245), and released before the post-build hook |
| Shared nodes with different per-request options (timeouts, fallback) | Explicit rules in §3.1, unit-tested |
| M3 scope creep (orchestrator, pasta, jobserver) | Behind settings; the gates in §1 are the definition of done |

## 10. Decisions needed (summary)

| # | Question | Recommendation |
|---|---|---|
| D1 | Split M3 | M3a builds (conformance, unsandboxed), M3b sandbox (dogfood, difftest), M3c dynamic/recursive |
| D2 | `unsafe` for `unshare`/`personality`/seccomp install | Extend Decision 24 with a narrow "sandbox helper syscalls" category in `ekabuild-sys::sandbox` (~60 lines) |
| D3 | Build-uid isolation | Single uid (upstream single-user parity) for M3b, behind a `UidBroker` seam; subuid via `newuidmap` as the first follow-up; privhelper stays deferred |
| D4 | `NIX_BUILD_CORES` and the token pool | Dynamic share at admission; jobserver FIFO abandoned (2026-12-31) |
| D5 | FOD network | `fod-network = host` (parity) in M3b, switch to `pasta` after the difftest |
| D6 | `builders` / build hook in M3 | Not supported (warn); remote executors in M5 |
| D7 | `sandbox-fallback` default | Keep upstream's `true`, with loud startup and per-build warnings |
