# Upstream NixOS/nix: build execution, sandboxing, scheduling, remote builds

Research input for **ekabuild** (a Rust rewrite of `nix-daemon`, with the C++ CLI and evaluator kept as clients).

- **Scope.** This report covers build execution: scheduling and parallelism, sandboxing on Linux, macOS and FreeBSD, build users and isolation, remote builds, CA/dynamic/impure derivations, recursive Nix, logs and progress, resource limits, and hooks.
  - Store, protocol, GC and substitution are covered by another agent. They appear here only where they touch building.
- **Snapshot.** 2026-12-21. The upstream clone at `/tmp/ekabuild-src/nix` is commit `2984107c`, version `2.37.0` pre-release. Release notes from 2.24 to 2.36, plus `rl-next`, were checked to mark items as already solved.
- **Engagement** is written as `c` = comments and `r` = reactions. Dates are YYYY-MM.
- **Verdicts:**
  - **Adopt**: design ekabuild this way.
  - **Consider**: worth evaluating.
  - **Avoid / lesson**: what not to do.
  - **Solved (vX)**: already fixed or landed upstream in that version, so ekabuild must match or exceed it.

---

## 1. Top recommendations

These are the highest-leverage items, ordered roughly by how much they should shape the daemon's architecture.

1. **Use a daemon-owned build root and operate on it through handles only.** Adopt.
   - Make builds stage under a 0700 directory owned by the daemon user (upstream default since 2.30: `/nix/var/nix/builds`). Give each build a short, predictable name with no derivation name in it.
   - Do every host-side operation on build trees (create, chown, copy-out, delete) through dirfds using `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)`, `unlinkat` with relative names, and `O_NOFOLLOW`. Never use absolute paths.
   - Four of the last nine build CVEs were path-versus-handle TOCTOU bugs: CVE-2024-38531, CVE-2025-46415, CVE-2025-52991 and CVE-2026-39860.
   - Rust's `cap-std`/`rustix` make this the natural default.
   - See §2, [#13839](https://github.com/NixOS/nix/pull/13839) and [#13462](https://github.com/NixOS/nix/issues/13462).
2. **Treat fixed-output derivations (FODs) as hostile and give them a private network namespace.** Adopt.
   - Upstream FODs still share the host network namespace, so abstract Unix sockets remain a channel for passing file descriptors. That is the root of CVE-2024-27297, CVE-2025-46416 and part of CVE-2026-39860.
   - The fix is a per-build netns plus userspace networking: pasta, as Lix already does; upstream's [#15959](https://github.com/NixOS/nix/pull/15959) is still open.
   - Use Landlock `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` on kernel 6.12 and later as defence in depth. Upstream applies it best-effort.
   - Make both the default, with a documented opt-out.
3. **Ingest outputs through a private staging area and verify before publishing.** Adopt.
   - Copy or move outputs out of the build tree from fds into a store-owner-only temp directory. Run hash and reference checks and canonicalise permissions there. Only then `rename` into place.
   - This pattern is the fix for CVE-2026-39860 (the FOD `.tmp` copy had been inside the chroot) and CVE-2026-110450 (repair-mode unpacking happened in place).
   - It must also cover the failure path; see CVE-2025-52992, where permissions were not fixed on failed builds.
4. **Supervise processes with pidfds and cgroups, not with pipe EOF.** Adopt.
   - Build termination is "builder exited **and** log pipe closed", with a timeout on whichever comes second.
   - Kill the whole cgroup (`cgroup.kill`) and reap before destroying it.
   - Set `PR_SET_PDEATHSIG` **after** setuid/setgid.
   - Upstream bugs fixed or still open here:
     - [#2176](https://github.com/NixOS/nix/issues/2176): builder randomly SIGKILLed (c27).
     - [#8232](https://github.com/NixOS/nix/issues/8232): Darwin builds that fork background processes never finish.
     - [#10289](https://github.com/NixOS/nix/issues/10289): the log tail is lost.
     - [#15193](https://github.com/NixOS/nix/pull/15193): runaway builders after SIGKILL.
     - [#13135](https://github.com/NixOS/nix/pull/13135): zombies block cgroup removal.
     - [#5207](https://github.com/NixOS/nix/issues/5207): build directories not cleaned up (c19/r29).
5. **Give every build its own cgroup v2 node with delegated controllers.** Adopt.
   - The daemon sits in a leaf cgroup. Build cgroups are siblings, named after the derivation hash, with `cpu/memory/io/pids` enabled.
   - Report peak memory, IO and OOM kills in `BuildResult`.
   - Allow per-build `memory.max`/`memory.high` from config and derivation hints.
   - Upstream got there piecemeal ([#9675](https://github.com/NixOS/nix/issues/9675), [#11412](https://github.com/NixOS/nix/pull/11412), [#16024](https://github.com/NixOS/nix/pull/16024), [#16516](https://github.com/NixOS/nix/pull/16516), [#16744](https://github.com/NixOS/nix/pull/16744)). Stats ([#16680](https://github.com/NixOS/nix/pull/16680)) and limits ([#7388](https://github.com/NixOS/nix/pull/7388), closed) are still missing.
6. **Make the scheduler resource-aware instead of `max-jobs × cores`.** Adopt (structural).
   - The most persistent scheduling complaint is oversubscription.
     - The worst case is n² threads ([#11760](https://github.com/NixOS/nix/issues/11760)).
     - Load-limit attempts have been open since 2022 ([#7091](https://github.com/NixOS/nix/issues/7091), filed by jonringer; [#6855](https://github.com/NixOS/nix/pull/6855); [#11143](https://github.com/NixOS/nix/pull/11143), c20/r22).
     - There is a GNU make jobserver proof of concept ([#14556](https://github.com/NixOS/nix/pull/14556)).
     - Consumable resources such as RAM and GPUs have been requested since 2018 ([#2307](https://github.com/NixOS/nix/issues/2307), [#6467](https://github.com/NixOS/nix/issues/6467), [#14466](https://github.com/NixOS/nix/pull/14466)).
     - Users want per-resource concurrency caps ([#12454](https://github.com/NixOS/nix/issues/12454)) and niceness/priority ([#11088](https://github.com/NixOS/nix/issues/11088) r23, [#3020](https://github.com/NixOS/nix/issues/3020)).
   - Design one global token pool, served as a jobserver fifo to builders, plus memory admission control fed by cgroup stats, consumable features, and client-propagated priority.
7. **Run one scheduler over local and remote machines.** Adopt (structural).
   - Upstream routes remote builds through a separate "build hook" process with its own locks, which produces several long-standing bugs:
     - The local machine cannot take a speed factor and remote builds starve it ([#2457](https://github.com/NixOS/nix/issues/2457) r31, [#2589](https://github.com/NixOS/nix/issues/2589)).
     - Using localhost or a cyclic set of builders deadlocks ([#2029](https://github.com/NixOS/nix/issues/2029), [#10740](https://github.com/NixOS/nix/issues/10740)).
     - `--rebuild` ignores builders ([#10451](https://github.com/NixOS/nix/issues/10451) c21/r21).
     - The upload lock is held too long ([#11083](https://github.com/NixOS/nix/issues/11083)).
     - Every build reconnects ([#8499](https://github.com/NixOS/nix/issues/8499) r19).
   - Upstream is now folding the hook into libstore ([#1221](https://github.com/NixOS/nix/issues/1221), [#15542](https://github.com/NixOS/nix/pull/15542), [#16587](https://github.com/NixOS/nix/pull/16587), [#16894](https://github.com/NixOS/nix/pull/16894)).
   - Build ekabuild without a hook. Use a pool of persistent connections, treat "local" as a machine entry, and keep per-machine queues.
8. **Say why a build was not placed, and show what is running.** Adopt.
   - Record structured decline reasons per machine: system, features, offline, busy, auth, trust.
   - Provide a `ps`-like listing of active builds with uid, cgroup, CPU and RAM.
   - Tag log events with the machine they came from.
   - Upstream evidence: [#1572](https://github.com/NixOS/nix/issues/1572), [#3927](https://github.com/NixOS/nix/pull/3927), [#6263](https://github.com/NixOS/nix/issues/6263) r17, [#7511](https://github.com/NixOS/nix/issues/7511), [#15979](https://github.com/NixOS/nix/pull/15979) `nix ps` r23, [#15599](https://github.com/NixOS/nix/pull/15599).
9. **Spawn processes without fork-without-exec.** Adopt.
   - Upstream moved daemon workers to self-exec in 2.36 ([#16659](https://github.com/NixOS/nix/pull/16659)). The reasons were shared ASLR across workers, fork-unsafe macOS frameworks ([#15857](https://github.com/NixOS/nix/issues/15857)) and the `OBJC_DISABLE_INITIALIZE_FORK_SAFETY` hack.
   - Upstream still calls `vfork` for builders, and maintainers call that "unsafe to the point of absurdity" ([#16119](https://github.com/NixOS/nix/issues/16119)).
   - For ekabuild:
     - Use `clone3`/`posix_spawn`, or a small single-threaded zygote/helper that sets up namespaces.
     - Never allocate between fork and exec.
     - Keep the daemon off libexpr.
10. **Support several build-user models and fail loudly.** Adopt.
    - Support static `nixbld` users, auto-allocated UID ranges in a user namespace (upstream's experimental `auto-allocate-uids`/`uid-range`), and an unprivileged daemon using subuid/subgid with `newuidmap` (upstream `nix-nswrapper`, [#15183](https://github.com/NixOS/nix/pull/15183), 2.34).
    - Error clearly when user namespaces are unavailable instead of silently degrading ([#14914](https://github.com/NixOS/nix/issues/14914), [#16186](https://github.com/NixOS/nix/issues/16186)).
    - Give non-sandboxed builds a real passwd entry ([#9761](https://github.com/NixOS/nix/issues/9761), [#15822](https://github.com/NixOS/nix/pull/15822)).
11. **Build the sandbox with modern Linux primitives.** Adopt.
    - Use the fd-based mount API (`open_tree`/`move_mount`, [#15955](https://github.com/NixOS/nix/pull/15955), 2.35) and validate `sandbox-paths` strictly.
    - The seccomp policy must deny:
      - setuid/setgid creation, including `fchmodat2` ([#10501](https://github.com/NixOS/nix/pull/10501), [#10585](https://github.com/NixOS/nix/issues/10585));
      - xattr calls, including `listxattr` ([#15743](https://github.com/NixOS/nix/pull/15743));
      - `syslog`/dmesg ([#8802](https://github.com/NixOS/nix/issues/8802), still open).
    - Use the correct BPF arch under emulation ([#15153](https://github.com/NixOS/nix/issues/15153)).
    - Generate the policy from data and test it against every `SCMP_ARCH_*`.
12. **Treat macOS as a first-class security target.** Adopt.
    - Generate SBPL profiles structurally and handle the 64 KiB object limit by design:
      - [#4119](https://github.com/NixOS/nix/issues/4119) (c51/r31), [#12570](https://github.com/NixOS/nix/pull/12570), [#16613](https://github.com/NixOS/nix/issues/16613).
      - CVE-2026-110451, where chunking logic gave builds whole-FS access.
    - Run built-in builders inside the sandbox (CVE-2024-51481).
    - Assert in CI that builds never run as uid 0 (CVE-2025-53819).
    - Reject daemon peers whose LOCAL_PEERCRED gid is the build group (CVE-2026-110453).
    - Clean up SysV IPC objects ([#12548](https://github.com/NixOS/nix/issues/12548)).
    - Keep socket paths short ([#13462](https://github.com/NixOS/nix/issues/13462)).
13. **Make the log pipeline lossless and backpressure-safe.** Adopt.
    - Never drop the tail ([#10289](https://github.com/NixOS/nix/issues/10289)).
    - Write post-build check failures and FOD hash mismatches into the stored log ([#13509](https://github.com/NixOS/nix/issues/13509), [#8173](https://github.com/NixOS/nix/pull/8173)).
    - Rate-limit progress events per activity ([#16369](https://github.com/NixOS/nix/pull/16369), reverted).
    - Forward client and builder messages asynchronously ([#16666](https://github.com/NixOS/nix/pull/16666): the daemon and client deadlock on full buffers).
    - Version the JSON log schema and allow a side-channel file ([#13003](https://github.com/NixOS/nix/pull/13003), `json-log-path`, 2.30).
    - Harden the parser against builder-crafted `@nix` lines (2.36, [#16784](https://github.com/NixOS/nix/pull/16784)).
14. **Treat hooks as async, bounded, fd-fed and least-privileged.** Adopt.
    - post-build-hook became async in 2.35 ([#15451](https://github.com/NixOS/nix/pull/15451)). It is bounded by `max-jobs`, and dependents still wait for it.
    - Hooks should receive the actual (resolved) derivation and the output info as JSON on fds ([#16413](https://github.com/NixOS/nix/pull/16413), [#13036](https://github.com/NixOS/nix/issues/13036)).
    - Never run hooks in a mount namespace where the store is writable ([#16247](https://github.com/NixOS/nix/pull/16247), 2.36).
    - Close all extra fds.
15. **Verify everything a client asks the daemon to record.** Adopt (shared with the store agent).
    - Build-trace/realisation entries need signatures from a trusted key ([#11393](https://github.com/NixOS/nix/issues/11393), GHSA-jm6c, [#16256](https://github.com/NixOS/nix/pull/16256)).
    - Never honour repair mode for untrusted clients (CVE-2026-110450).
16. **Design CA and dynamic derivations around shallow build traces and a builder RPC.** Consider (align with RFC 203).
    - Key build traces by `.drv` store path ([#12464](https://github.com/NixOS/nix/pull/12464), 2.35). Keep them shallow, with resolved derivations only.
    - Builders submit outputs through a restricted RPC instead of having the daemon rewrite hashes (`builder-rpc-v0`, [#15793](https://github.com/NixOS/nix/pull/15793), 2.36).
    - The RPC wire format is still undecided (daemon subset vs Varlink vs line-oriented text; [#15810](https://github.com/NixOS/nix/issues/15810), [#13768](https://github.com/NixOS/nix/pull/13768)). ekabuild can help shape it.
17. **Ship a minimal builder socket, not full recursive Nix.** Avoid / lesson.
    - Recursive Nix has never stabilised:
      - [#13](https://github.com/NixOS/nix/issues/13) has been open since 2012 (r66).
      - It deadlocks ([#4216](https://github.com/NixOS/nix/issues/4216)).
      - It had thread-safety bugs (fixed in 2.35).
      - It had a sandbox-escape TOCTOU (CVE-2026-64846).
    - A narrowly scoped `addToStore`/`submitOutput`/`addDerivation` socket ([#8602](https://github.com/NixOS/nix/issues/8602)) gives most of the value.
18. **Make cancellation and failure UX first-class.** Consider.
    - First Ctrl-C drains (no new builds start) and the second one aborts ([#10559](https://github.com/NixOS/nix/issues/10559)).
    - `--keep-going` must survive setup errors ([#8321](https://github.com/NixOS/nix/issues/8321)).
    - Opt-in failed-build caching ([#4127](https://github.com/NixOS/nix/issues/4127)).
    - A diagnostic output that survives failure ([#16322](https://github.com/NixOS/nix/issues/16322)).
    - `--keep-failed` for remote builds, returning a tarball ([#9338](https://github.com/NixOS/nix/issues/9338) r11).
    - Cooperative kill of a specific build ([#13813](https://github.com/NixOS/nix/pull/13813)).
19. **Offer a pluggable "executor" interface.** Consider.
    - Upstream added `external-builders` (JSON-described builds handed to a helper such as QEMU; [#14145](https://github.com/NixOS/nix/pull/14145), 2.32, experimental).
    - People want transparent VM builders ([#8604](https://github.com/NixOS/nix/issues/8604)) and "builder stores" to replace the build hook ([#15533](https://github.com/NixOS/nix/issues/15533)).
    - In Rust: local-namespace, macOS-seatbelt, FreeBSD-jail, VM and remote become implementations of one trait. Cancellation must be part of that trait.
20. **Add cheap built-in derivations that skip sandbox setup.** Consider.
    - Candidates are `builtin:write-file` and system-agnostic trivial builders ([#14011](https://github.com/NixOS/nix/issues/14011), [#6697](https://github.com/NixOS/nix/issues/6697) r30).
    - They remove most of the per-derivation sandbox overhead that has been a complaint since [#179](https://github.com/NixOS/nix/issues/179) (c100).

---

## 2. Security lessons

All are upstream advisories at github.com/NixOS/nix/security/advisories, or the June 2025 coordinated disclosure. Pure store or evaluator advisories are listed briefly for completeness.

| ID | Published | Area | What broke | Fix (versions) | Lesson for a Rust daemon |
|---|---|---|---|---|---|
| CVE-2024-27297 / GHSA-2ffj-w4mj-pg37 (medium) | 2024-03 | Linux FOD | A FOD could pass fds of its output to another process (host, or another FOD) over **abstract Unix sockets**, then modify the output after Nix registered it valid. | 2.3.18, 2.18.2, 2.19.4, 2.20.5. The FOD output is copied to a fresh location before registration. | A chroot does not isolate abstract sockets; only a network namespace does. Assume builders keep fds after exit. Register a copy you made, not the inode they touched. |
| CVE-2024-38531 / GHSA-q82p-44mg-mgh5 (low) | 2024-06 | Build dir | The builder could change permissions on its build dir (under world-accessible `$TMPDIR`). Combined with no or ineffective seccomp, a setuid binary placed there let a local user hijack later builds. | 2.18.4 to 2.23.1 and 2.24. The build dir is nested in a daemon-owned 0700 parent. `build-dir` setting added ([#10312](https://github.com/NixOS/nix/pull/10312)). | Wrap every build dir in a parent the builder cannot chmod. Never stage in shared `/tmp`. |
| CVE-2024-45593 / GHSA-h4vv-h3jq-v493 (critical) | 2024-09 | NAR unpack | A crafted NAR could write to arbitrary locations (2.24.0 to 2.24.5). | 2.24.6 | Store agent's area. Also relevant to output ingestion: unpack via dirfds only. |
| CVE-2024-47174 / GHSA-6fjr-mq49-mm2c (medium) | 2024-09 | `builtin:fetchurl` | The built-in FOD fetcher did not verify TLS, so netrc or impure-env credentials could leak, and hash-TOFU flows were open to MITM. | 2.18.8, 2.24.8 ([#11585](https://github.com/NixOS/nix/pull/11585)). CA bundles are passed into the sandbox ([#11610](https://github.com/NixOS/nix/pull/11610)). | Built-in builders get the same TLS and credential policy as the daemon. No "convenience" bypasses. |
| CVE-2024-51481 / GHSA-wf4c-57rh-9pjg (low) | 2024-10 | macOS | Built-in builders ran **outside** the macOS sandbox as `nixbld`. | 2.18.9 to 2.24.10. Switched from `sandbox-exec` to in-process `libsandbox`. | Every builder type, built-ins included, goes through the same confinement path. Test it. |
| CVE-2025-46415 (low) | 2025-06 | Build dir deletion | A recursive delete mixed absolute and relative names (`unlinkat(dirfd, "/abs/…")`), so swapping a directory mid-delete redirected deletion. | 2.24.15, 2.26.4, 2.28.4, 2.29.1 (joint Nix/Lix/Guix disclosure) | Use relative names with dirfds, and use types that prevent mixing them (`cap-std::Dir`). |
| CVE-2025-46416 (low) | 2025-06 | Isolation | A builder could smuggle out an fd to a setuid program and gain the build user's privileges. Researchers found seccomp bypasses. | Same versions. The known vectors are mitigated; the advisory says "the abstract socket is still a weak link". Lix closes it only with pasta or the LSM. | Fds leaving the sandbox are the core threat. Put FODs in their own netns. Validate fds the daemon receives. |
| CVE-2025-52991 (low) | 2025-06 | Build dir | Build directories in a world-writable `/tmp` let users pre-seed or replace them. | Same versions, then the `build-dir` default changed to `/nix/var/nix/builds` (2.30). | A daemon-only build root is the default. Warn if it is tmpfs with a wrong mode. |
| CVE-2025-52992 (low) | 2025-06 | Failure path | Permissions were not canonicalised when a build **failed**, so content stayed modifiable from outside. | Same versions. Lix reverted its fix over a correctness bug. | Make cleanup and canonicalisation run on every exit path, for example with a RAII guard. Test failures as hard as successes. |
| CVE-2025-52993 (medium) | 2025-06 | chown race | A race let the daemon chown arbitrary files to the build uid. | Same versions | Only `fchown` handles you opened with `O_NOFOLLOW`. Never chown by path. |
| CVE-2025-53819 / GHSA-qc7j-jgf3-qmhg (high) | 2025-07 | macOS | In 2.30.0, macOS builds **ran as root**. A privilege-drop regression came in with the FreeBSD-prep refactor ([#13281](https://github.com/NixOS/nix/pull/13281)). | 2.30.1 | Platform refactors need a per-OS CI assertion that the builder's uid and gid are not 0 and supplementary groups are dropped. |
| CVE-2026-39860 / GHSA-g3g9-5vj6-r3gj (critical) | 2026-04 | FOD output copy | The fix for CVE-2024-27297 placed its temporary copy **inside the build chroot**. A builder-created symlink there made the root daemon overwrite arbitrary files. | 2.28.6 to 2.34.5. The temp copy moved to a store-private directory; Landlock abstract-socket scoping added on kernel 6.12 and later. | Security fixes can themselves add path-following bugs. Treat the host-side path into any builder-writable tree as hostile (`RESOLVE_BENEATH`, `O_NOFOLLOW`). |
| GHSA-vh5x-56v6-4368 (high, no CVE) | 2026-05 | NAR parser and coroutines | Unbounded recursion on a **coroutine stack without a guard page** could overflow into the heap of the root daemon. | 2.28.7 to 2.34.7: depth limit of 64, guard pages, name and symlink length bounds, cap of 64 crashed workers. | Rust helps, but async recursion and custom stacks still need explicit depth limits and guard pages. Rate-limit crashing workers. |
| CVE-2026-44029 / GHSA-gr92 (medium) | 2026-05 | Archive unpack | Absolute paths in archives escaped the extraction root (`nix-prefetch-url --unpack`, `builtin:unpack-channel`). | 2.28.7 to 2.34.7 | Built-in builders that unpack must use beneath-resolution. Sandboxing `builtin:*` contained the impact. |
| CVE-2026-64846 / GHSA-6h4g (low) | 2026-07 | recursive-nix | A TOCTOU let a builder make the daemon truncate or create files outside the sandbox. | 2.35.0 only; experimental features are not backported. | Keep the builder RPC surface tiny. Anything that takes paths from builders must resolve beneath a handle. |
| GHSA-jm6c-h95p-6qhj (medium, no CVE) | 2026-08 | CA derivations | `RegisterDrvOutput` from untrusted clients was accepted without signature checks, so realisations could be poisoned ([#11393](https://github.com/NixOS/nix/issues/11393), open since 2024-08). | master only, [#16256](https://github.com/NixOS/nix/pull/16256). Not backported because the feature is experimental. | Experimental features still run inside a root daemon. Gate unsigned trust-map writes to trusted users from day one. |
| CVE-2026-110450 / GHSA-jwvx (high) | 2026-10 | Daemon add-to-store | Untrusted clients could use the **repair** flag to overwrite store objects. The NAR was unpacked in place and verified only afterwards. | 2.28.8 to 2.35.3 | Verify, then publish. Privileged modes such as repair are trusted-only. (Store agent's area.) |
| CVE-2026-110451 / GHSA-m4vq (medium) | 2026-10 | macOS seatbelt | A logic error in SBPL **chunking** (the workaround for the 64 KiB profile limit) gave builds access to the whole filesystem. | 2.28.8 to 2.35.3. The follow-up regression [#16613](https://github.com/NixOS/nix/issues/16613) hit the size limit again. | Generate policy from a typed model and add tests asserting denied paths stay denied. Size workarounds are security-critical code. |
| CVE-2026-110453 / GHSA-92x5 (low) | 2026-10 | macOS/FreeBSD peer creds | LOCAL_PEERCRED's gid was ignored, so unsandboxed build users could connect to the daemon. | 2.28.8 to 2.35.3 | Reject peers in `build-users-group` on all platforms. Unit-test the peer-credential code per OS. |
| CVE-2026-110452 / GHSA-hf6w (medium) | 2026-10 | Installer | Store contents were owned by the installing user. | Installer fix | Out of scope. Have the daemon check store ownership at startup. |
| CVE-2026-110449 (medium) | 2026-10 | Evaluator | `genList` overflow | — | Out of scope (evaluator). |

**Cross-cutting lessons**

1. The sandbox is officially "not a security boundary", but a root daemon that orchestrates it is one. Every host-side touch of builder-controlled state is privileged code.
2. Most bugs are **path-based TOCTOU**: build dir creation, chown, delete, output copy, recursive-nix and archive unpack. Ban path-based filesystem APIs in daemon code that touches build trees, and enforce it with lints or newtypes.
3. **Fd exfiltration** via abstract sockets, `/proc/self/fd` and setuid binaries is the recurring escalation primitive. The fixes are a netns for every build including FODs, seccomp denying setuid/setgid creation, Landlock scoping, and validating any fd received from builder-reachable sockets.
4. **Failure paths** (failed builds, cancelled builds, hash mismatches) get less testing and recur in advisories (52992, and the [#15874](https://github.com/NixOS/nix/pull/15874) FOD deadlock).
5. **macOS** has no filesystem isolation by default, and its policy language has size limits. That produced four advisories in two years.
6. **Experimental features still run as root.** Disclosure policy did not backport fixes for them (GHSA-jm6c, CVE-2026-64846). ekabuild should not ship experimental surfaces that are reachable from untrusted clients unless they are behind a trusted-only gate.
7. Regressions often come from refactors (CVE-2025-53819, CVE-2026-39860, [#16613](https://github.com/NixOS/nix/issues/16613)). Keep a platform security test suite: uid not 0, no setuid, denied paths, no abstract socket reachability, peer rejection.

---

## 3. Long-standing complaints a rewrite can fix structurally

| Complaint | Evidence | Structural fix in ekabuild |
|---|---|---|
| CPU oversubscription (`max-jobs × cores`, n² threads), no memory awareness, OOM storms on big rebuilds | [#11760](https://github.com/NixOS/nix/issues/11760) r11, [#7091](https://github.com/NixOS/nix/issues/7091), [#11143](https://github.com/NixOS/nix/pull/11143) c20/r22, [#6855](https://github.com/NixOS/nix/pull/6855), [#14556](https://github.com/NixOS/nix/pull/14556), [#15979](https://github.com/NixOS/nix/pull/15979) ("biggest issue … is running out of memory") | A global token pool exported as a GNU-make jobserver fifo, also used to set `NIX_BUILD_CORES`. Memory admission based on cgroup `memory.peak` history per derivation name. Opt-in `memory.high`/`memory.max`. Handle lost tokens by reclaiming them on cgroup exit, which was the PoC reviewer's concern. |
| No priorities, niceness or fairness between clients | [#11088](https://github.com/NixOS/nix/issues/11088) r23, [#3020](https://github.com/NixOS/nix/issues/3020) r12, [#6696](https://github.com/NixOS/nix/issues/6696) | Propagate the client's nice/ioprio value, set `cpu.weight`/`io.weight` per build cgroup, and fair-share across client sessions. |
| Consumable resources (RAM, GPU, KVM slots) | [#2307](https://github.com/NixOS/nix/issues/2307) (2018), [#6467](https://github.com/NixOS/nix/issues/6467), [#14466](https://github.com/NixOS/nix/pull/14466) open, [#12454](https://github.com/NixOS/nix/issues/12454), [#8316](https://github.com/NixOS/nix/issues/8316) | Machine capacities as a map of counted resources. Derivations declare needs as required or suggested. The same model serves local and remote. |
| Local and remote are two schedulers, and the hook is a separate process | [#2457](https://github.com/NixOS/nix/issues/2457) r31, [#2589](https://github.com/NixOS/nix/issues/2589), [#5646](https://github.com/NixOS/nix/issues/5646), [#1118](https://github.com/NixOS/nix/issues/1118), [#10451](https://github.com/NixOS/nix/issues/10451), [#1221](https://github.com/NixOS/nix/issues/1221), [#5025](https://github.com/NixOS/nix/issues/5025), [#15542](https://github.com/NixOS/nix/pull/15542) | A single placement function across machines, with local as a peer that has a speed factor and `preferLocalBuild` as a soft cost. No hook process. |
| Lock-based deadlocks (localhost builder, cyclic builders, CA schema lock, FOD output lock) | [#2029](https://github.com/NixOS/nix/issues/2029), [#10740](https://github.com/NixOS/nix/issues/10740), [#6666](https://github.com/NixOS/nix/issues/6666) c26, [#15874](https://github.com/NixOS/nix/pull/15874), [#15856](https://github.com/NixOS/nix/pull/15856) | One in-memory output-claim table inside the daemon; file locks only for cross-process coordination with legacy tools. Detect cycles by forwarding a build-origin ID so a builder refuses to re-delegate. |
| Scheduler memory and CPU blowup on huge graphs, and the event loop blocked by sandbox setup | [#15611](https://github.com/NixOS/nix/pull/15611) (70k derivations, 20 GB of coroutines), [#16119](https://github.com/NixOS/nix/issues/16119), [#15874](https://github.com/NixOS/nix/pull/15874) | An async runtime (Tokio) with sandbox setup on a blocking pool or helper process. Store goals as compact graph nodes, not heap-heavy coroutine objects. Upstream only just moved to Boost.Asio ([#16902](https://github.com/NixOS/nix/pull/16902), 2026-12). |
| Two sources of truth for "what will be built" (`queryMissing` vs the Worker) | [#15069](https://github.com/NixOS/nix/pull/15069) (maintainer: "a bunch of ill-informed guessing") | Run the real planner in dry-run mode for dry-run and progress totals. |
| Goal lifetime holds locks or users too long; manual release | [#12172](https://github.com/NixOS/nix/issues/12172), [#1804](https://github.com/NixOS/nix/issues/1804)/[#1216](https://github.com/NixOS/nix/issues/1216) (ran out of build users) | Split goals from results. Rust ownership and RAII guards release uids, locks and cgroups deterministically. |
| Process lifecycle (EOF vs exit, orphans, zombies, leftover dirs) | [#2176](https://github.com/NixOS/nix/issues/2176), [#8232](https://github.com/NixOS/nix/issues/8232), [#5207](https://github.com/NixOS/nix/issues/5207) r29, [#13135](https://github.com/NixOS/nix/pull/13135), [#5018](https://github.com/NixOS/nix/issues/5018), [#2803](https://github.com/NixOS/nix/issues/2803) | pidfd plus a cgroup per build, `cgroup.kill`, reset the signal mask and dispositions in the child (SIGPIPE, [#2803](https://github.com/NixOS/nix/issues/2803)), and sweep stale build dirs at daemon startup. |
| Remote-build UX (no reasons, no colours, no keep-failed, silent builds dropped, no keepalive) | [#1572](https://github.com/NixOS/nix/issues/1572), [#4108](https://github.com/NixOS/nix/issues/4108), [#9338](https://github.com/NixOS/nix/issues/9338), [#4427](https://github.com/NixOS/nix/issues/4427), [#8499](https://github.com/NixOS/nix/issues/8499), [#7459](https://github.com/NixOS/nix/issues/7459), [#10136](https://github.com/NixOS/nix/issues/10136), [#3514](https://github.com/NixOS/nix/issues/3514) | Persistent multiplexed connections with keepalive, PTY-faithful log streaming, failure artifacts returned as a tarball, machine health with backoff and circuit breaker. |
| Remote GC races (inputs collected under a running remote build) | [#1970](https://github.com/NixOS/nix/issues/1970) | Remote side registers temp roots for the whole input closure for the build's lifetime. |
| Observability of running builds | [#15979](https://github.com/NixOS/nix/pull/15979) r23, [#16680](https://github.com/NixOS/nix/pull/16680), [#3600](https://github.com/NixOS/nix/pull/3600) (auto-uids broke `nix-top`) | Builds-in-progress API (uid, cgroup, drv, pid tree, CPU, RAM, IO) exposed over the daemon socket and Prometheus. |
| Darwin SBPL size limit | [#4119](https://github.com/NixOS/nix/issues/4119) c51/r31, [#2311](https://github.com/NixOS/nix/issues/2311), [#16613](https://github.com/NixOS/nix/issues/16613) | Typed policy model. Collapse store-path rules to prefix or regex rules. Fail the build early with a clear error. |
| `$HOME=/homeless-shelter` can be created when unsandboxed | [#8313](https://github.com/NixOS/nix/issues/8313) r14, [#11300](https://github.com/NixOS/nix/pull/11300) (merged then reverted in #11366) | Point HOME at an unwritable location inside the sandbox root, or make it a read-only bind; check for leftovers at startup. |

---

## 4. Themes in detail

### 4.1 Linux sandbox

| Item | State | Eng. | Summary | Relevance | Verdict |
|---|---|---|---|---|---|
| [#15955](https://github.com/NixOS/nix/pull/15955) FD-based mount API | merged 2026-06 (2.35) | c5 | `open_tree`/`move_mount` when available. Rejects `.`/`..` and escapes in `sandbox-paths`. | Sandbox construction should be fd-based from the start. | Solved (2.35), Adopt |
| [#10501](https://github.com/NixOS/nix/pull/10501) prohibit setuid/setgid incl. `fchmodat2` | merged 2024-04 | c17 | glibc 2.39 / kernel 6.6 `fchmodat2` bypassed the chmod filter. [#10585](https://github.com/NixOS/nix/issues/10585): libseccomp version skew then broke every build. | Seccomp policy must track new syscalls. Pin the libseccomp table or use raw BPF with tests. | Solved (2.21/2.22 era), Adopt |
| [#15743](https://github.com/NixOS/nix/pull/15743) block `listxattr` | merged (2.35) | — | ENOTSUP for list/get/set/removexattr. Stops host xattrs such as SELinux labels leaking in. | Include in the default filter. | Solved (2.35) |
| [#8802](https://github.com/NixOS/nix/issues/8802) dmesg exposed | open 2023-08 | c1/r5 | `syslog(2)` gives a side channel and sync primitive between builds. | Deny `syslog`; containerd and moby already do. | Adopt |
| [#15153](https://github.com/NixOS/nix/issues/15153) wrong seccomp arch under emulation | open 2026-02 | c4/r5 | qemu-user or apple/container: kernel arch differs from userland. | Derive the filter arch from the kernel (`uname`/`AUDIT_ARCH`) and add the emulated arches. | Adopt |
| [#14914](https://github.com/NixOS/nix/issues/14914) silently no userns if `unprivileged_userns_clone=0` | open 2026-01 | — | Silent degradation. [#15131](https://github.com/NixOS/nix/pull/15131) fixed the gid in `/etc/group` for this case (2.35). | Probe capabilities at startup, log them, and refuse to downgrade silently. | Adopt |
| [#16186](https://github.com/NixOS/nix/issues/16186) non-FOD had network inside Docker | closed 2026-11 | c6 | `sandbox-fallback` silently ran builds unsandboxed. Upstream now warns. | Default `sandbox-fallback=false` for the daemon, with a loud warning otherwise. | Lesson, Adopt |
| [#11004](https://github.com/NixOS/nix/issues/11004) FOD DNS broken with static resolv.conf symlink | closed 2024-10 | c11 | Copying the `/etc/resolv.conf` symlink into the sandbox dangled. | Resolve host files for FODs into copies. Do not bind symlinks. | Solved, lesson |
| [#16583](https://github.com/NixOS/nix/issues/16583) store owned by nobody under uid-range | open 2026-10 | c5 | With `uid-range`, the store appears as `nobody`; ssh refuses to run. Store protection depends on Unix perms. | Map store owner to a sandbox-visible uid read-only (idmapped mounts) instead of overflowuid. | Consider |
| [#13315](https://github.com/NixOS/nix/pull/13315) read-only sandbox-paths mounts | open 2025-06 | r2 | Bind host paths read-only. | Read-only by default; read-write must be explicit. | Adopt |
| [#2522](https://github.com/NixOS/nix/issues/2522) setuid root in sandbox does not work | closed 2026-08 | c37 | Expected given userns. Upstream suggested making `CLONE_NEWUSER` conditional. | Do not weaken userns to support setuid; route such tests to VMs. | Avoid |
| [#873](https://github.com/NixOS/nix/issues/873) fake `/dev/random` | closed 2026-08 | c10 | Rejected as a crypto footgun. | Do not fake entropy. | Avoid |
| [#7571](https://github.com/NixOS/nix/issues/7571) deterministic scheduling (Hermit) | open 2023-01 | c12 | Run flaky builds under a deterministic scheduler. | A possible future executor plugin. | Consider (later) |
| [#11211](https://github.com/NixOS/nix/issues/11211) sandboxed dev shells | open 2024-07 | c3/r4 | Reuse the build sandbox for shells. | Sandbox is a library, so a client could request a "sandboxed shell" session. | Consider |
| [#8258](https://github.com/NixOS/nix/issues/8258) arbitrary impure env vars | open | r2 | `impure-env` (experimental, `ConfigurableImpureEnv`) exists. | Keep it trusted-only; FOD-only. | Solved partially |
| [#10798](https://github.com/NixOS/nix/issues/10798) local store doesn't sanitise build env | open 2024-05 | c4 | Direct (non-daemon) builds differ from daemon builds. | One code path. Always build env from an allowlist. | Adopt |
| [#9559](https://github.com/NixOS/nix/issues/9559) cross-storeDir deps, [#12512](https://github.com/NixOS/nix/pull/12512) chroot store inputs in host store | open / merged (2.27) | c4 | Chroot or diverted stores need correct logical vs real paths. | Keep a "logical storeDir vs real dir" abstraction in sandbox setup (`realStoreDir` in the external-builder JSON). | Adopt |

### 4.2 macOS sandbox

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#4119](https://github.com/NixOS/nix/issues/4119) SBPL "pattern serialization length exceeds 65535" | open 2020-10 | c51/r31 | Large input closures exceed the profile size. [#12570](https://github.com/NixOS/nix/pull/12570) chunked rules (2.27, r25) but not completely ([#2311](https://github.com/NixOS/nix/issues/2311)). | Adopt a typed policy with prefix compaction |
| [#16613](https://github.com/NixOS/nix/issues/16613) rules exceed max length after a security fix | closed 2026-10 | c21 | The CVE-2026-110451 fix regressed the size limit. The maintainer proposes "structured profile generation". | Lesson |
| [#11269](https://github.com/NixOS/nix/issues/11269) cannot bind ports with `__darwinAllowLocalNetworking` | closed 2024-09 | c7 | Fixed in [#11270](https://github.com/NixOS/nix/pull/11270). No network namespace on Darwin, so ports collide. [#11488](https://github.com/NixOS/nix/pull/11488) docs PR open. | Solved; document the security implications |
| [#12548](https://github.com/NixOS/nix/issues/12548) SysV IPC objects leak (postgres tests) | closed 2025-11 | r7 | Cancelled builds leave IPC objects. | Adopt: clean up by uid after each build |
| [#13462](https://github.com/NixOS/nix/issues/13462) socket path limit (104 bytes) worse with `/nix/var/nix/builds` | open 2025-07 | c5 | Lix #913 proposes a short alias. [#13839](https://github.com/NixOS/nix/pull/13839) dropped drv names from dir names. | Adopt: short build-root path on Darwin (`/private/var/nixb/<n>`?) |
| [#10892](https://github.com/NixOS/nix/issues/10892) Sequoia clobbers `_nixbld1-4` | open 2024-06 | c95/r201 | The OS took UIDs in Nix's range; installers fixed it. | Lesson: allocate build UIDs from a configurable, validated range and check at startup that each user resolves |
| [#8232](https://github.com/NixOS/nix/issues/8232) forked background processes keep builds alive | open 2023-04 | c7 | Edolstra "idea approved": wait for EOF **or** exit. | Adopt (Darwin has no cgroups, so use process-group kill plus a uid sweep) |
| [#6065](https://github.com/NixOS/nix/issues/6065) CA derivations fail on aarch64-darwin | open 2022-02 | c10 | Hash rewriting breaks code signatures. [#15638](https://github.com/NixOS/nix/pull/15638) Mach-O re-signing (closed, c28/r22). | Lesson: do not rewrite outputs. Use builder-rpc (RFC 203) |
| CVE-2025-53819, CVE-2024-51481, CVE-2026-110451, CVE-2026-110453 | — | — | See §2. | Adopt per-OS security CI |
| [#471](https://github.com/NixOS/nix/issues/471) intermittent kills when very parallel | closed 2025-07 | c9 | `taskgated` crashes under the Darwin sandbox. | Lesson: Darwin sandbox services are fragile under load; surface the cause clearly |

### 4.3 FreeBSD, Windows, other

| Item | State | Summary | Verdict |
|---|---|---|---|
| [#9968](https://github.com/NixOS/nix/pull/9968) FreeBSD jail sandboxing | merged 2026-03 (2.35; c31/r17) | Jails, on by default; FreeBSD in the installer. A maintainer held it for two years to "de-spaghetti" the platform code first ([#8017](https://github.com/NixOS/nix/pull/8017), [#13281](https://github.com/NixOS/nix/pull/13281)). | Solved (2.35). Adopt a platform trait from day one |
| [#10822](https://github.com/NixOS/nix/issues/10822) derivation building on Windows; [#16347](https://github.com/NixOS/nix/pull/16347) minimal Windows builder | open / merged 2026-08 | Upstream has a minimal unsandboxed Windows builder. | Out of scope for now; the trait should not preclude it |
| [#16381](https://github.com/NixOS/nix/pull/16381) DerivationBuilder no longer needs a `Store`; [#12663](https://github.com/NixOS/nix/pull/12663) separate building from the scheduler (2.28) | merged | Upstream is converging on "builder = executor with params" (`DerivationBuilderParams`). | Adopt the same separation |

### 4.4 Build users, rootless operation, isolation of the daemon itself

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#3600](https://github.com/NixOS/nix/pull/3600) auto UID allocation and cgroups | merged 2022-11 | c38/r19 | `auto-allocate-uids` (UID 872415232+), `uid-range` (65536 uids per build, runs as root in userns, for containers in builds), `use-cgroups`. Still experimental. | Adopt (core feature, not experimental) |
| [#9761](https://github.com/NixOS/nix/issues/9761), [#15822](https://github.com/NixOS/nix/pull/15822) | open | c4, c5 | Auto-uids plus unsandboxed builds run as a uid with no passwd entry; `whoami`/ssh fail in FODs. A maintainer suggests failing outright. | Adopt: refuse the combination, or fall back to static users |
| [#13314](https://github.com/NixOS/nix/pull/13314) supplementary groups with auto-allocate-uids | open 2025-06 | — | KVM group access for VM tests. | Adopt (needed for NixOS tests) |
| [#15183](https://github.com/NixOS/nix/pull/15183) `nix-nswrapper`: build users from subuid/subgid on an unprivileged daemon | merged 2026-02 (2.34) | c3 | `newuidmap`/`newgidmap`; daemon not root. | Adopt (aligns with a hardened Rust daemon) |
| [#15103](https://github.com/NixOS/nix/pull/15103) UIDs via systemd-nsresourced | closed 2026-02 | c4 | Blocked by chown semantics without root; the team wanted a non-systemd solution. | Consider as an optional backend |
| [#789](https://github.com/NixOS/nix/issues/789) rootless daemon; [#5380](https://github.com/NixOS/nix/pull/5380) GC roots via external daemon | open / closed 2026-02 | c18; c29/r26 | Replaced by `nix store roots-daemon` ([#15143](https://github.com/NixOS/nix/pull/15143), 2.34). Root is needed only for root-finding and build users. | Adopt: privilege-separated helpers (roots, uid mapping); main daemon unprivileged |
| [#1705](https://github.com/NixOS/nix/issues/1705) downloads and store ops shouldn't run as root | open 2017 | c7 | Fetching and unpacking as root enlarges the attack surface (see the NAR CVEs). | Adopt: run substitution and unpacking in an unprivileged worker |
| [#3564](https://github.com/NixOS/nix/pull/3564) wait for build users instead of failing | merged 2020 | c16 | — | Solved; tie into the scheduler's token pool |
| [#8074](https://github.com/NixOS/nix/issues/8074) run without an `/etc/passwd` entry | open | c25 | Containers with arbitrary uids. | Adopt: never require a passwd lookup for the daemon's own uid |
| [#2789](https://github.com/NixOS/nix/issues/2789) distributed builds require a trusted remote user | closed 2023-05 | c32/r30 | Trustless remote builds over ssh-ng send the full `.drv` closure rather than a `BasicDerivation` (`build-remote-trustless*` tests). | Solved (≈2.16); keep untrusted remote building |
| [#1734](https://github.com/NixOS/nix/issues/1734) untrusted users offload FOD builds to the client | open 2017 | c11 | Credentials and firewalls live with the client. Related to [#5056](https://github.com/NixOS/nix/issues/5056) and [#9077](https://github.com/NixOS/nix/issues/9077). | Consider: a "client-executed FOD" mode where the client builds and the daemon verifies the hash |
| [#10124](https://github.com/NixOS/nix/issues/10124) pass `SSH_AUTH_SOCK` to the daemon; [#1256](https://github.com/NixOS/nix/issues/1256) | open / closed | r12, r17 | Private fetches in FODs. | Consider (trusted-only, per-build fd passing; never global env) |

### 4.5 Scheduling, parallelism and resource limits

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#11760](https://github.com/NixOS/nix/issues/11760) better `NIX_BUILD_CORES` | open 2024-10 | r11 | n² threads with `enableParallelBuilding`. | Adopt (jobserver) |
| [#7091](https://github.com/NixOS/nix/issues/7091) load-limit (filed by jonringer) / [#6855](https://github.com/NixOS/nix/pull/6855) / [#11143](https://github.com/NixOS/nix/pull/11143) | open since 2022 | c9/r10; c14; c20/r22 | Pass `make -l`. Stalled waiting on maintainer answers. A maintainer prefers cgroups or io_uring-style "pull" models. | Adopt a jobserver plus load as a hint |
| [#14556](https://github.com/NixOS/nix/pull/14556) GNU make jobserver | open WIP 2025-11 | r4 | Reviewer worry: lost tokens from misbehaving builders. | Adopt, with token reclaim on build exit |
| [#14466](https://github.com/NixOS/nix/pull/14466) resource-management experimental feature | open 2025-11 | c10/r8 | Slurm-like counted features for remote machines. A maintainer says the machines format is "pushed to its limit" and wants JSON config. | Adopt (JSON machines config) |
| [#12454](https://github.com/NixOS/nix/issues/12454) per-resource `max-jobs` | open | — | Limit concurrent KVM tests. | Adopt |
| [#11088](https://github.com/NixOS/nix/issues/11088) niceness; [#3020](https://github.com/NixOS/nix/issues/3020) priority | open | r23; r12 | `nice nix build` is meaningless with a daemon. | Adopt (propagate client priority, cgroup weights) |
| [#13402](https://github.com/NixOS/nix/pull/13402) `cores = 0` auto-detects | merged (2.31) | c12 | Previously passed `NIX_BUILD_CORES=0`. | Solved (2.31) |
| [#15611](https://github.com/NixOS/nix/pull/15611) Worker chokes on 70k derivations | merged 2026-03 (2.35) | — | 20 GB of coroutines, thundering-herd wakeups; event loop blocked by sandbox setup. | Lesson, Adopt (efficient graph and async) |
| [#16902](https://github.com/NixOS/nix/pull/16902) Worker/Goal on Boost.Asio | merged 2026-12 | — | Upstream's scheduler rewrite is in flight; "merge and cross fingers". | Lesson: upstream scheduler semantics are in flux; specify ekabuild's own |
| [#16220](https://github.com/NixOS/nix/pull/16220) lost "waiting for slot" wakeups | merged 2026-07 | — | Scheduler liveness bug. | Lesson: model-check or property-test the scheduler |
| [#9077](https://github.com/NixOS/nix/issues/9077) built-in fetching as derivations | open 2023-09 | c21/r30 | Parallel and deferrable fetches; the client "joins" as a builder for credentialed fetches. | Consider (the daemon schedules fetch-derivations; credentials from the client) |
| [#5025](https://github.com/NixOS/nix/issues/5025) / [#5056](https://github.com/NixOS/nix/issues/5056) separate eval, build and store stores; build loop in the client | open | c7/r9; c6 | [#15542](https://github.com/NixOS/nix/pull/15542) did the first step (2026-07). Hosted builders (nixbuild.net) want the scheduling to stay server-side. | Adopt: the daemon schedules; clients may also act as executors |
| [#4127](https://github.com/NixOS/nix/issues/4127) failed-build caching | open | c11/r12 | Removed in Nix 2. | Consider (opt-in, keyed by drv path and machine) |
| [#16736](https://github.com/NixOS/nix/issues/16736) / [#8321](https://github.com/NixOS/nix/issues/8321) keep-going semantics | closed / open | — | Setup errors bypass keep-going. | Adopt (all errors become per-goal failures) |

### 4.6 Remote and distributed builds

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#1221](https://github.com/NixOS/nix/issues/1221) remove the build hook mechanism | open 2017 | c25 | Edolstra: call `remoteStore->buildPaths` directly. Hook users (Slurm) need a replacement. [#15533](https://github.com/NixOS/nix/issues/15533) proposes "builder stores"; [#16587](https://github.com/NixOS/nix/pull/16587)/[#16894](https://github.com/NixOS/nix/pull/16894) do it in-process. Cancellation is the key requirement. | Adopt (no hook); provide a plugin API with cancellation |
| [#4665](https://github.com/NixOS/nix/issues/4665) deprecate legacy `ssh://`; [#16185](https://github.com/NixOS/nix/pull/16185) remove it | open | c16/r21 | Hydra no longer uses it. ssh-ng lacks batched closure queries ([#14998](https://github.com/NixOS/nix/pull/14998) in 2.34, `QueryPathInfos` upcoming). | Adopt ssh-ng only (store agent covers the protocol) |
| [#2457](https://github.com/NixOS/nix/issues/2457) speedFactor for local | open 2018 | c15/r31 | Remote is always preferred. | Adopt |
| [#2589](https://github.com/NixOS/nix/issues/2589), [#5646](https://github.com/NixOS/nix/issues/5646), [#1118](https://github.com/NixOS/nix/issues/1118) | open | r12, c20, c23 | Local unused when builders are set; need "only `preferLocalBuild` locally"; disable remote from the CLI. | Adopt (policy knobs on one scheduler) |
| [#2029](https://github.com/NixOS/nix/issues/2029), [#10740](https://github.com/NixOS/nix/issues/10740) localhost and cyclic deadlocks | open | r9, r11 | Output locks are held while delegating. [#15856](https://github.com/NixOS/nix/pull/15856) split-locks proposal; a maintainer objects to a new build mode. | Adopt (origin tracing plus no self-delegation) |
| [#8499](https://github.com/NixOS/nix/issues/8499) keep connections alive | open | r19 | Workaround: SSH ControlMaster (Hydra does). [#15620](https://github.com/NixOS/nix/pull/15620) adds ServerAlive. | Adopt (connection pool) |
| [#11083](https://github.com/NixOS/nix/issues/11083) upload lock held too long | open | r7 | Per-machine `.upload-lock` serialises builds. [#16369](https://github.com/NixOS/nix/pull/16369) found the JSON logger blocking while holding it. | Adopt (concurrent per-path uploads; dedupe in flight) |
| [#10451](https://github.com/NixOS/nix/issues/10451) `--rebuild` ignores remote builders | open 2024-04 | c21/r21 | The team says to fix it after the [#5025](https://github.com/NixOS/nix/issues/5025) re-architecture. | Adopt (check mode is a normal placement) |
| [#2236](https://github.com/NixOS/nix/issues/2236) treat builders as substituters | open 2018 | c16 | Avoid copying back and forth. | Consider (signed outputs on builders) |
| [#1970](https://github.com/NixOS/nix/issues/1970) remote builds don't pin inputs against GC | open | c9 | `BasicDerivation` has no on-disk referrer. | Adopt (temp roots on the remote side) |
| [#9338](https://github.com/NixOS/nix/issues/9338), [#8709](https://github.com/NixOS/nix/issues/8709) keep-failed and check-with-keep-failed remote | open | r11, r5 | Return a tarball (roberth's proposal). | Adopt |
| [#4108](https://github.com/NixOS/nix/issues/4108) colours lost remotely | open | r7 | — | Adopt (PTY or forced colour env, with the log stored raw) |
| [#4427](https://github.com/NixOS/nix/issues/4427) silent builds drop SSH; [#7459](https://github.com/NixOS/nix/issues/7459) connect-timeout ignored | open | c6; r4 | — | Adopt (app-level heartbeats) |
| [#7508](https://github.com/NixOS/nix/issues/7508) non-NixOS remote: `nix-daemon` not on PATH | open | c10/r14 | `remote-program` workaround. | Adopt (configurable remote program; probe and report) |
| [#10136](https://github.com/NixOS/nix/issues/10136) administratively stopped builder fails all builds; [#3514](https://github.com/NixOS/nix/issues/3514) offline builder breaks builds | open / closed 2025-09 | r2; c21/r35 | [#13301](https://github.com/NixOS/nix/pull/13301) graceful fallback for substituters. | Adopt (health checks, backoff, drain mode) |
| [#1572](https://github.com/NixOS/nix/issues/1572), [#3927](https://github.com/NixOS/nix/pull/3927), [#6263](https://github.com/NixOS/nix/issues/6263), [#7511](https://github.com/NixOS/nix/issues/7511) | open | c16, c19, r17, r9 | No reasons for declines, or too verbose (one line per derivation). | Adopt (deduplicated structured reasons) |
| [#16200](https://github.com/NixOS/nix/pull/16200) ship inputs with the build request | closed | c5 | Lets a builder choose a machine by input size. The team prefers `getBuilder(evalStore)`. | Consider (placement uses input-closure locality) |
| [#1914](https://github.com/NixOS/nix/issues/1914) build proxying; [#6893](https://github.com/NixOS/nix/issues/6893) `--build-host` built in | open | r7 | Multi-hop builders. | Consider |
| [#11987](https://github.com/NixOS/nix/issues/11987) ssh-agent; [#4421](https://github.com/NixOS/nix/issues/4421) host keys in the machines file | open | r7; c6 | — | Adopt (host keys in the machine config) |
| [#14145](https://github.com/NixOS/nix/pull/14145) external builders | merged (2.32, experimental) | — | JSON build description passed to a helper (for example QEMU). Fields include args, builder, env, `realStoreDir`, `storeDir`, `tmpDir`. | Consider: reuse the JSON as ekabuild's executor interchange format |
| [#8604](https://github.com/NixOS/nix/issues/8604) transparent VM builds | open | r5 | Start and stop a builder VM on demand. | Consider (executor lifecycle hooks) |

### 4.7 Content-addressed derivations (build side)

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| RFC 62 ([rfcs#62](https://github.com/NixOS/rfcs/pull/62)) | merged 2022-01 | — | CA paths. Still experimental in Nix four years later. | Context |
| [rfcs#203](https://github.com/NixOS/rfcs/pull/203) "Towards stable content-addressing and dynamic derivations" | open 2026-12 | — | Settled: shallow build traces only; build trace keyed by `.drv` store paths (2.35); RPC instead of hash rewriting (`builder-rpc-v0`, 2.36); the same RPC for dynamic derivations. Open: canonical drv format and addressing, build-trace signature format, self-references, RPC wire format (daemon subset vs Varlink; Varlink paused over non-UTF-8 strings). Hydra's queue runner is now Rust (prod since 2026-06). | Adopt the settled parts; engage on the open ones |
| [#12464](https://github.com/NixOS/nix/pull/12464) realisations keyed by drv path | merged (2.35) | c6 | Drops "hash modulo" keys; deep realisations removed ([#15289](https://github.com/NixOS/nix/pull/15289)). | Solved (2.35), Adopt |
| [#11895](https://github.com/NixOS/nix/issues/11895) rename to "build trace" | open | c16 | `nix store build-trace` (2.35). | Adopt the terminology |
| [#11928](https://github.com/NixOS/nix/issues/11928) scheduler with shallow traces without fetching unneeded objects | closed 2026-12 (master, [#14833](https://github.com/NixOS/nix/pull/14833)) | c4 | Early cutoff without downloading intermediate outputs. | Adopt (design requirement for the scheduler) |
| [#11393](https://github.com/NixOS/nix/issues/11393) / GHSA-jm6c | fixed on master | r6 | Unsigned realisations accepted. | Adopt (verify) |
| [#5336](https://github.com/NixOS/nix/issues/5336) `--check` doesn't detect nondeterminism for CA | open | c2 | Also: glibc's `memcmp` constant splitting defeats hash rewriting. | Lesson: don't rely on rewriting |
| [#8113](https://github.com/NixOS/nix/issues/8113) CA can create malformed NARs; [#12361](https://github.com/NixOS/nix/issues/12361) placeholder not starting with storeDir; [#15003](https://github.com/NixOS/nix/issues/15003) 2.33.1 regression | open/closed | c10; r9; c12 | Placeholder and rewrite fragility. | Lesson |
| [#13036](https://github.com/NixOS/nix/issues/13036) post-build-hook called twice (resolved and unresolved) | open | — | Neither call has the mapping. | Adopt (one hook call with both) |
| [#6666](https://github.com/NixOS/nix/issues/6666) enabling CA deadlocks on schema upgrade | open | c26 | Old and new daemons coexisting. | Lesson: online schema migration must not need exclusive locks against a live daemon |
| [#4087](https://github.com/NixOS/nix/issues/4087) floating CA tracking | open | c19 | — | Context |
| [#9549](https://github.com/NixOS/nix/issues/9549) relocatable store objects | open | c11/r19 | Long-term alternative to rewriting. | Consider (watch) |

### 4.8 Dynamic derivations and builder RPC

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#6316](https://github.com/NixOS/nix/issues/6316) RFC 92 tracking | open 2022-03 | c26/r41 | The restricted recursive socket ([#8602](https://github.com/NixOS/nix/issues/8602)) was promoted to required because "nobody wants to stabilize recursive-nix". | Adopt the narrow socket |
| [#8602](https://github.com/NixOS/nix/issues/8602) very restricted recursive-nix socket | closed 2026-08 | c7/r21 | "The protocol … will be part of the derivation interface which we intend to support indefinitely." Do not expose the full daemon protocol. | Adopt (minimal, versioned) |
| [#15793](https://github.com/NixOS/nix/pull/15793) `builder-rpc-v0` | merged 2026-07 (2.36) | c10 | Builders submit outputs (`nix store submit-output`) and add objects (`nix store add --scan`, [#16163](https://github.com/NixOS/nix/pull/16163)). Requires CA outputs. Daemon-protocol subset. | Adopt (implement for compatibility) |
| [#15810](https://github.com/NixOS/nix/issues/15810) simpler RPC with no client code in the derivation | open | c7 | Bootstrap (hex0) cannot depend on a Nix client. Line-oriented pipe idea; framing for add-to-store is unresolved. | Consider: also offer a trivial text or fd protocol |
| [#13768](https://github.com/NixOS/nix/pull/13768) Varlink sketch | open | c11 | Paused over non-UTF-8 bytes in JSON. | Consider |
| [#16889](https://github.com/NixOS/nix/pull/16889) evaluator queries on the builder-rpc socket; [#16993](https://github.com/NixOS/nix/pull/16993) nix-ninja integration test | closed / merged 2026-12 | — | Real consumers (nix-ninja) exist. | Context |
| [#12727](https://github.com/NixOS/nix/issues/12727) dynamic outputs; [#9415](https://github.com/NixOS/nix/pull/9415) scheduler for dynamic derivations (merged 2025-02 after revert) | open / merged | r5; c13 | — | Adopt: the scheduler handles drv-producing drvs (graph grows at runtime) |

### 4.9 Impure derivations and FOD policy

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#520](https://github.com/NixOS/nix/issues/520) impure derivations | open 2015 | c42 | Experimental `impure-derivations` ([#6227](https://github.com/NixOS/nix/pull/6227)). `rl-next`: any derivation can now depend on an impure one (deferred output paths). roberth: there is no notion of a "run" ID yet. | Consider (implement behind a flag; add run IDs) |
| [#2270](https://github.com/NixOS/nix/issues/2270) restrict FODs | open 2018 | c57/r79 | FODs abused for large impurities (fetchcargo). | Lesson: FOD is a trust and network boundary; make the policy explicit |
| [#8234](https://github.com/NixOS/nix/issues/8234) `__impure_network` vs `__impure_fs` | open | c2 | Finer-grained impurity. | Consider (capability-style: network-only, no host FS) |
| [#11955](https://github.com/NixOS/nix/issues/11955) assertion quasi-derivations | open | c6 | Validation nodes, like ninja `validations`. | Consider (scheduler can run validations speculatively) |
| [#7999](https://github.com/NixOS/nix/issues/7999) bypass reuse when the FOD source description changes | open | c23 | Stale-hash footgun. | Consider (warn on FOD hash hits with changed URLs) |
| [#10986](https://github.com/NixOS/nix/issues/10986) alternate FODs (mirror-like) | open | r4 | — | Consider |
| [#1734](https://github.com/NixOS/nix/issues/1734) | see §4.4 | | | |

### 4.10 Recursive Nix

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#13](https://github.com/NixOS/nix/issues/13) Recursive Nix | open 2012 | c35/r66 | Experimental since 2019 ([#3205](https://github.com/NixOS/nix/pull/3205)). | Avoid full recursive Nix |
| [#4216](https://github.com/NixOS/nix/issues/4216) deadlocks; [#7297](https://github.com/NixOS/nix/issues/7297) hang | open | c3 | Thread-safety fixes landed in 2.35. | Lesson |
| [#9615](https://github.com/NixOS/nix/issues/9615) can't declare need for recursive-nix | open | — | Remote scheduling cannot tell which machines support it. | Adopt: any builder capability is a `requiredSystemFeature` (`builder-rpc-v0` already is) |
| [#14529](https://github.com/NixOS/nix/issues/14529) "already exists in the sandbox"; [#16708](https://github.com/NixOS/nix/issues/16708) macOS inner-build paths unreadable | closed | — | Adding paths into a live sandbox is platform-fragile. | Lesson |
| CVE-2026-64846 | — | — | TOCTOU outside the sandbox. | Lesson |
| RFC 8 "Readonly recursive Nix", RFC 40 "Ret-cont recursive Nix" | closed | — | Return-a-derivation instead of building inside: the ancestor of dynamic derivations. | Context: ekabuild should prefer this model |

### 4.11 Logs, progress, observability

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#10289](https://github.com/NixOS/nix/issues/10289) end of log lost when printed fast | open | — | Exit is processed before the pipe drains (worse with remote). | Adopt |
| [#13509](https://github.com/NixOS/nix/issues/13509) post-builder check failures not in the stored log; [#8173](https://github.com/NixOS/nix/pull/8173) FOD hash mismatch to the log | open | r2; c3 | `nix log` claims a full log but lacks the reason. | Adopt (append daemon-side diagnostics to the build log) |
| [#16666](https://github.com/NixOS/nix/pull/16666) forward tunnel messages asynchronously | open 2026-10 | c9 | Client and daemon deadlock when both buffers are full (AddMultipleToStore plus logs). | Adopt (full-duplex async framing; protocol agent's area too) |
| [#16369](https://github.com/NixOS/nix/pull/16369) rate-limit resProgress | merged then reverted | — | One JSON line per NAR chunk blocked the hook while it held the upload lock. | Adopt (coalesce progress) |
| [#16671](https://github.com/NixOS/nix/pull/16671)/[#16670](https://github.com/NixOS/nix/pull/16670) fewer `internal-json` updates | merged (2.36) | — | — | Solved |
| [#13003](https://github.com/NixOS/nix/pull/13003) `json-log-path` | merged (2.30) | c9 | Separate structured-log sink. | Solved; Adopt (daemon-wide event stream) |
| [#4296](https://github.com/NixOS/nix/pull/4296) progress indicator improvements | open 2020 | c34/r193 | Popular, never merged; nix-output-monitor fills the gap. Users want fixed-height output. | Lesson: give the client rich events and leave rendering to clients |
| [#15599](https://github.com/NixOS/nix/pull/15599) machine origin in activity events | open | r2 | nom degrades with remote builders. | Adopt |
| [#15069](https://github.com/NixOS/nix/pull/15069) upfront totals | closed | c4 | See §3. | Adopt (from the real planner) |
| [#896](https://github.com/NixOS/nix/issues/896) protocol for derivations to report progress | closed 2018 | c46/r25 | Solved by the `@nix` JSON lines on stderr. 2.36 hardened the parsing ([#16784](https://github.com/NixOS/nix/pull/16784)). | Adopt (treat as untrusted input; bound sizes) |
| [#15979](https://github.com/NixOS/nix/pull/15979) `nix ps` | open | r23 | Active builds with CPU. Users ask for memory. Hangs on the big lock in sudo mode. | Adopt (lock-free status API) |
| [#16680](https://github.com/NixOS/nix/pull/16680) peak memory, IO and OOM in BuildResult; [#16995](https://github.com/NixOS/nix/pull/16995) BuildResult as JSON on the wire | open | — | — | Adopt |
| [#11991](https://github.com/NixOS/nix/issues/11991) `-L` ignores empty lines; [#4108](https://github.com/NixOS/nix/issues/4108) colours | closed / open | — | — | Adopt (store raw bytes; render client-side) |
| [#7276](https://github.com/NixOS/nix/issues/7276) capture full output from recursive builds | open | — | — | Adopt (nested activities) |

### 4.12 Hooks

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#15451](https://github.com/NixOS/nix/pull/15451) async post-build-hook | merged (2.35) | c14 | Bounded by `max-jobs`; dependents still wait. Concern: upload concurrency and resource exhaustion. Edolstra: "hooks can background themselves". | Solved (2.35); Adopt with a separate `post-build-hook-jobs` limit |
| [#16413](https://github.com/NixOS/nix/pull/16413) pass the derivation to hooks (`DRV_ATERM_FD`, `BUILD_INFO_JSON_FD`) | open 2026-09 | c21 | The resolved CA derivation may not exist on disk. Needed by Hydra and CUDA. | Adopt (JSON over fds) |
| [#16247](https://github.com/NixOS/nix/pull/16247) closeExtraFDs; post-build-hook not in a writable-store namespace | merged (2.36) | — | — | Solved; Adopt |
| [#7721](https://github.com/NixOS/nix/pull/7721) pass unwanted outputs to post-build-hook | merged | c15 | — | Solved |
| pre-build-hook ([#510](https://github.com/NixOS/nix/pull/510), 2015) | — | — | Used to add sandbox paths per derivation; [#7388](https://github.com/NixOS/nix/pull/7388) proposed it set cgroup limits. | Consider: replace with a typed per-build policy plugin |
| diff-hook / `run-diff-hook` | stable | — | `--check` determinism diffs. | Adopt (keep) |
| `build-hook` killed with SIGTERM (2.35, [#15105](https://github.com/NixOS/nix/pull/15105), `build-hook-kill-timeout`) | merged | — | — | Solved; relevant only if ekabuild keeps a hook |

### 4.13 Failure handling, timeouts, build dirs

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| `build-dir` default `/nix/var/nix/builds` | 2.30 | — | Security driven (§2). Breaks tmpfs-speed setups; Lix warns a tmpfs must be `mode=0755`. | Solved; Adopt with a mode check |
| [#13839](https://github.com/NixOS/nix/pull/13839) no drv name in build dir names | merged (2.32) | c6 | Long names broke builds after the move. | Solved; Adopt |
| [#5207](https://github.com/NixOS/nix/issues/5207) temp dirs not cleaned | open 2021 | c19/r29 | NixOS infra runs an hourly cron to prune. | Adopt (sweep plus cgroup kill before delete) |
| [#15193](https://github.com/NixOS/nix/pull/15193) pdeathsig across setuid | merged (2.34) | — | — | Solved; Adopt |
| [#15874](https://github.com/NixOS/nix/pull/15874) FOD hash-mismatch deadlock | merged (2.35) | — | Slow and fast FODs for the same output deadlock. | Lesson |
| [#13813](https://github.com/NixOS/nix/pull/13813) `nix store kill-build` | open | r11 | Blocked on build discovery ([#15979](https://github.com/NixOS/nix/pull/15979)); cooperative cancellation via the owning worker. | Adopt |
| [#10559](https://github.com/NixOS/nix/issues/10559) first Ctrl-C graceful | open | r5 | "Idea approved". | Adopt |
| [#16322](https://github.com/NixOS/nix/issues/16322) diagnostic output that survives failure | open 2026-08 | — | Test logs and screenshots. | Adopt (a `$diag` dir returned on failure, including remote) |
| `max-silent-time`, `timeout` | stable | — | [#7079](https://github.com/NixOS/nix/pull/7079): untrusted clients may set them. [#50](https://github.com/NixOS/nix/issues/50) (2012) "build timeout not passed to daemon". | Adopt (per-client caps) |
| [#2803](https://github.com/NixOS/nix/issues/2803) builders inherit ignored signals (SIGPIPE) | open 2019 | c6 | Daemon vs direct builds differ. | Adopt (reset all dispositions) |
| [#12786](https://github.com/NixOS/nix/issues/12786) directory permissions not always canonicalised | closed 2025-08 | c6 | — | Lesson: canonicalise via fds, including on failure |
| [#13410](https://github.com/NixOS/nix/issues/13410)/[#12597](https://github.com/NixOS/nix/issues/12597) ENOSPC errors should name the filesystem | open | — | — | Adopt |

### 4.14 Process spawning and daemon architecture (build-relevant)

| Item | State | Eng. | Summary | Verdict |
|---|---|---|---|---|
| [#16659](https://github.com/NixOS/nix/pull/16659) self-exec daemon workers | merged (2.36) | — | ASLR per worker; fixes macOS fork-safety crashes ([#15857](https://github.com/NixOS/nix/issues/15857)); config reload without restart. | Solved; Adopt (Rust: spawn worker tasks or processes per client, never fork a threaded process) |
| [#16119](https://github.com/NixOS/nix/issues/16119) vfork unsafe; zygote | open 2026-07 | r2 | Allocation in vfork children; `setuid` libc vs syscall semantics per thread. The daemon slows with a large address space. | Adopt: a dedicated spawn helper |
| [#16152](https://github.com/NixOS/nix/pull/16152), [#16504](https://github.com/NixOS/nix/pull/16504) `spawnProgram` | merged | — | — | Context |
| [#16247](https://github.com/NixOS/nix/pull/16247) close extra fds in children | merged | — | — | Adopt (`close_range(CLOEXEC)` everywhere) |
| [#14614](https://github.com/NixOS/nix/pull/14614), [#14612](https://github.com/NixOS/nix/issues/14612) async store ops | — | — | — | Store agent |

---

## 5. RFCs relevant to build execution

| RFC | State | Relevance |
|---|---|---|
| [RFC 62](https://github.com/NixOS/rfcs/pull/62) Content-addressed paths | merged 2022-01 | Basis of CA derivations; still experimental in Nix. |
| [RFC 92](https://github.com/NixOS/rfcs/pull/92) Computed (dynamic) derivations | merged 2022-01 | Drv-producing derivations; the scheduler must grow the graph at runtime. |
| [RFC 203](https://github.com/NixOS/rfcs/pull/203) Towards stable CA and dynamic derivations | **open 2026-12** | The roadmap to align with; see §4.7. |
| [RFC 40](https://github.com/NixOS/rfcs/pull/40) "Ret-cont" recursive Nix; [RFC 8](https://github.com/NixOS/rfcs/pull/8) read-only recursive Nix | closed | Preferred direction: return derivations, don't build inside builds. |
| [RFC 68](https://github.com/NixOS/rfcs/pull/68) Minimal daemon | closed 2021 | Prior attempt at a store-only, minimal daemon (Ericson2314). Read the discussion before scoping ekabuild. |
| [RFC 134](https://github.com/NixOS/rfcs/pull/134) Carve out a store-only Nix | merged 2023 | Justifies a daemon without libexpr (also [#16659](https://github.com/NixOS/nix/pull/16659)'s note that the daemon still links libexpr). |
| [RFC 97](https://github.com/NixOS/rfcs/pull/97) Unset the read bit on `/nix/store` for others | merged 2022 | Affects sandbox store visibility. |
| [RFC 143](https://github.com/NixOS/rfcs/pull/143) Store ACLs; [RFC 196](https://github.com/NixOS/rfcs/pull/196) Self-describing store; [RFC 17](https://github.com/NixOS/rfcs/pull/17) Intensional store | open | Store agent's area; affects what the sandbox mounts. |
| [RFC 199](https://github.com/NixOS/rfcs/pull/199) Sandbox nix evaluator | closed 2026-03 | Out of scope (evaluator). |
| No RFC exists for sandboxing, scheduling or remote builds. | — | **Gap**: ekabuild could propose one (resource-aware scheduling plus a machines JSON schema). |

---

## 6. Already landed upstream, 2.24 to 2.37-pre (build-related)

Use this as the parity checklist.

| Version | Change |
|---|---|
| 2.24 | Build dir nested in a daemon-only parent (CVE-2024-38531). `--keep-going` shows all FOD hash mismatches ([#10734](https://github.com/NixOS/nix/pull/10734)). |
| 2.24.x / 2.18.x patch releases | `builtin:fetchurl` TLS verification (CVE-2024-47174). macOS built-ins sandboxed via libsandbox (CVE-2024-51481). |
| 2.25 | `build-hook` has no useful default when libstore is used as a library ([#11178](https://github.com/NixOS/nix/pull/11178)). |
| 2.27 | Chroot store with inputs in the host store ([#12512](https://github.com/NixOS/nix/pull/12512)). `FD_CLOEXEC` on curl sockets. |
| 2.24.15 / 2.26.4 / 2.28.4 / 2.29.1 | June 2025 joint CVE fixes (46415, 46416 partial, 52991, 52992, 52993). |
| 2.30 | **`build-dir` defaults to `/nix/var/nix/builds`**. `json-log-path`. The incomplete-closure mixed download/build feature was reverted ([#13176](https://github.com/NixOS/nix/pull/13176)). |
| 2.30.1 | macOS privilege-drop regression fixed (CVE-2025-53819). |
| 2.31 | `cores = 0` auto-detects. |
| 2.32 | Build dir names drop the drv name. **External derivation builders** (experimental). Clients and daemons older than 2.0 dropped. |
| 2.34 | **`nix-nswrapper`** (unprivileged daemon with build users via subuid). pdeathsig preserved across setuid. `nix store roots-daemon`. `build-hook` config honoured. Empty errors on dependency-cancelled builds fixed. |
| 2.28.6 to 2.34.5 | CVE-2026-39860 fix plus Landlock abstract-socket scoping (kernel 6.12 and later). |
| 2.28.7 to 2.34.7 | NAR depth and length limits, coroutine guard pages, worker crash cap. |
| 2.35 | **FreeBSD jail sandbox**. `listxattr` blocked. Build hook gets SIGTERM. **Async post-build-hook**. Scheduler memory fixes (70k drvs). Concurrent duplicate substitutions deduplicated. FOD hash-mismatch deadlock fixed. nixbld gid fixed without userns. recursive-nix thread-safety. CA: realisations keyed by drv path, deep realisations removed, structured signatures, `nix store build-trace`. |
| 2.28.8 to 2.35.3 | macOS seatbelt chunking fix. LOCAL_PEERCRED gid. Repair-flag hardening. |
| 2.36 | **Self-exec daemon workers**. **cgroup controllers delegated**; build cgroups named after the drv. Fds closed in children. post-build-hook not in a writable-store namespace. Logging hardened against crafted builder input. NUL bytes rejected in builder and args. Stricter derivation parser. **`builder-rpc-v0`**. `nix store add --scan`. `build-trace delete`. |
| master / rl-next (2.37) | Any derivation may depend on an impure derivation (deferred input addressing). Shallow build-trace scheduler ([#14833](https://github.com/NixOS/nix/pull/14833)). Realisation signature verification ([#16256](https://github.com/NixOS/nix/pull/16256)). Worker on Boost.Asio ([#16902](https://github.com/NixOS/nix/pull/16902)). |

**Still open upstream**, which is ekabuild's chance to lead:
- pasta for FODs ([#15959](https://github.com/NixOS/nix/pull/15959));
- jobserver and load-limit;
- consumable resources;
- local speedFactor;
- hook removal;
- `nix ps` and kill-build;
- build stats in BuildResult;
- keep-failed for remote builds;
- graceful Ctrl-C;
- dmesg blocking;
- seccomp arch under emulation;
- macOS structured SBPL;
- Darwin socket path length;
- a simple builder RPC.

---

## Appendix A: queries run

**Labels**: one `gh issue list` call per label. Results were saved under `/tmp/ekb-build-data/issues_*.json` with counts:
- `gh issue list -R NixOS/nix --label <l> --state all --limit 300 --json number,title,state,comments,reactionGroups,createdAt,closedAt,labels,url`
- `sandbox` (17), `scheduling` (22), `remote build` (45), `derivation-build` (27), `ca-derivations` (75), `recursive-nix` (10), `derivation design` (9), `security` (19), `macos` (123, filtered to daemon and build items), `performance` (82, filtered to build items), `significant` (24).

**Keyword sweep**: 81 queries. Each ran as `gh search issues --repo NixOS/nix --include-prs --limit 60 --sort interactions --json number,title,state,commentsCount,createdAt,closedAt,isPullRequest,url,labels,authorAssociation -- <terms>` with a 2.5 s delay.

The query terms:
- `"build users"`, `auto-allocate-uids`, `uid-range`, `cgroups`, `use-cgroups`, `seccomp`, `landlock`, `"user namespace"`, `"unprivileged" sandbox`, `rootless build`, `pasta`, `slirp`, `fixed-output network sandbox`, `"sandbox escape"`, `sandbox-paths`
- `max-jobs`, `NIX_BUILD_CORES cores`, `"load average"`, `jobserver`, `"memory limit" build`, `OOM build`, `scheduler`, `"build queue"`, `priority build`
- `"build hook"`, `"remote builders"`, `builders-use-substitutes`, `"machines file"`, `"speed factor"`, `ssh-ng build`, `"distributed build"`
- `"dynamic derivations"`, `"impure derivations"`, `ca-derivations stabilize`, `"floating" content-addressed`, `realisations`
- `post-build-hook`, `pre-build-hook`, `diff-hook`, `"--check" nondeterministic`, `"build log"`, `log-format`, `internal-json`, `"nix log"`, `"progress bar"`, `activity logger`
- `keep-failed`, `keep-going`, `timeout build`, `max-silent-time`, `build-dir`, `TMPDIR build`, `"/build" sandbox`
- `sandbox darwin`, `sandbox freebsd`, `"sandbox-fallback"`, `"__noChroot"`, `"allowed-impure-host-deps"`, `"require-sigs" build`, `"trusted-users" build`, `"build-users-group"`, `"sandbox" seccomp`, `"vfork"`, `"setuid" sandbox`, `"recursive nix"`, `"builtin:fetchurl"`, `"impure-env"`, `"chroot store" build`, `"external builders"`, `"build-hook" deprecate`, `"structured attrs"`, `"exportReferencesGraph"`, `"outputChecks"`, `"Darwin" "sandbox-exec"`, `"no space left" build`, `"build timeout"`, `"hash mismatch" fixed-output`

Some queries returned zero hits:
- `"unprivileged" sandbox`, `rootless build`, `slirp` and `fixed-output network sandbox` returned nothing on the first pass, when multi-word arguments were sent as one exact phrase. They were re-run as separate terms.
- `slirp` still returned nothing, consistent with upstream having no slirp work.

**PR searches**: `gh pr list -R NixOS/nix --state all --limit 40 --search "<q>" --json number,title,state,createdAt,mergedAt,closedAt,comments,reactionGroups,url`, run for:
- jobserver, load average, load-limit, pasta, landlock, cgroup memory, memory limit, uid-range, auto-allocate-uids, seccomp, abstract socket, build-dir
- external builders, builder-rpc, dynamic derivations, impure derivations
- post-build-hook, pre-build-hook, diff-hook, max-silent-time, timeout build, keep-failed, keep-going
- build hook, remote builder, speed factor
- darwin sandbox, freebsd sandbox, zygote, vfork
- log-format, internal-json, progress bar, niceness
- scheduler, Worker goal, recursive-nix, build users, user namespace, sandbox escape
- fixed-output, realisation, build trace, max-jobs, cores, OOM, nix log, --check, sandbox-paths

**Bodies and comments read**: about 160 items via `gh issue view N -R NixOS/nix --json …,body,comments,reactionGroups`, falling back to `gh pr view`. The summaries prioritised maintainer comments (OWNER/MEMBER/COLLABORATOR). Raw JSON is in `/tmp/ekb-build-data/iss/`.

**Advisories**:
- `gh api repos/NixOS/nix/security-advisories --paginate` returned 16 advisories with full descriptions.
- The June 2025 CVEs (46415, 46416, 52991, 52992, 52993) are not in that list. Their details came from the NixOS Discourse advisory (discourse.nixos.org/t/66017), the Lix blog (lix.systems/blog/2025-06-24-lix-cves/), the Guix blog, and a web search for NVD/OpenCVE summaries.
- Per-CVE technical write-ups from the original reporter were not reviewed. The descriptions above stay at advisory level.

**RFCs**:
- `gh pr list -R NixOS/rfcs --state all --limit 300`, filtered by keyword.
- `gh pr view` for 203, 68, 40 and 96.
- RFC 203's text was read from `obsidiansystems/nix-rfcs@ca-drv-drv:rfcs/0203-ca-dyn-drv.md`.

**Local upstream clone** (`/tmp/ekabuild-src/nix`):
- Release notes `rl-2.24.md` to `rl-2.36.md` and `doc/manual/rl-next/*`.
- `src/libutil/experimental-features.cc` for the current experimental feature list: CaDerivations, ImpureDerivations, RecursiveNix, AutoAllocateUids, Cgroups, DynamicDerivations, ConfigurableImpureEnv, ExternalBuilders, among others.
- `src/libstore/include/nix/store/{local,worker}-settings.hh` for build setting names.
- `src/libstore/linux/build/linux-derivation-builder.cc` for Landlock usage.
- `tests/functional/build-remote-trustless*.sh`.

## Appendix B: caveats

- `gh search` does not return reactions, so search hits are ranked by comment count. Label lists and directly viewed items include reactions.
- Labels are applied inconsistently upstream. Many relevant items are unlabelled and were found only by keyword search.
- Some advisories have no CVE ID (GHSA-vh5x, GHSA-jm6c). The 2026 CVE IDs are copied exactly as they appear in the GitHub advisories.
- "Solved (vX)" means the change appears in the local release notes or the merged PR's target. Backport coverage across maintenance branches varies; see each advisory's version list.
