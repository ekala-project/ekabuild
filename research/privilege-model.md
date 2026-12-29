# Daemon privilege model: options, pros and cons

*Compiled 2026-12-21 for Decision 15 in [README](README.md#further-decisions-2026-12-21). Research only.*

**Citation conventions.**
- `path:line` refers to upstream NixOS/nix 2.37.0 at `/home/jon/projects/nix` unless prefixed `det:` (Determinate nix-src at `/tmp/ekabuild-src/nix-src`).
- Facts about kernels, distros, systemd and container runtimes come from general knowledge, not from local sources. They are marked **[ext]** and should be re-checked before they drive a design decision.
- **[I]** marks inference.
- Lix sources were not available locally (`/tmp/ekabuild-src/prior-art/` holds only snix, attic and harmonia). Lix statements come from [prior-art.md](prior-art.md) §2.

---

## 0. Summary

- **Recommendation: model B by default, a privilege-separated daemon, with model C as a supported mode.** Both share one unprivileged core. They differ only in which small privileged broker grants the build-UID range.
  - Most of the daemon runs as an `ekabuild` system user and **owns `/nix/store`**: protocol, NAR, HTTP, CAS, scheduler, orchestrator, GC.
  - A tiny root helper (≈8 operations, fd-based, no parsing of client data) does what genuinely needs init-namespace privilege.
  - Model C replaces that helper with `newuidmap` plus `/etc/subuid`, exactly as upstream's `nix-nswrapper` does.
- **The honest limit.** On NixOS, and on any system where root executes store paths, **whoever can write `/nix/store` is root-equivalent with a delay.** Privilege separation still turns "immediate root plus arbitrary host-file writes" into "store tampering". Store tampering is serious, but it is bounded, auditable (narHash verification), and cannot directly read `/etc/shadow` or attack other host state.
  - To shrink the store-writer itself, run per-connection protocol parsers as a third tier that *cannot* write the store (§5.2).
- **Against the 21 historical advisories:** privilege separation materially reduces the impact of 7. It does nothing for 9, because they are logic, trust or integrity bugs. The other 5 are macOS, installer or evaluator bugs and don't apply. The handle discipline (openat2/cap-std) fixes more of the list than the privilege model does. Do both (§2.6).
- **Hot paths do not cross the privilege boundary.** Because ekabuild owns the store, the following need no IPC to root: NAR import, CAS materialisation, registration, canonicalisation of outputs, and GC deletion. Only build start and finish do, at about one round trip each.

---

## 1. Current state

### 1.1 Upstream nix-daemon (2.37)

**Process model.** The acceptor runs as root and is socket-activated. For each connection it:
- authenticates the peer with `SO_PEERCRED` and name-based `trusted-users`/`allowed-users`, rejecting members of `build-users-group` (`src/nix/unix/daemon.cc:242-267`);
- then **re-execs itself** as `nix-daemon.worker-<peerpid> --stdio --force-(un)trusted --process-ops`, which is new in 2.36 (`daemon.cc:413-475`, `doc/manual/source/release-notes/rl-2.36.md:23-42`).

Consequences of the re-exec model:
- Each worker gets fresh ASLR and opens its own `LocalStore`.
- The acceptor counts crashing workers and stops after 64 (`daemon.cc:332-411`). That limit was added after GHSA-vh5x.
- **Every worker is still root.** The re-exec isolates *state* between connections, not *privilege*.

"Trusted" means root-equivalent (`daemon.cc:79-82`). Untrusted clients are still parsed by root code. Their limits are listed in [protocol-and-store §1.6](nix-daemon/protocol-and-store.md).

**Build users.** These are used iff the daemon is root and either `build-users-group` or `auto-allocate-uids` is set (`src/libstore/unix/user-lock.cc:241-252`).

| Mode | IDs | Notes |
|---|---|---|
| static `nixbld` group | group members, flock in `userpool/` | `user-lock.cc:75-137`. Determinate refuses UID/GID 0 members (`det:src/libstore/unix/user-lock.cc:102-103`). |
| `auto-allocate-uids` (xp) | `0x34000000 + i·65536`, up to 128 slots | `user-lock.cc:169-222`, `local-settings.hh:131-166` |
| `uid-range` (system feature) | builder is root over 65536 IDs inside its userns; cgroup is mandatory | [build-execution §3.8](nix-daemon/build-execution.md) |

Without build users (non-root daemon, single-user), the build runs as the caller's UID, mapped to 1000 inside a user namespace (`src/libstore/linux/build/linux-derivation-builder.cc:690-703`).

**Where upstream actually uses root on Linux.** I derived this list from the code paths in build-execution §3 and protocol-and-store §3.

| Operation | Why it needs privilege | Code |
|---|---|---|
| Write `uid_map`/`gid_map` that maps onto a *different* host UID (the build user) | `CAP_SETUID`/`CAP_SETGID` in the parent ns | `linux-derivation-builder.cc:690-703` |
| `setgroups`/`setuid` to a build user, and `killUser` | `CAP_SETUID`, `CAP_KILL` | `unix-derivation-builder.cc:71-113, 959-960` |
| chown `tmpDir`, PTY, cgroup files to the build user | `CAP_CHOWN` | `linux-derivation-builder.cc:558-570` |
| Canonicalise outputs: `lchown` from the build UID to the daemon's euid, chmod/utimes on files it doesn't own | `CAP_CHOWN`, `CAP_FOWNER` | `src/libstore/posix-fs-canonicalise.cc:152-171` |
| Store dir `root:nixbld 01775` | chown | `src/libstore/local-store.cc:172-188` |
| Remount a read-only bind-mounted store as writable in a private mount ns | `CAP_SYS_ADMIN` in the init userns | `local-store.cc:664-670` |
| Mount, PID, net, IPC and UTS namespaces, bind mounts, `pivot_root` | Possible inside an unprivileged userns too; root is needed only when there is no userns | `linux-derivation-builder.cc:629-655`, §3.4 |
| Create cgroups under the daemon's cgroup | Write access to the delegated subtree | `daemon.cc:291-330` |
| Delete store paths owned by others (GC), hardlink in `optimise` | `CAP_FOWNER` / `CAP_DAC_OVERRIDE` when the paths are foreign-owned | `gc.cc` |
| Find runtime GC roots by scanning `/proc/*/{maps,environ,fd}` | `CAP_SYS_PTRACE` | `rl-2.34.md:117-124` |

Key observation: the C++ code only requires store objects to be owned by **the daemon's own euid** (`posix-fs-canonicalise.cc:158,169-171`). Nothing in libstore requires UID 0 as the owner. The only exception is the `root:nixbld` store-dir fixup, which runs *when root*.

### 1.2 `nix-nswrapper` (2.34): the upstream unprivileged daemon

`src/nswrapper/nswrapper.cc`, used as `nix-nswrapper <first_uid> <num_uids> cmd…`:

1. Validate that the range doesn't wrap and doesn't contain the caller's uid or gid (`:32-42`).
2. Fork a helper, `unshare(CLONE_NEWUSER|CLONE_NEWNS)`. The helper runs the setuid `newuidmap`/`newgidmap` with `0 → euid (1)` and `first → first (num)` (`:51-106`). It has to be a separate process, because `newuidmap` won't act on its caller (`:44-49`).
3. `setresuid/gid(0)`, `setgroups(0)`, then mount a fresh `devpts`, which is needed to chown PTYs to build users (`:108-119`).
4. Exec the daemon. Inside, `isRootUser()` is true (`src/libutil/unix/users.cc:65-67`), so build users, auto-uids, chown and kill all work. They are confined to the mapped range by the kernel.

**Requirements and fallout**, from `tests/nixos/functional/unprivileged-daemon.nix`:
- A `nix-daemon` system user with `/etc/subuid` and `/etc/subgid` ranges. Exposed in nixpkgs as `nix.daemonUser`/`daemonGroup` (`rl-2.34.md:126-131`).
- `local-overlay-store` and `auto-allocate-uids` experimental features.
- `ignore-gc-delete-failure=true`, because "the daemon won't own the entire store" (`unprivileged-daemon.nix:34-38`).
- `use-roots-daemon=true`: a separate `nix store roots-daemon` scans `/proc` because the daemon lacks `CAP_SYS_PTRACE` (`rl-2.34.md:117-124`).
- `register-nix-paths` has to run as the daemon user (`:30-33`).

**Peer credentials [I].** `SO_PEERCRED` is translated into the *reader's* userns. A daemon accepting inside the nswrapper namespace sees unmapped client UIDs, including real root, as the overflow UID (65534). Name-based `trusted-users = root` then cannot match. ekabuild must accept and authenticate **outside** any userns (already flagged in [protocol-and-store §1.5](nix-daemon/protocol-and-store.md)).

Upstream also tried `systemd-nsresourced`-allocated UIDs (#15103). It was closed because of chown semantics without root, and because maintainers wanted a non-systemd path ([nixos-nix-build-sandbox §4.4](upstream/nixos-nix-build-sandbox.md)).

### 1.3 Determinate

- Inherits nswrapper unchanged (`det:src/nswrapper/`, `det:packaging/components.nix:489`).
- Its supported deployment is a **root** C++ daemon supervised by **root** `determinate-nixd` (Rust, closed source). systemd `ExecStart=determinate-nixd daemon` runs with no `User=` ([determinate-nix §3.2](upstream/determinate-nix.md)) [I: runs as root].
- determinate-nixd adds root-run attack surface: an HTTP-over-UDS API, netrc and credential management, upgrades, and OTel. It is a supervisor, not a privilege separator.
- Hardening it adds: refusing UID/GID-0 build users, and `clone3(CLONE_INTO_CGROUP)`.

### 1.4 Lix

From [prior-art §2](prior-art.md); not verified against source.
- The daemon is still root.
- Lix invests in the sandbox instead:
  - always a delegated cgroup tree, with `uid-range` requiring cgroups;
  - FODs isolated with **pasta** in their own netns (closing the CVE-2025-46416 abstract-socket channel);
  - `build-dir` in `/nix/var/nix/builds`;
  - the build hook moved to Cap'n Proto.
- 2.96 *removed* `daemon-trust-override`, which affects `lease` ([orchestrator.md](orchestrator.md) §1.6).
- I found no Lix equivalent of nswrapper [unverified].

### 1.5 Single-user mode (no daemon)

The user owns `/nix`. `store=auto` picks a local store whenever the state dir is writable (`src/libstore/store-registration.cc:62-70`). If `/nix` is absent, it picks a chroot store under `~/.local/share/nix/root` (`:73-95`).

Builds run as the user, mapped to 1000 in an unprivileged userns. There are no build users (`user-lock.cc:244`), so a builder runs as **the user's own uid**. A sandbox escape is the user. This is the de facto mode in Docker images and many CI setups, usually with `sandbox = false`.

---

## 2. Models compared

Common vocabulary:
- **Parser bug**: memory or logic corruption in worker-protocol, NAR, narinfo, HTTP/TLS, QUIC/iroh or derivation parsing, triggered by an untrusted client, a substituter or a peer.
- **Daemon-side TOCTOU**: host-side code following a builder-controlled path (CVE-2026-39860, CVE-2025-52993, CVE-2025-46415, CVE-2026-64846).
- **Sandbox escape**: code running as a build UID outside its namespaces. This normally needs a kernel bug or an fd leak.

### 2.1 (A) Monolithic root daemon (upstream)

| Pros | Cons |
|---|---|
| Simplest. Behaviour-identical to upstream (root-owned store, `root:nixbld 01775`), so zero compatibility work | Every parser, TLS stack, SQLite, CAS, scheduler and orchestrator transport runs as root |
| No IPC on any path | A daemon-side TOCTOU becomes an arbitrary root file write or delete (39860 critical, 52993, 46415) |
| Works in every environment where root exists, including rootful containers | Network-facing orchestrator code (iroh/QUIC, ssh-ng to peers) as root is a large new surface upstream never had |
| Peer credentials are trivially correct | Rust memory safety is the *only* line of defence for the parsers |

**Attack surface:** the whole daemon. **Blast radius:** a parser RCE or daemon TOCTOU is full root. A sandbox escape gives the build UID (then needs a further LPE).

### 2.2 (B) Root supervisor/helper plus unprivileged daemon

```
           init userns, root                  init userns, uid ekabuild            per-build userns
 ┌──────────────────────────────┐  IPC  ┌──────────────────────────────┐ spawn ┌──────────────┐
 │ ekabuild-privhelper (≈1 kLoC)│◄─────►│ ekabuildd: acceptor, sched,  │──────►│ builder      │
 │ maps uid ranges, cgroups,    │ fds   │ CAS, store owner, GC, subst, │       │ (uid range)  │
 │ /proc roots, legacy ops      │       │ orchestrator                 │       └──────────────┘
 └──────────────────────────────┘       │  └─ per-conn parser workers  │
                                        │     (uid ekabuild-w, no store│
                                        │      write; optional tier)   │
                                        └──────────────────────────────┘
```

This follows the OpenSSH privsep and Postfix pattern: a privileged monitor with a fixed message set, and an unprivileged slave that does all parsing.

| Pros | Cons |
|---|---|
| Parser RCE and daemon TOCTOU are confined to the `ekabuild` UID: no `/etc`, no `/home`, no kernel-as-root surface | Store-writer = deferred root on NixOS (§0). B does not protect store integrity from a daemon compromise |
| Helper is small, single-threaded and parses only fixed-size messages, so it can be audited and fuzzed exhaustively | Two binaries, a versioned IPC, and a startup ordering |
| No setuid binaries and no `/etc/subuid` needed: the helper grants ranges itself | The store is owned by `ekabuild`, not root (see Compatibility) |
| Can grant things newuidmap cannot: a 2^23-UID range at `0x34000000`, the `kvm` gid, `/proc` scanning, legacy root-owned path cleanup | Helper bugs are root bugs. It must take fds, never paths (52993 shows a root chown by path is fatal) |
| The orchestrator's network code never runs as root | Doesn't work where there is no root at all (rootless container). C covers that case |

**Attack surface:** the helper API (≈8 ops, §5.1) plus the kernel userns/mount surface (as in A). **Blast radius:**
- Parser RCE becomes `ekabuild`, i.e. store write.
- With the optional third tier (§5.2), it becomes "can submit hash-verified data only".
- Helper bug: root.
- Sandbox escape: build UID, unchanged.

### 2.3 (C) Fully unprivileged daemon (nswrapper style)

The store is owned by `ekabuild`. The daemon (minus the acceptor, see below) runs in a userns where 0 maps to `ekabuild` and the build range maps 1:1 from `/etc/subuid`. That map is installed by setuid `newuidmap`, or one with file capabilities (`cap_setuid+ep`, as Fedora ships it **[ext]**). cgroups come from systemd `Delegate=yes`. FOD networking uses rootless pasta.

| Pros | Cons |
|---|---|
| No root process of ours at all. Trusted code is shadow-utils' `newuidmap` plus the kernel | `newuidmap` is setuid and outside our control (shadow-utils has had CVEs **[ext]**). A file-caps build helps |
| Identical in a CI container, a dev laptop (user-level `systemd --user`) and a server | subuid ranges must be allocated. Default `useradd` gives 65536 **[ext]**; auto-uids wants 128×65536 |
| The kernel enforces that ekabuild can only chown, kill or setuid within its mapping. 52993-class bugs can't reach root files | Needs unprivileged userns. Ubuntu ≥ 23.10 AppArmor restricts it (§3), and Docker's default seccomp blocks it |
| Same code path as upstream nswrapper, so behaviour has been tested | Cannot remount a read-only `/nix/store` from the userns (the mount is locked **[I]**). systemd must do it (`ReadWritePaths=`) |
| | `/proc` root scanning is impossible, so runtime roots need a roots service or GC is unsafe for running processes (upstream `use-roots-daemon`) |
| | Supplementary gid `kvm` can't be mapped unless it's in subgid. NixOS tests need `/dev/kvm` to be world-accessible **[I]** |
| | Peer-cred translation: the acceptor must live outside the userns (§1.2) |
| | Legacy root-owned paths can't be deleted (`ignore-gc-delete-failure`) or hardlinked (`fs.protected_hardlinks`) |

**What breaks or changes, explicitly:**
- **Root-owned store expectations.** C++ only checks "owned by the daemon's euid" (§1.1). But a **root client with `store=auto`** opens the store locally (root passes `access(W_OK)`, `store-registration.cc:62-70`) and will `lchown` new objects to 0 (`posix-fs-canonicalise.cc:169-171`). That mixes owners. Ship `store = daemon` (already README Decision 2).
- **Multi-user trust.** This is unchanged if the acceptor runs in the init userns as `ekabuild` and hands an authenticated `(uid, gid, trusted)` to the worker.
- **Setuid-free store.** Unchanged. Canonicalisation already strips setuid bits; NixOS wrappers live in `/run/wrappers`.
- **FOD networking.** pasta runs rootless and is podman's default network **[ext]**. A per-FOD netns is actually *easier* here, since no root is needed.
- **`uid-range` builds.** These need ≥ 65536 IDs per slot, so subuid must be large.

**Blast radius:** like B, minus "helper bug = root". `newuidmap` is the only privileged piece.

### 2.4 (D) systemd-native: ambient capabilities plus unit hardening

Run as a static `ekabuild` user (not `DynamicUser`; see below) with `AmbientCapabilities=` from `CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_KILL CAP_SYS_ADMIN CAP_SYS_PTRACE`, and `ProtectSystem=strict ReadWritePaths=/nix ProtectHome=read-only PrivateTmp=yes`, plus `SystemCallFilter=`, `RestrictAddressFamilies=`, `Delegate=yes`.

| Pros | Cons |
|---|---|
| Unit hardening is cheap and valuable *regardless of model*: it bounds the filesystem view of whatever runs as root | The capability set is **root-equivalent**: `CAP_SETUID` gives `setuid(0)`; `CAP_DAC_OVERRIDE`+`CAP_CHOWN` give write-anything; `CAP_SYS_ADMIN` is "the new root" |
| `ProtectSystem=strict` would have contained 39860/52993/46415 to `/nix` and `/var` | Not portable: no systemd in containers, on non-systemd distros, or on macOS later |
| No code changes vs A | `ProtectHome=yes` breaks GC *indirect roots* (symlinks under `$HOME`) and `sandbox-paths` in home dirs **[I]**. Must be `read-only` |
| | `DynamicUser=` is unusable for a persistent store owner: UIDs can change, and systemd only re-chowns `StateDirectory=` **[ext]** |
| | `NoNewPrivileges=yes` breaks calling setuid `newuidmap` (it's fine for A or B) |

**Verdict:** as a *privilege model* D is A with a seatbelt. As a *hardening layer* it should wrap whatever runs as root in B (the helper) and the daemon in B and C.

### 2.5 (E) Hybrid by deployment

B on multi-user hosts and NixOS; C on single-user dev machines, rootless containers and CI. This works only if B and C share the unprivileged core and differ in a `UidBroker` backend (helper vs `newuidmap`). That is the shape of the recommendation (§5). The cost is two test matrices, and the risk is that C becomes second-class. Mitigation: run the conformance suite ([conformance-testing.md](conformance-testing.md)) in both modes in CI.

### 2.6 CVE mapping (the 21 advisories in [nixos-nix-build-sandbox §2](upstream/nixos-nix-build-sandbox.md))

Legend: **R** = root impact in A. **↓** = impact reduced to the `ekabuild` UID (store tamper) in B/C. **↓↓** = eliminated by the model. **—** = no effect. **n/a** = out of scope (macOS, installer, evaluator, or not daemon code).

| Advisory | Class | A | B | C | Also fixed by handle discipline (§4)? |
|---|---|---|---|---|---|
| CVE-2024-27297 FOD fd via abstract socket | integrity | — | — | — | no; needs netns+pasta and copy-before-register |
| CVE-2024-38531 build-dir chmod + setuid | build-user hijack | — | — | — | no; 0700 daemon-owned parent |
| CVE-2024-45593 NAR unpack arbitrary write | parser/path | R | ↓ (↓↓ with tier 3) | ↓ | **yes** (beneath-resolution) |
| CVE-2024-47174 fetchurl no TLS verify | logic | — | — | — | no |
| CVE-2024-51481 macOS builtins unsandboxed | n/a | | | | |
| CVE-2025-46415 delete redirection | TOCTOU | R | ↓ | ↓ | **yes** |
| CVE-2025-46416 fd to setuid prog | isolation | — | — | — | no; netns, Landlock scope |
| CVE-2025-52991 /tmp build dirs | config | — | — | — | partly |
| CVE-2025-52992 no canonicalise on failure | failure path | — | — | — | no; RAII guard |
| CVE-2025-52993 chown race | TOCTOU | R | ↓↓ if the helper is fd-only | ↓↓ (kernel bounds chown to the mapped range) | **yes** |
| CVE-2025-53819 builds ran as root | privilege drop | (macOS) R | ↓↓ helper asserts the range | ↓↓ real root not mappable | — |
| CVE-2026-39860 symlink in chroot copy | TOCTOU | R | ↓ | ↓ | **yes** |
| GHSA-vh5x NAR recursion heap overflow | memory | R | ↓ (↓↓ tier 3) | ↓ | Rust plus depth limits |
| CVE-2026-44029 archive absolute paths | path | — (sandboxed builtins) | — | — | yes |
| CVE-2026-64846 recursive-nix TOCTOU | TOCTOU | R | ↓ | ↓ | **yes** |
| GHSA-jm6c unsigned realisations | trust logic | — | — | — | no; gate to trusted |
| CVE-2026-110450 repair overwrite | trust logic | — | — | — | no; verify-then-publish |
| CVE-2026-110451 macOS seatbelt | n/a | | | | |
| CVE-2026-110453 peer gid ignored | auth logic | — | — | — (**new risk**: userns peer-cred translation) | no |
| CVE-2026-110452 installer store owner | n/a, but relevant | | | | startup check becomes "owned by the store user" |
| CVE-2026-110449 evaluator | n/a | | | | |

**Tally.**
- 7 reduced: 45593, 46415, 52993, 53819-analogue, 39860, vh5x, 64846. Two are critical and one high.
- 9 unaffected.
- 5 n/a.
- Every reduced one except vh5x and 53819 is *also* fixed at the root cause by openat2/cap-std. Privilege separation is **defence in depth for the bug class most likely to recur** (cross-cutting lesson 2 in that document). It is not a substitute for the handle discipline.

### 2.7 Cross-cutting comparison

| Axis | A | B | C | D | E |
|---|---|---|---|---|---|
| Parser RCE blast radius | root | ekabuild (store) / nothing with tier 3 | ekabuild | root (bounded FS view) | B or C |
| Daemon TOCTOU | root | ekabuild | ekabuild, kernel-bounded | root within `ReadWritePaths` | B or C |
| Sandbox escape (kernel bug aside) | build UID | build UID | build UID (subuid) | build UID | same |
| Privileged code we write | all | helper ≈1 kLoC [I] | none | all | helper |
| Complexity | low | medium | medium | low | medium-high |
| Hot-path IPC | 0 | 0 per NAR/file; ~2 RTT per build | 0 | 0 | 0–2 |
| Root-owned store | yes | no (`ekabuild`) | no | yes/no | no |
| Rootless container / CI | needs root | needs root | **yes** if userns works | needs systemd | yes |
| GC runtime roots | /proc scan | helper scans | roots service, else unsafe | /proc scan | |
| Remote untrusted peers (`lease`) | network stack as root | network stack unprivileged | unprivileged | root | |

**Performance detail [I].**
- A Unix-socket round trip with fd passing costs tens of microseconds. Build setup already costs milliseconds: fork, namespaces and mounts, measured as "per-derivation sandbox overhead" (#179).
- In B, the helper is called at build start (map range, create cgroup), at build end (kill cgroup, if not delegated), and never per file.
- Output canonicalisation: in B/C the daemon is userns-root over the build range, or the helper hands it a `CAP_CHOWN`-capable ns (§5.1). So the O(files) `fchown`/`fchmod`/`utimensat` happen in the daemon with no IPC.
- NAR import, CAS materialisation (reflink/write) and GC unlink are owner operations. They need no privilege because ekabuild owns the store.
- The only per-object hop is in the optional tier 3: parser worker to store service. It is streaming, so it costs one extra copy. Splice or `SCM_RIGHTS` of memfds avoids that for large NARs.

**Compatibility detail.**
- *Store owner:* C++ clients and the C++ daemon accept any owner equal to their euid (§1.1). The one risk is root `store=auto`; mitigate with `store=daemon` and a read-only/locked legacy DB (README Decision 2). `fs.protected_hardlinks` means optimise and dedup can only hardlink ekabuild-owned files.
- *trusted-users:* unchanged if the acceptor authenticates in the init userns. Peer credentials are passed as an authenticated record to the worker.
- *`nix-store --serve` / ssh-ng:* the remote side execs `nix-store --serve` or `nix-daemon --stdio` as the ssh user.
  - When the ssh user is **root**, upstream `--stdio` with `store=auto` opens the local store directly as root (`daemon.cc:582-607`; `store-registration.cc:62-70`).
  - ekabuild's `nix-daemon` shim must **always splice to the socket** and never process ops as root. Trust follows the authenticated peer: root is in `trusted-users`.
- *Recursive Nix / builder RPC:* served by the daemon over a socket in the build dir. In B/C its TOCTOU blast radius (64846) drops to `ekabuild`. Keep the RFC 203-style minimal RPC.
- *NixOS:*
  - `nix.readOnlyStore` bind-mounts the store read-only. In A the daemon remounts it in a private ns (`local-store.cc:664-670`). In B/C systemd must do it (`ReadWritePaths=/nix/store`), or the helper hands over a writable mount fd (`open_tree` + `mount_setattr`).
  - Activation-time `register-nix-paths` must run as `ekabuild` (precedent: `unprivileged-daemon.nix:30-33`).

**Containers and CI.**
- **Rootful Docker:** default seccomp and AppArmor block `unshare(CLONE_NEWUSER)` and new `proc` mounts while `/proc` is masked **[ext]**. Images therefore run single-user with `sandbox=false`. Model A inside works only with `--privileged`. **C with `sandbox=false`, or with the sandbox where userns is allowed, is the honest mode.**
- **Rootless podman:**
  - The container is already a userns with typically 65536 subuids.
  - Nested userns is allowed **[ext]**, but mounting a fresh `proc` needs `--security-opt unmask=/proc/*` or similar **[ext]**.
  - C fits if the container's range is split: daemon 0, builders 1..65535 with `uid-range` off. auto-uids' default `0x34000000` start is unmapped and fails, so ekabuild must size slots from `/proc/self/uid_map`.
- **GitHub Actions:**
  - Runners are VMs with passwordless sudo, so A and B work. Installers use a root daemon today.
  - Ubuntu 24.04 images enable the AppArmor userns restriction **[ext, verify]**. C needs a `sysctl` (sudo) or an AppArmor profile for the daemon binary.
- **Kubernetes:** user-namespaced pods (`hostUsers: false`) plus `procMount: Unmasked` make C viable **[ext]**.

**Orchestrator / `lease` (running builds for remote untrusted peers).**
- New risks over local use:
  1. Network-facing protocol parsing: QUIC/TLS/iroh, peer protocol, NARs from peers.
  2. Untrusted build *inputs and derivations* from another party.
  3. FOD network egress from the lender's IP.
- In A, item 1 runs as root. That is the strongest single argument against A for ekabuild, since upstream never had a network listener in the daemon.
- In B/C, run each peer session in a tier-3 worker (separate UID, seccomp, Landlock, no store write). Its uploads go through the same verify-then-publish path as untrusted local clients. Decision 7's rule "remote work never gets trusted-user powers on the lender" maps directly to that worker's credential.
- Builds for remote peers:
  - always a per-build netns;
  - pasta with an egress policy for FODs;
  - cgroup limits from the scheduler;
  - optionally a dedicated slot pool, so their UID ranges never overlap local ones.

  This is model-independent, but in C nothing on the lender runs as root at all, which suits "lend my workstation".

---

## 3. Kernel features and distro realities **[ext]**

| Feature | Availability | Relevance |
|---|---|---|
| Unprivileged userns | Mainline since 3.8. `user.max_user_namespaces` (0 disables). **Debian**'s `kernel.unprivileged_userns_clone` patch defaulted to 0 before bullseye (11) and to 1 since. **RHEL 7** shipped `max_user_namespaces=0`; RHEL 8+ enables it. linux-hardened disables it | C and single-user sandbox. A and B are unaffected (root creates the namespaces) |
| Ubuntu AppArmor userns restriction | 23.10 introduced `kernel.apparmor_restrict_unprivileged_userns`; enabled by default from 24.04. Unconfined unprivileged processes *can* create a userns but get no capabilities in it unless an AppArmor profile grants `userns,` | C needs a shipped AppArmor profile for `ekabuildd` (as Chrome and podman do). Root (A/B helper) is unaffected |
| subuid/subgid | shadow-utils `useradd` allocates `SUB_UID_COUNT` (65536) per new user. `newuidmap` is setuid root (Debian, Arch) or uses file caps (Fedora). systemd ≥ 256 offers `systemd-nsresourced` as a dynamic alternative | C range sizing: auto-uids wants 2^23 IDs. Allocate e.g. `ekabuild:872415232:8388608` explicitly |
| cgroup v2 delegation | `Delegate=yes` hands the unit its subtree (ownership of the dir). The "no internal processes" rule means the daemon must move itself to a leaf such as `…/supervisor`. User sessions delegate `cpu memory pids` by default | All models. Required for C, where the daemon cannot `mkdir` elsewhere. `cgroup.kill` from 5.14. `CLONE_INTO_CGROUP` from 5.7 |
| Landlock | ABI 1 = 5.13 (fs), 2 = 5.19 (refer), 3 = 6.2 (truncate), 4 = 6.7 (TCP bind/connect), 5 = 6.10 (ioctl on devices), 6 = 6.12 (scoping abstract Unix sockets and signals). Works unprivileged with NNP. Upstream uses ABI 6 best-effort (`linux-derivation-builder.cc:462-495`) | Builders: abstract-socket scope. **Also self-sandbox tier-3 parsers and the daemon** (deny everything but the store, state and build root) |
| seccomp user notification | `SECCOMP_RET_USER_NOTIF` 5.0, `…FLAG_CONTINUE` 5.5, `ADDFD` 5.9, killable wait 6.0 | Optional. Lets the daemon emulate or deny syscalls in builders (`mknod`, `chown` to unmapped IDs, setuid chmod) instead of failing. Useful for C, where some syscalls fail in a userns. Not a security boundary on its own (TOCTOU on pointer args) |
| openat2 `RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS` | 5.6 | Handle discipline (§4). Make it a hard floor for B/C |
| fd mount API (`open_tree`, `move_mount`, `mount_setattr`) | 5.2 / 5.12 | Helper can hand back a detached writable store mount. Read-only/nosuid bind of inputs |
| idmapped mounts | 5.12; in a userns only for filesystems that allow it (tmpfs 6.3) | An option for the helper to present ekabuild-owned inputs as root-owned inside a sandbox. Not needed initially |
| pasta (passt) | Userspace, rootless | Per-FOD netns in every model |

**Kernel floor proposal [I]:**
- B: 5.15 (Ubuntu 22.04, RHEL 9, Debian 12 ≥ 6.1), with Landlock-6 features best-effort.
- C: the same, plus working unprivileged userns. Fail loudly when missing (README recommendation C.15).

---

## 4. Rust-specific advantages and their limits

1. **Memory safety removes the GHSA-vh5x class** (heap corruption from parser recursion) in safe code. It does *not* remove:
   - stack exhaustion from deep recursion: async recursion and boxed futures still need a depth limit of 64 and bounded allocation;
   - logic and trust bugs (jm6c, 110450, 110453);
   - TOCTOU: Rust's `std::fs` is path-based and will follow symlinks just like C++;
   - `unsafe` in FFI (SQLite, zstd, TLS if not rustls).

   So Rust shrinks the *probability* of parser RCE; privilege separation shrinks its *impact*. Neither replaces the other.

2. **Handle discipline.** Use cap-std (`cap_std::fs::Dir`, which resolves beneath via openat2 where available) and rustix `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` for every builder-reachable tree.
   - Ban `std::fs::*`, `std::path::Path`-taking syscalls and `Command::current_dir` in the daemon crates that touch build trees, via `clippy::disallowed_methods` / `disallowed_types`.
   - The fix for CVE-2025-46415 ("mixing absolute and relative names") becomes a type error: `Dir::remove_dir_all(&self, rel: &RelPath)`, where `RelPath` cannot start with `/` or contain `..`.

3. **Capability-limited types enforce the privilege boundary.**
   - The helper client crate exposes no constructor for raw paths or UIDs. Operations take `OwnedFd`-backed newtypes (`BuildDirFd`, `CgroupFd`, `PidFd`) and a `SlotId` token that only the helper mints (`Hello` returns the pool). The daemon cannot express "map UID 0" or "chown /etc/shadow".
   - The helper side re-validates every fd with `fstat`/`statx`: expected `st_dev` (the store fs), owner in the slot's range or `ekabuild`, type directory, and a `STATX_MNT_ID` within the build root's mount. It rejects otherwise. Then it acts on the fd only (`fchown`, `fchmodat(fd, "", AT_EMPTY_PATH)`).
   - A sealed trait `Privileged` is implemented only in the helper crate, so no daemon code can call privileged syscalls directly.
   - Workspace layout: the `ekabuild-privhelper` crate is `#![forbid(unsafe_code)]` except a reviewed rustix shim, single-threaded, no tokio, no allocator-heavy deps, no serde of client data. Messages are fixed-layout and length-checked.
   - Fuzz the helper's decoder and the validator with cargo-fuzz.

4. **Spawn without fork-in-threads.** Use `clone3`/`pidfd` via rustix, with no allocation between clone and exec. This is upstream #16119's problem, and it is simpler when the privileged spawner is a separate single-threaded process.

---

## 5. Recommendation

**B by default, C as a supported mode, D hardening on both, sharing one core (E).**

### 5.1 Root helper API sketch (`ekabuild-privhelper`, B only)

Transport:
- `SOCK_SEQPACKET` on a socketpair inherited from systemd. The helper is a separate unit (`ekabuild-privhelper.service`), and the daemon unit has `BindsTo=`.
- The helper accepts only the one peer whose `SO_PEERCRED` UID is `ekabuild` and whose pidfd matches the daemon's main PID.
- Every request carries fds by `SCM_RIGHTS`. **No path strings except fixed, helper-config paths.**

| # | Op | Input | Effect | Why root |
|---|---|---|---|---|
| 0 | `Hello{ver}` | — | Returns the configured slot pool (start, count, size), features, kernel caps | — |
| 1 | `MapUserns{pidfd, slot, mode: Single1000 \| Range65536, kvm: bool}` | pidfd of a child that the daemon created with `CLONE_NEWUSER` and that is stopped on a pipe | Writes `uid_map`/`gid_map`/`setgroups` for that pid, mapping onto **the slot's** range only (plus the configured `kvm` gid if requested and allowed) | `CAP_SETUID` in the init ns |
| 2 | `MapDaemonNs{pidfd}` | Once at startup | Gives the daemon's *own* worker userns `0 → ekabuild` plus the whole slot pool 1:1, so the daemon gets `CAP_CHOWN`/`KILL`/`SETUID` over build UIDs **inside** that ns (as nswrapper does). This removes per-file and per-kill helper calls | Same |
| 3 | `CgroupCreate{slot}` → `CgroupFd` | — | Only when systemd delegation is unavailable. Creates `…/ekabuild/build-<slot>` and passes an O_PATH fd | cgroupfs write |
| 4 | `ScanRuntimeRoots{}` → stream of store paths | — | Reads `/proc/*/{exe,maps,environ,fd,cwd}` and returns **only** strings matching the store-path regex (the upstream roots-daemon semantics) | `CAP_SYS_PTRACE` |
| 5 | `WritableStoreMount{}` → mount fd | — | `open_tree(/nix/store, CLONE)` plus `mount_setattr(rw)` when the store is a read-only bind and systemd `ReadWritePaths` isn't used | `CAP_SYS_ADMIN` |
| 6 | `AdoptLegacy{dirfd_of_store, name}` | A store-path name (validated by regex) | `fchownat`-recursive (beneath, no symlinks) a root-owned legacy path to `ekabuild`. Used by migration and GC | `CAP_CHOWN` |
| 7 | `Shutdown` | — | — | — |

Deliberately **not** in the helper:
- mounts inside sandboxes (the daemon does them as userns-root);
- canonicalisation;
- deletion;
- network setup (pasta is rootless);
- reading any client data.

**Accept loop.** The acceptor runs as `ekabuild` in the init userns. It authenticates peers (keeping the 2.37 semantics, including the build-group rejection and 110453's lesson) and forwards `{fd, uid, gid, trusted}` to the userns-resident core.

### 5.2 Process tiers (both modes)

1. **Acceptor**: `ekabuild`, init userns. Peer auth only.
2. **Core** (`ekabuild`, owner of the store, userns-root over the slot pool): scheduler, CAS, metadata DB, materialisation, GC, sandbox construction, output registration. Also the substitution HTTP client [I: could be split into tier 3 later].
3. **Per-connection workers** (optional at first, recommended for orchestrator peers and untrusted local clients):
   - Runs as `ekabuild-w`, or the same UID in its own userns with no store access.
   - Under Landlock with no filesystem access, seccomp, and NNP.
   - Parses the worker protocol, NARs and the peer protocol, and forwards typed requests over a channel.
   - Data destined for the store flows as a stream that the core re-hashes (narHash and CA/signature checks happen in the core).
   - The core still parses NAR structure for materialisation, but only for data whose authorisation is already checked, using a strict, fuzzed decoder.
   - Trusted clients may skip tier 3 for performance, since they are root-equivalent anyway.

### 5.3 Threat model

| Adversary | Capability | Must not gain |
|---|---|---|
| Untrusted local user (allowed-users) | Any worker-protocol bytes | Store paths that aren't hash-, CA- or signature-valid; files outside the store; `ekabuild` code execution; root |
| Substituter / network MITM | Arbitrary narinfo/NAR/HTTP bytes | Same (signature checks; parsing in a confined tier) |
| Remote peer (orchestrator, `lease`) | Peer protocol, NARs, derivations to build | Trusted-user powers; store writes except verified outputs; egress beyond FOD policy |
| Malicious builder | Code as a build UID in a sandbox, controls its build tree and outputs | Host files via daemon TOCTOU (handle discipline), other builds (UID slots, netns, Landlock), persistence after the build (cgroup.kill), root (helper never maps 0) |
| Compromised core (`ekabuild`) | — | Root and non-store host files. **Accepted:** it can tamper with the store, which on NixOS is deferred root. Detect with `verify` against signed narHashes |
| Compromised helper | — | Out of scope; keep it tiny |

Out of scope: kernel LPE from a builder (the userns attack surface is the same in every model) and a malicious trusted user.

### 5.4 Mode C specifics

- Same core and acceptor. `UidBroker = NewUidMap` runs `newuidmap` for op 2 once at startup. Per-build maps then nest inside the daemon's userns, so ops 1 and 2 need no further setuid calls.
- No ops 3–6:
  - cgroups via `Delegate=yes`, otherwise run without them (warn: no memory admission);
  - roots via a roots service, or refuse GC of paths younger than N minutes;
  - read-only store via systemd;
  - no legacy adoption, so C requires a store created by ekabuild or migrated in B once.
- Ship an AppArmor profile for Ubuntu. Detect a missing userns and fail with a precise message, never a silent `sandbox-fallback`.

### 5.5 Migration from a root-owned store

1. **Coexistence first** (README Decision 12). If C++ `nix-daemon` is running, refuse to start. Read the old `db.sqlite` read-only.
2. **Ownership.** New paths are created owned by `ekabuild`. Legacy root-owned paths stay valid; reading them needs nothing.
   - A background, rate-limited `AdoptLegacy` sweep (B helper op 6) converts them. Alternatively a one-shot `ekabuild migrate --chown` runs as root, offline, using a beneath-resolving walk.
   - GC of unadopted paths goes through the helper, or is deferred.
3. **Store dir.** `/nix/store` becomes `ekabuild:ekabuild 1775`. It does not need to be `root:nixbld`, because builders never write the host store: outputs go to the chroot store dir (build-execution §3.2).
4. **State dirs.** Chown `/nix/var/nix/{gcroots,profiles,temproots,builds,daemon-socket,userpool*}` to `ekabuild`. Keep `gcroots/per-user` and profiles semantics.
5. **NixOS.** A module option `services.ekabuild.privilegeModel = "helper" | "subuid"` handles:
   - `ReadWritePaths=/nix/store`;
   - `register-nix-paths` as `ekabuild`;
   - the `/etc/subuid` entry;
   - a startup check "store owned by the configured user", the analogue of 110452.
6. **Rollback.** `chown -R root:root` plus the stock nix-daemon works, because the C++ daemon accepts any owner equal to its euid and re-canonicalises lazily. Document it.

### 5.6 Phasing [I]

1. Ship B with tiers 1–2, ops 0–2 and 6, and D hardening. This gets the bulk of the benefit and fixes upstream #1705 and #789 structurally.
2. Add C (`newuidmap` broker, AppArmor profile, rootless CI matrix).
3. Add tier 3 for orchestrator peers first, then for untrusted local clients.
4. Optional: `systemd-nsresourced` as a third `UidBroker` (upstream #15103).

---

## 6. Open questions

- The Ubuntu 24.04 GitHub runner userns setting, and current Docker/podman defaults: verify on real runners before promising C for CI (network use needs approval).
- ~~Whether any common tooling (Hydra, nix-serve, harmonia, cachix push) checks `/nix/store` owner == 0.~~ Resolved (2026-12-28): §6.1.
- Lix's current privilege stance: needs a source check.
- The cost of tier-3 streaming for `nix copy` of large closures (measure against Determinate's parallel-import numbers).

### 6.1 Common tooling on an owner-mode store (roadmap §7 item 5, resolved 2026-12-28)

None of the four named tools checks that `/nix/store` is owned by uid 0;
what matters for them is whether they go **through the daemon** or read
**C++ Nix's own state** (its `db.sqlite`, its `.lock` files, its worker
processes). But two system programs **do** check the owner of files they
read from the store, and fail on a daemon-owned store (concern 256): OpenSSH
and logrotate. The module fixes both with a root-owned idmapped view of the
store (`services.ekabuild.ownerStoreView = "idmapped"`, the default in owner
mode; below). Checked in
`vm-owner-tooling` (`nix/tests/owner-tooling.nix`: a disk-image NixOS
machine taken over as in docs/release-readiness.md §4.2, plus a stock
`client` VM) and, where not run, from the source of the nixpkgs pin
(`c8f9065`).

| Tool | Result | Why | Workaround / fix |
|---|---|---|---|
| **OpenSSH client** (`ssh`, so also `nix copy`/remote builds over ssh *from* the owner machine, git over ssh, …) | **Works with the idmapped view** (VM: root and users, `nix copy` to and from a stock machine, after a reboot). **Without it, fails** (VM control): `Bad owner or permissions on /nix/store/…-systemd-261.1/lib/systemd/ssh_config.d/20-systemd-ssh-proxy.conf`; every ssh as root (and as any user) exits before connecting | `readconf.c` requires a config file it reads with permission checks to be owned by root or the user and not group/world-writable. NixOS's `/etc/ssh/ssh_config` `Include`s systemd's ssh-proxy config from the store (`programs.ssh.systemd-ssh-proxy.enable`, default on); a home-manager `~/.ssh/config` is a store symlink too. With the store owned by `ekabuild`, both are "bad owner" | **Fixed** by the root-owned view (`ownerStoreView = "idmapped"`, below). With `"none"`: `programs.ssh.systemd-ssh-proxy.enable = false` for the system config; no workaround for a store-linked `~/.ssh/config` except copying it |
| **logrotate** (`services.logrotate`) | **Works with the idmapped view** (VM). **Without it, fails** (VM control): `Ignoring /nix/store/…-logrotate.conf because the file owner is wrong (should be root or user with uid 0)`; the unit fails, no log is rotated | logrotate refuses config files not owned by root | **Fixed** by the view (concern 256) |
| sudo (`security.sudo`) | Works (VM), control | NixOS's sudo does not trip its plugin owner check here | — |
| nix-serve 0.2 (`services.nix-serve`) | **Works** (VM): narinfo signed with the module's key, NAR fetched and verified by a stock client, ekabuild-era paths served, collected paths 404, also after a reboot | `Nix::Store->new()` with `NIX_REMOTE=daemon` for path info, `nix store dump-path` for NARs: all through ekabuildd | — |
| harmonia 3.2 (`services.harmonia`, the pin) | **Fails** (VM): C++-era paths are served, ekabuild-era paths are 404, and a C++-era path ekabuild collected still gets a narinfo but no NAR | harmonia ≥ 3 never talks to a daemon: it opens `/nix/var/nix/db/db.sqlite` read-only (`harmonia-cache/src/store.rs`, `nix_db_path`) and reads NARs from the files. ekabuild never writes that DB (Decision 12): it is frozen at the takeover | **Known difference** (concern 255, decided 2026-12-28): use nix-serve or harmonia 1.x (below). A fix would need an upstream-schema mirror DB kept by ekabuild |
| harmonia 1.0.2 (nixos-24.11) | **Works** (VM), as nix-serve | links `libnixstore` (`openStore()` → daemon) | the workaround for 3.x |
| `nix copy --to ssh-ng://` / `--from ssh://` | **Works** (VM), all four directions: stock client → owner (`nix-daemon --stdio` on the owner forwards to ekabuildd because of `store = daemon`), owner → stock client over `ssh://` (`nix-store --serve`), owner as the client to and from a stock store | everything through the daemon; paths arrive owned by `ekabuild`. An unsigned path is refused without `--no-check-sigs` ("lacks a signature by a trusted key"), exactly as by the C++ daemon in the C++-era control | — |
| `nix-store --verify --check-contents`, `--optimise`, `nix why-depends [--precise]`, `nix path-info --closure-size` | **Work** (VM): optimise hardlinks identical files through `.links` (owned by `ekabuild`, mode 0444 kept); closure size = Σ narSize | daemon ops / client-side reads of world-readable files | — |
| `nix profile install` (root, and a user with a 0700 home), legacy `profiles/per-user/<user>` profiles, `nix-env -p /nix/var/nix/profiles/system --set`, `switch-to-configuration boot`, reboot, `nix-collect-garbage -d` | **Work** (VM) after the guide fix below; GC keeps every generation and user profile (0700 homes through `ekabuild-roots`) | profiles are client-side symlinks (root writes into the daemon-owned `profiles/`); roots are walked by the daemon | **Fixed:** the takeover's `chown -R ekabuild /nix/var/nix` re-owned user-owned dirs (legacy `profiles/per-user/alice`, `gcroots/per-user/alice`, Hydra's `gcroots/hydra`), so `nix-env` as that user failed with EACCES; the guide and `vm-owner` now use `chown -R --from=root` (and `--from=ekabuild` on rollback) |
| `cachix watch-store` / `watch-exec` | **Fixed** (VM, emulated trigger) | they push a path when `/nix/store/<path>.lock` is deleted (inotify, `cachix:src/Cachix/Client/WatchStore.hs`). ekabuildd created those files only for local builds; adds (`nix copy`, `nix-store --add`, `AddToStoreNar`) and substitutions took an in-memory lock only, so cachix never saw them | `PathGuard::with_lock_file` (`ekabuildd/src/state.rs`): the add and substitution locks create `<path>.lock` and delete it after registration, as upstream's `PathLocks`; unit test plus the VM's inotify watcher (valid when the lock goes) |
| `cachix push` | **Expected to work** (source; not run: it needs the cachix API and S3 presigned uploads, no offline mock) | path info from the store (`hercules-ci-cnix-store`, `openStore()` → daemon with `store = daemon`), the NAR serialised from the files (`hnix-store-nar`, world-readable). `cachix use` treats a *writable* `/nix/store` as a single-user install; NixOS's read-only bind mount keeps it multi-user, as before | — |
| Hydra (not run; source of the pin) | **Expected to work** with one configuration caveat | queue runner, evaluator and web all use `NIX_REMOTE=daemon` (`hydra.nix`); NARs via `nix-store --dump`; roots are empty regular files named after the path in `gcroots/hydra` (2775 hydra:hydra) or symlinks from `nix-eval-jobs --gc-roots-dir` — both kinds are honoured by ekabuild's GC (`ekabuild-gc/src/roots.rs`, regular-file roots tested in the VM) | Hydra's module adds `trusted-users = hydra-queue-runner` to `/etc/nix/nix.conf`; `services.ekabuild.settings.trusted-users` would *replace* it (later assignment wins): use `extra-trusted-users` there. Its `hydra-queue-runner` keeps daemon connections: stop it before a takeover (below) |

**A root-owned view of a daemon-owned store (concern 256, fixed
2026-12-28).** The failures above are about the *owner shown* to readers,
not about who can write. An idmapped mount fixes them without giving the
daemon any privilege. The module option `services.ekabuild.ownerStoreView`
(`"idmapped"` by default in owner mode on `/nix/store` with a kernel ≥ 5.12,
not in containers; `"none"` turns it off) adds a root oneshot,
`ekabuild-store-view.service`:

- **Mounts.** Over NixOS's read-only bind of `/nix/store` (stage 2,
  `boot.nixStoreMountOpts`), a second read-only bind with
  `X-mount.idmap` (util-linux, `open_tree` + `mount_setattr(MOUNT_ATTR_IDMAP)`
  + `move_mount`). The map swaps the daemon's uid and gid with 0 and maps
  every other id to itself (`u:<uid>:0:1 u:0:<uid>:1 u:1:1:<uid-1>
  u:<uid+1>:<uid+1>:…`, the same for gids): a bijection, so every file has
  a shown owner (`nixbld`, build uids unchanged) and writes through a
  writable remount of the view (a root C++ `LocalStore`'s
  `makeStoreWritable` and its re-own of the store dir, before the fence
  stops it) map back to the daemon's ids on disk. Before mounting, the
  unit re-owns the store dir to the daemon on disk (NixOS stage 2 resets it
  to `0:30000` at every boot; it then shows as `root:nixbld 1775`, as
  upstream's) and makes ekabuildd's writable view `/run/ekabuild-store-rw`
  (`ekabuild-store-rw.service`, concern 219) `--make-private`: it is a bind
  of the same mount, so the view would otherwise propagate over it too.
  ekabuildd's namespace binds `/run/ekabuild-store-rw` over the store, on
  top of the view: it reads and writes the unmapped store, and every path
  it creates shows as `root:root` to everyone else at once (same inode,
  another mount).
- **Ordering.** Both units have `DefaultDependencies=no`, run after
  `local-fs.target` (and `systemd-sysusers`/`userborn`, for the daemon's ids)
  and before `sysinit.target`; the view is `WantedBy=sysinit.target`, so
  services, logins and timers see it from boot on (namespaces made earlier
  get it by propagation). `ekabuild.service` requires and follows it, so the
  daemon's namespace is always made after the view: a view mounted under a
  running daemon propagates over its writable bind and its writes fail with
  EROFS (seen in the prototype), and a restart of the view restarts the
  daemon. Both have `X-RestartIfChanged=false`: a switch never bounces them
  (a stop would stop the daemon and release the fence, concern 222); a
  switch to a configuration without them (the rollback) stops them. The
  store dir's tmpfiles `d` rule is dropped with the view (the dir shows
  root-owned and read-only, so tmpfiles would fail with EROFS).
- **Stop.** `umount -l /nix/store`, only if the top mount there is
  idmapped (`idmapped` in `/proc/self/mountinfo`): lazy, as every program
  started since boot holds files open through the view.
- **Requirements.** Linux ≥ 5.12 and a file system with idmapped mounts
  (ext4, xfs, btrfs, f2fs; tmpfs from 6.3, zfs from OpenZFS 2.2; not 9p or
  NFS). Otherwise the unit fails with the kernel, the file system and the
  `ownerStoreView = "none"` hint, and ekabuildd (which requires it) does
  not start.

In `vm-owner-tooling` (ext4): ssh as root and as a user, `nix copy` from
the owner over `ssh://` and `ssh-ng://`, logrotate and sudo work; the
store shows `root:root` to root and to users, while the daemon's namespace
and `/run/ekabuild-store-rw` show `ekabuild`; builds, adds, substitution
from a `file://` cache, copies in, GC, `--optimise` and `--verify
--check-contents` work; a daemon restart and a reboot keep the view (mounted
before `sysinit.target`, no failed units, tmpfiles clean). In a mount
namespace with the view unmounted ssh and logrotate fail again (the
control). `vm-owner` runs the takeover, the rollback (after the switch back
no view is mounted and the store shows `ekabuild` until the guide's `chown`,
then `root`) and forward again with the view on.

Two operational findings, both in the dev-machine guide:

- **Long-lived daemon clients block the takeover.** `nix-daemon.service`
  has `KillMode=process`: stopping it leaves the workers of connected
  clients running (6 in the VM with nix-serve and harmonia 1.x), holding a
  shared `big-lock`, so `pgrep -x nix-daemon` never empties. Stop such
  services (nix-serve, harmonia 1.x, hydra-queue-runner, `cachix
  watch-store`, …) before the takeover; they reconnect to ekabuildd after.
- **`nixos-rebuild` and reboots** into the owner configuration work: the
  system profile is written as root through the daemon, the boot loader is
  installed, and after a reboot ekabuildd holds the fence, nix-daemon stays
  masked and systemd-tmpfiles reports no unsafe path transition on the
  daemon-owned `/nix/var/nix` (NixOS's own `L+ gcroots/booted-system root`
  rule included).
