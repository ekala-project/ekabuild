# Nix daemon: process model, worker protocol, local store, GC: behaviour spec

- **Source:** upstream Nix, shallow clone at `/tmp/ekabuild-src/nix`
- **Version:** 2.37.0 (`.version`), commit `2984107c252701cd23103cdc6b8ac2b229ebe7a9` (2026-12-20)
- **Scope:** what a Rust reimplementation of `nix-daemon` has to match so that the *unmodified* C++ Nix CLI (2.37) and older clients keep working, and so the on-disk store stays compatible with C++ tools that open it directly. Build execution (goals, sandbox, substitution, remote builds) is out of scope and only mentioned where the protocol touches it.
- **Citations:** `path:line` are relative to the repo root. Line numbers refer to the commit above.
- **Tags:** **[MUST]** means a client or another process can observe it (wire format, on-disk format, locking, error-vs-success). **[INTERNAL]** means an implementation choice the daemon can make differently. **[INFERRED]** means I reasoned it from code rather than reading it stated, or did not fully trace it.

---

## 0. Key takeaways for ekabuild

1. **Process model changed in 2.36.** The daemon no longer `fork()`s per connection. The acceptor re-execs *itself* as `nix-daemon --stdio --force-(un)trusted --log-format raw --process-ops` with the socket as stdin/stdout, one process per connection (`src/nix/unix/daemon.cc:436-474`). Trust is decided in the acceptor from `SO_PEERCRED`. A worker reloads `nix.conf`, but `trusted-users`/`allowed-users` are only read by the acceptor.
2. **The `--stdio` mode is a public interface.** `ssh-ng://` runs `nix-daemon --stdio` on the remote host (`src/libstore/ssh-store.cc:227-235`). When the configured store is itself a daemon (a non-root user), `--stdio` blindly splices bytes to the local daemon socket (`src/nix/unix/daemon.cc:489-519`). A Rust `nix-daemon` binary has to provide both behaviours, or the C++ `nix` binary has to stay installed under that name.
3. **Worker protocol 1.38 plus a feature set.** The daemon advertises `1.38` (macro `PROTOCOL_VERSION` says 1.39, but nothing uses it). It accepts clients from `1.18`. From 1.38 on, both sides swap a set of feature strings: `realisation-with-path-not-hash`, `delete-dead-specific-referrers` and `addTempRoots` normally, and `disable-set-options`, `add-to-store-scanning` and `submit-output` for recursive-nix sockets (`src/libstore/worker-protocol.cc:20-55`).
4. **Everything on the wire is u64 little-endian, or a length-prefixed string zero-padded to 8 bytes.** That includes booleans and `uint8_t` tags. Bulk data is sent in one of three ways: a framed stream (u64 length chunks, no padding, 0 terminator), a raw NAR, or the legacy `STDERR_READ` pull.
5. **Errors split into two kinds.** If an error is thrown *after* `startWork()`, the daemon sends `STDERR_ERROR` and the connection stays usable. If it is thrown *before* `startWork()` (argument parsing, trust checks such as untrusted `repair`, unknown opcodes), the daemon sends `STDERR_ERROR` **twice** and closes the connection (`src/libstore/daemon.cc:1234-1266`). The client keeps a connection in its pool after a daemon-reported error, so the daemon must stay in sync on the recoverable path.
6. **C++ clients bypass the daemon in several places.** A `daemon`/`unix://` store is a `LocalFSStore`. The client reads NARs and files straight from `/nix/store`, reads build logs from `/nix/var/log/nix/drvs/xx/…bz2`, and creates the perm-root symlink itself, then asks the daemon to add the indirect root (`src/libstore/include/nix/store/uds-remote-store.hh`). Also, `store = auto` run as root (state dir writable) opens the SQLite DB directly and skips the daemon (`src/libstore/store-registration.cc:66-71`). So **on-disk format, `flock` locking, SQLite VFS/WAL choice, temp-roots and GC protocols all have to interoperate with concurrent C++ processes.**
7. **Locks use BSD `flock()`, not `fcntl`** (`src/libstore/unix/pathlocks.cc:40-71`). There are five kinds: a shared/exclusive `db/big-lock`, an exclusive `gc.lock` held by the GC, per-path `<path>.lock` files where a non-empty file means stale, per-PID `temproots/<pid>` files, and `tmp-*` directory locks.
8. **SQLite schema version 10**, plus a `SchemaMigrations` table (`20251017-ca-derivations` for the `BuildTraceV3` table, `20260309-drop-redundant-indexreferrer`). Journal mode WAL with a persistent WAL, or `truncate` with the `unix-dotfile` VFS when `use-sqlite-wal=false`. `synchronous` is `normal` or `off`.
9. **Temp roots are part of the contract.** The C++ client *assumes* that a path it just added (`AddToStore`/`AddToStoreNar`/`AddMultipleToStore`) has been temp-rooted by the daemon for the lifetime of the connection (`src/libstore/remote-store.cc:364-366,466-467,512-514`). Temp roots live in `temproots/<worker pid>` (NUL-separated). The GC is told about them over `gc-socket/socket` while it runs.
10. **GC.** The GC does a BFS over referrers from each candidate. It honours `keep-outputs`/`keep-derivations` only for whole-store GC. It deletes referrers before references, then removes `.links` entries whose link count is 1. There is no trash directory any more. Runtime roots come from `/proc` (Linux), `libproc` (macOS), `lsof` (elsewhere) or an optional external roots daemon. Untrusted users may run GC; they cannot pass `ignore-liveness`, and they see censored roots.
11. **Untrusted users have broad rights.** They can add CA paths, add input-addressed paths that carry valid signatures, add signatures, add indirect roots, run GC, optimise, verify (without repair), set `max-jobs`/`cores`/`keep-failed`/`fallback`/verbosity, and choose substituters from `trusted-substituters ∪ substituters`. They cannot repair, add perm roots, add logs, ignore liveness, skip signature checks, or build input-addressed `BuildDerivation` requests.
12. **The NAR parser enforces limits** that a lax implementation would skip: depth below 64, names of 255 bytes or less, symlink targets of 4095 bytes or less, strictly increasing entry names, zero padding, and an empty `executable` marker (`src/libutil/archive.cc:181-301`).

---

## 1. Daemon process model

### 1.1 Entrypoints and options

The `nix` multicall binary provides both `nix-daemon` (legacy, `RegisterLegacyCommand`) and `nix daemon` (`src/nix/unix/daemon.cc:627-755`). Flags:

| Flag | Meaning | Source |
|---|---|---|
| `--daemon` | Ignored (back-compat) | `daemon.cc:635` |
| `--stdio` | Serve one connection on stdin/stdout instead of listening | `daemon.cc:641` |
| `--force-trusted` | Treat the peer as trusted | `daemon.cc:643` |
| `--force-untrusted` | Treat the peer as untrusted. Also forces `--process-ops` | `daemon.cc:645`, `598` |
| `--default-trust` | Reset to automatic trust | `daemon.cc:647` |
| `--process-ops` | In `--stdio` mode, process ops locally even if the configured store is a `RemoteStore` (instead of byte-forwarding) | `daemon.cc:649`, `600` |
| `--socket-path P` | Only on `nix daemon`; incompatible with `--stdio` | `daemon.cc:704-713`, `745` |
| `--store X`, `--option` … | Generic settings; they reach workers through `NIX_CONFIG` (§1.4) | |

All four trust/`process-ops` flags are stable as of 2.36 (`doc/manual/source/release-notes/rl-2.36.md:44-52`). The acceptor resolves `settings.storeUri` (`store`, default `auto` or `$NIX_REMOTE`) into a store config, but **never opens the store**. Only workers open it (`daemon.cc:574-625`). The daemon sets `path-info-cache-size=0` on the store config (`daemon.cc:578`).

**`--stdio` decision** (`daemon.cc:582-607`):
- If `--force-untrusted` is given, `processOps` is set.
- If the store is a `RemoteStore` and `processOps` is not set, the daemon calls `forwardStdioConnection`. This is a `select()`/`splice()` loop between stdin/stdout and a fresh connection to the downstream daemon. No parsing happens. The *downstream* daemon authenticates this process's uid. EOF on stdin ends the loop; EOF from the daemon side raises an error.
- Otherwise the daemon calls `processConnection(store, stdin, stdout, trust.value_or(Trusted), NotRecursive)`. Over a plain pipe the default trust is **Trusted** (comment at `daemon.cc:603-605`). Stdin/stdout are first dup'ed away and replaced with `/dev/null` (`src/nix/stdio-descriptors-private.hh:20-44`).

### 1.2 Socket path and permissions

- The path comes from `--socket-path`, otherwise `$NIX_DAEMON_SOCKET_PATH` (non-empty), otherwise `<store state dir>/daemon-socket/socket` (`src/libstore/uds-remote-store.cc:22-27`). The default is `/nix/var/nix/daemon-socket/socket`. Since 2.35 the per-store `state` is used, so `--store /foo` listens on `/foo/nix/var/nix/daemon-socket/socket` (`rl-2.35.md:89-106`).
- Without socket activation, the daemon runs `createDirs(parent)`, then `bind()`, which first `unlink`s any existing file (`src/libutil/unix-domain-socket.cc:184-188`). It then `chmod(path, 0666)` and `listen(backlog=100)` (`unix-domain-socket.cc:40-52`; mode `0666` comes from `daemon.cc:384`). Access control happens entirely in-process (§1.5). Paths longer than `sun_path` are handled through `/proc/self/fd/N/` or a fork+chdir helper (`unix-domain-socket.cc:122-182`). **[INTERNAL]**
- **Socket activation** (`src/libcmd/unix/unix-socket-server.cc:74-107`): when `LISTEN_FDS` is set, `LISTEN_PID` must equal the daemon's pid. The daemon takes fds `3..3+LISTEN_FDS-1`. It skips fds whose entry in `LISTEN_FDNAMES` (`:`-separated) does not equal `nix-daemon.socket`; fds past the end of the names list are accepted. The fds are set CLOEXEC. If no socket remains, the daemon fails with a hint about `FileDescriptorName=`. Several sockets are allowed. The shipped `misc/systemd/nix-daemon.socket.in` uses `ListenStream=@localstatedir@/nix/daemon-socket/socket`. The service uses `KillMode=process`, so workers survive daemon restarts.

### 1.3 Accept loop and workers

`serveUnixSocket` (`unix-socket-server.cc:70-166`) polls all listening fds plus an auxiliary SIGCHLD self-pipe. For each readable socket it calls `accept()` and then the handler. An `Error` thrown by the handler is logged as `while processing connection: …` and the accepted fd is closed. An `AbortServeSocket` stops the daemon.

Handler (`daemon.cc:413-475`):
1. Unless trust is forced, call `getPeerInfo` (§1.5) and `authPeer`. An unauthorised peer makes the handler throw, so **the socket is closed with zero bytes written**. The client sees "Nix daemon disconnected unexpectedly". **[MUST]**
2. Log `accepted connection from pid P, user U (trusted)`.
3. `spawnProgram` runs `/proc/self/exe` on Linux, otherwise `getSelfExe()`:
   - `argv0 = "nix-daemon.worker-<peerpid>"`. The CLI drops everything after the last `.` to pick the multicall entry.
   - args are `--stdio --force-trusted|--force-untrusted --log-format raw --process-ops`, plus `-v…` if the acceptor's verbosity is above `info`.
   - `chdir("/")`, `setsid()`, `dieWithParent=false`.
   - stdin and stdout are the socket.
   - The environment is the acceptor's environment plus `NIX_CONFIG=<acceptor's overridden settings as key=value>` (`daemon.cc:338-362`). With `use-cgroups`, it also carries `_NIX_DAEMON_ROOT_CGROUP`.
   - The parent does not wait for the child (`.release()`).
4. SIGCHLD handling: a self-pipe triggers `waitpid(-1, WNOHANG)` reaping. If a child dies of SIGILL/SEGV/BUS/ABRT/SYS/FPE, a crash counter goes up. After 64 crashes the acceptor stops with `AbortServeSocket` (`daemon.cc:332-411`). **[INTERNAL]**
5. With `use-cgroups` (requires `Xp::Cgroups`), the acceptor first moves itself into `<root cgroup>/nix-daemon` and enables `+cpu +memory +io +pids` in the root's `cgroup.subtree_control` (`daemon.cc:291-330`). This is build-related; mentioned for completeness.

Effects of the re-exec model (`rl-2.36.md:23-42`): there is no shared address space or state between connections. Each worker opens its own `LocalStore`, which means its own SQLite handle, its own shared `big-lock`, and its own `temproots/<pid>` file. **Concurrency between clients is concurrency between processes.** Changes to `nix.conf` affect new workers without a restart; `allowed-users`/`trusted-users` do not.

### 1.4 Which configuration a worker sees

A worker is a fresh `nix` process. It reads `/etc/nix/nix.conf`, then the user config files, then `NIX_CONFIG` (`src/libstore/globals.cc:111-136`). `NIX_CONFIG` holds the acceptor's settings that were "overridden": anything set by user config files, `NIX_CONFIG` or the command line, but not by the system `nix.conf`, because `resetOverridden()` runs after it (`globals.cc:122-125`). The worker's experimental features therefore come from the daemon's configuration. **Client-sent `experimental-features` are ignored** (§1.7).

### 1.5 Peer credentials and authorisation

`getPeerInfo` (`unix-socket-server.cc:27-68`):
- Where `SO_PEERCRED` exists (Linux, OpenBSD): `getsockopt(SOL_SOCKET, SO_PEERCRED)` gives `pid`, `uid`, `gid`.
- Otherwise `LOCAL_PEERCRED` (macOS/FreeBSD) gives `xucred.cr_uid`/`cr_gid`, and `LOCAL_PEERPID` gives the pid where available. Any field may be missing.

`authPeer` (`daemon.cc:242-267`):
- `user` is `getpwuid(uid)->pw_name`, or the decimal uid if there is no passwd entry, or unknown. `group` is `getgrgid(gid)->gr_name`, or the decimal gid.
- `trusted` is `matchUser(user, group, trusted-users)`.
- **Reject** if `(!trusted && !matchUser(user, group, allowed-users))`, **or** if `group == build-users-group`. The second condition rejects build users even when they are trusted. Message: `user '%s' is not allowed to connect to the Nix daemon`.
- `matchUser` (`daemon.cc:205-229`):
  - `*` matches everyone. Otherwise a literal user name matches.
  - For each `@grp` entry: match if the peer's *current gid's* group name equals `grp`, or if `user` appears in `getgrnam(grp)->gr_mem`.
  - On macOS, `mbr_check_membership` (uid UUID against group UUID) is also tried (`daemon.cc:167-189`).
  - The peer process's real supplementary groups are **not** consulted; membership is name-based through `/etc/group`. **[MUST]**
- Defaults: `trusted-users = root`, `allowed-users = *` (`daemon.cc:68-103`). These settings belong to `AuthorizationSettings`, which only `daemon.cc` reads. Trusted users can always connect.

With `nswrapper` (§3.11), the daemon runs inside a user namespace where client uids outside the mapping appear as the overflow uid. **[INFERRED]** Name-based ACLs would then not work as intended.

### 1.6 Privilege model: what untrusted clients can and cannot do

The daemon worker runs with the daemon's privileges (normally root). "Trusted" means "equivalent to root" (`daemon.cc:79-82`). Exact checks in `performOp` (`src/libstore/daemon.cc:317-1133`):

| Operation | Untrusted behaviour | Fatal? |
|---|---|---|
| `AddToStore` (≥1.25) `repair=1` | `you are not privileged to repair paths` | yes (before `startWork`) `daemon.cc:458-461` |
| `AddToStoreNar` / `AddMultipleToStore` `repair=1` | `you are not privileged to repair store paths` | yes `:543-546`, `:986-989` |
| `AddToStoreNar` / `AddMultipleToStore` `dontCheckSigs=1` | silently forced to 0 | n/a `:547-548`, `:990-991` |
| `AddToStoreNar` `ultimate` | forced to `false` for untrusted. **For `AddMultipleToStore` it is forced false for everyone** | n/a `:561`, `:992-993` |
| `BuildPaths` / `BuildPathsWithResults` with `bmRepair` | `repairing is not allowed because you are not in 'trusted-users'` | yes `:606-607`, `:624-625` |
| `BuildDerivation` of an input-addressed derivation | `you are not privileged to build input-addressed derivations`. For CA derivations, `drvPath` is recomputed as `writeDerivation(unresolve(drv))` | no (after `startWork`) `:686-703`. Note that `bmRepair` is *not* checked here. |
| `AddPermRoot` | `you are not privileged to create perm roots …` (checked before reading args) | yes `:739-742` |
| `AddBuildLog` | `you are not privileged to add logs` (after `startWork`, but the framed log is never read, so the stream desyncs) | effectively yes `:1064-1079` |
| `VerifyStore` `repair=1` | `you are not privileged to repair paths` | no `:948-949` |
| `CollectGarbage` `ignoreLiveness=1` | `you are not allowed to ignore liveness`, **for everyone** | no `:825-826` |
| `FindRoots` | `findRoots(censor=!trusted)`: runtime and temp-root link names become `{censored}` | n/a `:776` |
| `SetOptions` | only a whitelist of overrides (§1.7) | n/a |
| `RegisterDrvOutput` | always `CheckSigs`, **trusted or not** | no `:1040-1046` |
| `AddSignatures`, `AddIndirectRoot`, `AddTempRoot(s)`, `OptimiseStore`, `VerifyStore` (no repair), `QueryValidPaths` with `substitute=1`, `EnsurePath`, GC | allowed | |

**Signature policy for imported paths** (`src/libstore/local-store.cc:1074-1087`, `src/libstore/path-info.cc:126-136`): `LocalStore::addToStore` rejects the path (`cannot add path '%s' because it lacks a signature by a trusted key`) when `checkSigs && require-sigs && checkSignatures()==0`. `checkSignatures` returns "infinite" when the path really is content-addressed, that is `makeFixedOutputPathFromCA(name, ca+refs) == path`. **So untrusted clients can import any correctly content-addressed path without a signature.** Otherwise at least one signature has to verify against `trusted-public-keys`, plus the public halves of `secret-key-files` (`src/libstore/keys.cc:9-36`). The `require-sigs` value used is the one in the **store config**, snapshotted when the worker opens the store, before `SetOptions` (`local-store.cc:101-104`). **[INFERRED]** A client override of `require-sigs` therefore has no effect.

The trust result is reported back in the handshake as `remoteTrustsUs = trusted ? store->isTrustedClient() : NotTrusted`. `LocalStore::isTrustedClient()` returns `Trusted` (`daemon.cc:1200-1207`, `local-store.cc:1682-1685`).

### 1.7 Client settings forwarding (`SetOptions`, op 19)

**Client side** (`src/libstore/remote-store.cc:131-165`). The client sends `SetOptions` right after the handshake unless the feature `disable-set-options` was negotiated. Fields, all u64:
1. `keepFailed`, `keepGoing`, `tryFallback`, `verbosity` (0..7), `maxBuildJobs`, `maxSilentTime`.
2. obsolete `useBuildHook` (client sends `1`).
3. `verboseBuild`, encoded as a verbosity: client sends `0` (lvlError) if verbose, else `7` (lvlVomit). The daemon interprets `value == 0` as verbose.
4. obsolete `logType` (0), obsolete `printBuildTrace` (0).
5. `buildCores`, `useSubstitutes`.
6. `count`, followed by `count` × (`name` string, `value` string).

The override map is every libstore and filetransfer setting the client considers "overridden" (user config, `NIX_CONFIG`, CLI). Removed from it: the fixed fields above, `show-trace`, `experimental-features`, `use-xdg-base-directories`, `plugin-files`. Values are the settings' canonical `to_string()`. `extra-*` entries arrive already merged under the base name.

**Daemon side** (`daemon.cc:836-869`, `222-315`). Only in non-recursive mode does the daemon apply the following (recursive mode reads the request and ignores it):
- **Fixed fields are applied for every client, trusted or not:** keep-failed, keep-going, fallback, the global verbosity (this also decides which `STDERR_NEXT` lines get forwarded, §1.9), max-jobs, max-silent-time, verbose-build, cores, substitute.
- Overrides, in order:
  - `ssh-auth-sock`: ignored.
  - `experimental-features`: ignored, with a debug message if it differs.
  - `plugin-files`: ignored, with a warning.
  - If **trusted**, or the name is exactly one of `timeout`, `max-silent-time`, `build-poll-interval`, `connect-timeout`, or the name is `builders` with value `""`: `settings.set(name, value)` and `fileTransferSettings.set(name, value)`. Unknown names are silently ignored.
  - Else if the name is `substituters` or one of its aliases: keep only the requested refs that are in `trusted-substituters ∪ current substituters`. A ref without a trailing `/` in its authority also matches with `/` appended. The kept list *replaces* `substituters`. Each dropped ref produces the warning `ignoring untrusted substituter '%s', you are not a trusted user…`.
  - Else warn `ignoring the client-specified setting '%s', because it is a restricted setting and you are not a trusted user`.
  - `UsageError`s while setting are logged as warnings and not returned as errors.
- Response: `STDERR_LAST` only. There is no result payload.

`settings` is a single `Config` that combines Local/GC/Worker/LogFile/NarInfoCache settings (`src/libstore/include/nix/store/globals.hh:101-106`). A trusted client can therefore override any libstore setting for its worker (sandbox, keep-*, min-free, trusted-public-keys, …), except where a value was snapshotted when the store opened. **[INFERRED]**

### 1.8 Interrupts and disconnects

- In `processConnection` (non-recursive), `MonitorFdHup` runs a thread that `poll()`s the client fd for `POLLHUP` (Linux) or `kqueue EV_EOF` (macOS). On hang-up it calls `triggerInterrupt()` (`src/libutil/unix/include/nix/util/monitor-fd.hh`, `daemon.cc:1143-1161`). An interrupt callback calls `shutdown(SHUT_RDWR)` on any downstream `RemoteStore` connections, to break forwarding deadlocks. `checkInterrupt()` then throws `Interrupted` (a `BaseError`, not an `Error`) at the next check point. RAII cleanup runs: builds are killed, locks released, temp dirs removed. The outer `catch (std::exception&)` tries to send an error, and the worker exits.
- There is no in-protocol cancel message. A client cancels by closing the socket. **[MUST]**
- `EndOfFile` or `Interrupted` while reading the next opcode ends the loop cleanly (`daemon.cc:1218-1226`).
- When a worker exits, the `LocalStore` destructor deletes `temproots/<pid>` and waits for any auto-GC thread to finish (`local-store.cc:444-474`).
- The interrupt flag is cleared when `processConnection` returns (`daemon.cc:1146`). This matters for the in-process recursive daemon.

### 1.9 Logger tunnelling (stderr channel)

Constants (`src/libstore/include/nix/store/worker-protocol.hh:22-29`):

| Name | Value (u64) | Direction | Payload after the code |
|---|---|---|---|
| `STDERR_NEXT` | `0x6f6c6d67` | D→C | `string msg` (log line; `log()` appends `"\n"`; the client `chomp`s it and prints at error level) |
| `STDERR_READ` | `0x64617461` | D→C | `u64 len`. The client replies with `string data` of at most `len` bytes (empty means EOF) |
| `STDERR_WRITE` | `0x64617416` | D→C | `string data` for the client sink. **The 2.37 daemon never sends it**; clients still accept it |
| `STDERR_LAST` | `0x616c7473` | D→C | none. Ends the stderr phase; the op's result payload follows |
| `STDERR_ERROR` | `0x63787470` | D→C | error (§1.10). Ends the op |
| `STDERR_START_ACTIVITY` | `0x53545254` | D→C | `u64 id, u64 level, u64 type, string text, fields, u64 parentId` |
| `STDERR_STOP_ACTIVITY` | `0x53544f50` | D→C | `u64 id` |
| `STDERR_RESULT` | `0x52534c54` | D→C | `u64 id, u64 resultType, fields` |

- `fields` is a u64 count, then for each field a u64 tag followed by its value: tag `0` is a u64, tag `1` is a string (`daemon.cc:37-54`, client `worker-protocol-connection.cc:19-37`). Any other tag is a client error. Any unknown message code is a client error: `got unknown message type %x from Nix daemon`. **[MUST]**
- **The stderr phase** (`TunnelLogger`, `daemon.cc:61-196`):
  - `startWork()` sets `canSendStderr` and flushes any queued messages. Messages logged while `!canSendStderr` are queued, not dropped.
  - `stopWork()` writes `STDERR_LAST`, or `STDERR_ERROR` if there was an error.
  - Every op calls `startWork()`/`stopWork()` exactly once, then writes its result.
  - Write failures to the client turn forwarding off silently.
- Filtering:
  - `log()` and `logEI()` drop messages whose `level > verbosity`. Verbosity is the client-set value after `SetOptions`.
  - Activities and results are forwarded **regardless of level** when the protocol is ≥1.20.
  - For <1.20, a `startActivity` with non-empty text is sent as `STDERR_NEXT "<text>..."`, and stop/result are dropped (`daemon.cc:168-195`).
- Activity IDs are `(pid << 32) + counter` (`src/libutil/logging.cc:198,217`). The client merges daemon activities into its own logger, so IDs must not collide with the client's own. **[MUST]**
- Activity types (`src/libutil/include/nix/util/logging.hh:20-46`): `0 Unknown, 100 CopyPath, 101 FileTransfer, 102 Realise, 103 CopyPaths, 104 Builds, 105 Build, 106 OptimiseStore, 107 VerifyPaths, 108 Substitute, 109 QueryPathInfo, 110 PostBuildHook, 111 BuildWaiting, 112 FetchTree, 113 FetchToStore`.
- Result types (`logging.hh:48-62`), with field layouts as read by `src/libmain/progress-bar.cc:362-440`:

  | Value | Name | Fields |
  |---|---|---|
  | 100 | FileLinked | `[bytes, blocks]` |
  | 101 | BuildLogLine | `[line]` |
  | 102 | UntrustedPath | `[path]` |
  | 103 | CorruptedPath | `[path]` |
  | 104 | SetPhase | `[phase]` |
  | 105 | Progress | `[done, expected, running, failed]` |
  | 106 | SetExpected | `[activityType, n]` |
  | 107 | PostBuildLogLine | `[line]` |
  | 108 | FetchStatus | |
  | 109 | FetchToStore | `[storePath]` |
- When `json-log-path` is set, the worker also tees its logs to a JSON logger (`daemon.cc:1191-1194`, `logging.cc:401-417`). **[INTERNAL]**
- Recursive-nix daemons do **not** replace the global logger (`daemon.cc:1191`).

### 1.10 Error serialisation and error semantics

- **Protocol < 1.26:** `STDERR_ERROR`, `string what()`, `u64 exitStatus` (`daemon.cc:155`; client `worker-protocol-connection.cc:70-77`).
- **Protocol ≥ 1.26:** `STDERR_ERROR` followed by a structured error (`src/libutil/serialise.cc:573-584`, reader `:665-690`):
  ```
  string "Error"            // type; the reader requires exactly "Error"
  u64    level              // Verbosity of the error (normally 0)
  string "Error"            // former "name"; ignored
  string msg                // HintFmt text; may contain ANSI colour codes (interpolations are wrapped in ANSI_WARNING…ANSI_NORMAL)
  u64    0                  // "havePos"; the reader rejects a non-zero value
  u64    nTraces
  nTraces × { u64 0 /*havePos*/, string traceHint }
  ```
  No exit status is transmitted; the client-side `Error` gets status 1. **[MUST]** (The reader fails on any position data.)
- **Recoverable vs fatal** (`daemon.cc:1234-1266`):
  - An `Error` thrown while `canSendStderr` is true (after `startWork`) produces one `STDERR_ERROR`, and the loop continues.
  - An `Error` thrown before `startWork` produces `STDERR_ERROR`, a rethrow, and a **second** `STDERR_ERROR` from the outer handler; then the worker returns and the connection closes. This covers argument decoding failures, untrusted `repair`, AddPermRoot by an untrusted client, invalid or unknown opcodes, ops disallowed in recursive mode, and errors from `NarFromPath` after `STDERR_LAST`.
  - `std::bad_alloc` produces `Nix daemon out of memory` and then terminates.
  - Other `std::exception`s are wrapped in an `Error` and are fatal.
- **The client relies on stream sync.** `RemoteStore::ConnectionHandle::~ConnectionHandle` only discards a connection if an exception was *not* a daemon error (`remote-store.cc:167-173`). After a recoverable `STDERR_ERROR` the client reuses the connection. A reimplementation must therefore consume the whole request, including framed payloads, before reporting a recoverable error. Upstream gets this wrong for `AddBuildLog` and for parse errors before a `FramedSource` is constructed (`daemon.cc:463-470`, `1064-1079`). **[MUST]** for well-formed requests.
- `QueryPathInfo` client hack: an error whose message contains `is not valid` is treated as "path not valid" (`worker-protocol-connection.cc:233-237`). The 2.37 daemon instead returns `0` for invalid paths.

### 1.11 Recursive-nix and `builder-rpc-v0` daemon instances

During a build with `recursive-nix` (or the `builder-rpc-v0` system feature, which requires CA derivations):
- The builder creates `<tmpdir>/.nix-socket` with mode `0600`, chowns it to the build user, and sets `NIX_REMOTE=unix://<sandbox tmpdir>/.nix-socket` (`src/libstore/unix/build/unix-derivation-builder.cc:670-700`).
- A thread accepts connections and runs `processConnection(restrictedStore, …, NotTrusted, Recursive|RecursiveSubmitted, restrictedBuilder)` in-process (`src/libstore/build/derivation-building-goal.cc:1136-1153`).
- Differences from the normal daemon:
  - Advertised features (§2.3).
  - No `MonitorFdHup`, no logger swap.
  - `SetOptions` is a no-op.
  - `RecursiveSubmitted` only allows ops `AddToStore`, `AddMultipleToStore`, `AddToStoreNar`, `AddToStoreScanning`, `SubmitOutput`, `AddTempRoot`, `IsValidPath`. Anything else throws `Operation %d not allowed inside derivation`, which is fatal (`daemon.cc:329-347`).
  - `SubmitOutput` is only valid in `RecursiveSubmitted`. `AddToStoreScanning` is only valid in recursive modes; otherwise the error is reported as `invalid operation` (`daemon.cc:348-357`).
- The store is a `RestrictedStore` (§3.11).

---
## 2. Worker protocol (`unix://`, `daemon`, `ssh-ng://`)

### 2.1 Primitive encodings

All in `src/libutil/include/nix/util/serialise.hh` and `src/libutil/serialise.cc`.

| Type | Encoding | Notes |
|---|---|---|
| integer (any width, bool, enum, `uint8_t`, `time_t`) | 8 bytes, little-endian, two's complement for negatives (`serialise.hh:577-590`) | A `uint8_t` tag is still 8 bytes. |
| read side | `readNum<T>` rejects values above `T::max` (`SerialisationError`, `serialise.hh:599-611`) | `>>` into a `bool` uses `readNum<bool>`, so **values other than 0 and 1 are rejected**. `readInt` (u32) is used for opcodes and some flags. |
| string / bytes | `u64 len`, `len` bytes, zero padding to a multiple of 8 (`serialise.cc:531-545`) | **Non-zero padding is rejected** (`serialise.cc:586-595`). |
| `Strings` / `StringSet` / list / set | `u64 n`, then `n` elements (`serialise.cc:547-571`; `src/libstore/include/nix/store/length-prefixed-protocol-helper.hh:68-110`) | Sets are written in sorted order (std::set). Readers accept any order; duplicates are merged. |
| map | `u64 n`, then `n` × (key, value) (`length-prefixed-protocol-helper.hh:112-135`) | |
| tuple | fields concatenated with no prefix | |
| framed stream | repeated `u64 chunkLen` + `chunkLen` raw bytes (**no padding**), terminated by `u64 0` (`serialise.hh:655-748`) | The reader drains any remaining frames on destruction. The writer runs a non-blocking `processStderr` between chunks so it can see daemon errors early (`remote-store.cc:976-991`). |
| raw NAR | a self-delimiting NAR (§4.3) placed directly in the stream | Used by `NarFromPath` and legacy `AddToStoreNar` < 1.21. The receiver must parse the NAR to find where it ends. |

### 2.2 Handshake (byte sequence)

`src/libstore/worker-protocol-connection.cc:138-225`, `src/libstore/daemon.cc:1166-1215`, `src/libstore/remote-store.cc:88-133`.

| # | Dir | Content | Condition (negotiated `v = min(client, daemon)`) |
|---|---|---|---|
| 1 | C→D | `u64 WORKER_MAGIC_1 = 0x6e697863` ("cxin" LE) | |
| 2 | C→D | `u64 clientVersion` = `(major<<8)\|minor` (2.37 client: `0x126` = 1.38) | sent together with #1 |
| 3 | D→C | `u64 WORKER_MAGIC_2 = 0x6478696f` | the daemon checks #1 (`protocol mismatch`) |
| 4 | D→C | `u64 daemonVersion` (2.37: `0x126`) | |
| 5 | C→D | `u64 n, n × string feature` | only if v ≥ 1.38. **The client sends first.** |
| 6 | D→C | `u64 n, n × string feature` | only if v ≥ 1.38 |
| 7 | C→D | `u64 cpuAffinityFlag` (obsolete; client sends 0). If non-zero, another `u64 cpu` follows. | v ≥ 1.14 |
| 8 | C→D | `u64 reserveSpace` (obsolete; client sends 0) | v ≥ 1.11 |
| 9 | D→C | `string daemonNixVersion` (e.g. `"2.37.0"`) | v ≥ 1.33 |
| 10 | D→C | `u64 trusted`: 0 = unknown, 1 = trusted, 2 = not trusted | v ≥ 1.35 |
| 11 | D→C | queued startup log messages (`STDERR_NEXT`…), then `STDERR_LAST` | always (`daemon.cc:1209-1215`) |
| 12 | C→D | `SetOptions` op (§1.7) | unless `disable-set-options` was negotiated |

Version rules:
- The negotiated version number is `min(client, daemon)` on both sides. The daemon does not check the client's major version.
- The client rejects daemon major ≠ 1, daemon < 1.10 (`the Nix daemon version is too old`), and a negotiated version < 1.18 (`worker-protocol-connection.cc:149-152`; `remote-store.cc:106-107`).
- The daemon rejects a negotiated version < 1.18 with `the Nix client version is too old`. This happens before the logger exists, so the worker just exits (`daemon.cc:1182-1183`).
- The **negotiated features are the intersection** of both sets (`worker-protocol-connection.cc:128-136`).
- Supported range of the 2.37 daemon: **1.18 – 1.38** plus features.
- Unused macro: `PROTOCOL_VERSION (1<<8|39)` / `MINIMUM_PROTOCOL_VERSION` (`worker-protocol.hh:18-19`); `grep` finds no users. **[MUST]** Advertise 1.38, not 1.39.
- Golden bytes: `src/libstore-tests/data/worker-protocol/handshake-to-client.bin` is `6f 69 78 64 00 00 00 00 0a 01 00 00 00 00 00 00` (magic2, version 1.10).
- If the client's handshake read fails, it shuts down writing, drains, and reports `protocol mismatch, got '<bytes>'` (`remote-store.cc:108-117`).

### 2.3 Feature set (≥ 1.38)

`src/libstore/include/nix/store/worker-protocol.hh:128-157`, `src/libstore/worker-protocol.cc:20-55`, `daemon.cc:1167-1177`, `remote-store.cc:97-105`.

| Feature string | Meaning | Advertised by |
|---|---|---|
| `realisation-with-path-not-hash` | `DrvOutput` = (drvPath, outputName) instead of hash-modulo strings. `UnkeyedRealisation` = (outPath, sigs). Required for `RegisterDrvOutput`/`QueryRealisation` and changes the `BuildResult.builtOutputs` encoding | daemon (all modes), client |
| `delete-dead-specific-referrers` | `CollectGarbage` carries a tagged `GCPaths` (whole store, or specific paths + `deleteReferrers`) | daemon (normal, recursive), client |
| `addTempRoots` | op 49 `AddTempRoots` may be used. With an older daemon the client **silently skips** bulk temp roots (`remote-store.cc:762-787`) | daemon (normal, recursive), client |
| `disable-set-options` | client must not send `SetOptions` | recursive daemons only, client |
| `add-to-store-scanning` | op 1001 allowed | recursive daemons only, client |
| `submit-output` | op 1000 allowed | `builder-rpc-v0` daemon only, client |

Fixed feature sets:
- `WorkerProto::latest` = 1.38 + {realisation-with-path-not-hash, delete-dead-specific-referrers, addTempRoots}.
- The recursive daemon adds disable-set-options and add-to-store-scanning.
- `builderRpcV0` = 1.38 + {realisation-with-path-not-hash, disable-set-options, add-to-store-scanning, submit-output}. This set is fixed because derivations can observe it (`worker-protocol.cc:42-55`).
- The 2.37 client advertises the union of all six features.
- `Version` has only a partial order. `conn.version >= Version{.number={1,X}}` (empty features) is a plain number comparison.

### 2.4 Protocol minor-version history (as gated in 2.37 code)

| Minor | Change | Where |
|---|---|---|
| 10 | oldest daemon a client will *handshake* with (then rejected below 18) | `worker-protocol-connection.cc:151` |
| 11 | obsolete `reserveSpace` field in post-handshake | `:205`, `:221` |
| 12 | `QueryValidPaths` usable (client asserts) | `:251` |
| 14 | obsolete CPU-affinity field | `:200`, `:216` |
| 16 | `ValidPathInfo` gains `ultimate`, `sigs`, `ca` | `worker-protocol.cc:430-449` |
| 17 | `QueryPathInfo` reply prefixed by a `u64 valid` | `worker-protocol-connection.cc:239` |
| 18 | **minimum** for both sides | `worker-protocol.cc:34-40` |
| 19 | client uses `QueryMissing` (older: client-side fallback) | `remote-store.cc:887` |
| 20 | activities (`START/STOP_ACTIVITY`, `RESULT`) forwarded | `daemon.cc:168-195` |
| 21 | `AddToStoreNar` NAR pulled through `STDERR_READ` | `daemon.cc:1007-1008` |
| 22 | `QuerySubstitutablePathInfos` takes `StorePath→optional CA` map; client uses `QueryDerivationOutputMap` (41) and computes `queryDerivationOutputs` itself | `daemon.cc:892-897`, `remote-store.cc:286-299` |
| 23 | `AddToStoreNar` NAR sent as a framed stream | `daemon.cc:995` |
| 25 | new `AddToStore` (name, CA method string, refs, repair, framed dump). `AddTextToStore` obsolete | `daemon.cc:451` |
| 26 | structured `STDERR_ERROR` | `daemon.cc:152` |
| 27 | `QueryValidPaths` + `u64 substitute` | `daemon.cc:374` |
| 28 | `BuildResult.builtOutputs` (legacy JSON map) | `worker-protocol.cc:323` |
| 29 | `BuildResult` timings + `isNonDeterministic` | `worker-protocol.cc:313` |
| 30 | `DerivedPath` "legacy string" form with output specs; bare `.drv` means opaque | `worker-protocol.cc:211-242` |
| 31 | no gate left in 2.37 source **[INFERRED]** (old realisation ops) | |
| 32 | client uses `AddMultipleToStore` | `remote-store.cc:473` |
| 33 | daemon Nix version string in handshake; client flushes after post-handshake | `worker-protocol.cc:457`, `worker-protocol-connection.cc:208` |
| 34 | client uses `BuildPathsWithResults` | `remote-store.cc:669` |
| 35 | trust status in handshake | `worker-protocol.cc:461` |
| 36 | no gate in 2.37 source **[INFERRED]** | |
| 37 | `BuildResult` + `cpuUser`, `cpuSystem` | `worker-protocol.cc:316` |
| 38 | feature negotiation | `worker-protocol-connection.cc:158`, `:184` |

### 2.5 Request/response pattern

1. The client writes `u64 op`, then the op's arguments. Some ops then switch to a framed or raw stream.
2. The daemon reads all non-streamed arguments, runs any **pre-checks** (failures here are fatal, §1.10), then `startWork()`.
3. While working, the daemon streams `STDERR_*` messages. For ops with framed input, the daemon reads frames *after* `startWork()`, so log messages and errors can arrive while the client is still sending.
4. The daemon writes `STDERR_LAST` (or `STDERR_ERROR`) and then the result payload. `NarFromPath` is the exception: `STDERR_LAST` comes *before* the NAR.
5. Opcodes are read with `readInt` (u32 max). An unknown opcode yields `invalid operation N` (fatal).

A C++ client uses each connection strictly one request at a time. Several connections can be open (`max-connections`, default 1, plus temporary extra capacity while a dump source calls back into the store, `remote-store.cc:356-361`). Each connection is a separate worker with its own temp roots.

### 2.6 Opcode table

Notation: `SP` = StorePath (string, §2.7). `oSP` = optional StorePath (`""` = none). `SPS` = set of SP. `B` = bool (u64 0/1). `Ack` = `u64 1`. "Client uses" is the condition under which the 2.37 `RemoteStore` sends the op. The daemon accepts every op at any negotiated version unless a gate is stated. All rows below are **[MUST]** (wire).

| # | Name | Status | Client uses | Request (after op) | Response (after `STDERR_LAST`) | Streaming | Trust / notes |
|---|---|---|---|---|---|---|---|
| 1 | IsValidPath | live | always | `SP` | `B` | – | allowed in RecursiveSubmitted |
| 6 | QueryReferrers | live | always | `SP` | `SPS` | – | |
| 7 | AddToStore | live | see right | **≥1.25:** `string name, string camWithAlgo, SPS refs, B repair` | **≥1.25:** `ValidPathInfo` | ≥1.25: framed dump (flat bytes for `text`/flat; NAR for `r:`/`git:`) | untrusted repair is fatal. The daemon temp-roots the result |
| | | | | **<1.25:** `string name, B fixed, u64 recursive(0/1, >1 rejected), string hashAlgo` | **<1.25:** `SP` | <1.25: raw NAR always (flat content wrapped as a single-file NAR). `fixed=0` forces `sha256`+NAR | |
| 8 | AddTextToStore | obsolete (<1.25 clients) | v<1.25 with `text:sha256` | `string name, string contents, SPS refs` | `SP` | – | |
| 9 | BuildPaths | live | always | `vector<DerivedPath>, u64 BuildMode` | `Ack` | – | untrusted `bmRepair` is fatal. Build failures arrive as `STDERR_ERROR` |
| 10 | EnsurePath | live | always | `SP` | `Ack` | – | substitutes if needed |
| 11 | AddTempRoot | live | always (deduplicated per connection) | `SP` | `Ack` | – | allowed in RecursiveSubmitted |
| 12 | AddIndirectRoot | live | `UDSRemoteStore::addIndirectRoot` | `string absPath` (`absPath()` applied) | `Ack` | – | creates `gcroots/auto/<nix32(sha1(path))>` → path |
| 13 | SyncWithGC | obsolete no-op | never | – | `Ack` | – | |
| 14 | FindRoots | live | `nix-store --gc --print-roots` etc. | – | `u64 n`, then n × (`string link`, `SP target`) | – | censored for untrusted |
| 18 | QueryDeriver | obsolete | never | `SP` | `oSP` | – | |
| 19 | SetOptions | live | after handshake | see §1.7 | *(none)* | – | no-op in recursive modes |
| 20 | CollectGarbage | live | GC/delete | `u64 action`; with feature: `GCPaths`, without: `SPS`; then `B ignoreLiveness, u64 maxFreed, u64 0, u64 0, u64 0` | `StringSet paths, u64 bytesFreed, u64 0` | – | see §2.8 for the GCPaths rules |
| 21 | QuerySubstitutablePathInfo | legacy (unused by 2.37 client) | never | `SP` | `u64 0`, or `u64 1, oSP deriver, SPS refs, u64 downloadSize, u64 narSize` | – | |
| 22 | QueryDerivationOutputs | obsolete | v<1.22 | `SP` | `SPS` | – | |
| 23 | QueryAllValidPaths | live | always | – | `SPS` | – | |
| 26 | QueryPathInfo | live | always | `SP` | `u64 0` (invalid), or `u64 1, UnkeyedValidPathInfo` | – | the daemon maps `InvalidPath` to 0 |
| 28 | QueryDerivationOutputNames | obsolete | never | `SP` | `StringSet` | – | reads the .drv |
| 29 | QueryPathFromHashPart | live | always | `string hashPart` (must be 32 chars) | `oSP` | – | |
| 30 | QuerySubstitutablePathInfos | live | always (non-empty) | v<1.22: `SPS`. ≥1.22: `map<SP, optional CA>` | `u64 n`, n × (`SP, oSP deriver, SPS refs, u64 downloadSize, u64 narSize`) | – | |
| 31 | QueryValidPaths | live | ≥1.12 | `SPS`, (≥1.27) `B substitute` | `SPS` | – | substitute=1 → `substitutePaths` first |
| 32 | QuerySubstitutablePaths | live | always | `SPS` | `SPS` | – | |
| 33 | QueryValidDerivers | live | always | `SP` | `SPS` | – | |
| 34 | OptimiseStore | live | always | – | `Ack` | – | allowed untrusted |
| 35 | VerifyStore | live | always | `B checkContents, B repair` | `B errorsFound` | – | repair requires trust (recoverable) |
| 36 | BuildDerivation | live | always | `SP drvPath`, `BasicDerivation` (§2.7), `u64 BuildMode` | `BuildResult` | – | untrusted: CA only, drvPath recomputed |
| 37 | AddSignatures | live | always | `SP`, `set<Signature>` | `Ack` | – | **allowed untrusted** |
| 38 | NarFromPath | live (unused by `UDSRemoteStore`, which reads disk) | ssh-ng | `SP` | *(`STDERR_LAST` first)*, then raw NAR | raw NAR | invalid path → error after `STDERR_LAST`, fatal |
| 39 | AddToStoreNar | live | always | `SP path, oSP deriver, string narHashHex, SPS refs, u64 registrationTime, u64 narSize, B ultimate, set<Signature>, string ca, B repair, B dontCheckSigs` | *(none)* | ≥1.23: framed NAR. 1.21–1.22: `STDERR_READ` pull. <1.21: raw NAR inline | sig/repair/ultimate rules §1.6. The daemon temp-roots the path |
| 40 | QueryMissing | live | ≥1.19 | `vector<DerivedPath>` | `SPS willBuild, SPS willSubstitute, SPS unknown, u64 downloadSize, u64 narSize` | – | |
| 41 | QueryDerivationOutputMap | live | ≥1.22 | `SP` | `map<string, oSP>` | – | |
| 42 | RegisterDrvOutput | live (CA, experimental) | ca-derivations | `Realisation` (feature-gated, §2.7) | *(none)* | – | always CheckSigs. Requires `ca-derivations` on the daemon |
| 43 | QueryRealisation | live (CA) | if feature negotiated | `DrvOutput` | `optional<UnkeyedRealisation>` | – | without the feature, `DrvOutput` decode throws (desync) |
| 44 | AddMultipleToStore | live | ≥1.32 (else per-path `AddToStoreNar`) | `B repair, B dontCheckSigs` | *(none)* | framed: `u64 count`, then count × (`ValidPathInfo` encoded **at v1.16** + raw NAR of exactly `narSize` bytes) | `ultimate` forced false for all. The daemon temp-roots each path |
| 45 | AddBuildLog | live | always | `string drvBaseName` (**basename, not full path**) | `Ack` | framed log bytes | trusted only. Needs `LogStore` |
| 46 | BuildPathsWithResults | live | ≥1.34 | `vector<DerivedPath>, u64 BuildMode` | `vector<KeyedBuildResult>` | – | like BuildPaths |
| 47 | AddPermRoot | live | mounted-ssh-ng only | `SP, string gcRoot` | `string canonicalGcRoot` | – | trusted only (fatal) |
| 49 | AddTempRoots | live | feature `addTempRoots` | `SPS` | `Ack` | – | |
| 1000 | SubmitOutput | experimental | builder-rpc-v0 sockets | `SingleDerivedPath, string outputName` | `Ack` | – | RecursiveSubmitted only + `dynamic-derivations` |
| 1001 | AddToStoreScanning | experimental | recursive sockets | `string name, string camWithAlgo` | `ValidPathInfo` | framed dump | feature + recursive + `dynamic-derivations`. Refs = scan of the dump against the restricted store's allowed paths |

Removed opcodes (`worker-protocol.hh:235-285`): 3 HasSubstitutes, 4 QueryPathHash, 5 QueryReferences, 16 ExportPath, 24 QueryFailedPaths, 25 ClearFailedPaths, 27 ImportPaths. Reserved: 48 QueryActiveBuilds, 50 QueryPathInfos (Determinate fork). 2, 15 and 17 are unassigned in the 2.37 enum. All of these hit `default:` and fail with the fatal `invalid operation`.

Per-op details that are easy to get wrong:
- **AddToStore ≥1.25** (`daemon.cc:450-493`):
  - `camWithAlgo` is `ContentAddressMethod::renderWithAlgo`: `text:sha256`, `fixed:sha256` (flat), `fixed:r:sha256`, `fixed:git:sha1`, etc. (`src/libstore/content-address.cc:102-119`). It is parsed by `parseWithAlgo` (`:218-224`), which requires the `text` or `fixed` prefix.
  - The dump is a flat byte stream for Flat/Text and a NAR for NixArchive/Git.
  - The daemon calls `addToStoreFromDump(..., refs, repair)` and then replies with `queryPathInfo(path)` written as a full `ValidPathInfo`.
  - The client-supplied refs are trusted, but they are hashed into the path. Non-`sha256`-NAR fixed methods with refs fail with `fixed output derivation '%s' is not allowed to refer to other store paths` (`src/libstore/store-dir-config.cc:129-134`).
- **AddToStore <1.25** (`daemon.cc:494-536`): the daemon parses the NAR as it goes (`TeeSource` + `parseDump`) so it does not over-read.
- **AddToStoreNar** (`daemon.cc:974-1026`):
  - `narHashHex` is parsed with `Hash::parseAny(s, SHA256)`. Any of base16, nix32, base64 or SRI, with or without `sha256:`, is accepted. The C++ client sends bare lowercase base16.
  - At 1.21–1.22 the daemon wraps the source in a `TunnelSource`. Each read sends `STDERR_READ len` and reads back a string; a zero-length reply is EOF and an error.
  - `EnsureRead(narSize)` skips any unconsumed remainder.
- **AddMultipleToStore** (`daemon.cc:540-569`): the inner `ValidPathInfo` is **always encoded as protocol 1.16**, whatever the negotiated version. **[MUST]**
- **CollectGarbage** (`daemon.cc:794-834`):
  - `action` is u64 0 ReturnLive, 1 ReturnDead, 2 DeleteDead, 3 DeleteSpecific.
  - With the `delete-dead-specific-referrers` feature, `GCPaths` is `u64 tag`: tag `1` = WholeStore; tag `0` = SpecificPaths followed by `SPS paths, B deleteReferrers`.
  - Without the feature, `SPS paths`: an empty set with an action other than DeleteSpecific means WholeStore; otherwise SpecificPaths{deleteReferrers=false}. DeleteDead with a specific set and no feature is a fatal error.
  - The three trailing obsolete u64s are read and ignored.
  - Response: `paths` are full path strings, including non-store-path garbage entries.
- **BuildDerivation** (`daemon.cc:636-709`): the derivation comes from the wire, not from the store; `derivation::read` takes the name from `drvPath`.
- **QueryRealisation** (`daemon.cc:1048-1062`): the response encoding is the feature form only.
- **NarFromPath** (`daemon.cc:966-972`): `STDERR_LAST` is sent *before* the NAR. Errors can therefore not be reported cleanly (the client would be mid-NAR).

### 2.7 Encodings of common types

| Type | Encoding | Source / version notes |
|---|---|---|
| `StorePath` | string `"<storeDir>/<hash>-<name>"`. Read with `parseStorePathCanonical`: prefix must equal `storeDir` + `/`, rest is a valid basename; max length `len(storeDir)+1+244` | `src/libstore/common-protocol.cc:30-39`; `store-dir-config.cc:35-48` |
| `optional<StorePath>` | string, `""` = none | `common-protocol.cc:52-63` |
| `ContentAddress` | string `text:sha256:<nix32>` / `fixed:sha256:<nix32>` / `fixed:r:<algo>:<nix32>` / `fixed:git:<algo>:<nix32>`. Read: any hash encoding of the right length (`parseNonSRIUnprefixed`) | `content-address.cc:151-216` |
| `optional<ContentAddress>` | string, `""` = none | `common-protocol.cc:65-75` |
| `ContentAddressMethod` + algo (AddToStore) | `text:<algo>`, `fixed:<algo>`, `fixed:r:<algo>`, `fixed:git:<algo>` | `content-address.cc:102-121` |
| `Signature` | string `keyName:base64sig`. Parse is strict (colon + base64) | `common-protocol.cc:77-86`; `src/libutil/signature/local-keys.cc:47-59` |
| `UnkeyedValidPathInfo` | `oSP deriver, string narHash (base16, lowercase, **no** `sha256:` prefix), SPS references, u64 registrationTime, u64 narSize`; **≥1.16:** `B ultimate, set<Signature> sigs, string ca` | `worker-protocol.cc:422-450` |
| `ValidPathInfo` | `SP path` + `UnkeyedValidPathInfo` | `worker-protocol.cc:406-420` |
| `BuildMode` | u64: 0 Normal, 1 Repair, 2 Check (others rejected) | `worker-protocol.cc:74-105` |
| `GCAction` | u64 0..3 as above | `worker-protocol.cc:107-145` |
| `optional<TrustedFlag>` | u64: 0 unknown, 1 Trusted, 2 NotTrusted | `worker-protocol.cc:147-180` |
| `optional<microseconds>` | u64 tag 0 (none) / 1 + i64 microseconds | `worker-protocol.cc:182-206` |
| `Verbosity` | u64, clamped to 0..7 on read (`Error, Warn, Notice, Info, Talkative, Chatty, Debug, Vomit`) | `common-protocol.cc:142-151`; `src/libutil/include/nix/util/error.hh:36-43` |
| `BuildResultStatus` | u64 index: 0 Built, 1 Substituted, 2 AlreadyValid, 3 PermanentFailure, 4 InputRejected, 5 OutputRejected, 6 TransientFailure, 7 CachedFailure, 8 TimedOut, 9 MiscFailure, 10 DependencyFailed, 11 LogLimitExceeded, 12 NotDeterministic, 13 ResolvesToAlreadyValid, 14 NoSubstituters. Internal `HashMismatch` is written as 5 | `common-protocol.cc:95-140` |
| `BuildResult` | `u64 status, string errorMsg` (empty on success); **≥1.29:** `u64 timesBuilt, B isNonDeterministic, u64 startTime, u64 stopTime`; **≥1.37:** `optional<µs> cpuUser, optional<µs> cpuSystem`; then builtOutputs: **with feature** `map<string outputName, UnkeyedRealisation>`; **else ≥1.28** `map<string,string>` whose key is `"sha256:" + 64×"0" + "!" + outputName` and whose value is JSON `{"id":<key>,"outPath":"<hash>-<name>"}` (basename); **<1.28** nothing | `worker-protocol.cc:301-404`. Failures send an empty map |
| `KeyedBuildResult` | `DerivedPath` + `BuildResult` | `worker-protocol.cc:283-299` |
| `DerivedPath` | string. **≥1.30**: `to_string_legacy`: opaque = `/nix/store/…`; built = `<SingleDerivedPath legacy>!<outputs>` where outputs is `*` or a comma-separated sorted list; nesting (dynamic derivations) `drv!out!out2`, parsed with `rfind("!")`, nested forms need `dynamic-derivations`. **<1.30**: `StorePathWithOutputs` `path` or `path!o1,o2`; a bare `.drv` means "build all outputs", and the client cannot ask for the .drv file itself | `worker-protocol.cc:208-242`; `src/libstore/derived-path.cc:26-174`; `src/libstore/path-with-outputs.cc:7-75` |
| `SingleDerivedPath` (ops 1000/1001 only) | u64 tag 0 + `SP` \| tag 1 + `SingleDerivedPath drv` + `string output` | `worker-protocol.cc:244-281` |
| `BasicDerivation` (BuildDerivation) | `u64 nOutputs`, n × (`string name, string path, string hashAlgo, string hash`); `SPS inputSrcs`; `string platform, string builder, Strings args`; `u64 nEnv`, n × (`string k, string v`). Output triple: input-addressed `(path,"","")`; fixed CA `(path, "<prefix><algo>" e.g. "r:sha256", base16 hash)`; floating CA `("", "r:sha256", "")`; deferred `("","","")`; impure `("", "r:sha256", "impure")`. Structured attrs travel as the `__json` env entry. No `inputDrvs` (a BasicDerivation has none) | `src/libstore/derivation/aterm.cc:1262-1335`, `:633-660`, `:1095-1146` |
| `DerivedPathMap` | **not on the worker wire** (only in .drv ATerm/JSON) | |
| `DrvOutput` (feature) | `SP drvPath, string outputName`. Without the feature, encode/decode **throws** | `worker-protocol.cc:544-570` |
| `UnkeyedRealisation` (feature) | `SP outPath, set<Signature>` | `worker-protocol.cc:484-511` |
| `Realisation` | `DrvOutput` + `UnkeyedRealisation` | `worker-protocol.cc:572-587` |
| `optional<UnkeyedRealisation>` | feature: u64 0 / 1 + value. Without the feature the reader consumes one string and returns none | `worker-protocol.cc:513-542` |
| `GCPaths` | see CollectGarbage | `worker-protocol.cc:589-631` |
| `StorePathCAMap` | `map<SP, optional<CA>>` | |

String forms used elsewhere: `DrvOutput::to_string()` = `<drvBaseName>^<output>`; `render()` uses the full path (`src/libstore/realisation.cc:9-30`). The realisation signature fingerprint is the compact JSON `{"key":{"drvPath":"<base>","outputName":"…"},"value":{"outPath":"<base>"}}` with keys sorted (`realisation.cc:32-39`). **[MUST]** if the daemon verifies realisation signatures.

Golden binaries for all of these: `src/libstore-tests/data/worker-protocol/*.bin` (versions 1.15–1.37 plus feature variants) and `src/libstore-tests/data/serve-protocol/`. Use them as conformance tests.

### 2.8 Serve protocol (`nix-store --serve`, used by `ssh://` / `legacy-ssh`)

The serve protocol is served by the **C++ `nix-store --serve [--write]`** CLI (`src/nix/nix-store/nix-store.cc:885-1080`). That CLI talks to whatever store it is configured with, normally the daemon. **A daemon reimplementation does not have to speak it**, but its clients reach the daemon through the worker protocol as the ssh user.

- Magic `SERVE_MAGIC_1 = 0x390c9deb` (C→D), `SERVE_MAGIC_2 = 0x5452eecb` (D→C). Version `2.8` (`0x208`). Negotiated = min. The client requires server major 2 and ≥2.5 (`src/libstore/serve-protocol-connection.cc:9-34`; `include/nix/store/serve-protocol.hh`).
- There is **no stderr multiplexing**. Logs go to ssh stderr. A server-side exception kills the process. Every reply is flushed.
- Commands (u64):

| # | Command | Request | Response |
|---|---|---|---|
| 1 | QueryValidPaths | `B lock, B substitute, SPS` | `SPS` |
| 2 | QueryPathInfos | `SPS` | repeated (`string path`, `UnkeyedValidPathInfo`), terminated by `""` |
| 3 | DumpStorePath | `string path` | raw NAR |
| 4 | ImportPaths | export stream (`--write` only) | `u64 1` |
| 6 | BuildPaths | `Strings` (StorePathWithOutputs), `BuildOptions` | `u64 0`, or `u64 status, string msg` |
| 7 | QueryClosure | `B includeOutputs, SPS` | `SPS` |
| 8 | BuildDerivation | `string drvPath, BasicDerivation, BuildOptions` | `BuildResult` |
| 9 | AddToStoreNar | `string path, string deriver, string narHash, SPS refs, u64 regTime, u64 narSize, B ultimate, sigs, string ca`, then exactly narSize raw bytes (`--write` only, `NoCheckSigs`) | `u64 1` |

  `lock=1` with `--write` adds temp roots. `substitute=1` with `--write` substitutes first.
- Serve `UnkeyedValidPathInfo` (`src/libstore/serve-protocol.cc:113-151`): `string deriver, SPS refs, u64 downloadSize (=narSize), u64 narSize`; **≥2.4:** `string narHash` in **nix32 with `sha256:` prefix**, `string ca`, `sigs`.
- Serve `BuildOptions` (`serve-protocol.cc:153-185`): `u64 maxSilentTime, u64 buildTimeout`; ≥2.2 `u64 maxLogSize`; ≥2.3 `u64 nrRepeats (must be 0), u64 enforceDeterminism`; ≥2.7 `u64 keepFailed`.
- Serve `BuildResult` (`serve-protocol.cc:17-111`): status, msg; ≥2.3 timings; ≥2.8 structured `builtOutputs` map; 2.6–2.7 legacy JSON map. There are **no cpu times**.

### 2.9 How `ssh-ng://` reuses the worker protocol

`SSHStore::openConnection` runs `ssh host <remote-program> --stdio [--store <remote-store>] [extra args]`. `remote-program` defaults to `nix-daemon`. `mounted-ssh-ng://` adds `--process-ops` (`src/libstore/ssh-store.cc:155-163`, `224-237`). The byte stream is then exactly the worker protocol (§2.2 onwards). On the remote side, §1.1 decides between forwarding to the system daemon (non-root user, `store=auto`, so the system daemon authenticates the ssh user by uid) and local processing with default **Trusted** trust (root with a writable state dir). `mounted-ssh-ng` implements `addPermRoot` through op 47 and reads NARs and logs from a locally mounted store.

---
## 3. Local store on disk

### 3.1 Directory layout

Defaults are `storeDir=/nix/store`, `stateDir=/nix/var/nix` (`NIX_STATE_DIR`), `logDir=/nix/var/log/nix` (`NIX_LOG_DIR`). With `?root=R` these become `R/nix/store`, `R/nix/var/nix` and `R/nix/var/log/nix`, while the *logical* store dir stays `/nix/store` (`src/libstore/include/nix/store/local-fs-store.hh:41-74`).

| Path | Purpose | Created / used by | Tag |
|---|---|---|---|
| `<real>/` (`/nix/store`) | Store objects. When run as root with `build-users-group` set: owner `root:<group>`, mode `01775` (`local-store.cc:169-188`) | LocalStore ctor | MUST |
| `<real>/.links/<nix32 sha256 of NAR>` | Hard-link pool for `optimiseStore` | ctor `:149`; optimise | MUST |
| `<real>/<hash>-<name>.lock` | Per-path lock files (§3.7) | PathLocks | MUST |
| `<real>/tmp-<pid>-<n>/` | Staging dirs for imports, mode 0700, write-`flock`ed while in use (`local-store.cc:1443-1462`) | addToStore | MUST (GC skips locked ones) |
| `<real>/.tmp-link-<pid>-<n>` | Temp hard links during optimise | optimise | INTERNAL |
| `<state>/db/db.sqlite` (+`-wal`, `-shm`) | Nix database | ctor | MUST |
| `<state>/db/schema` | ASCII integer schema version (`10`), written mode 0666 with fsync | ctor `:286-290` | MUST |
| `<state>/db/big-lock` | Global flock: shared while open, exclusive during migrations | ctor `:239-259` | MUST |
| `<state>/db/reserved` | `gc-reserved-space` (8 MiB) filler file, deleted at GC start | ctor `:205-237`, gc `:404-405` | INTERNAL |
| `<state>/gc.lock` | GC lock (§5) | gc | MUST |
| `<state>/gc-socket/socket` | GC temp-root server socket (0666), exists only during GC | gc `:419-421` | MUST |
| `<state>/gc-roots-socket/socket` | External runtime-roots daemon (`nix store roots-daemon`) | `local-store.cc:476-479` | MUST if used |
| `<state>/temproots/<pid>` | Per-process temp roots (§5.3) | `local-store.cc:136-137` | MUST |
| `<state>/gcroots/` (incl. `auto/`, `per-user/` mode 0755) | GC roots | ctor `:154-167` | MUST |
| `<state>/profiles/` (incl. `per-user/` 0755) | Profiles (also scanned as GC roots) | ctor | MUST |
| `<state>/daemon-socket/socket` | Daemon socket (0666) | daemon | MUST |
| `<state>/userpool/`, `<state>/userpool2/` | Build-user lock files (`build-users-group` / `auto-allocate-uids`) | `src/libstore/unix/user-lock.cc:228-236` | build-side |
| `<state>/builds/` | Default `build-dir` (`local-store.cc:88-94`) | builds | build-side |
| `<log>/drvs/<first 2 chars>/<rest of drv basename>[.bz2]` | Build logs. Lookup also tries the flat `drvs/<basename>[.bz2]` (`src/libstore/local-fs-store.cc:205-232`) | builds, `AddBuildLog` (`local-store.cc:1759-1779`, writes `.bz2` through `.tmp.<pid>` + rename, skips if present) | MUST (clients read logs directly) |

On Linux, the LocalStore ctor refuses a store path that has any symlink component unless `allow-symlinked-store` is set (`local-store.cc:191-203`). If it runs as root and the store is a read-only mount, it remounts it writable in a *private* mount namespace (`local-store.cc:662-671`; `src/libutil/linux/linux-namespaces.cc:128-170`). The `nix` main enters a private mount namespace when it runs as root (`src/nix/main.cc:406-409`).

### 3.2 Store URL parameters

| Store | Param | Default | Notes |
|---|---|---|---|
| all | `store` | `$NIX_STORE_DIR` / `$NIX_STORE` / `/nix/store` | logical store dir, canonicalised (`store-api.cc:60-100`) |
| all | `path-info-cache-size` | 65536 (daemon forces 0) | |
| all | `trusted`, `priority`, `want-mass-query`, `system-features` | false, 0, false, computed | substituter-related |
| local (`local`, `local://`) | `root` | none | chroot store prefix |
| local | `state`, `log`, `real` | see §3.1 | |
| local | `read-only` | false | needs xp `read-only-local-store`. Opens SQLite `immutable=1`; no big-lock; temp roots become a no-op (`gc.cc:88-92`); the schema must already be current |
| local | `require-sigs` | global `require-sigs` (true) | |
| local | `build-dir` | none | per-store override of global `build-dir` |
| local | `ignore-gc-delete-failure` | false | xp `local-overlay-store`; GC delete errors become warnings (`local-store.cc:422-442`) |
| local | `use-roots-daemon` | false | xp `local-overlay-store`; runtime roots come from `gc-roots-socket` |
| daemon (`daemon`, `unix://<path>`) | path | `getDaemonSocketPath` | |
| daemon | `max-connections` | 1 | |
| daemon | `max-connection-age` | UINT_MAX s | |
| daemon | `root`/`state`/`log`/`real` | as local | the client uses these to read store files and logs *directly* |
| `auto` | – | – | `stateDir` writable → `local`; else daemon socket exists → `daemon`; else on Linux, non-root and no `/nix` → chroot store `~/.local/share/nix/root` (`src/libstore/store-registration.cc:44-100`) |

### 3.3 Opening the store (`LocalStore::LocalStore`, `local-store.cc:127-414`)

1. `createDirs` for: real store, `.links`, `profiles`, `temproots`, `db`, `gcroots`. Then `chmodIfNeeded(per-user dirs, 0755)`, and the store dir ownership/mode as in §3.1.
2. Make sure `db/reserved` has exactly `gc-reserved-space` bytes (`posix_fallocate` or writing `X`s). Errors are ignored.
3. Open `db/big-lock` (mode 0600, create) and take a **shared** flock, logging `waiting for the big Nix store lock...` if it has to wait. The lock is held for the life of the store object.
4. Read `db/schema`; a missing file means version 0.
   - `> 10` → error.
   - `0` → create the DB, run `schema.sql`, write `schema`=10.
   - `< 5` / `< 6` → fatal (BerkeleyDB / flat-file formats).
   - `< 10` → upgrade the lock to exclusive (drop the shared lock first to avoid deadlock), re-read, then apply in turn: `alter table ValidPaths add column ultimate integer; … sigs text` (<8), `drop table FailedPaths` (<9), `alter table ValidPaths add column ca text` (<10). Write `schema`, then downgrade to shared.
5. `upgradeDBSchema` (`:599-660`): create `SchemaMigrations(migration text primary key not null)` if missing. Apply named migrations exactly once, each in a transaction that also inserts its name:
   - `20251017-ca-derivations` (contents of `ca-specific-schema.sql`), **only if `ca-derivations` is enabled**.
   - `20260309-drop-redundant-indexreferrer` (`drop index if exists IndexReferrer`).
   A dry run first decides whether the exclusive lock is needed.
6. Prepare statements. The CA statements only exist when `ca-derivations` is enabled.

### 3.4 SQLite schema and pragmas

`src/libstore/schema.sql` (verbatim DDL):

```sql
create table if not exists ValidPaths (
    id               integer primary key autoincrement not null,
    path             text unique not null,
    hash             text not null, -- base16 representation
    registrationTime integer not null,
    deriver          text,
    narSize          integer,
    ultimate         integer, -- null implies "false"
    sigs             text, -- space-separated
    ca               text -- if not null, an assertion that the path is content-addressed; see ValidPathInfo
);
create table if not exists Refs (
    referrer  integer not null,
    reference integer not null,
    primary key (referrer, reference),
    foreign key (referrer) references ValidPaths(id) on delete cascade,
    foreign key (reference) references ValidPaths(id) on delete restrict
);
create index if not exists IndexReference on Refs(reference);
create trigger if not exists DeleteSelfRefs before delete on ValidPaths
  begin
    delete from Refs where referrer = old.id and reference = old.id;
  end;
create table if not exists DerivationOutputs (
    drv  integer not null,
    id   text not null, -- symbolic output id, usually "out"
    path text not null,
    primary key (drv, id),
    foreign key (drv) references ValidPaths(id) on delete cascade
);
create index if not exists IndexDerivationOutputs on DerivationOutputs(path);
```

`src/libstore/ca-specific-schema.sql` (migration `20251017-ca-derivations`):

```sql
create table if not exists BuildTraceV3 (
    id integer primary key autoincrement not null,
    drvPath text not null,
    outputName text not null, -- symbolic output id, usually "out"
    outputPath text not null,
    signatures text -- space-separated list
);
create index if not exists IndexBuildTraceV3 on BuildTraceV3(drvPath, outputName);
```

There are no foreign keys from `BuildTraceV3` to `ValidPaths`, deliberately (`rl-2.35.md:233-235`). Older `Realisations`/`RealisationsRefs` tables from earlier Nix versions are left alone.

Column encodings (`local-store.cc:739-855`) **[MUST]**:

| Column | Value |
|---|---|
| `path` | full printed store path |
| `hash` | `sha256:<base16 lowercase>`. Read with `parseAnyPrefixed`, so the prefix is required |
| `registrationTime` | unix seconds; `0` from the client is replaced with `time(NULL)` on insert |
| `deriver` | full path or `NULL` |
| `narSize` | integer or `NULL` (when 0) |
| `ultimate` | `1` or `NULL` |
| `sigs` | space-separated `name:base64`, or `NULL` when empty |
| `ca` | `ContentAddress::render()` (§2.7) or `NULL` |
| `Refs` | `(referrer id, reference id)`. Self-references are stored as `(N,N)` |
| `DerivationOutputs` | `(drv id, outputName, full output path)` for every output with a statically known path. Filled when a `.drv` is registered |
| `BuildTraceV3` | `drvPath` = **basename** of the drv; `outputPath` = **full** path; `signatures` space-separated |

Pragmas and open flags (`src/libstore/sqlite.cc:67-122`, `local-store.cc:517-597`):

| Setting | Value |
|---|---|
| Open URI | `file:<percent-encoded>?immutable=0\|1`. Flags `READWRITE` (`+CREATE` only for a new DB) or `READONLY` |
| VFS | default when `use-sqlite-wal=true`; **`unix-dotfile`** when false (NFS/WSL1) |
| busy timeout | `sqlite3_busy_timeout(1 h)`. `SQLITE_BUSY`/`SQLITE_PROTOCOL` are additionally retried by `retrySQLite`, sleeping up to 0.1 s and warning every 10 s (`sqlite.cc:289-301`) |
| `foreign_keys` | `1` |
| `synchronous` | `normal` if `fsync-metadata` (default true), else `off` |
| `journal_mode` | `wal` if `use-sqlite-wal` (default true except WSL1), else `truncate`. Switched under the busy-retry |
| WAL extras | `journal_size_limit = 1099511627776`, `SQLITE_FCNTL_PERSIST_WAL = 1`, `wal_autocheckpoint = 40000` |
| transactions | plain `begin;` / `commit;` / `rollback;` (deferred) |

On Linux and ZFS, an existing `db.sqlite-shm` is `fdatasync`ed before opening (`sqlite.cc:67-95`). **[INTERNAL]**

Useful queries: `queryPathFromHashPart` uses `select path from ValidPaths where path >= ? limit 1` and then checks the prefix (`local-store.cc:960-980`). `queryReferrers` joins Refs on `reference = (select id … where path = ?)`.

### 3.5 Path registration (`registerValidPaths`, `local-store.cc:982-1050`)

1. If `sync-before-registering` is set, call `sync()`.
2. In one transaction (retried on BUSY):
   - For each info: assert the narHash is SHA-256. If the path is already valid, `UPDATE narSize, hash, ultimate, sigs, ca`; deriver and registrationTime are **not** updated. Otherwise `addValidPath`:
     - If `ca` is set, `isContentAddressed` must hold, else error `cannot add path '%s' to the Nix store because it claims to be content-addressed but isn't`. Self-references are allowed for fixed CA and become the `:self` component (`path-info.cc:72-124`).
     - `INSERT` the row.
     - If the path is a `.drv`: parse it from disk (`readInvalidDerivation`), run `checkInvariants`, which verifies that output paths follow the derivation's address scheme (errors roll back), and insert `DerivationOutputs` for every output with a known path.
   - For each info and each reference: `insert or replace into Refs`. The reference must be valid already or be part of this batch, otherwise `InvalidPath` and rollback. Existing extra Refs rows are never removed.
   - `topoSort` the batch over in-batch references, skipping self-edges. A cycle raises `BuildError(OutputRejected, "cycle detected in the references of '%s' from '%s'")` and rolls back.
   - Commit.

Deleting a path (`invalidatePathChecked`, `:1466-1487`): inside a transaction, the path must have no referrers other than itself (`PathInUse`). Then `delete from ValidPaths`; foreign keys cascade Refs and DerivationOutputs, and the trigger removes the self-ref.

### 3.6 Importing data

**`addToStore(info, NAR source, repair, checkSigs)`** (`local-store.cc:1084-1225`; the daemon's `AddToStoreNar`/`AddMultipleToStore`):
1. Signature check (§1.6).
2. `addTempRoot(path)`.
3. If `repair` or the path is not valid: take the `PathLocks` on `<real>/<base>` (unless the path is in `locksHeld`), then re-check validity uncached.
4. `createTempDirInStore()` creates `tmp-<pid>-<n>`, mode 0700, exclusively flocked, retrying until the dir exists and the lock is held.
5. Restore the NAR into `tmp/x` through `RestoreSink` with **canonicalising hooks** (§3.8) while computing a SHA-256 of the NAR stream.
6. Checks:
   - hash ≠ `narHash` → `hash mismatch importing path …` (SRI in message);
   - bytes ≠ `narSize` → `size mismatch …`;
   - if `ca` is set, re-hash the restored tree with the CA method: Flat/NixArchive use **`MaskedHashSink` with the path's own hash part as modulus** (§4.4); Git uses `git::dumpHash`. Mismatch → `ca hash mismatch importing path …`.
7. `deletePath(realPath)`, then `movePath(tmp/x, realPath)`. On `EXDEV` (overlayfs) it copies recursively instead (non-atomic).
8. Delete the tmp dir, run `autoGC()`, `optimisePath` (if `auto-optimise-store`), and `recursiveSync` + `syncParent` if `fsync-store-paths`. Then `registerValidPath(info)`.
9. Unlock and delete the `.lock` file (`setDeletion(true)`).

**`addToStoreFromDump`** (`local-store.cc:1227-1439`; the daemon's `AddToStore`, `AddTextToStore`, `writeDerivation`):
- Stream into a HashSink with the requested algo. The data is buffered in memory up to `nar-buffer-size` (32 MiB). Beyond that, or when the dump method differs from the hash method, or when scanning, it is restored into a `tmp-*` dir.
- Compute the CA hash (re-hashing the restored tree if the methods differ).
- `desc = ContentAddressWithReferences::fromParts(method, hash, {refs, self=false})`, then `dstPath = makeFixedOutputPathFromCA`.
- `addTempRoot(dstPath)`.
- If invalid or `repair`: take the `PathLocks`, re-check, `deletePath(real)`, `autoGC`, restore from memory or move the tmp dir.
- `narHash` is the dump hash when (NAR, sha256), otherwise a fresh NAR SHA-256.
- `optimisePath`, fsync if configured, `registerValidPath(makeFromCA(...))` with `narSize`. Deriver is unset, `ultimate=false`, `sigs` empty.
- With `filterReferences` (only `AddToStoreScanning`), refs are the subset of the given candidates that a `PathRefScanSink` finds in the dump.

`ultimate` is set by the build side for locally built paths.

### 3.7 Store-path locks and other locks

All locks are `flock()` with `LOCK_SH`/`LOCK_EX` and optionally `LOCK_NB` (`src/libstore/unix/pathlocks.cc:40-71`). Lock files are opened `O_RDWR|O_CREAT|O_CLOEXEC`, mode `0600` (`:17-26`). **[MUST]**: other C++ processes on the host (root CLI, build hook) use the same locks.

- **Path locks** (`PathLocks::lockPaths`, `pathlocks.cc:73-131`): for each path in sorted order, open `<path>.lock` and take an exclusive lock (blocking, or non-blocking with `wait=false`). If the locked file has `st_size != 0`, it is **stale** (a deleter wrote `"d"` and unlinked it), so retry. Unlock (`:133-146`): if `deletePaths` is set, `unlink` and then write `"d"` before closing (`deleteLockFile`, `:28-38`). Builds and substitutions use the same `.lock` convention for outputs.
- **`db/big-lock`**: shared for normal operation, exclusive for schema migration.
- **`gc.lock`**: exclusive held by the GC for its whole run. Shared and non-blocking taken by `addTempRoots` to detect a running GC. `verifyStore` takes it shared (blocking) for a consistent snapshot (`local-store.cc:1493-1496`).
- **`temproots/<pid>`**: exclusive for the life of the process (§5.3).
- **`tmp-*` dirs**: an exclusive flock on the directory fd. The GC only deletes such a dir if it can lock it non-blocking (`gc.cc:576-586`).

### 3.8 Canonicalisation (`src/libstore/posix-fs-canonicalise.cc`)

`canonicalisePathMetaData(path, {uidRange, ignoredAcls}, inodesSeen)` (`:120-193`), recursive, not following symlinks:
- macOS: `lchflags(path, 0)` (clears e.g. `UF_IMMUTABLE`).
- `lstat`. A type other than regular, directory or symlink fails with `file %1% has an unsupported type`.
- Remove all extended attributes (`llistxattr`/`lremovexattr`) except those in `ignored-acls` (default `security.selinux system.nfs4_acl security.csm`), where ACL support is compiled in.
- If `uidRange` is given (build outputs) and the owner is outside it: fail with `BuildError(OutputRejected, "invalid ownership on file …")`, unless the inode is non-directory **and already in `inodesSeen`**, which is a hard link to a file processed earlier in the same build. In that case assert it is already canonical and return.
- Record `(st_dev, st_ino)` in `inodesSeen`.
- Permissions (`:22-41`): for non-symlinks, if the mode is not exactly `0444` (non-dir) and not `0555`, set it to `0444 | (0111 if owner-exec or dir)`. This **strips setuid/setgid/sticky and all write bits**; directories always end up `0555`.
- mtime: if `st_mtime != 1`, set mtime to 1 (atime is set too, via `setWriteTime`).
- Ownership: `lchown` to the daemon's euid/egid if the owner differs.
- Recurse into directories.

Freshly restored objects (NAR imports, CA adds) use `CanonicalisingRestoreHooks` (`:214-307`):
- Each file is `fchmod`ed to `0444`/`0555` and gets `futimens` mtime 1 (atime omitted).
- Directories are set to `0555` when done.
- Symlinks get mtime 1 via `utimensat(AT_SYMLINK_NOFOLLOW)`, have xattrs stripped through `/proc/self/fd`, and on non-Linux are `fchmodat(0777)` where supported.

Ownership is whoever restored the object (root under the daemon). **[MUST]**: clients and tools observe 0444/0555, mtime 1 and root ownership.

### 3.9 `optimiseStore` (`src/libstore/optimise-store.cc`)

- `optimiseStore()`: load the inode set of `.links` (`readdir` `d_ino`). For each valid path: `addTempRoot`, re-check validity, then `optimisePath_` recursively. Directory entries whose inode is already in the set are skipped (`:52-104`, `:303-325`).
- Per file (`:106-301`):
  - macOS skips any path matching `\.app/Contents/.+$`.
  - Only regular files are linked, plus symlinks if `CAN_LINK_SYMLINK`.
  - Files with an owner-write bit are skipped with `skipping suspicious writable file`.
  - Already linked (`nlink>1` and inode in the set) → skip.
  - `hash = NAR-sha256(file)` in nix32. The NAR includes the executable flag, so executable and plain files never share a link. `linkPath = .links/<hash>`.
  - If a link exists with a different size (or a different hash under `repair`), warn and remove it.
  - Otherwise `link(path, linkPath)`. `EEXIST` falls through (race). `ENOSPC` logs and gives up on this file (ext4 dir index full).
  - If the link has disappeared (concurrent GC), return.
  - Same inode → done.
  - Otherwise make the parent dir writable (unless it is the store root), `link(linkPath, <real>/.tmp-link-…)`, then `rename(tmp, path)`. `EMLINK` on either step logs `has maximum number of links` and gives up; `ENOENT` (GC race) gives up. Afterwards restore the parent dir's permissions and mtime with the canonicaliser.
  - Stats: `filesLinked`, `bytesFreed += st_size`. Emits `resFileLinked [size, blocks]`. Final message: `%s freed by hard-linking %d files`.
- `auto-optimise-store` (default false) applies `optimisePath_` to every newly added path (`:336-343`).
- **Race with GC**: the GC deletes `.links` entries whose link count is 1; optimise could raise the count just after. The code documents this race and does not fix it (`gc.cc:869-873`).

### 3.10 `verifyStore` / repair (`local-store.cc:1489-1675`)

1. Take `gc.lock` shared.
2. List `<real>` (names that are not valid basenames are ignored). For every DB-valid path that is not on disk, recursively check its referrers first. If none of them are still valid, invalidate it (`path '%s' disappeared, removing from database...`). Otherwise report an error, or `repairPath` it under repair.
3. With `checkContents`:
   - Re-hash every `.links` entry; a mismatch is an error, or under repair the link is unlinked.
   - Re-hash every valid path's NAR (`path '%s' was modified! …`). Repair goes through `Builder::repairPath`, i.e. substitution or rebuild. A zero hash or zero `narSize` in the DB is filled in.
4. Return `errors`.

`RemoteBuilder::repairPath` is unsupported client-side, so a repair request over the protocol only happens inside `VerifyStore`.

### 3.11 Read-only mode, overlay, restricted, submit, nswrapper

- **Read-only local store** (`read-only=true`, xp `read-only-local-store`): no `makeStoreWritable`, no big-lock, DB opened `immutable=1`, `openDB` refuses to create, migrations refused, temp roots are a no-op (`local-store.cc:144-148`, `241-270`, `517-531`; `gc.cc:88-92`).
- **`local-overlay` store** (xp `local-overlay-store`; `src/libstore/local-overlay-store.cc`, doc `local-overlay-store.md`): an upper LocalStore over an OverlayFS mount whose lower layer is another store (`lower-store`, `upper-layer`, `check-mount`, `remount-hook` settings).
  - Validity, path info, referrers, derivers and hash-part lookups consult upper then lower. A lower-valid path is lazily copied (with its closure) into the upper DB on `isValidPath` (`:144-160`).
  - `registerValidPaths` first imports lower infos (`:190-206`).
  - GC uses **upper-only referrers** (`:168-171`). Deleting a path that also exists in the lower store removes it from the upper *layer* directory (to avoid whiteouts) and sets `remountRequired` (`:215-241`).
  - `optimiseStore` means "delete the upper copy of paths that are also in the lower store", then run `remount-hook <real>` or warn (`:243-299`).
  - `ignore-gc-delete-failure` and `use-roots-daemon` are gated on the same xp.
- **Restricted store** (recursive nix; `src/libstore/restricted-store.cc`): a wrapper around the LocalStore the build uses, limited to the build's input closure plus paths added during the build (`RestrictionContext`).
  - `queryPathInfo` censors deriver, registrationTime, ultimate and sigs (`:213-231`).
  - `queryReferrers` returns nothing; `queryPathFromHashPart`, `addToStore(SourcePath…)`, `addSignatures`, `addBuildLog` and `registerDrvOutput` throw; GC and temp roots are no-ops.
  - `isTrustedClient` is NotTrusted.
  - Adds record a dependency. Builds are restricted to allowed derivations, mode `bmNormal` only, and add the output closure to the allowed set (`:313-361`).
  - `BuildDerivation` and `repairPath` are unsupported.
- **SubmitStore** (`src/libstore/include/nix/store/submit-store.hh`; `submit-store.cc` only anchors the vtable): the interface behind ops 1000/1001 for `builder-rpc-v0` (`dynamic-derivations`, 2.36). `submitOutput(SingleDerivedPath, outputName)` lets a running builder declare that an existing store object *is* one of its outputs. `addToStoreScanning` adds a dump and scans it for references against the restricted store's known paths. Only `RestrictedStore` implements it.
- **`nix-nswrapper`** (`src/nswrapper/nswrapper.cc`, installed in libexec, new in 2.34; `rl-2.34.md:126-131`): `nix-nswrapper <first_uid> <num_uids> <cmd...>` runs the daemon **unprivileged** in a new user + mount namespace.
  - A helper process runs `newuidmap/newgidmap <pid> 0 <euid> 1 <first> <first> <num>`, so namespace root is the invoking user and the build-UID range maps 1:1. This needs `/etc/subuid` and `/etc/subgid`.
  - The wrapper then calls `setresuid/gid(0)` and `setgroups(0)`, mounts a fresh `devpts` on `/dev/pts` (mode 0620), and execs the command.
  - Nixpkgs exposes this as `nix.daemonUser`/`daemonGroup`.
  - It pairs with `use-roots-daemon`, because an unprivileged daemon cannot scan `/proc`.

---

## 4. Store path computation and NAR

### 4.1 Hashes and Nix32

- Nix32 alphabet: `0123456789abcdfghijklmnpqrsvwxyz` (no `e o u t`) (`src/libutil/include/nix/util/base-nix-32.hh:16-17`).
- Encoding emits characters from the most significant 5-bit group: for `n = len-1 … 0`, take bits `n*5 … n*5+4` of the little-endian byte string (`src/libutil/base-nix-32.cc:20-40`). Length is `ceil(bytes*8/5)`: 32 chars for 160 bits, 52 for SHA-256.
- `compressHash(h, 20)`: `out[i % 20] ^= h[i]` over all bytes (`src/libutil/hash.cc:443-450`).
- Spec docs: `doc/manual/source/protocols/store-path.md`, `nix32.md`.

### 4.2 `makeStorePath` and friends (`src/libstore/store-dir-config.cc:86-163`)

```
makeStorePath(type, innerHash, name) =
  storeDir + "/" + nix32(compressHash(sha256(type + ":" + "sha256:" + hex(innerHash) + ":" + storeDir + ":" + name), 20)) + "-" + name
```

The inner hash is printed as `<algo>:<base16>`; in practice it is always SHA-256.

| Kind | `type` | inner hash |
|---|---|---|
| Text (`text:sha256`, e.g. `.drv`, `toFile`) | `"text"` + `":" + refPath` for each reference (sorted full paths). Self-ref is not allowed | sha256 of the contents |
| Source (NAR + sha256) | `"source"` + `":" + refPath`… + `":self"` if self-referencing | sha256 of the NAR |
| Other fixed (flat, NAR with non-sha256, git) | `"output:out"` | `sha256("fixed:out:" + prefix + algo ":" + hex(hash) + ":")` where prefix is `""`, `"r:"` or `"git:"`. References are **forbidden** |
| Derivation output (input-addressed) | `"output:" + outputName` | hash-modulo of the derivation (build side); name = `drvName` or `drvName-<output>` if not `out` (`src/libstore/derivations.cc:151-160`) |

Git method requires sha1 or sha256 and the xp `git-hashing` (`content-address.cc:9-23`). Name rules (`src/libstore/path.cc:12-37`, `:57-69`):
- hash part: 32 chars from the Nix32 alphabet, followed by `-`;
- name: 1–211 chars from `[0-9a-zA-Z+\-._?=]`, and not `.`, `..`, `.-*` or `..-*`;
- total basename at most 244 (so `/nix/store/` + basename is at most 255).

### 4.3 NAR format (`src/libutil/archive.cc`; spec `doc/manual/source/protocols/nix-archive/index.md`, `nar.ksy`)

All tokens are strings in the §2.1 encoding (u64 length + bytes + zero padding to 8).

```
nar        = "nix-archive-1" obj
obj        = "(" "type" ( regular | symlink | directory ) ")"
regular    = "regular" [ "executable" "" ] "contents" <u64 size> <bytes> <pad>
symlink    = "symlink" "target" <target>
directory  = "directory" { "entry" "(" "name" <name> "node" obj ")" }
```

- **Writer** (`archive.cc:46-122`):
  - Entries are emitted in byte-wise (unsigned) lexicographic order of names; `std::map<Filename>`, so `std::string` compare.
  - The executable flag is the owner/any x-bit as seen by the source accessor.
  - Only regular files, directories and symlinks are allowed; anything else fails with `has an unsupported type`.
  - Depth ≥ 64 fails.
  - `dumpString(s)` is the single-file NAR of `s` (`:140-143`).
- **Reader** (`:181-319`) **[MUST]** strictness:
  - The magic must match.
  - Tags are at most 32 bytes, names at most 255 bytes, symlink targets 1–4095 bytes with no NUL.
  - Names must be valid filenames (no `/`, NUL, `.`, `..`, empty) and **strictly increasing** (`name <= prevName` → `NAR directory is not sorted`).
  - The `executable` value must be `""`.
  - Padding must be zero (`readPadding`).
  - Directory depth must be below 64.
  - There is no trailing data check; the reader stops after the root object.
- **macOS case hack** (`use-case-hack`, default true on macOS):
  - On restore, a name that collides case-insensitively with an earlier sibling becomes `name~nix~case~hack~<n>`, where n increments per base name.
  - A collision with an existing hacked name is an error (`:260-274`).
  - On dump, everything from `~nix~case~hack~` onward is removed. If two names then collide, it is an error (`:88-103`).
  - Both sides must agree, or NAR hashes differ across platforms.

### 4.4 Reference scanning (`src/libstore/references.cc`, `path-references.cc`)

- `RefScanSink` looks for the 32-char **hash parts** of candidate paths in the byte stream, without regard to file boundaries (it scans the NAR serialisation).
- `search()` (`references.cc:20-40`) is a Boyer-Moore-like skip: test the 32-byte window right-to-left for Nix32 membership, and on a non-member at offset `j` jump `i += j+1`. A full window is looked up in the remaining-hash set; a match is removed and added to `seen`.
- Fragments are joined by carrying a tail of up to 32 bytes (`:42-56`).
- `PathRefScanSink` maps hash parts back to StorePaths (`path-references.cc:7-43`). `scanForReferences(path, candidates)` scans the NAR dump of `path`.
- Self-references: the build side includes the output's own hash part among the candidates. For CA outputs, the temporary-path hash is rewritten to the final one with `RewritingSink` (equal-length string rewrite across chunk boundaries, `references.cc:57-101`). That is build-side, but its hash-modulo counterpart matters for imports:
- **`MaskedHashSink(algo, modulus=selfHashPart)`** (`:105-129`): rewrite every occurrence of the path's own hash part to 32 NUL bytes, hash the result, then append `"|<pos>"` (decimal byte offset) for each match position in order. `numBytesDigested` is the stream length. `LocalStore::addToStore` uses this to verify `ca` for Flat/NixArchive imports (`local-store.cc:1146-1178`). **[MUST]**: a naïve re-hash of a self-referencing CA path fails verification.

### 4.5 Signatures and fingerprints

- Path fingerprint: `"1;" + fullPath + ";" + "sha256:" + nix32(narHash) + ";" + narSize + ";" + join(",", sorted full reference paths)`. It needs `narSize != 0` (`path-info.cc:50-56`).
- Signatures are Ed25519 detached, encoded `keyName:base64`. Verification looks up the key by name in the public-key map (`keys.cc:9-36`). Invalid keys in `trusted-public-keys` are ignored with a warning (rl-next).

### 4.6 Git hashing

Behind xp `git-hashing`, `ContentAddressMethod::Git` hashes the tree as Git objects: `blob <size>\0<content>`, trees with mode/name entries (`src/libutil/git.cc:94-197`). The algorithm is SHA-1 or SHA-256. Wire prefix `git:`, store path via `output:out` with `fixed:out:git:<algo>:<hex>:`. The dump on the wire is still a NAR (`daemon.cc:479-482`). **[INFERRED]** I did not fully trace tree entry ordering; use `git.cc` if this matters.

---
## 5. Garbage collection (`src/libstore/gc.cc`, `src/libstore/local-gc.cc`)

### 5.1 Overview of a GC run (`LocalStore::collectGarbage`, `gc.cc:373-923`)

1. If `pathsToDelete` is `SpecificPaths` with an empty set, return immediately.
2. If the action deletes (DeleteDead/DeleteSpecific), delete `db/reserved` to free emergency space.
3. Open `<state>/gc.lock` and take an **exclusive** flock (blocking, `waiting for the big garbage collector lock...`). A fresh fd is used, not the per-store one.
4. Start the **roots server**: `createDirs(gc-socket)`, bind `gc-socket/socket` with mode 0666, non-blocking listen. A thread `poll`s it plus a shutdown pipe and starts one thread per client (§5.3).
5. Unless `ignoreLiveness`: `findRootsNoTemp(censor=true)` collects gcroots, profiles and runtime roots into `roots`.
6. `findTempRoots`: every hash part goes into `shared.tempRoots`, every path into `roots`.
7. Walk candidates with `maybeDeleteReferrersClosure` (§5.4):
   - SpecificPaths: each given path. `DeleteSpecific` throws `Cannot delete path '%1%' since it is still alive. To find out why, use: nix-store --query --roots and nix-store --query --referrers` if the path did not end up dead.
   - WholeStore: if `maxFreed == 0`, nothing. Otherwise `readdir(<real>)` (not sorted), skipping `.`, `..` and `.links`. A name that parses as a store path is a candidate; any other name is **deleted directly** when deleting (lock files of other shapes, `.tmp-link-*`, stray files).
   - `GCLimitReached` (once `bytesFreed > maxFreed`) stops the walk quietly.
8. ReturnLive → `results.paths` = alive set. ReturnDead → dead set. Neither deletes anything; the result is built from what was visited.
9. For deleting actions, clean `.links` (§5.6).
10. Stop the roots server; it shuts down and joins the client threads.

### 5.2 Root discovery

- **`gcroots/` and `profiles/`** are walked recursively (`gc.cc:233-319`), handling entries by `symlink_status` type:
  - **Symlink into the store**: the target's store path is a root if valid (label: the link path). Otherwise log `skipping invalid root from … to …`.
  - **Symlink not into the store**: an *indirect root*. The target is resolved relative to the link's directory. If it does not exist and the link lives under `gcroots/auto`, the stale link is removed. If it exists and is itself a symlink into the store, that store path is a root, labelled with the *target* path. Symlinks to directories are not followed.
  - **Regular file** whose filename is a valid store basename of a valid path: a root.
  - `EACCES`/`ENOENT`/`ENOTDIR` are logged (`cannot read potential root`) and skipped. Other errors abort.
- **Indirect roots** (`AddIndirectRoot`, client `addPermRoot`): a symlink `gcroots/auto/<nix32(sha1(absPath))>` → `absPath` (`gc.cc:49-54`). The user's symlink at `absPath` points into the store. `IndirectRootStore::addPermRoot` (`src/libstore/indirect-root-store.cc:20-45`) refuses roots inside the store and refuses to clobber a non-store-symlink. It creates the symlink atomically (`link.tmp-<pid>-<rand>` + rename) and then adds the indirect root. For `daemon` stores the **client** creates the user symlink and only `AddIndirectRoot` goes over the wire.
- **Runtime roots** (`findRuntimeRoots`, `gc.cc:348-368`): unchecked candidates are filtered to valid paths. When censoring (untrusted `FindRoots`, and always inside the GC) the labels become `{censored}`.
  - Linux (`local-gc.cc:55-118`): for each `/proc/<digits>`, collect `readlink` of `exe`, `cwd` and every `fd/*`; the `/proc/<pid>/maps` path column (regex `^\s*\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(/\S+)\s*$`); and every match of `<storeDir>/[0-9a-z]+[0-9a-zA-Z+\-._?=]*` in `/proc/<pid>/environ`. Also the contents of `/proc/sys/kernel/{modprobe,fbsplash,poweroff_cmd}`. `ENOENT`/`EACCES`/`ESRCH` are ignored.
  - macOS: `libproc` (fds, vnode paths, mapped regions, `KERN_PROCARGS2` env, thread cwd) (`src/libstore/darwin/local-gc.cc`; new in 2.36).
  - Other platforms: `lsof -n -w -F n` (skipped when `_NIX_TEST_NO_LSOF=1`).
  - Each candidate is mapped with `isInStore` + `toStorePath`. Subpaths count for their store path.
  - With `use-roots-daemon`: connect to `gc-roots-socket/socket` and read NUL-terminated store paths until EOF (`gc.cc:331-346`; the server is `src/nix/unix/store-roots-daemon.cc`, which returns *unchecked* roots and then closes).
  - The old external `find-runtime-roots` helper no longer exists.
- **Temp roots**: see §5.3. Labels are `{temp:<pid>}`, or `{censored}`.
- `FindRoots` (op 14) returns `findRoots(censor)` = gcroots + profiles + runtime + temp roots.

### 5.3 The temp-roots protocol **[MUST]**

**Writer side** (every process that uses the store; for daemon clients this is the *worker*), `LocalStore::addTempRoots` (`gc.cc:56-175`):
1. `createTempRootsFile()`, once per store object:
   - If `temproots/<pid>` exists, it is stale (same pid reused), so unlink it.
   - Open/create (0600) and take an **exclusive** flock (blocking).
   - If the file size is not 0, a GC marked it deleted (wrote `"d"` after unlinking), so retry.
   - The lock is held until the process exits.
2. Open `gc.lock` once and try a **shared, non-blocking** flock.
   - **Acquired** (no GC running): keep it held until step 3 is done.
   - **Not acquired** (a GC is running): connect to `gc-socket/socket` (on `ECONNREFUSED`/`ENOENT`, sleep 100 ms and restart from step 2). For each path, write `"<full store path>\n"` and read exactly one byte, `'1'`. Broken pipe, reset or EOF → reconnect and restart.
3. Append `"<full store path>\0"` for each path to the temp-roots file. Writes are in order; a partial trailing entry is ignored by readers.

**GC side**:
- `findTempRoots` (`gc.cc:179-231`): for each non-hidden file in `temproots/`, open it `O_RDWR`.
  - If an **exclusive non-blocking** flock succeeds, the owner is dead: log `removing stale temporary roots file`, unlink, write `"d"`.
  - Otherwise read the file and parse the NUL-separated paths (the trailing partial entry is ignored).
- Roots-server client thread (`gc.cc:481-527`): `readLine()`, then `maybeParseStorePath`. Insert the hash part into `tempRoots`. **If that hash part is the one currently being deleted (`pending`), wait on a condition variable until the deletion finishes.** Then write `"1"`. Garbage input gets the error log `received garbage instead of a root from client`, but is still acked.
- Temp roots are compared by **hash part only**, so `<path>.lock`, `.chroot` and `.check` siblings are protected too (`gc.cc:391-393`).

**Implicit temp roots in the daemon** (so the C++ client can skip sending them): `LocalStore::addToStore` (`local-store.cc:1090`), `addToStoreFromDump` (`:1356`), `writeDerivation` (`derivations.cc:127`), `addPermRoot`, `optimiseStore`, substitution and build goals. `RemoteStore` records these as `tempRootsPinned` and skips `AddTempRoot` for them (`remote-store.cc:364-366`, `466-467`, `512-514`, `789-797`).

### 5.4 Liveness algorithm (`maybeDeleteReferrersClosure`, `gc.cc:609-784`)

For a start path `s`, BFS over a queue with `visited`:
- If any path is in `alive`, mark `s` alive and stop.
- If a path is already in `dead`, skip it.
- If a path is in `roots`, mark `s` alive and `markAlive(root)`: add the root and its closure to `alive`. For WholeStore, the closure includes outputs if `keep-outputs` and derivers if `keep-derivations` (`computeFSClosure(p, …, includeOutputs, includeDerivers)`). Stop.
- SpecificPaths without `deleteReferrers`: if the path is not in the requested set, stop. `s` is not marked alive; it is simply not deleted.
- If the path's hash part is in `tempRoots`, mark alive as for a root and stop. Otherwise set `pending = hashPart` (under the shared lock).
- If the path is valid:
  - enqueue its referrers (`queryGCReferrers`, cached; overlay stores use upper-only);
  - for WholeStore with `keep-derivations` and a `.drv`: enqueue each valid output whose `deriver ==` this drv;
  - with `keep-outputs`: enqueue all `queryValidDerivers(path)`.
- When the BFS finishes without finding anything alive, everything in `visited` is garbage. Process `topoSortPaths(visited)`, which puts referrers before references:
  - add to `dead`;
  - if deleting: **re-check `tempRoots`** (a root may have arrived during the BFS; if so `markAlive` and skip); set `pending`; then `invalidatePathChecked` and delete.
  - `PathInUse` here is logged as `BUG: …` (issue 11923).
- `pending` is reset and waiters woken after each deletion and at the end.

Deleting (`deleteFromStore`, `gc.cc:569-601`):
- Names starting with `tmp-` are deleted only if a non-blocking exclusive flock on the directory succeeds.
- Log `deleting '<path>'` and add the path to `results.paths`.
- `deleteStorePath` → `deletePath` (recursive, chmods dirs to `u+rwx` when needed; skipped for root on macOS and with `CAP_DAC_OVERRIDE`).
- `bytesFreed` adds `st_size` for every non-directory with `nlink` 1 **or 2** (it assumes the second link is `.links`) (`src/libutil/unix/file-system.cc:198-219`).
- Once `bytesFreed > maxFreed`: `deleted more than %d bytes; stopping`.
- With `ignore-gc-delete-failure`, deletion errors become warnings.
- **No trash directory.** Paths are invalidated in the DB, then deleted in place.
- Invalid store-path-shaped entries (half-written outputs, `*.lock` files) found in the store dir go through the same function. They have no referrers, so they are deleted unless temp-rooted by hash part.

### 5.5 `.links` cleanup and statistics (`gc.cc:869-919`)

After deleting actions (even when stopped by `maxFreed`):
- `readdir(.links)`. Unlink every entry with `st_nlink == 1`. For the rest, accumulate `actualSize += size` and `unsharedSize += (nlink-1)*size`.
- Print `note: hard linking is currently saving <unshared - actual - dirBlocks*512>`.
- Freed link bytes are not added to `bytesFreed`. The `vacuum` is commented out.

### 5.6 Auto-GC (`LocalStore::autoGC`, `gc.cc:925-1014`)

Called from `addToStore`, `addToStoreFromDump` and the build side.
- Rate limit: at most once per `min-free-check-interval` (5 s), based on `statvfs(real).f_bavail * f_frsize`.
- Return early if `avail >= min-free` (default 0, so off by default), or `avail >= max-free`, or `avail > 0.97 * availAfterLastGC`.
- Otherwise start a background thread that runs `collectGarbage({DeleteDead, WholeStore, maxFreed = max-free - avail})` and records `availAfterGC`.
- `sync=true` callers wait on the shared future. The LocalStore destructor waits too.

### 5.7 CLI and protocol mapping

| Command | GCOptions |
|---|---|
| `nix-store --gc` / `nix-collect-garbage` / `nix store gc` | DeleteDead, WholeStore. `--max-freed N` sets maxFreed. `--print-live` → ReturnLive, `--print-dead` → ReturnDead (`--max-freed` cannot be combined with these or with `--print-roots`) (`src/nix/nix-store/nix-store.cc:662-700`) |
| `nix-store --gc --print-roots` | `FindRoots` only |
| `nix-store --delete P…` / `nix store delete` | DeleteSpecific, SpecificPaths{P, deleteReferrers=false}. `--ignore-liveness` is **rejected by the daemon** |
| `nix store delete --skip-alive` (alias `--skip-live`) | DeleteDead + SpecificPaths (needs the `delete-dead-specific-referrers` feature) |
| `nix store delete --also-referrers` (+`--recursive`) | `deleteReferrers=true`, which lets the BFS extend beyond the requested set (needs the feature) (`src/nix/store-delete.cc`) |

### 5.8 Concurrency with builds and other operations

- Builds and substitutions temp-root their inputs and outputs before creating them. Outputs are created under `<out>.lock`, which the hash-part rule protects.
- The GC holds `gc.lock` exclusively for its whole run, so new temp roots come in over the socket. A path whose deletion is in progress blocks the ack until the deletion is complete; the client then re-creates the path.
- `addToStore`'s `tmp-*` staging dirs are flocked, so the GC skips them.
- `optimiseStore` races with `.links` cleanup (documented, unfixed), and treats `ENOENT` on links as "skip".
- `verifyStore` holds `gc.lock` shared, so it cannot run during GC.

### 5.9 What changed recently

- **`local-gc.cc`**: runtime-root discovery was moved out of `gc.cc` into `findRuntimeRootsUnchecked` so it can be shared with **`nix store roots-daemon`** (2.34, `rl-2.34.md:117-124`). The roots daemon serves *unchecked* roots over `gc-roots-socket/socket`. `LocalStore` uses it when `use-roots-daemon` is set, for daemons without ptrace/`/proc` access such as nswrapper setups.
- **macOS** runtime roots come from `libproc` instead of `lsof` (2.36).
- **2.35:** the `delete-dead-specific-referrers` protocol feature, `nix store delete --skip-alive`/`--also-referrers`, and robustness fixes (referrers cache, `pending` re-check before deleting, connection-thread bookkeeping).
- **2.34:** `ignore-gc-delete-failure`, and the `--dry-run` count.
- **2.36:** no `chmod` before deleting on macOS root or with `DAC_OVERRIDE`.
- **Build trace** (`BuildTraceV3`) entries are **never** garbage-collected; `nix store build-trace delete` removes them explicitly (`GcStore::deleteBuildTraces`; `local-store.cc:718-729`).

---

## 6. Settings relevant to the daemon and store side

Defaults as in 2.37 source. "Untrusted override" means a non-trusted client may set it through `SetOptions` (§1.7).

| Setting | Default | Where | Notes |
|---|---|---|---|
| `trusted-users` | `root` | `src/nix/unix/daemon.cc:68-83` | `@group` supported. Read by the acceptor only, never reloaded |
| `allowed-users` | `*` | `daemon.cc:88-103` | same |
| `build-users-group` | `""` (NixOS: `nixbld`) | `local-settings.hh:286` | members are refused by the daemon; store dir chown |
| `store` | `$NIX_REMOTE` or `auto` | `globals.hh` (`storeUri`) | |
| `require-sigs` | `true` | `globals.hh` | snapshotted into the store config |
| `trusted-public-keys` | `cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=` | `globals.hh` | invalid entries warn |
| `secret-key-files` | `[]` | `globals.hh` | public halves are also trusted |
| `substituters` | `https://cache.nixos.org/` | `worker-settings.hh` | untrusted override limited to `trusted-substituters ∪ substituters` |
| `trusted-substituters` | `[]` | `globals.hh:366` | |
| `substitute` | `true` | `worker-settings.hh` | fixed SetOptions field (untrusted can set) |
| `keep-failed`, `keep-going`, `fallback`, `max-jobs` (1), `cores` (0), `max-silent-time` (0), verbosity | | | fixed SetOptions fields; **untrusted can set** |
| `timeout` (0), `build-poll-interval` (5), `connect-timeout` (15) | | `worker-settings.hh`, `filetransfer.hh:74` | untrusted override allowed |
| `builders` | `@/etc/nix/machines` | `worker-settings.hh` | untrusted may only set `""` |
| `experimental-features` | (none) | | the daemon's own value wins; client value ignored. Gates `ca-derivations` (ops 42/43, BuildTraceV3), `dynamic-derivations` (ops 1000/1001, nested DerivedPaths), `read-only-local-store`, `local-overlay-store` (overlay, roots daemon, ignore-gc-delete-failure), `git-hashing` (`git:` CA), `recursive-nix`, `cgroups` |
| `auto-optimise-store` | `false` | `local-settings.hh:256` | |
| `min-free` | `0` (off) | `local-settings.hh:97` | |
| `max-free` | `INT64_MAX` | `:112` | |
| `min-free-check-interval` | `5` s | `:123` | |
| `gc-reserved-space` | 8 MiB | `:46` | `db/reserved` |
| `keep-outputs` (alias `gc-keep-outputs`) | `false` | `:53` | whole-store GC only |
| `keep-derivations` (alias `gc-keep-derivations`) | `true` | `:75` | whole-store GC only |
| `keep-env-derivations` (alias `env-keep-derivations`) | `false` | `src/nix/nix-env/nix-env.cc:44-65` | **client-side** (nix-env puts drvs into the profile closure). Not a daemon setting |
| `fsync-metadata` | `true` | `:229` | SQLite `synchronous=normal` vs `off` |
| `fsync-store-paths` | `false` | `:240` | `recursiveSync` + `syncParent` before registering |
| `sync-before-registering` | `false` | `:252` | global `sync()` |
| `use-sqlite-wal` | `!isWSL1()` | `globals.hh:196` | WAL vs `truncate` + `unix-dotfile` VFS |
| `nar-buffer-size` | 32 MiB | `local-settings.hh:268` | in-memory CA add threshold |
| `allow-symlinked-store` | `false` | `:271` | |
| `ignored-acls` | `security.selinux system.nfs4_acl security.csm` | `:601` | kept during canonicalisation |
| `use-case-hack` | `true` on macOS | `src/libutil/archive.cc:24-33` | NAR restore/dump |
| `narinfo-cache-negative-ttl` / `-positive-ttl` / `-meta-ttl` | 3600 / 30 d / 7 d | `globals.hh` | binary-cache DB `~/.cache/nix/binary-cache-v8.sqlite` of the *daemon* user |
| `keep-build-log`, `compress-build-log` | `true`, `true` | `globals.hh` | log layout §3.1 |
| `use-cgroups` | `false` | `local-settings.hh:341` | daemon cgroup setup |
| `json-log-path` | unset | `src/libutil/include/nix/util/logging.hh:80-83` | worker tees logs |
| `max-connections`, `max-connection-age` | 1, UINT_MAX | `remote-store.hh:36-44` | client store params |
| `warn-large-path-threshold` | 0 | `globals.hh` | |

Environment variables: `NIX_STATE_DIR`, `NIX_LOG_DIR`, `NIX_STORE_DIR`/`NIX_STORE`, `NIX_CONF_DIR`, `NIX_CONFIG`, `NIX_REMOTE`, `NIX_DAEMON_SOCKET_PATH`, `LISTEN_FDS`/`LISTEN_PID`/`LISTEN_FDNAMES`. Test-only: `_NIX_TEST_GC_SYNC_1/2`, `_NIX_TEST_FREE_SPACE_FILE`, `_NIX_TEST_NO_LSOF`, `NIX_DEBUG_SQLITE_TRACES`.

---

## 7. Compatibility hazards

Each item is tagged **[MUST]** (observable by clients, other processes, or on-disk compatibility) or **[INTERNAL]**.

### Wire protocol
1. **[MUST]** Advertise version `0x126` (1.38), not the stale `PROTOCOL_VERSION` 1.39. A daemon that claims 1.39 would still negotiate 1.38 with a 2.37 client, but would mis-gate against future clients.
2. **[MUST]** Feature exchange order: the **client sends first**, the daemon reads and then replies, and the result is the intersection. Both happen only when `min(version) ≥ 1.38`.
3. **[MUST]** Post-handshake reads: an optional CPU-affinity u64 (and a second u64 when it is non-zero) at ≥1.14, `reserveSpace` at ≥1.11. Then the daemon writes the version string (≥1.33), trust (≥1.35, encoded 0/1/2, **not** a bool), queued logs and **`STDERR_LAST`**. Forgetting that initial `STDERR_LAST` hangs the client.
4. **[MUST]** `uint8_t`/bool/enum values are full 8-byte words. Booleans read via `>>` must be 0 or 1. String padding must be zero.
5. **[MUST]** Framed streams have **no padding** inside chunks. The receiver must drain them to the `0` terminator even on error. The sender sees errors early via a non-blocking stderr poll, so the daemon may write `STDERR_ERROR` mid-upload.
6. **[MUST]** `NarFromPath` sends `STDERR_LAST` *before* the NAR. A dump error after that point can only be reported by closing the connection.
7. **[MUST]** `AddMultipleToStore` inner `ValidPathInfo` always uses the **1.16 layout**, and each NAR is exactly `narSize` raw bytes.
8. **[MUST]** `narHash` on the worker wire is bare lowercase base16. The serve protocol uses `sha256:`+nix32. The DB stores `sha256:`+base16. The fingerprint uses `sha256:`+nix32.
9. **[MUST]** `AddBuildLog` carries the drv **basename**. `BuildTraceV3.drvPath` is a basename. Everything else uses full paths.
10. **[MUST]** `BuildResult` for 1.28–1.37 clients without the realisation feature must carry the legacy JSON `builtOutputs` map with the dummy `sha256:000…!out` keys and **basename** `outPath`. Failures send an empty map. `HashMismatch` is encoded as `OutputRejected` (5).
11. **[MUST]** `DerivedPath` string format switches at 1.30. Before 1.30 a bare `.drv` means "build all outputs".
12. **[MUST]** Fatal vs recoverable errors (§1.10). Clients reuse a connection after a recoverable `STDERR_ERROR`, so the daemon must consume the full request first. Upstream sends `STDERR_ERROR` twice on pre-work errors; a reimplementation may send one, but must close the connection in those cases. **[INFERRED]** No client depends on the double send.
13. **[MUST]** Error frames ≥1.26 have the exact shape `"Error", level, "Error", msg, 0, nTraces, (0, hint)*`. Any non-zero position makes the C++ reader throw. Pre-1.26: `msg, status`.
14. **[MUST]** Activity IDs must not collide with the client's own IDs (C++ uses `pid<<32 | counter`). Field tags 0/1 only. Activities are forwarded regardless of verbosity, logs filtered by the client-set verbosity. Use no message codes beyond the eight listed.
15. **[MUST]** Temp-root semantics: paths added through `AddToStore*` and `AddTempRoot(s)` must stay protected from *any* GC (including a C++ GC run by root on the same host) **for the lifetime of the connection**, using the `temproots/<pid>` file + `gc.lock` + `gc-socket` protocol.
16. **[MUST]** `SetOptions` has no response payload; `RegisterDrvOutput`, `AddToStoreNar` and `AddMultipleToStore` have none either. Most other mutations reply `u64 1`.
17. **[MUST]** Trust semantics (§1.6), including the surprising parts:
    - untrusted clients *may* `AddSignatures`, run GC and `OptimiseStore`, and set `max-jobs`/`cores`/`keep-failed`;
    - `ignoreLiveness` is refused for everyone;
    - `RegisterDrvOutput` always checks signatures;
    - `AddMultipleToStore` always clears `ultimate`;
    - untrusted `BuildDerivation` with input-addressed outputs is refused, and CA `drvPath` is recomputed.
18. **[MUST]** Unauthorised peers get the socket closed with no bytes. Members of `build-users-group` are refused even when trusted. Group matching is by name via `/etc/group`, plus the peer's primary gid.
19. **[MUST]** `--stdio` mode (used by ssh-ng): default trust is *Trusted*, and with a remote store and no `--process-ops`/`--force-untrusted` the bytes are forwarded.
20. **[INTERNAL]** One process per connection is not required by clients. But global state the C++ worker keeps per process (verbosity, settings overrides, the interrupt flag, temp-roots file identity) has to be isolated per connection if a Rust daemon uses threads or async tasks. In particular, `SetOptions` from one client must not leak into another.

### On-disk and concurrency
21. **[MUST]** Use **`flock`** locks (not `fcntl`/OFD) on `big-lock`, `gc.lock`, `temproots/*`, `*.lock` and `tmp-*` dirs, with the stale-lock-file convention (write `"d"`, non-empty means stale). A C++ root CLI using `store=auto` opens the store directly at the same time.
22. **[MUST]** SQLite compatibility: same VFS choice (`unix-dotfile` when WAL is off), WAL with persistent WAL, `foreign_keys=1`, the `DeleteSelfRefs` trigger semantics, and the column encodings in §3.4. Do not create unknown tables or drop the `IndexReference`/`IndexDerivationOutputs` indexes. Write `db/schema` = `10`, and record migrations in `SchemaMigrations` under the exact names. Migrations require the exclusive big-lock.
23. **[MUST]** `DerivationOutputs` must be populated when a `.drv` is registered: GC `keep-derivations` and `queryPartialDerivationOutputMap` depend on it. Registration must reject `.drv` files whose outputs violate `checkInvariants`, and reject `ca` claims that don't match the path.
24. **[MUST]** Canonical metadata: 0444/0555, mtime 1, xattrs stripped except `ignored-acls`, owner = daemon uid, store dir `root:<build-group>` `01775`. Clients and `nix-store --verify` compare NAR hashes, and NAR serialisation depends on the executable bit. Setuid bits must be stripped.
25. **[MUST]** `.links/<nix32 NAR sha256>` naming and semantics: the GC unlinks `nlink==1` entries, and C++ `optimise` may be running concurrently. The `.tmp-link-*` and `tmp-*` names are recognised by the GC (`tmp-` prefix needs the lock).
26. **[MUST]** CA import verification uses the **masked self-hash** (`MaskedHashSink`), not a plain re-hash.
27. **[MUST]** NAR reader strictness and limits (depth < 64, name ≤ 255, target ≤ 4095, strictly sorted names, empty `executable` value, zero padding). The case hack applies on macOS only.
28. **[MUST]** Log files: `drvs/<2>/<rest>.bz2`. The client (`nix log`) reads them directly from `logDir`; `AddBuildLog` must write the same layout atomically and never overwrite.
29. **[MUST]** GC semantics:
    - temp roots compared by hash part;
    - `pending` synchronisation with socket clients;
    - referrers deleted before references;
    - `keep-*` honoured only for whole-store GC;
    - non-store-path entries in the store dir are garbage;
    - `bytesFreed` counts files with nlink 1 or 2;
    - the result `paths` are full path strings;
    - `DeleteSpecific` of a live path throws after earlier deletions already happened.
30. **[MUST]** `addToStore` stages imports in a flocked `tmp-<pid>-<n>` dir *inside the store* and renames them into place. A crashed import must leave only a `tmp-*` dir, never a half-written path that `isValidPath` reports as valid. Registration happens last.
31. **[INTERNAL]** `require-sigs` is snapshotted when the store opens, so client overrides do nothing. Whether ekabuild keeps that is a policy choice; matching it is the safe default.
32. **[INTERNAL]** The acceptor crash-limit (64), cgroup sub-tree setup, argv0 naming, the `-v` propagation and the ZFS `fdatasync` workaround are operational details.
33. **[MUST]** if CA derivations are supported: the `BuildTraceV3` table and the realisation fingerprint JSON (§2.7). Unresolved derivations are resolved on lookup, and the DB holds only resolved entries.
34. **[MUST]** The `ssh-ng` remote program name `nix-daemon --stdio` and the `mounted-ssh-ng` `--process-ops` flag are invoked by C++ clients on *remote* hosts. Whatever ekabuild installs as `nix-daemon` must accept these flags.

---

## Appendix A. Files most worth reading for a reimplementation

- Daemon: `src/nix/unix/daemon.cc`, `src/libcmd/unix/unix-socket-server.cc`, `src/libstore/daemon.cc`.
- Protocol: `src/libstore/include/nix/store/worker-protocol.hh`, `src/libstore/worker-protocol.cc`, `src/libstore/worker-protocol-connection.cc`, `src/libstore/common-protocol.cc`, `src/libstore/include/nix/store/length-prefixed-protocol-helper.hh`, `src/libutil/serialise.cc`.
- Client expectations: `src/libstore/remote-store.cc`, `src/libstore/uds-remote-store.cc`, `src/libstore/ssh-store.cc`.
- Store: `src/libstore/local-store.cc`, `src/libstore/schema.sql`, `src/libstore/ca-specific-schema.sql`, `src/libstore/sqlite.cc`, `src/libstore/unix/pathlocks.cc`, `src/libstore/posix-fs-canonicalise.cc`, `src/libstore/optimise-store.cc`.
- GC: `src/libstore/gc.cc`, `src/libstore/local-gc.cc`, `src/libstore/darwin/local-gc.cc`, `src/nix/unix/store-roots-daemon.cc`.
- Formats: `src/libutil/archive.cc`, `src/libstore/store-dir-config.cc`, `src/libstore/content-address.cc`, `src/libstore/references.cc`, `src/libstore/path-info.cc`, `src/libstore/derivation/aterm.cc`; docs `doc/manual/source/protocols/{store-path.md,nix32.md,nix-archive/}`.
- Golden test vectors: `src/libstore-tests/data/{worker-protocol,serve-protocol,common-protocol,nar-info,path-info,content-address,store-path,derived-path,realisation}/`. JSON schemas (not on the worker wire): `src/json-schema-checks/`, `doc/manual/source/protocols/json/`.
