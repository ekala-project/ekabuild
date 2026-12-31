# Coexistence with C++ Nix on one `/nix/store`

Research date: 2026-12-21. This document implements README Decision 12: treat `db.sqlite` as read-only, detect running Nix, respect the gcroots conventions, and adopt Determinate's GC improvements. Decisions 2 (separate DB) and 14 (CA/dynamic derivations) also apply.

**Sources and notation**
- `U:` is upstream Nix 2.37.0 at `../nix`.
- `D:` is Determinate Nix (`nix-src`, 2.36.1-based) at `/tmp/ekabuild-src/nix-src`. Its diff base is `/tmp/ekabuild-src/det-diff/nix-2.36.1`.
- Paths are relative to `src/` unless they start with `misc/` or `research/`.
- **[V]** means verified in code or on this machine (read-only inspection). **[INF]** means inferred. **[DOC]** means taken from SQLite, kernel or systemd documentation, not from a local checkout.

## 0. Key findings

1. **The GC hazard is real and worse than "unregistered paths can be deleted".**
   - A whole-store C++ GC calls `readdir()` on `/nix/store` and sends every entry that parses as a store path through `maybeDeleteReferrersClosure` (`U:libstore/gc.cc:835-850`, `D:libstore/gc.cc:1036-1051`). Every other name is deleted outright, except `.links` and locked `tmp-*` directories.
   - A path that is *not valid in Nix's DB* has no referrers, so it is deleted unless one of its roots is in the root set.
   - **Every root source except temp roots is filtered by validity.** Affected sources:
     - gcroots and profiles symlinks: `"skipping invalid root"` (`U:gc.cc:235-242`)
     - regular-file roots (`U:gc.cc:281-285`)
     - `/proc` runtime roots (`U:gc.cc:359-361`)
   - Consequence: if ekabuild materialises the running system and never registers it in `db.sqlite`, one `nix-collect-garbage` run as root with the local store deletes `/run/current-system`'s closure, even while the system is running. Determinate behaves the same (`D:gc.cc:302-308, 350, 426`).
2. **Temp roots are the only C++ root mechanism that is not validity-filtered.**
   - They are matched by hash part (`U:gc.cc:391-393, 696-702`).
   - A long-lived, `flock`ed `temproots/<n>` file written by ekabuild *does* protect unregistered paths, but only while the ekabuild process holding the lock is alive (`U:gc.cc:208-216`).
   - Per-path `.lock` files give **no** protection: `gc.cc` never locks them [V: no `PathLocks` or `.lock` locking in `gc.cc`].
3. **C++ Nix also deletes invalid paths outside GC.**
   - Builds delete existing-but-invalid outputs (`U:libstore/build/derivation-building-goal.cc:687-696`).
   - `addToStore`/`addToStoreFromDump` delete and replace an invalid path (`U:libstore/local-store.cc:1185, 1370`).
   - Any C++ `LocalStore` writer is therefore dangerous once ekabuild owns the store, not just the GC.
4. **A clean fence exists in Nix's own locking: `db/big-lock`.**
   - Every C++ `LocalStore` constructor takes it shared and *blocks* if it cannot (`U:local-store.cc:241-259`). The `nix-daemon` acceptor never opens the store; only workers do.
   - If ekabuild holds `big-lock` **exclusively** in owner mode, no C++ process can open the local store. That covers root `store=auto`, `NIX_REMOTE=local`, a stray `nix-daemon` worker and `nix-collect-garbage`. Instead of corrupting anything, such a process prints `waiting for the big Nix store lock...` and waits.
   - Combine the fence with `store = daemon` in `nix.conf` so that normal root use goes over the socket.
5. **Reading `db.sqlite` safely:**
   - Open it `SQLITE_OPEN_READONLY`, with the **same VFS** Nix uses: default `unix` for WAL, `unix-dotfile` when `use-sqlite-wal=false`.
   - Never use `immutable=1` or `nolock=1`.
   - Use one read transaction per snapshot.
   - Use `PRAGMA data_version` plus the `ValidPaths.id` watermark for incremental sync.
   - On this machine the DB is in WAL mode (header bytes 18/19 = `2 2` [V]), with an **18.6 MB WAL** of commits that are not yet checkpointed [V]. A reader that ignores the WAL would miss recent registrations.
6. **Detection should be side-effect-free.**
   - Parse `/proc/locks` for `FLOCK` entries on the inodes of `big-lock`, `gc.lock` and `temproots/*`.
   - Parse `/proc/net/unix` for a listener on the daemon socket.
   - Ask systemd for the state of the units.
   - Never `connect()` to the daemon socket: that triggers socket activation.
   - On this machine: `nix-daemon.socket` and `.service` are active, nothing holds `big-lock`, and the 639 `temproots/*` files are all stale (unlocked) [V].

## 1. Ownership model and scenarios

Every name in `/nix/store` is in one of these states. ekabuild keeps its own DB (Decision 2) and reads `db.sqlite` read-only.

| State | In `db.sqlite` | In ekabuild DB | Who may delete it |
|---|---|---|---|
| N (Nix-owned) | valid | no | C++ GC only. ekabuild never deletes it. |
| E (ekabuild-owned) | no | valid | ekabuild GC only. **C++ GC deletes it unless it is temp-rooted** (§4). |
| S (shared, after import) | valid | valid | Owner mode: ekabuild. Guest mode: Nix. |
| O (orphan / in progress) | no | no | Nix deletes it unless it is temp-rooted. ekabuild leaves it alone unless it holds `gc.lock` exclusively and the path is unlocked and not temp-rooted. |
| Aux names (`*.lock`, `*.chroot`, `*.check`, `*.unpacked`, `tmp-*`, `.links`, `.tmp-link-*`) | – | – | Nix follows hash-part temp-root and lock rules (`U:gc.cc:391-393, 579-586`). ekabuild must follow the same rules. |

### 1.1 Scenario A: ekabuild replaces nix-daemon, and an old `db.sqlite` exists (migration)

**Ownership after cutover:**
- ekabuild owns the socket `/nix/var/nix/daemon-socket/socket`, the store, `gcroots/`, `profiles/`, `temproots/`, `gc.lock` and `gc-socket/`.
- `db/` is frozen: ekabuild reads it and never writes it.
- Nix-valid paths become S. New paths are E.

**What can go wrong:**
- **Stale-DB writers.** A root `nix` with `store=auto` opens `db.sqlite` directly whenever `/nix/var/nix` passes `access(R_OK|W_OK)` (`U:libstore/store-registration.cc:61-69`). It then:
  - registers paths into the frozen DB;
  - deletes E paths it wants to build or substitute (finding 3);
  - may run auto-GC. Auto-GC runs from `Worker` (`U:libstore/build/worker.cc:249`) and from `addToStore` (`U:local-store.cc:1208, 1372`) when `min-free` is set (`U:gc.cc:925-1014`).

  Mitigations: the `big-lock` fence (§3.3), `store = daemon`, and optionally `chattr +i /nix/var/nix`. With the immutable flag, `access(W_OK)` fails with `EPERM` even for root, so `auto` falls back to the socket ([DOC] access(2); [INF] for the NixOS side effects).
- **In-flight C++ workers at cutover.** The units use `KillMode=process` (`U:misc/systemd/nix-daemon.service.in`; DetNix: `research/upstream/determinate-nix.md:267`). Stopping `nix-daemon.service` leaves workers running builds. ekabuild must wait until no process holds `big-lock` before taking ownership (§7.1).
- **Drift detection.** If anything wrote `db.sqlite` after the import (the fence was bypassed, or Nix ran during a rollback window), the import watermark (`max(ValidPaths.id)`, `data_version`, inode of `db.sqlite`) changes. ekabuild must alert and re-sync the delta as Nix-owned (state N) until it is imported again.
- **Schema variance.** Old DBs can carry the legacy `Realisations` table. Newer ones have `SchemaMigrations` and `BuildTraceV3` (`U:local-store.cc:600-660`, `U:libstore/ca-specific-schema.sql:14-22`). The importer must read the `schema` file (10 here [V]) and `SchemaMigrations`, and tolerate unknown tables. It must refuse `schema > 10`, as Nix does (`U:local-store.cc:283-284`).

### 1.2 Scenario B: both are installed, and C++ Nix may run

| Sub-case | Effect | Policy |
|---|---|---|
| B1: `nix-daemon.socket`/`.service` active (systemd socket activation, or a Determinate `determinate-nixd` wrapper) | Nix owns the socket, the store and the GC | ekabuild runs in **guest mode** (§3.3) |
| B2: root `nix …` with `store=auto` while ekabuild owns | Stale-DB writer (see A) | Fence plus `store = daemon` |
| B3: user `nix …` (non-root) | Goes through whichever daemon owns the socket (`U:store-registration.cc:70-71`) | Harmless |
| B4: `nix-collect-garbage` timer (`nix.gc.automatic`), `nix-optimise`, determinate-nixd GC (it shells out to `nix store gc --max`, `determinate-nix.md:311-313`) | Runs as root, normally with `store=auto` → local → **deletes all E paths**. Optimise can relink E files into `.links`. | Masked in owner mode. In guest mode they keep running, and ekabuild must have no E paths. |
| B5: concurrent builds with static `nixbld` users | Both daemons pick the same UID. Nix kills all processes of the build UID before it builds. | ekabuild must take the same `userpool/<uid>` exclusive `flock` (`U:libstore/unix/user-lock.cc:104-110`), and `userpool2/` for `auto-allocate-uids` (`:231-235`). |

**Guest mode in B1:**
- ekabuild never writes `/nix/store` itself. It may still:
  - read `db.sqlite` read-only;
  - ingest Nix's paths into its CAS (for dedup, the cold tier and serving peers), temp-rooting them through the standard protocol (§4.1) while it reads them;
  - write `/nix/store` **only as a client of nix-daemon** (`AddMultipleToStore`). Nix then registers the paths, so no E paths ever exist.
- Its GC is limited to CAS chunks.
- Determinate's draft per-connection `nix-worker@.service` (`determinate-nix.md:395`) is another unit name that detection must cover.

### 1.3 Scenario C: rollback to C++ Nix

After a stint in owner mode, the frozen `db.sqlite` is wrong in both directions:
- It lists S paths that ekabuild's GC deleted. `nix-store --verify` handles these: a path that has disappeared and has no valid referrers is invalidated (`U:local-store.cc:1627-1665`).
- It lacks all E paths. **The first C++ GC would delete them, including the current system** (finding 1).

Rollback must therefore make *C++ Nix itself* register the E paths. That keeps ekabuild's "never write `db.sqlite`" rule. The exact order is in §7.1.

- `nix-store --load-db` reads `path, narHash (base16), narSize, deriver, nrRefs, refs…` (`U:libstore/store-api.cc:830-854`). It registers with `reregister=true` (`U:nix/nix-store/nix-store.cc:613-620`) in one `registerValidPaths` transaction (`U:local-store.cc:987-1050`).
- **The format drops `sigs`, `ca` and `ultimate`.**
  - Signatures can be restored afterwards with `nix store copy-sigs --from unix://<ekabuild export socket>`.
  - `ca` is lost [INF: no CLI sets it]. CA-derivation build traces (`BuildTraceV3`) are not carried either.
- The higher-fidelity alternative is `nix copy --from unix://… --to local`. It rewrites every path, because `LocalStore` deletes and re-extracts paths that exist but are invalid (`U:local-store.cc:1360-1372`). That is slow and briefly removes files under running programs.

## 2. Reading `db.sqlite` read-only and safely

### 2.1 How Nix opens it [V]

| Aspect | Code |
|---|---|
| Open | URI `file:<path>?immutable=0`, flags `READWRITE` (+`CREATE` for a new store). A read-only store uses `immutable=1` + `READONLY`. VFS is `unix-dotfile` when `use-sqlite-wal=false`, else the default. (`U:libstore/sqlite.cc:97-108`) |
| ZFS workaround | `open(db.sqlite-shm, O_RDWR)` + `fdatasync` before opening (`U:sqlite.cc:76-95`). DetNix fixed a POSIX-lock-drop SIGBUS caused by this (`determinate-nix.md:450`, #158). |
| Busy handling | `busy_timeout` 1 h (`U:sqlite.cc:113`), plus `retrySQLite` for BUSY/PROTOCOL (`U:libstore/include/nix/store/sqlite.hh:200-215`, `U:sqlite.cc:289-301`) |
| Pragmas | `foreign_keys=1` (`U:sqlite.cc:121`); `synchronous=normal\|off` (`U:local-store.cc:546-551`); `journal_mode=wal\|truncate` (`:553-570`); `journal_size_limit=2^40` + `SQLITE_FCNTL_PERSIST_WAL` (`:572-583`); `wal_autocheckpoint=40000` (`:585-589`). DetNix adds `temp_store=memory` (`D:libstore/local-store.cc:607-615`). |
| Locks around it | `db/big-lock` shared for the store's lifetime, exclusive for migrations (`U:local-store.cc:241-353`). A `read-only` store skips `big-lock` (`:241, 256`). |
| Setting default | `use-sqlite-wal` defaults to `!isWSL1()` (`U:libstore/include/nix/store/globals.hh:196`) |

Nix's own comment explains why it persists the WAL: "This allows for read-only connections without write permissions on the containing directory to succeed on a closed db" (`U:local-store.cc:573-578`). The `-wal` and `-shm` files therefore always exist, which is what a read-only reader needs.

### 2.2 WAL mode with a read-only connection

**Is `mode=ro` (`SQLITE_OPEN_READONLY`) enough?** Yes. It is the right choice [DOC sqlite.org/wal.html "Read-Only Databases", uri.html].
- A read-only connection never writes the main file or the WAL, and never checkpoints.
- It still takes part in the WAL read protocol through the `-shm` wal-index. It takes POSIX read locks on read-mark slots and may update a read-mark.
- Writing `-shm` is not "writing the DB". It is how every WAL reader tells the checkpointer not to overwrite frames it is still reading.

**Do readers need write access to `-shm`?** For full performance, yes.
- The unix VFS opens `-shm` `O_RDWR` when it can, even for a read-only database connection [DOC/INF from SQLite's `unixOpenSharedMemory`].
- ekabuild as root therefore gets a normal reader.
- On this machine `db.sqlite-shm` is `0644 root` [V], so an *unprivileged* ekabuild (see the privilege-model research) gets SQLite's read-only-shm path. That path has existed since 3.22.0 and requires the `-shm` and `-wal` files to exist, which `PERSIST_WAL` guarantees.
- On that path SQLite copies and validates the wal-index on every read transaction [DOC: "unreliable shm" path]. Cost scales with WAL size, 18.6 MB here. It works, but run the reader as root or in a small privileged helper.

**Contention:**
- WAL readers never block Nix writers.
- Nix's auto-checkpoint is PASSIVE, so it does not block on readers either. Its only effect is that a long-open read transaction stops the checkpointer from resetting the WAL past the reader's mark, so **the WAL grows**.
- Keep each snapshot transaction short. The full-import transaction is the one exception, and it runs while fenced (§7.1).

**Avoid `immutable=1`, and `nolock=1` too.**
- `immutable=1` tells SQLite the file "cannot be changed, even by a process with higher privilege". SQLite then turns off locking and change detection, and "setting the immutable property on a database file that does in fact change can result in incorrect query results and/or SQLITE_CORRUPT errors" [DOC uri.html].
- Nix uses it only for `read-only=true` stores on immutable media (`U:local-store.cc:528-531`, gated by xp `read-only-local-store`).
- With a live nix-daemon checkpointing 40000-page batches into the main file, an immutable reader can see torn B-tree pages.
- Whether an immutable connection reads the WAL at all depends on the SQLite version [INF]. Either way, it misses or misorders committed frames.
- `nolock=1` has the same problem without claiming immutability.

**Don't change anything.**
- Never issue `PRAGMA journal_mode=…`: on a read-only connection it fails anyway, and on a read-write one it would need an exclusive lock.
- Never issue `wal_checkpoint` or `VACUUM`.
- Set `PRAGMA query_only=1` as a second guard.
- Setting `temp_store=memory` on our own connection is harmless.

### 2.3 The `use-sqlite-wal=false` case (`unix-dotfile` VFS)

- The journal mode is then `truncate`, a rollback journal (`U:local-store.cc:555`). Header bytes 18/19 are `1`, not `2`, and ekabuild should read them to choose the VFS [DOC fileformat].
- **ekabuild must also use the `unix-dotfile` VFS.**
  - Dotfile locking creates a `<db>.lock` entry next to the DB. It has only one lock level, so every reader excludes writers and other readers [DOC os_unix.c "dotlock"].
  - The default `unix` VFS uses `fcntl` locks, which would not see the dotlock at all. It could read a half-committed rollback-journal transaction.
- **Contention cost:** while ekabuild reads, Nix writers spin on BUSY, up to the 1 h timeout plus `retrySQLite`, so they wait rather than fail.
  - Read in small, short transactions. Take a consistent full snapshot only while fenced (§3.3).
- **Two more hazards:**
  - A stale dotlock left by a crashed process blocks everyone indefinitely: no PID, no staleness check [INF].
  - A *hot journal* (a crashed writer) cannot be rolled back by a read-only connection, and it returns `SQLITE_READONLY_ROLLBACK` [DOC]. ekabuild should report this and wait for a Nix process to recover the journal. It must not recover the journal itself, because that would be a write.

### 2.4 Process-level pitfall: POSIX locks are per process

SQLite's `unix` VFS uses `fcntl` locks. **Closing *any* fd on `db.sqlite` or `db.sqlite-shm` in the ekabuild process drops all of that process's locks on the file** [DOC sqlite.org/howtocorrupt.html §2.2].
- Examples: reading the header with `std::fs::File`, hashing the file, or a ZFS-style `fdatasync` hack like Nix's.
- The checkpointer may then overwrite pages the reader is using.
- Rule: read the header *before* opening the connection, or through SQLite. Watch the file with inotify, which uses a watch descriptor rather than an fd on the file. Keep exactly one module that touches these files.

### 2.5 Snapshot consistency and incremental sync

- **Snapshot.**
  - Use one `BEGIN; SELECT … FROM ValidPaths; … Refs; … DerivationOutputs; … BuildTraceV3; COMMIT`. WAL gives snapshot isolation.
  - Nix registers each batch in one transaction (`U:local-store.cc:1001-1040`), with references topologically checked inside it. A snapshot is therefore closure-consistent [INF from that code].
- **Validity is not existence.**
  - Nix GC invalidates the DB row *before* it deletes the files (`U:gc.cc:774-775`).
  - `addToStore` moves files in *before* it registers them (`U:local-store.cc:1185-1210`).
  - So a snapshot-valid path may be `ENOENT` by the time it is read. ekabuild must temp-root it first (§4.1), or treat `ENOENT` as "deleted after the snapshot".
- **Incremental sync.**
  - `ValidPaths.id` is `AUTOINCREMENT` (`U:libstore/schema.sql:2`), so ids are monotonic and never reused.
    - New registrations: `WHERE id > :watermark`.
    - Invalidations: compare the full `id` set every N minutes (a few MB of integers).
  - `updatePathInfo` (for sigs, narSize and ca updates on an already-valid path) keeps the `id`. Catch those with a periodic `(id, sigs, ca)` diff.
  - `registrationTime` is only set at insert (`U:local-store.cc:748`, `schema.sql:5`), so it adds nothing over `id`.
- **Change detection.**
  - Keep one read-only connection open and poll `PRAGMA data_version`. It changes whenever another connection commits [DOC].
  - Use inotify `IN_MODIFY` on `db.sqlite-wal` (WAL mode) or `db.sqlite` (truncate mode) as a wake-up hint only.
  - inotify can coalesce events, and in WAL mode the main file changes only at checkpoints. Recheck `data_version` and the watermark on every wake-up, and at least every 30 s.

### 2.6 Recommended open recipe (rusqlite; sketch)

```rust
let wal = read_header_byte18("/nix/var/nix/db/db.sqlite")? == 2; // before opening; see §2.4
let vfs = if wal { None } else { Some("unix-dotfile") };
let conn = Connection::open_with_flags_and_vfs(
    "file:/nix/var/nix/db/db.sqlite?mode=ro",          // never immutable=1 / nolock=1
    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    vfs)?;
conn.execute_batch("PRAGMA query_only=1; PRAGMA temp_store=memory;")?;
conn.busy_timeout(Duration::from_secs(5))?;            // readers rarely see BUSY in WAL (recovery only)
// refuse if `schema` file > 10; read SchemaMigrations if present
```

## 3. Detecting running Nix

### 3.1 Signals [V = checked on this machine]

| Signal | How to probe without side effects | What it proves | Disturbs Nix? |
|---|---|---|---|
| Daemon socket listener | Find `/nix/var/nix/daemon-socket/socket` with the listening flag `00010000` in `/proc/net/unix` (inode 3633 here [V]). Map the inode to an owner by scanning `/proc/*/fd` for `socket:[3633]`. Owner PID 1 means systemd socket activation. Also honour `NIX_DAEMON_SOCKET_PATH` (`U:libstore/uds-remote-store.cc:22-27`). | Someone serves the socket | No. **Do not `connect()`**: under socket activation that starts `nix-daemon.service`, and on a running daemon it creates a worker that opens the store and takes `big-lock`. If a connect is needed, `SO_PEERCRED` returns the creds of whoever called `listen()`, which is PID 1 under activation [DOC unix(7)]. |
| `db/big-lock` | Read `/proc/locks` and match `FLOCK … <maj:min>:<ino>` against `big-lock`'s inode and its mount's superblock device from `/proc/self/mountinfo` (not `st_dev`, which is a per-subvolume anonymous device on btrfs; concern 360) (27000847 here; no holders [V]). Fallback: `flock(LOCK_EX\|LOCK_NB)` on a non-creating `open(O_RDONLY)`, released at once. | A shared holder is a live C++ `LocalStore`: a daemon worker or a root/local CLI (`U:local-store.cc:256-259`). An exclusive holder is a migration in progress. | `/proc/locks`: no. The `LOCK_EX\|LOCK_NB` probe: a Nix opener in that window fails its non-blocking shared attempt, prints `waiting for the big Nix store lock...` and blocks until we unlock (`U:local-store.cc:256-259`). The effect is brief and harmless, but visible. **`LOCK_SH\|LOCK_NB` is useless**: it succeeds alongside other shared holders. |
| `gc.lock` | Read `/proc/locks`. Fallback: `flock(LOCK_SH\|LOCK_NB)`, which is exactly what Nix clients do in `addTempRoots` (`U:gc.cc:104-107`). | An exclusive holder is a C++ (or ekabuild) GC in progress (`U:gc.cc:409-410`). Shared holders are clients inside `addTempRoots`, or `verifyStore` (`U:local-store.cc:1493-1496`). | Holding the shared lock delays a GC that is starting, so release it immediately. |
| `gc-socket/socket` | inotify `IN_CREATE` on `gc-socket/`. `createUnixDomainSocket` re-creates it at every GC start (`U:gc.cc:418-421`). The file is left behind afterwards [V: it exists here], so its presence means nothing. | A GC has just started | No |
| `temproots/<n>` | `/proc/locks` match per inode. **Never take `LOCK_EX` and delete** unless you hold `gc.lock` exclusively; then follow DetNix's inode check (`D:gc.cc:255-275`). | A locked file belongs to a live C++ store user. An unlocked one is stale: 639 here [V], left behind when workers exit without running the `LocalStore` destructor (`U:local-store.cc:444-474`). | `LOCK_EX\|LOCK_NB` probing races with `createTempRootsFile` between its open and its lock (`U:gc.cc:70-80`), but only delays it. |
| systemd units | Over D-Bus (`org.freedesktop.systemd1.Manager.GetUnit` → `ActiveState`, `UnitFileState`): `nix-daemon.socket`, `nix-daemon.service`, `nix-worker@*.service`, `determinate-nixd.{socket,service}`, `nix-gc.{timer,service}`, `nix-optimise.{timer,service}`. Here: socket+service active, MainPID 3401 = `nix-daemon --daemon` [V]. | Configured or active Nix | No. Querying does not start units. |
| `/proc` scan | `readlink /proc/*/exe` basename in {`nix-daemon`, `nix`, `nix-store`, `nix-build`, `nix-env`, `nix-collect-garbage`, `determinate-nixd`}, plus argv | Diagnostic only: names the culprit. Most `nix` processes are harmless socket clients. | No |
| DetNix `active-builds/` | Locked files `active-builds/<pid>-<n>` (`determinate-nix.md:169`) | Active DetNix builds | No (read via `/proc/locks`) |

On this machine, `/proc/locks` held only three `FLOCK` entries, all on tmpfs, while the daemon was idle [V]. This confirms that the acceptor holds no store locks, so "nix-daemon is running" can only be seen from the socket or systemd, not from the locks.

### 3.2 A robust detector

The order is cheap first, and nothing in it has side effects:
1. **Socket listener** on the daemon path whose inode is not ekabuild's.
2. **Unit state** for the units listed above.
3. **`/proc/locks`**: `FLOCK` holders on `big-lock` or `gc.lock`, and locked `temproots/*` not owned by ekabuild.
4. Fall back to `LOCK_NB` probes when `/proc/locks` is unavailable. Its PIDs may be from another namespace, but it still shows whether a lock exists.
5. A `/proc` scan, used only to print who.

Then keep monitoring in owner mode:
- inotify on `temproots/` (`IN_CREATE`) and on `gc-socket/` (`IN_CREATE`);
- `db.sqlite-wal` and `data_version`, to catch writers that got past the fence;
- re-check D-Bus `PropertiesChanged` for the units.

### 3.3 Policy: three modes

- **refuse** (the default whenever the evidence conflicts). Do not serve the socket or mutate `/nix/store`. Print the culprits.
- **guest** (Nix owns everything; B1):
  - Read-only DB mirror, CAS ingest under temp roots (§4.1), peers and substitution serving from the CAS.
  - Writes to `/nix/store` go only through nix-daemon.
  - No `/nix/store` GC. The socket stays at a different path (e.g. `/run/ekabuild/socket`) for ekabuild-native clients.
- **owner** (ekabuild owns; after takeover, §7.1). All of these hold:
  - (a) nix-daemon units masked or inactive;
  - (b) no foreign `big-lock` holders;
  - (c) ekabuild holds **`big-lock` `LOCK_EX`** for its lifetime. This is the fence. Park the fd in systemd's fd store (`FileDescriptorStoreMax=`, `FileDescriptorStorePreserve=restart`, so a stop releases it: concern 222) so the open file description, and with it the `flock`, survives ekabuild restarts and crashes ([DOC] systemd.service, flock(2): locks belong to the open file description) [INF];
  - (d) `store = daemon` in `nix.conf`;
  - (e) the C++ GC timers are masked.
- **Takeover from a running nix-daemon is a separate, explicit, one-way command**, not an automatic mode switch.

**Why use `big-lock` instead of a permanent shared `gc.lock`?**
- Holding `gc.lock` shared blocks only the C++ GC (`LOCK_EX`, blocking, `U:gc.cc:409-410`). It does not stop the stale-DB writers of finding 3.
- ekabuild's own GC must convert shared to exclusive, and `flock` conversion is not atomic: a waiting C++ GC can win the gap [DOC flock(2)].
- `big-lock` exclusive fences out every C++ `LocalStore` and leaves `gc.lock` free for ekabuild's GC protocol with root clients.

## 4. The GC hazard (verified)

### 4.1 Code path [V]

1. `collectGarbage` deletes `db/reserved` (`U:gc.cc:404-405`) and takes `gc.lock` `LOCK_EX` (blocking) (`:409-410`). It starts the roots server on `gc-socket/socket`, mode 0666 (`:418-421`).
2. Roots:
   - `findRootsNoTemp(rootMap, censor=true)` (`U:gc.cc:545-552`) gathers `gcroots/` and `profiles/` (`:309-319`) and runtime roots (`:348-368`).
   - **Each source keeps only `isValidPath()` hits** (`:238-241`, `:284`, `:360`).
   - Temp roots (`:556-560`) are parsed with `parseStorePath` and **not** validity-checked (`:222-229`).
3. A whole-store run calls `readdir(realStoreDir)` and skips only `.`, `..` and `.links` (`U:gc.cc:835-845`).
   - A name that parses as a store path goes to `maybeDeleteReferrersClosure` (`:846-847`).
   - Any other name is deleted directly with `deleteFromStore(name, false)` (`:848-849`).
   - **Any `/nix/store/.ekabuild-*` helper directory is deleted.**
4. In `maybeDeleteReferrersClosure` (`U:gc.cc:650-735`):
   - A path is alive if it is in `alive`, is in `roots` (now valid paths only), or has its *hash part* in `tempRoots` (`:696-702`).
   - Otherwise referrers are enqueued only `if (isValidPath(*path))` (`:706-734`). An invalid path has none, so it is garbage.
5. Deletion (`U:gc.cc:736-784`):
   - Re-check temp roots, set `pending`, then `invalidatePathChecked`. For an invalid path this is a no-op (`U:local-store.cc:1466-1487`).
   - Then `deleteFromStore` → `deletePath` (`U:gc.cc:569-601`).
   - The only exemption is `tmp-*` directories that can be locked (`:579-586`).
6. Explicit deletion: `nix-store --delete P` / `nix store delete P` (`SpecificPaths`) on an invalid P deletes it the same way (`U:gc.cc:788-815`).
7. Determinate is identical in these respects (`D:gc.cc:302-308, 350, 426, 876, 1036-1051`).

**Conclusion:**
- Any E path, or any non-store-path-shaped entry ekabuild creates in `/nix/store`, is deleted by the next C++ whole-store GC unless it is temp-rooted by a live process.
- A gcroot, a profile or a running process does not save it.

### 4.2 Options

| Option | Mechanics | Protects against | Fails when | Verdict |
|---|---|---|---|---|
| **A. Temp-root "ownership" file** | ekabuild keeps `temproots/<pid \| rand<<22>` open with `LOCK_EX`. It holds NUL-terminated full store paths of every E path (or only the delta not valid in `db.sqlite`). New paths go through the client protocol: `gc.lock` `LOCK_SH\|LOCK_NB`, and if that fails, send `"<path>\n"` on `gc-socket/socket` and wait for `'1'`; then append to the file (`U:gc.cc:96-175`). Removing entries means rotating: write a new file, lock it, then unlink the old one while holding `gc.lock` shared, so that no GC is mid-scan. | Concurrent and later C++ GCs, upstream and DetNix, matched by hash part, so `.lock`/`.unpacked` siblings are covered too | ekabuild is down: the next GC finds the file unlocked, unlinks it and deletes everything (`U:gc.cc:208-216`). It does not stop builders or substituters deleting invalid outputs (finding 3). One malformed entry makes `parseStorePath` throw and aborts the C++ GC (`U:gc.cc:227`). `--print-roots` lists every E path as `{temp:…}`. Size is about 80 B per path. | **Use it as defence in depth only**: during takeover and guest-to-owner windows, and for the post-import delta. Name it with `rand<<22` always. Upstream unlinks `temproots/<own pid>` blindly (`U:gc.cc:64-68`), so a bare-PID name collides across PID namespaces. DetNix notes that names must fit an `int` (`D:gc.cc:70-75`). |
| **B. Per-path `.lock` flocks** | Hold `<path>.lock` `LOCK_EX` | Concurrent C++ build or substitution of the *same* path (`U:libstore/unix/pathlocks.cc:73-131`) | **The GC ignores them entirely** and even deletes `.lock` files unless they are temp-rooted. Millions of fds are also impractical. | Use only around ekabuild's own materialisation, as C++ does. |
| **C. Never let C++ GC run** | Mask `nix-gc.timer`, `nix-optimise.timer` and the determinate-nixd GC. Keep `min-free`/`max-free` unset (auto-GC, `U:gc.cc:925-1014`). Fence `big-lock` so that root `nix-collect-garbage` with a local store blocks. Non-root and `store=daemon` GC requests reach ekabuild. | Everything in owner mode | The fence is down (ekabuild stopped without the fdstore, or during rollback) | **Primary mechanism**, together with the fence |
| **D. Register E paths in `db.sqlite`** | *Forbidden by Decision 12.* It would need: `big-lock` shared; a read-write connection on the same VFS; one transaction with `ValidPaths` (hash `sha256:<base16>`, `U:local-store.cc:748`), `Refs`, `DerivationOutputs` for `.drv`s, and `BuildTraceV3`; references first; BUSY retry; invalidation when ekabuild GCs (`Refs` `on delete restrict`, `schema.sql:13-19`); and tracking every future Nix schema migration. | Everything | – | Rejected. It recreates the two-sources-of-truth problem. For rollback, let **C++ Nix** do it (`--load-db`, §1.3). |
| **E. Separate store** | A different `storeDir` changes every hash, which loses cache.nixos.org: not viable. A different *real* dir (`real=`) with ekabuild's tree overlaid on `/nix/store` would need per-namespace mounts or an overlay whose lower dir is Nix's. C++ GC would not see the upper dir. | Everything | Complexity. Nix-side `real=` users and running programs would see different trees [INF]. | Not recommended |

**Recommendation:**
- Owner mode uses **C + fence** as the guarantee, plus **A** for the delta while any C++ Nix might still run: during the takeover window, or if the operator chooses to keep Nix installed and unmasked.
- Guest mode has **no E paths at all**.
- Staging always happens outside `/nix/store` on the same filesystem (e.g. `/nix/var/ekabuild/staging/`), followed by `rename()`, so a C++ GC never sees it.
  - If staging must be in the store, use the `tmp-<pid>-<n>` naming with `flock`. Upstream drops that lock before deletion (`U:gc.cc:579-586`); DetNix holds it (`D:gc.cc:667-685`).
- Never put auxiliary names in `/nix/store`. ekabuild must not use Nix's `.links` either: C++ GC unlinks `nlink==1` entries (`U:gc.cc:869-919`), and optimise races with it (`U:gc.cc:869-873`).

### 4.3 The converse: ekabuild's GC vs Nix-owned paths

- **Never delete N paths.**
  - In guest mode, ekabuild does no `/nix/store` GC at all.
  - In owner mode, every Nix-valid path at the watermark is imported as S and is ekabuild's to collect.
  - Paths that appear in `db.sqlite` *after* the watermark (drift) are treated as **foreign-owned roots** (never deleted) until they are re-imported, and an alert is raised.
- **Unknown names are left alone.** This is the reverse of Nix. ekabuild deletes only what its DB says it owns.
  - Orphans (state O) are reported.
  - An opt-in `--orphans` sweep runs only while holding `gc.lock` `LOCK_EX`. It honours C++ temp roots by hash part, locked `tmp-*` dirs and currently-flocked `*.lock` files. It deletes lock files with Nix's protocol: unlink, then write `"d"` while holding the lock (`U:pathlocks.cc:28-38`). Nix's GC uses plain `deletePath` here, which breaks the stale-lock handshake [INF].
- **Run the C++ GC protocol as the server.**
  - Take `gc.lock` `LOCK_EX` and serve `gc-socket/socket` (0666) with the `pending` wait semantics (`U:gc.cc:495-527`). Read `temproots/*` and treat locked ones as roots by hash part.
  - Delete stale files only with DetNix's inode check (`D:gc.cc:255-275`).
  - This is required because root C++ tools such as `nix-store --serve` run locally can still register temp roots.

## 5. gcroots conventions to honour [V unless marked]

| Root kind | Exact semantics |
|---|---|
| `/nix/var/nix/gcroots/**` | Recursive walk. Recursion goes only into **real** directories: the type comes from `symlink_status`, so a symlink to a directory is not followed (`U:gc.cc:251-257`). On this machine, `gcroots/profiles` points to a non-existent installer path and is ignored [V]. |
| Direct symlink (target in store) | The root is `toStorePath(target)`, so a link to a subpath `…/bin/foo` counts as its store path (`U:gc.cc:235-243, 261-262`). A target not valid in the DB is skipped (`:241`). |
| Indirect symlink (target outside store) | The target is resolved with `absPath(target, linkDir)`. **One hop only**: the target must itself be a symlink whose readlink is in the store (`U:gc.cc:264-278`). Example: `gcroots/current-system` → `/run/current-system` → store [V]. If the target is missing (`lstat`-based `pathExists`, `U:libutil/file-system.cc:203-206`) **and** the link is under `gcroots/auto`, the stale link is removed (`U:gc.cc:266-271`). A target that exists but is not a symlink is ignored. A dangling `result` symlink still "exists", so it is kept but skipped as invalid. |
| `gcroots/auto/<h>` | Created by `addIndirectRoot`: `h = nix32(sha1(absPath))` with no algorithm prefix, and the link points to the user's link (`U:gc.cc:49-54`). `addPermRoot` refuses roots inside the store, refuses to clobber a link that does not point into the store, temp-roots the path, creates the link, then adds the indirect root (`U:libstore/indirect-root-store.cc:20-45`). For daemon stores the **client** creates the user link and sends only op 12 `AddIndirectRoot`. This covers `nix-build`/`nix build` `result*` links and `--out-link`/`--add-root`. 2619 entries here [V]. |
| Regular file in gcroots/profiles | Its *name*, parsed as `<hash>-<name>`, is a root if valid (`U:gc.cc:281-285`) |
| `gcroots/per-user/` | Created mode 0755 by the store (`U:local-store.cc:159-166`). Users drop roots there. Same rules as above. |
| `/nix/var/nix/profiles/**` | Walked with the same function (`U:gc.cc:313`). `system-N-link` → store is a direct root [V]. `profiles/per-user/root` is root's profile dir (`U:libstore/profiles.cc:298-301`). |
| `~/.local/state/nix/profiles` (non-root, `profilesDir`, `U:profiles.cc:291-296`) | **Not scanned directly.** Each new generation goes through `addPermRoot` (`U:profiles.cc:87-94`), which creates an indirect `gcroots/auto` entry. If the generation link is deleted, the auto link becomes stale and is removed. |
| Runtime roots (Linux) | For each `/proc/<digits>`, all from `U:libstore/local-gc.cc`: `readlink` of `exe` and `cwd`, and every entry in `fd/` except dot entries (`:66-84`); the `maps` path column via `^\s*\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(/\S+)\s*$` (`:87-93`); every store-path regex match in `environ` (`:95-101`). Errors `ENOENT`, `EACCES` and `ESRCH` are ignored (`:23-31, 104-109`). Also the file contents of `/proc/sys/kernel/{modprobe,fbsplash,poweroff_cmd}` (`:118-120`). Results are filtered by `isInStore` and `toStorePath` (`:138-148`), then by validity (`U:gc.cc:359-361`). [INF] A `maps` line ending in ` (deleted)` does not match the regex. |
| Roots daemon | With `use-roots-daemon` (xp `local-overlay-store`), runtime roots come from `gc-roots-socket/socket` as NUL-separated paths read until EOF (`U:gc.cc:331-346`). ekabuild can split this out the same way for an unprivileged daemon. |
| Temp roots | `temproots/<n>` files (§4.1); locked means live. They are matched **by hash part** (`U:gc.cc:391-393`) and are not validity-filtered. Hidden files are ignored (`:186-190`). |
| `keep-derivations` (default true, `U:libstore/include/nix/store/local-settings.hh:74-78`) and `keep-outputs` (default false, `:52-56`) | Apply **only to whole-store GC**. `markAlive` adds outputs and derivers to the closure (`U:gc.cc:627-648`). During the BFS, a `.drv` pulls in its valid outputs whose `deriver ==` that drv, and `keep-outputs` pulls in `queryValidDerivers` (`:715-733`). ekabuild must store `deriver` and drv outputs to reproduce this. |
| Censoring | Untrusted `FindRoots` returns `findRoots(!trusted)` (`U:libstore/daemon.cc:773-776`). Runtime and temp-root labels become `{censored}` (`U:gc.cc:227, 364`); gcroots link paths are *not* censored. Upstream's GC always censors internally (`:549`). DetNix censors for untrusted clients (`D:daemon.cc:879`) and otherwise labels temp roots `{nix-process:<pid>}` (`D:gc.cc:284-293`). |
| Build trace | `BuildTraceV3` rows are never GC'd (`research/nix-daemon/protocol-and-store.md:966`) |

## 6. Determinate GC improvements to adopt

| # | Improvement | DetNix code | Upstream 2.37.0 status | ekabuild translation |
|---|---|---|---|---|
| 1 | **Stop marking at known-alive paths** (39.7 s → 16.2 s, #805) | `computePartialFSClosure(..., stop = alive.contains)` in `markAlive` (`D:gc.cc:778-805`); API `D:libstore/misc.cc:27-33`, `D:libstore/include/nix/store/store-api.hh:998-1009` | Not adopted: `computeFSClosure` from every root (`U:gc.cc:641-646`) | Inherent in a single mark pass over an in-memory CSR graph (fast-nix-gc): each node is visited once. Keep the invariant "insert into `alive` only after the closure is marked" for incremental marking. |
| 2 | **No shared lock while computing closures** (#769) | Temp-root lookup under the lock, `markAlive` after it (`D:gc.cc:854-871`). Same in the deletion loop (`:939-956`). | Not adopted: `return markAlive(*path)` inside the `_shared` lock scope (`U:gc.cc:696-702`), which stalls every `gc-socket` client | Temp roots live in an in-memory sharded set. The mark runs on a snapshot without locks. Only the per-path re-check plus `pending` before each unlink is serialised. Socket handlers wait only on their own hash part. |
| 3 | **Clear the path-info cache at GC start** (#806) | `clearPathInfoCache()` after taking `gc.lock` (`D:gc.cc:490-501`) | Not adopted | Snapshot ekabuild's DB **and re-read the `db.sqlite` watermark** at GC start under `gc.lock`. Never trust a cached negative validity answer. Rule: register implies temp-rooted first. |
| 4 | **Temp-roots naming `pid \| rand<<22`, `O_EXCL`, inode-checked deletion** (#696) | `tempRootsPidBits = 22` (`D:gc.cc:59-64`); `O_EXCL` loop (`:66-117`); `fstat`/`lstat` inode check (`:255-275`); `_fdGCLock` held across the write (`:132-145`); PID extracted for labels (`:280-284`) | Not adopted: `temproots/<pid>`, blind unlink if it exists (`U:gc.cc:56-84`); stale deletion without an inode check (`:211-216`); GC-lock mutex released early (`:96-107`) | ekabuild's own temproots file (option A) always uses `rand<<22`. When ekabuild runs the GC and reads C++ files, it deletes stale ones only after the inode check. In-daemon temp roots are per session (no files). |
| 5 | **GC progress streaming** (#808) | `Activity "CollectGarbage"` (`D:gc.cc:456-465`); `reportProgress` fields `nix.gc.{alive_paths,deleted_paths,dead_paths,freed_bytes}` (`:707-747`); stage activities `FindGCRoots`, `DeleteGarbage`/`FindGarbage`, `DeleteUnusedLinks`, `AutoGC` (`:636, 999, 1030, 1082, 1200`); sent as `STDERR_RESULT_STRINGLY` when negotiated (`determinate-nix.md:150`) | Not adopted (`printInfo` only) | Emit standard activities always, and the stringly results when the `stringly-results` feature is negotiated. Add chunk-level fields (`ekabuild.gc.chunks_freed`, `bytes_reclaimed_unique`). |
| 6 | **Explain why a path is alive, with PID censoring** (#130) | `Cannot delete path '%s' because it's referenced by path / by the GC root '%s' / in use by '%s'` (`D:gc.cc:827-865, 1006-1010`); `options.censor = !trusted` (`D:daemon.cc:879`); socket roots labelled `{nix-process:unknown}` (`:596-597`) | Generic "still alive … use nix-store --query --roots" (`U:gc.cc:806-811`) | Keep a parent pointer per marked node, giving the chain root → … → path. Answer `why-alive` for any path. Censor `/proc` and PID labels for untrusted users. Use `SO_PEERCRED` on `gc-socket` to fill in the PID that DetNix marks FIXME (`D:gc.cc:596`). |
| 7 | **`temp_store=memory`** (#717; GC +17%, register +32%) | `D:local-store.cc:607-615` | Not adopted | Set it on ekabuild's metadata DB (if SQLite) and on its read-only `db.sqlite` connection |
| 8 | A `PathInUse` path stays alive instead of only logging "BUG" | `D:gc.cc:966-975` | Logs only (`U:gc.cc:776-781`) | The sweep re-checks referrers in the same transaction as the delete, and aborts that path |
| 9 | Skip paths that became alive after the BFS | `D:gc.cc:913-918, 946-956` (`dead.erase` + `markAlive`) | Partial: re-check only (`U:gc.cc:744-765`) | Epoch-based sweep: a path rooted after the snapshot epoch is never swept |
| 10 | Keep the `tmp-*` lock until deletion finishes | `D:gc.cc:667-685` | Lock dropped before delete (`U:gc.cc:579-586`) | Stage outside the store. If in-store, hold the lock across the unlink. |
| 11 | `.unpacked` marker deleted before its path; resumable imports (#480/#513) | `D:gc.cc:688-697`; `D:local-store.cc:1300, 1472-1500` | Absent | The CAS makes resumption chunk-level. Treat `*.unpacked` as an aux name. |
| 12 | Robustness: continue past undeletable files (#83); `readdir` errors not ignored (#754, "GC could miss roots"); dry run never deletes `tmp-*` (#809) | release table `determinate-nix.md:59, 91, 456` | `ignore-gc-delete-failure` only (`U:local-store.cc:422-442`) | Fail closed on any root-enumeration error (abort the GC). Fail open on deletion errors (log and continue). |
| 13 | Batched temp roots, op 49 `AddTempRoots`, and DetNix's skip-if-slow client fallback | `D:libstore/remote-store.cc:865-887` | Op 49 is upstream since 2.36 | Implement op 49. Never rely on clients sending roots for paths the daemon added implicitly (`research/nix-daemon/protocol-and-store.md:896`). |
| 14 | Trash directory plus background delete (#756, open draft); upstream incremental GC PR #15829 (open) | – | – | Rename dead paths to a trash directory on the same filesystem, then unlink in parallel outside `gc.lock`. If C++ GC deletes a `.trash` entry, nothing is lost. |

**Fitting it together (ekabuild GC, owner mode):**
1. Take `gc.lock` `LOCK_EX` and serve `gc-socket`.
2. Snapshot: ekabuild DB graph (CSR), the `db.sqlite` watermark and drift set (as roots), and all roots from §5 plus in-memory session roots and C++ temproots files.
3. Mark in parallel, with parent pointers.
4. Sweep paths: dematerialise from `/nix/store` (trash + unlink) and either keep the path as `cas-only` (retention policy) or drop its metadata.
5. Release `gc.lock`.
6. Chunk sweep (refcount decrement or mark over retained paths) runs afterwards with no C++ interaction at all.

## 7. Recommendations

### 7.1 Import, migration and rollback procedures

**Takeover (scenario A, from a running nix-daemon):**
1. Install ekabuild in **guest** mode and import a read-only snapshot (§2.5).
   - Optionally ingest file contents into the CAS while temp-rooting each path (§4.1). Store the watermark.
   - Keep syncing incrementally.
2. `ekabuild takeover`:
   - (a) refuse unless the operator has disabled the C++ GC timers and the `min-free` auto-GC;
   - (b) stop and mask `nix-daemon.socket` and `.service`, and `nix-worker@*`/`determinate-nixd` if present;
   - (c) poll `/proc/locks` until no process holds `big-lock` (workers drain under `KillMode=process`). List the PIDs, and offer a timeout and a forced exit.
3. Take `big-lock` `LOCK_EX` (blocking; this is the same lock Nix uses for migrations, `U:local-store.cc:272-281`). Then take `gc.lock` `LOCK_EX` briefly, to make sure no GC is mid-run.
   - Do a final delta sync from the now-quiescent DB: no writer can exist without `big-lock` shared.
   - Record the watermark: `max(id)`, `data_version`, `db.sqlite` inode and size, and a SHA-256 of the `schema` file.
4. Hand the `big-lock` fd to the systemd fd store. Start `ekabuild.socket` on the daemon path, then serve.
5. Validate:
   - `nix store ping`;
   - `nix-store --gc --print-roots` before and after (same set);
   - `nix-store --gc --print-dead` through ekabuild (expect the same, or a subset).

**Rollback (scenario C):**
1. `ekabuild export-validity` writes the dump while ekabuild is still up and fenced.
   - Materialise every `cas-only` path referenced by a materialised path, or exclude whole closures.
   - Write the `--load-db` format for every materialised E and S path, in topological order (`U:store-api.cc:830-854`).
2. Stop ekabuild and release the fence.
3. Keep `nix-daemon` and the GC timers masked.
4. As root: `NIX_REMOTE=local nix-store --load-db < dump`, then `nix-store --verify`. Expect "disappeared, removing from database" lines for paths ekabuild GC'd.
5. Optionally restore signatures with `nix store copy-sigs`. That needs ekabuild running in a read-only export mode on another socket.
6. Check that `nix-collect-garbage --dry-run` (actually `nix-store --gc --print-dead`) lists none of the paths under `/run/current-system` or the profiles.
7. Unmask nix-daemon.

### 7.2 Coexistence policy

- The default is **refuse** on any conflicting evidence. Run **guest** whenever C++ nix-daemon owns the socket. Use **owner** only after explicit takeover, with the fence held.
- In every mode:
  - never write `db.sqlite` (open it read-only only);
  - never put non-store-path names in `/nix/store`;
  - follow the `userpool` locks;
  - follow `temproots` and the `gc-socket` client protocol when reading Nix-owned paths;
  - keep the reader's `VFS` identical to Nix's.
- In owner mode, alert on `db.sqlite` drift and on any `temproots/*` file locked by a non-ekabuild PID (that means a fenced-out process is waiting, or the fence is broken).

### 7.3 NixOS module sketch [INF: option names checked against NixOS conventions, not against a nixpkgs checkout]

```nix
{ config, lib, pkgs, ... }:
let cfg = config.services.ekabuild; in {
  options.services.ekabuild = {
    enable = lib.mkEnableOption "ekabuild store daemon";
    package = lib.mkPackageOption pkgs "ekabuild" { };
    mode = lib.mkOption { type = lib.types.enum [ "guest" "owner" ]; default = "guest"; };
  };
  config = lib.mkIf cfg.enable (lib.mkMerge [
    { # common: guest listens on its own socket; never touches /nix/var/nix/db
      systemd.services.ekabuild = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          ExecStart = "${cfg.package}/bin/ekabuild daemon --mode ${cfg.mode}";
          FileDescriptorStoreMax = 8;            # parks the big-lock fence fd
          FileDescriptorStorePreserve = "restart"; # survives restarts, released by a stop (concern 222)
          KillMode = "mixed";
        };
      };
    }
    (lib.mkIf (cfg.mode == "owner") {
      # Socket handover: ekabuild owns the upstream path; nix-daemon units are masked.
      systemd.sockets.ekabuild = {
        wantedBy = [ "sockets.target" ];
        listenStreams = [ "/nix/var/nix/daemon-socket/socket" ];
        socketConfig = { SocketMode = "0666"; FileDescriptorName = "nix-daemon.socket"; };
      };
      systemd.services.ekabuild = { requires = [ "ekabuild.socket" ];
        conflicts = [ "nix-daemon.service" "nix-daemon.socket" ]; };
      systemd.services.nix-daemon.enable = false;   # unit -> /dev/null (mask)
      systemd.sockets.nix-daemon.enable = false;
      nix.gc.automatic = lib.mkForce false;         # use services.ekabuild.gc instead
      nix.optimise.automatic = lib.mkForce false;
      nix.settings.store = "daemon";                # root `nix` never opens db.sqlite
      nix.settings.min-free = lib.mkForce null;     # no C++ auto-GC
      assertions = [{ assertion = config.nix.enable; message = "keep nix CLI + nix.conf; only the daemon is replaced"; }];
    })
  ]);
}
```

Notes:
- `nix.enable = false` would also drop the CLI and `nix.conf`, so use unit masking instead.
- `switch-to-configuration` sets the system profile through the CLI. With `store = daemon` that becomes ops 12/47 against ekabuild.
- The `big-lock` fence is the backstop against `NIX_REMOTE=local` and `--store local`.

### 7.4 Test plan for coexistence races

Run these as NixOS VM tests (`nixosTest`), with both upstream 2.37 and DetNix as the C++ side:

1. **The hazard, as a regression guard.**
   - Materialise an E path, root it (gcroot, profile, running process), then run C++ `nix-store --gc` with the fence disabled.
   - Expect deletion, which documents §4.1. With option A active, expect survival. After `kill -9` of the holder, expect deletion and a "removing stale temporary roots file" log line.
2. **Fence.**
   - With owner mode on, run `NIX_REMOTE=local nix-collect-garbage` and `nix-store --realise` as root. They must block on `big-lock`, and `/nix/store` must be unchanged.
   - Restart ekabuild (fdstore) and check that the lock never drops: poll `/proc/locks` in a tight loop.
3. **Temp-root naming.**
   - Under `unshare -p`, run Nix with a PID equal to the low 22 bits of ekabuild's file name. The upstream blind unlink (`U:gc.cc:64-68`) must not hit it.
4. **gc-socket protocol, both directions.**
   - Use upstream's sync points `_NIX_TEST_GC_SYNC_1/2` (`U:gc.cc:412-416, 562-564`) and DetNix's `_3/4/5` (`D:gc.cc:655-658, 914-919`) to pause a C++ GC between phases while ekabuild registers roots.
   - Reverse roles: C++ clients `addTempRoots` during ekabuild's GC, including the `pending` wait on a path being deleted.
5. **Reader vs writer.**
   - Run a loop of `nix copy`/`nix-store --register-validity` with forced checkpoints, while ekabuild snapshots continuously.
   - Assert: no `SQLITE_CORRUPT`; every snapshot is closure-closed (every `Refs.reference` is in `ValidPaths`); the `data_version`/watermark delta matches.
   - Measure WAL growth while a long ekabuild read transaction is open.
   - Repeat with `use-sqlite-wal = false` (dotfile): Nix writers must wait, not fail.
   - Inject a stale `db.sqlite.lock` and a hot journal: ekabuild reports and does not write.
6. **POSIX lock drop.** A test build that opens and closes `db.sqlite` mid-transaction must trip an assertion, to keep the single-module rule enforced.
7. **Detection has no side effects.** With `nix-daemon.socket` active and the service stopped, ekabuild detection must leave `nix-daemon.service` inactive, because there is no `connect()`.
8. **The `big-lock` probe.** Start a C++ `LocalStore` during the `LOCK_EX|LOCK_NB` probe. It sees at most "waiting for the big Nix store lock" and then proceeds.
9. **Takeover window.**
   - Start a long C++ build, then run `ekabuild takeover`. It must wait for the worker to drain, then import the worker's freshly registered outputs in the final delta.
10. **Rollback round trip.**
    - Owner mode → build and GC → export → `--load-db` → `--verify`.
    - C++ `--print-dead` must exclude every path reachable from the roots in §5. Compare `--print-roots` before and after.
11. **Build users.** Run concurrent ekabuild and C++ builds with static `nixbld`. There must be no shared UID, and Nix's pre-build kill must never hit an ekabuild build.
12. **Store hygiene.** After the whole suite, `/nix/store` contains no non-store-path names created by ekabuild, and `.links` is untouched by ekabuild.
