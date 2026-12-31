# Differences from upstream `nix-daemon`

ekabuildd aims to behave exactly like the C++ `nix-daemon` of Nix 2.37.0 wherever behaviour is
observable: on the wire, in client output, in `/nix/store` and in setting semantics. Stock clients
(2.18 to 2.37) use it unchanged, builds are byte-identical to the C++ daemon's (differential
builds, [docs/status.md](docs/status.md)), and upstream's functional suite passes apart from three
tests that drive the C++ local store directly.

This page lists where it still differs, grouped by area, as of 2026-12-30. Each entry names its row
in [docs/concerns.md](docs/concerns.md) (`#N`) or its design decision in
[research/README.md](research/README.md) (Decision N), where the full details and tests are.
[docs/beta-parity.md](docs/beta-parity.md) §3 is the triaged list of known differences for the
beta. Experimental, ekabuild-only features (CAS transfers, iroh peers, leases, reservations) are
off by default and are not covered here.

## Privileges and build users

The largest difference is by design: ekabuildd is not root (Decision 23).

- **No `nixbld` users.** ekabuildd runs as its own user (`ekabuild` in the NixOS module). It doesn't
  switch to `nixbld1..N`, and `build-users-group` doesn't select build users; it is still read
  only to refuse clients in that group, as upstream does. Instead, `build-uid-broker` picks the
  build uids (Decisions 26 and 36, [docs/m7-design.md](docs/m7-design.md) §2):
  - `subuid` (the module's default) maps each sandboxed build to its own slot of the daemon user's
    `/etc/subuid` range. The range is mapped once, at startup, with `newuidmap`.
  - `single` runs every build as the daemon's uid, like upstream's single-user mode.

  `auto-allocate-uids`, `start-id` and `id-count` are parsed but have no effect (#252).
- **Store ownership.** The store directory, every store path, `.links` and `tmp-*` directories
  belong to the daemon user, not root (#77). Modes and mtimes are upstream's (0444/0555, mtime 1),
  and no client command reports owners. In owner mode, the module mounts a read-only idmapped
  view over `/nix/store` that shows those files as `root:root` to every process except ekabuildd
  (`ownerStoreView = "idmapped"`, Decision 41, #256). Without the view (`"none"`, an isolated
  store, a rootless setup), files show their real owner, and the OpenSSH client and logrotate
  refuse store files that root doesn't own.
- **Unsandboxed builds** (`sandbox = false`, or a sandbox fallback) run as the daemon user. They
  could `chmod u+w` and modify store paths, which upstream's root-owned store prevents for
  `nixbld` builders (#77).
- **Hooks and root-only files.** `post-build-hook` runs as the daemon user, with the daemon's
  environment, not as root (#247). Root-only files are unreadable to the daemon:
  - The module copies `secret-key-files` and `netrc-file` in with systemd `LoadCredential=`.
  - Other files a hook needs go in `services.ekabuild.extraCredentials`.
  - Remote-builder ssh keys go in the `ekabuild` user's `~/.ssh`.
- **GC roots of other users** are read by a separate root-run, read-only reader, `ekabuild-roots`,
  which is on by default (Decision 37 (a)). Without it, the daemon sees only its own user's
  processes. If a root can't be read, GC fails rather than skip it.

## Store, database and coexistence

- **Separate database.** ekabuild keeps its own metadata database and opens Nix's `db.sqlite`
  read-only (Decision 12); the one exception is an explicit `ekabuild rollback` (Decision 37 (b)).
  In owner mode it holds Nix's `db/big-lock`, which blocks any C++ process that opens the local
  store directly (Decision 18). As a result:
  - Tools that open the C++ local store instead of asking the daemon don't see ekabuild's paths:
    `nix-store --dump-db`, `--load-db`, `--register-validity` and `--repair-path`, and
    `env -u NIX_REMOTE nix store delete` (#69). These account for the three suite xfails
    (`multiple-outputs`, `nix-copy-ssh`, `remote-store`).
  - harmonia ≥ 3 reads `db.sqlite` itself, so it can't serve an owner-mode store. nix-serve and
    harmonia 1.x, which ask the daemon, work (#255).
- **`<path>.lock` files** are created only around builds; adds and substitutions lock in memory
  (#78). Only a concurrent C++ process could tell, and the fence excludes those.
- **`auto-optimise-store`** runs right after registration (upstream: before), and an error there
  is logged instead of failing the add or build (#73).
- **Group commits.** `AddMultipleToStore` makes its paths valid in batches (up to 1024 paths or
  256 MiB) rather than one at a time. As upstream, paths added before a failure stay valid (#91).
- **An invalid tree** already under a path's name, left by a crash or a C++ client, is deleted
  and written again, as upstream's `addToStore` does. A C++ client that registered that path in
  its own database loses it (#41).
- **GC**, with behaviour adopted from Determinate Nix (#11, #12):
  - Deletion failures warn and continue.
  - `DeleteSpecific` reports a path in use as still alive (upstream: silently not deleted).
  - Stale `temproots/*` files are removed only by a GC holding `gc.lock`.
  - A missing `temproots/` directory yields no roots (upstream throws).
  - Paths a failed add or a wrong-hash fixed-output build leaves are removed at once, so a later
    `CollectGarbage` doesn't list them. Upstream leaves the path and its `.lock` file in the
    store directory for the next GC to list and delete (#273).
- **GC trash** (`gc-trash`, default on; Decision 42 (j), #430): a deleting GC renames dead
  paths into `<ekabuild state>/gc-trash` and unlinks them in the background after it replies.
  Output, `bytesFreed` and the deleted set are upstream's; only the disk space comes back a
  little after the reply (an auto-GC waits for it).
- **Auto-GC** (#202, #76):
  - One daemon-wide state (upstream: one per connection process).
  - Adds use the daemon's settings; builds use the session's.
  - Its `running auto-GC …` lines reach the client only from a build request; otherwise they go
    to the daemon's log.
  - The `gc-reserved-space` file is `<ekabuild state>/reserved`, not `<state>/db/reserved`.
- **Repair.** `nix build --repair` doesn't print upstream's `checking path '…'...` and
  `path '…' is corrupted or missing!` lines (#202).

## Builds and the sandbox

- **Failed builds.** A failed build's partial outputs are deleted, not moved into the store;
  `keep-failed` keeps only the build directory (#61, #89).
- **Leftover processes.** When the builder exits, every remaining descendant is killed at once.
  Upstream without build users waits for the log fd to close; this matches upstream's sandboxed
  behaviour (#33).
- **`builtin:` builders** run as programs inside the chroot, not in the daemon's process (#89).
  They also differ in detail:
  - `builtin:fetchurl` (#48):
    - netrc credentials are sent over HTTPS only, not HTTP (CVE-2024-47174);
    - the user agent is `ekabuild/<ver>`;
    - retries happen only before the first byte, with fixed delays rather than the
      `filetransfer-retry-delay*` settings (#252);
    - schemes are `file`, `http`, `https` and `s3` only (no `ftp`);
    - `http2` is ignored;
    - error messages approximate curl's.
  - `builtin:unpack-channel` uses its own tar reader (#49): no zip or rarer compressions (lzma,
    lzip, lz4, compress), and device nodes and FIFOs are refused.
- **Sandbox details** (#50, #51, #89):
  - Seccomp filters exist only for x86_64 (with x86 and x32) and aarch64 (with arm); other
    architectures get a setup error with `filter-syscalls`.
  - Sandbox-path targets containing `..` and `sandbox-dev-shm-size` values containing `,` are
    refused.
  - `sandbox-fallback` warns on every build, not once per process.
  - Bind-mount lines at `-vvv` show ekabuild's chroot paths (#196).
- **Build directory** (#290). A `build-dir` that is world-writable, or has a world-writable or
  symlinked ancestor, is refused with upstream's error when builds run as subordinate uids
  (`build-uid-broker = subuid`), as upstream refuses it with build users; with `single` it is
  accepted, as in upstream's single-user mode. Beyond upstream, the daemon holds its
  `nix-<pid>-<n>` directory open from creation and only works beneath that fd, so renaming it
  mid-build can't redirect the cleanup, the chown to the build's uid or the `/build` bind mount;
  the build fails instead if it was replaced before the sandbox started.
- **Landlock.** The abstract-socket scope is applied as upstream. Filesystem rules, which upstream
  doesn't have, are opt-in (`sandbox-landlock-filesystem`, #196, #237).
- **Fixed-output networking.** FODs use `pasta` by default, not the host's network namespace
  (Decisions 27 and 40 (a)). They reach the internet and LAN as upstream's do, and the loopback
  ports of the proxies in `http_proxy`/`https_proxy`/`all_proxy`/`ftp_proxy` are forwarded.
  Other host loopback services, such as a mirror on localhost, are unreachable (#249, #196).
  `fod-network = host` restores upstream's behaviour.
- **cgroups** (#97):
  - `use-cgroups` doesn't need the `cgroups` experimental feature.
  - The extra setting `build-memory-max` caps each build's memory.
  - The extra settings `build-memory-admission` and `build-memory-headroom` (off by default)
    hold a build back while its peak memory, learnt from its earlier runs' cgroups, doesn't fit
    in free memory (Decision 42 (e), #461).
  - Without cgroup delegation, builds run without per-build cgroups, after one startup warning.
- **`uid-range` builds** need `build-uid-broker = subuid`; the error names that setting rather than
  `auto-allocate-uids` (#193). The builder has no capabilities over its own mount, PID and
  network namespaces, gets no `/sys` mount and no cgroup-fs delegation. Upstream requires the
  `cgroups` feature for `uid-range`; ekabuild doesn't.
- **`NIX_BUILD_CORES`** is the build's share of the daemon-wide CPU pool when it is admitted, and
  a client's `--cores` can only lower it (Decisions 27 and 40 (c)).
- **Recursive Nix** (#83):
  - Nested builds are admitted beyond `max-jobs`, because their parent build holds a slot.
  - They use the daemon's settings, not the outer client's.
  - Their logs go to the builder's `nix`.
- **`external-builders`** (behind the `external-builders` experimental feature, as upstream;
  #410):
  - The setting is daemon-wide; a trusted client's override is ignored (upstream's clients do
    not pass it to a daemon either).
  - The program's `argv[0]` is its basename, not its full path.
  - A program that exits without printing `"\2\n"`, and the setting with the feature off, fail
    the build (a `MiscFailure` result); upstream throws the error out of the build operation.
    The messages are upstream's.
  - With remote machines, placement sends such a derivation to an eligible machine first, as
    upstream's hook comes first; builds requested by peers or leases are never handed to it.
- **Derivation parsing** (#43):
  - Output names must be UTF-8.
  - Option strings such as `requiredSystemFeatures` are read as lossy UTF-8.
  - `__json` nesting is limited to 128.

## Scheduling and concurrency

- **`max-jobs` and `cores` are daemon-wide**, not per client connection (Decisions 22 and 40 (c),
  #86). A client's `-jN` is its request's share of one machine-wide pool: at most N local builds,
  with contended slots divided in proportion to N. Many clients therefore can't oversubscribe the
  machine as they can upstream. A build several requests share counts against only one of them.
  `max-substitution-jobs` is daemon-wide too.
- **Shared builds** (#65). A derivation several clients want runs once, with the oldest request's
  settings. If it fails, every interested request gets that failure; upstream's other clients
  would each retry it under their own settings. Later requests see the build's log and `Built`
  instead of `waiting for lock on …` and `AlreadyValid`.
- **Admission order.** Priority first, then first in, first out, with weighted fair sharing
  between requests (#53). A single-derivation `BuildPaths`/`BuildDerivation` from a session that
  has just added or queried paths (an evaluator blocked on import from derivation, as far as the
  daemon can tell) gets the evaluation class and is admitted before queued interactive builds;
  waiting builds are promoted after a minute, so none starve (Decision 42 (d), #460).
- **Post-build hook.** The build slot is released before the hook runs, so a hook that builds
  through the daemon can't deadlock (Decision 38). Upstream holds the slot through the hook.
- **`--stdio` store servers** whose sessions differ in a daemon-wide setting (`system-features`,
  `max-jobs`, `cores`, `system`, …) take turns on a relocated store (#151).

## Substitution

- **Binary caches** (#27, #92):
  - narinfo lookups go to all caches at once; the answer is still taken by priority.
  - `FileHash` and `FileSize` are verified.
  - A cache whose `nix-cache-info` fails is retried after 60 s instead of being dropped for the
    life of the process.
  - NAR responses with a `Content-Encoding` are refused.
  - A wrong-length signature counts as invalid; upstream throws.
  - A path's NAR downloads while its references are being substituted, and is committed only
    once they are valid (upstream: references first, then the download).
- **`s3://`** (#25 (c)):
  - STS, SSO and `credential_process` credentials are cached until 5 minutes before they expire.
  - An endpoint override with a scheme is used as a URL.
  - A narinfo `URL` with a query keeps the cache's S3 parameters.
- **Stores as substituters** (#248): queries are concurrent, and `local` prefers the daemon
  socket. `auto`, `mounted-ssh-ng` and `ekabuild://` stores are skipped with a warning.
- **Transfer settings** (#252):
  - `http3` isn't supported.
  - `builders-use-substitutes` is daemon-wide; a trusted client's override is ignored.
  - `allow-symlinked-store` is checked when the daemon starts, not when a connection opens the
    store.

## Remote builders

- **Signed imports.** Outputs built remotely are imported only if signed by a key in
  `trusted-public-keys` or the machine's `builderKeys` (Decision 33). Upstream imports them
  unchecked. For upstream's behaviour, opt a machine out with
  `builderTrust = { host = "trusted-unsigned"; }`.
- **Offloading is built in.** A `build-hook` other than empty or the default has no effect; an
  empty one turns offloading off, as upstream (#252). An invalid `builders` value is a warning and
  the build runs locally; upstream's hook fails the build (#149).
- **Placement** across machines follows ekabuild's scheduler, not the hook's per-goal choice
  (#141).
- **Intermediates stay on the machines.** Upstream's build hook copies every remotely built
  output back to the local store. ekabuildd copies back only the requested outputs and the
  inputs of local builds; the others stay on the machine that built them and are fetched
  when something needs them (Decision 8, `docs/m5-design.md` §4.2). So after a build,
  `nix path-info` of an intermediate at home can say it isn't valid. `keep-intermediates =
  all` copies them home in the background, as upstream ends up. A dial-in builder that
  drains copies its own home before it leaves (#462).
- **`machines` parsing** (#134): `@file` nesting is capped at 32 (upstream overflows its stack on
  a cycle). Percent-encoding isn't normalised.

## Daemon command line, configuration and client output

- **Configuration.** The module writes `/etc/ekabuild/nix.conf` (optionally including
  `/etc/nix/nix.conf`). `--config-profile system` ignores per-user configuration files, which
  upstream reads even as root (#2). A `nix.conf` include cycle is an error; upstream recurses
  forever (#3).
- **`--store`.** Only local stores can be served (with `--stdio`, also `daemon` and `unix://`). A
  socket daemon given another store type refuses to start, where upstream would open that store
  on each connection (#253). `--store` on a socket daemon serves the relocated store; the C++
  daemon of the pin ignores it there (#98). A read-only store's refusals have ekabuild's text
  ("the store is read-only"). `--process-ops` is accepted but forwards (#16).
- **Progress activities** (#66, #235):
  - `actBuilds` "x/y built" counts builds once they are waiting or running. Upstream counts every
    derivation goal from its creation, so it can show `0/3` where ekabuild shows `0/1`.
  - A failed HTTP transfer such as a narinfo 404 shows no `actFileTransfer`.
  - Everything else in the activity tree matches upstream.
- **Errors on the wire** (#8, #10):
  - An untrusted `AddBuildLog`, or an `AddToStore` with a bad method, consumes its payload. The
    connection stays usable, where upstream's falls out of sync.
  - `QueryActiveBuilds` (Determinate's op 48, advertised only to a client that offers it) from an untrusted
    client is a recoverable error. Its entries carry extra keys (`sandbox`, `cgroup`, CPU and
    memory figures) (#89, #97).
  - Operation errors (`STDERR_ERROR`) have upstream's text without its ANSI magenta around
    paths and hashes (#274).
  - An `AddToStoreNar` or `AddMultipleToStore` item with both a wrong NAR hash and a reference
    that isn't valid reports the reference; upstream reports the hash mismatch (#275).
- **Settings parsed but not acted on** (#252): `http3`, `build-poll-interval` (lock waits wake at
  once), `auto-allocate-uids`, `start-id`, `id-count`, `plugin-files`, `download-buffer-size`,
  `nar-buffer-size`.
