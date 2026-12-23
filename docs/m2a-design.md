# M2a design: daemon core

*Scope agreed 2026-12-22. See `research/architecture-roadmap.md` §2.4 and §5, `research/nix-daemon/protocol-and-store.md` (behaviour spec) and `research/conformance-testing.md` §1.3 and §1.8.*

**Exit criterion:** upstream's functional suite runs against `ekabuildd` through the shim. Compared with `conformance/upstream/expectations.toml`:
- every **store-operation test** passes;
- build-dependent tests are recorded as `xfail = "M3: builds"`;
- there are no crashes or hangs.

## Process model

- One tokio process with one task per connection. There is no fork or re-exec: the single global scheduler, and Decision 22, rely on that.
- **Acceptor:**
  - takes `SO_PEERCRED`;
  - decides trust from `trusted-users` and `allowed-users` (group `@` syntax included);
  - honours `--force-trusted` and `--force-untrusted`.
- **`--stdio`** serves one session on stdin/stdout (the `ssh-ng` remote side). When the configured store is itself a daemon socket, it splices raw bytes to the socket instead, as upstream does.
- **Socket activation:** `LISTEN_FDS` via `ekabuild-sys`, the only crate allowed `unsafe` (Decision 24).
- **CLI compatibility:**
  - the binary can be invoked as `nix-daemon [--stdio] [--force-trusted|--force-untrusted] [--process-ops]`;
  - and through the shim as `nix daemon …`;
  - `nix daemon --version` and `nix-daemon --version` print `nix (Nix) 2.37.0`.

## Paths and configuration (`ekabuild-config`)

- **Directories:**
  - the environment follows upstream: `NIX_STORE_DIR`, `NIX_STATE_DIR`, `NIX_LOG_DIR`, `NIX_CONF_DIR`, `NIX_DAEMON_SOCKET_PATH`, `NIX_CONFIG`;
  - ekabuild's own state goes in `$EKABUILD_STATE_DIR`, default `$NIX_STATE_DIR/ekabuild`.
- **`nix.conf` parser:**
  - supports `include` and `!include`, `extra-*` appends, and `NIX_CONFIG`;
  - unknown settings produce a warning, never a failure;
  - it produces typed daemon-relevant settings: `trusted-users`, `allowed-users`, `require-sigs`, `trusted-public-keys`, `secret-key-files`, `max-jobs`, `cores`, `sandbox`, `build-users-group`, `substituters`, `trusted-substituters`, `keep-*`, `min-free`, `max-free`, `narinfo-*`, and log settings.
- **Client overrides** (`SetOptions`) follow upstream's trusted and untrusted rules, except that `max-jobs` and `cores` can only lower the request's share (Decision 22).

## Coexistence

- `--coexistence auto|guest|owner|isolated`, default `auto`.
- The conformance shim passes `isolated`: the test store dir belongs to ekabuild alone. The C++ `db.sqlite` that `nix-store --init` creates in the test state dir is ignored. No fence is taken there, because some tests open the local store directly with the C++ client.

## Store semantics

- "Valid ⇒ materialised": every add is ingested into the CAS and **materialised immediately** into the store dir (hot tier), before the reply.
- Temp roots are in memory per session. The GC interop (temproots files, gc-socket) comes in M2b.
- Logs go under `$NIX_LOG_DIR/drvs/xx/…`, in upstream's layout (`AddBuildLog`).

## Operations in M2a

**Everything except builds, GC and substitution:**
- the handshake (1.18–1.38, with features) and `SetOptions`;
- the validity and info queries;
- references, referrers, `QueryPathFromHashPart`, `QueryDerivationOutputMap`, realisations (`RegisterDrvOutput`/`QueryRealisation`);
- every add op (`AddToStore` both forms, `AddTextToStore`, `AddToStoreNar`, `AddMultipleToStore`), plus `NarFromPath`;
- roots: `AddTempRoot`, `AddTempRoots` (49), `AddIndirectRoot`, `AddPermRoot`, `FindRoots`;
- `AddSignatures`, `AddBuildLog`;
- `QueryPathInfos` (50) and `QueryActiveBuilds` (48, trust-checked, empty in M2a);
- `VerifyStore`, with `repair` refused;
- `OptimiseStore` (a no-op: dedup happens at ingest).

**Error and stub behaviour:**
- `BuildPaths`, `BuildPathsWithResults`, `EnsurePath` and `BuildDerivation` succeed only when every requested output is already valid. Otherwise they return a proper build failure, with the message "building is not implemented yet (M3)".
- `CollectGarbage` returns an error until M2b.
- `QueryMissing` reports every non-valid path as `willBuild`.
- Error framing follows upstream exactly. An error before `startWork` is sent twice and the connection closes; after `startWork` it is `STDERR_ERROR` and the connection stays usable. The stderr logger protocol (`STDERR_NEXT`, activities, results) is used throughout.

## Crates

| Crate | Owns |
|---|---|
| `ekabuild-sys` (new) | The only `unsafe`: `LISTEN_FDS` adoption, `OwnedFd` from inherited fds |
| `ekabuild-config` (new) | Paths from the environment, the `nix.conf` parser, typed settings, client-override rules |
| `ekabuild-wire` | Gains async server-side session machinery: the handshake, op request and response codecs for every op above, the stderr logger, and error framing |
| `ekabuildd` | Acceptor, trust, session dispatch, op handlers over `ekabuild-store`, CLI |
| `conformance/` + `nix/` | Nix package for `ekabuildd`, the shim backend switch, `overrides.sh` (`doClearStore` restarts the daemon), a runner comparing outcomes to `expectations.toml` |
