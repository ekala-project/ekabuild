# Conformance testing strategy for ekabuild

Status: research, 2026-12-21. Implements Decision 13 in [README.md](README.md#further-decisions-2026-12-21): build an equivalent of upstream's functional tests, plus protocol record/replay and golden vectors.

Sources:
- upstream Nix 2.37.0 at `../nix` (cited as `nix:path:line`);
- harmonia and snix under `/tmp/ekabuild-src/prior-art/`;
- numtide `nix-wire`, shallow-cloned at `f4834d1` (2026-11-20) into `/tmp/ekabuild-src/prior-art/nw/nix-wire`.

**INFERENCE** marks my own judgement or an unverified claim. Hazard numbers such as "H15" refer to [protocol-and-store.md §7](nix-daemon/protocol-and-store.md#7-compatibility-hazards).

---

## 0. Summary

1. **Upstream already supports a foreign daemon.** The functional test package takes a `test-daemon` override (`nix:tests/functional/package.nix:107-113`), and Hydra uses it to run the suite against other Nix versions (`nix:packaging/hydra.nix:22-29`, `:473-485`). With `NIX_DAEMON_PACKAGE` set, `common.sh` starts `$NIX_DAEMON_PACKAGE/bin/nix daemon` before every test (`nix:tests/functional/common.sh:15-17`, `common/functions.sh:82-114`). ekabuild can use this hook unmodified. It needs a shim `bin/nix` that implements `nix --log-format raw daemon` and `nix daemon --version`.
2. **Not every test can pass, and not every pass means much.**
   - About 239 scripts are registered with meson.
   - About 30% need the C++ `LocalStore` (`needLocalStore`, `db.sqlite`, `.links`, `--store local`, chroot stores) or test only C++ client code (the evaluator, flakes, the repl, `nix-store --restore`).
   - That leaves about **110–130 tests that exercise daemon behaviour** (§1.2, a heuristic count).
3. **Two harness assumptions break a persistent Rust daemon.**
   - `clearStore` deletes `$NIX_STORE_DIR` and `$NIX_STATE_DIR` under a running daemon (`common/functions.sh:63-71`).
   - The suite runs **unprivileged, unsandboxed, with a non-`/nix` store dir** (`common/init.sh:46-57`, `common/vars.sh:33-45`).

   ekabuild needs a "test profile" (any store dir, no build users, no sandbox, state under `$NIX_STATE_DIR`) and a small override file. Upstream's test files stay unpatched.
4. **Golden vectors.** Reuse `src/libstore-tests/data/**` and `src/libutil-tests/data/nars/` directly, by pinning the Nix source as a non-flake input, as harmonia does (`harmonia/nix/packages.nix:130`, `harmonia-protocol/tests/wire_upstream/test_infra.rs:13-31`). The data is LGPL-2.1, so **reference it, never vendor it** (§1.7).
5. **nix-wire (MIT) gives recording but no semantic diff.**
   - It records raw bytes with direction and timestamps.
   - `replay --compare` only counts errors and parse failures (`replay.rs:150-225`), and never compares payloads.
   - ekabuild needs its own **differential harness**: two sandboxes, one client script, typed decoding, normalisation, and a diff of responses, the activity stream and the final store state.
6. **Phase order.** Golden vectors and codec property tests come first, then the differential harness. The upstream functional subset follows, then NixOS VM tests (including the three upstream security PoCs), crash and coexistence tests, and finally performance tracking (§8).

---

## 1. Upstream's test assets

### 1.1 Functional-test harness mechanics

| Piece | What it does | Cite |
|---|---|---|
| meson registration | Each `*.sh` becomes a `test()` run as `bash -x -e -u -o pipefail script`, with env `NIX_REMOTE=''`, `TEST_NAME`, `_NIX_TEST_SOURCE_DIR`/`_BUILD_DIR`, and a timeout of 300 s. Suites: `main`, `ca`, `dyn-drv`, `flakes`, `git-hashing`, `local-overlay-store`, `git`, `plugins`, `repl`, `libstoreconsumer`. | `nix:tests/functional/meson.build:49-270` |
| `common/vars.sh` | Puts everything under `$TEST_ROOT`: `NIX_STORE_DIR=$TEST_ROOT/store`, `NIX_STATE_DIR=$TEST_ROOT/var/nix`, `NIX_LOG_DIR`, `NIX_CONF_DIR`, `NIX_DAEMON_SOCKET_PATH=$TEST_ROOT/dSocket`. Then `NIX_REMOTE=${NIX_REMOTE_-}`. | `common/vars.sh:33-57` |
| `common/init.sh` | Writes `nix.conf`: `build-users-group =`, `sandbox = false`, `substituters =`, `trusted-users = $(whoami)`, and an `include`/`!include` chain. Runs **C++ `nix-store --init` against the local store** and asserts that `db.sqlite` exists. | `common/init.sh:46-69` |
| `common/paths.sh` | `NIX_CLIENT_PACKAGE` goes on the front of `PATH`. `DAEMON_PATH` is `$NIX_DAEMON_PACKAGE/bin:$PATH`. | `common/paths.sh:23-30` |
| `common.sh` | Sources vars, functions and init, then calls `startDaemon` **if `NIX_DAEMON_PACKAGE` is set**. | `common.sh:11-17` |
| `startDaemon` | Runs `PATH=$DAEMON_PATH nix --log-format raw daemon`, waits up to 6 s for the socket, and exports `NIX_REMOTE=daemon`. `killDaemon` sends SIGTERM, then SIGKILL after 10 s. `restartDaemon` re-reads config. | `common/functions.sh:82-148` |
| `isDaemonNewer` / `requireDaemonNewerThan` | Run `$NIX_DAEMON_PACKAGE/bin/nix daemon --version \| cut -d' ' -f3` and compare with `builtins.compareVersions`. Gates appear on versions 2.4 through **2.36pre**. The whole `ca` suite needs ≥ `2.35.0pre20260303` (`ca/common.sh`). | `common/functions.sh:151-172` |
| `needLocalStore` / `buggyNeedLocalStore` | Exit 77 (skip) when `NIX_REMOTE=daemon`. | `common/functions.sh:241-250` |
| `clearStore` | `rm -rf` of the store dir **and the state dir**, followed by `mkdir`. | `common/functions.sh:57-71` |
| daemon wrappers | `nix2-daemon-stdio.sh` runs `nix-daemon` from `PATH` (the client's). `nix2-daemon-untrusting.sh` adds `--force-untrusted`. Used as the ssh-ng `remote-program`. | `common/nix2-daemon-*.sh` |
| On NixOS (`isTestOnNixOS=1`) | Uses the system daemon and `/nix/store`. `startDaemon`, `killDaemon` and `clearStore` `die`. `TODO_NixOS` skips 78 scripts. Driven by `tests/nixos/functional/*.nix` (user, trusted, root, unprivileged-daemon). | `common/functions.sh:9-11,159-168`, `nix:tests/nixos/functional/common.nix:56-67` |
| Daemon-side test hooks | `_NIX_TEST_GC_SYNC_1/2` (FIFOs read inside GC), `_NIX_TEST_FREE_SPACE_FILE`, `_NIX_TEST_COPY_STORE_PATH_WAIT_FOR`, `_NIX_TEST_NO_SANDBOX`, `_NIX_TEST_NO_LSOF`. | `nix:src/libstore/gc.cc:415,564`, grep of `src/libstore` |

**Upstream's own daemon variant.** `daemonCompat` runs the suite with the current client against three daemons: itself, `nixVersions.latest` and `nixVersions.stable` (`nix:packaging/hydra.nix:473-485`). This is exactly the "client X versus daemon Y" setup ekabuild needs. NixOS VM tests add Nix 2.13 and 2.18 as the far side of remote builds (`nix:tests/nixos/default.nix:78-100`).

### 1.2 Inventory and classification (heuristic counts)

The counts come from grepping the 236 scripts that meson lists and that exist on disk. They are indicative, not exact.

| Category | ≈ count | Examples | ekabuild relevance |
|---|---|---|---|
| Daemon-mode capable, exercising store/build ops via the daemon | **110–130** | `build.sh`, `dependencies.sh`, `multiple-outputs.sh`, `fixed.sh`, `check-refs.sh`, `structured-attrs.sh`, `pass-as-file.sh`, `gc*.sh`, `nix-copy-*`, `signing.sh`, `secure-drv-outputs.sh`, `post-hook.sh`, `build-remote*.sh`, `logging.sh`, `ca/*` (25), `dyn-drv/*` (10) | **Primary target** |
| Explicitly daemon-centric | ~12 | `nix-daemon-acceptor-trust.sh`, `nix-daemon-stdio-trust.sh`, `remote-store.sh`, `ca-old-daemon.sh`, `long-socket-path.sh`, `store-info.sh`, `impure-env.sh`, `build-remote-trustless-*.sh` | High. Some spawn their own `nix daemon` from the **client** `PATH`, so they need the shim earlier on `PATH` (§1.8). |
| `needLocalStore`/`buggyNeedLocalStore` (skip themselves in daemon mode) | 17 + 11 local-overlay | `repair.sh`, `dump-db.sh`, `register-validity.sh`, `referrers.sh`, `read-only-store.sh`, `gc-auto.sh`, `gc-non-blocking.sh`, `linux-sandbox.sh`, `timeout.sh`, `check.sh`, `local-overlay-store/*` | Skipped automatically. Re-target a few: `gc-non-blocking`, `gc-auto`, `linux-sandbox`, `timeout`, `check` test *daemon-side* behaviour and are skipped only because the test cannot reach the C++ daemon's internals (§1.8). |
| Touches `LocalStore` internals while the daemon runs | ~10 | `remote-store.sh:39-41` compares `nix-store --dump-db` via the daemon with **`NIX_REMOTE=''` local**. `optimise-store.sh:33-59` runs a **local C++ optimise** on the daemon's store and checks `.links`. `gc.sh:72` runs `rmdir .links`. `multiple-outputs.sh:109` removes `.links`. `referrers.sh:39` queries `sqlite3 db.sqlite`. | **Expected deltas.** Under Decision 2 these differ by design. |
| Uses `--store <dir>` or `local?root=` chroot stores | ~12 | `chroot-store.sh`, `read-only-store.sh`, `shell.sh`, `build-remote.sh` (builders are C++ local stores via `ssh-ng://localhost?remote-store=…`), `flakes/flakes.sh` | These bypass ekabuild. They pass, but say little. Exception: `build-remote*` tests ekabuild *as orchestrator*, dispatching to C++ builders. |
| Client-only (evaluator, CLI, fetchers) | ~70 | `lang.sh` (sets `NIX_REMOTE=dummy://`, `lang.sh:16`), `eval*.sh`, `flakes/*` (37), `suites/repl` (6), `suites/git` (10), `suites/plugins` (3), `nars.sh` (client `nix-store --restore`), `help.sh`, `hash-*.sh` | Run them once as a smoke test (they still `addToStore` through the daemon), but their results mostly measure the C++ client. |
| Sandbox-specific (`requireSandboxSupport`) | 9 | `linux-sandbox.sh`, `nested-sandboxing.sh`, `supplementary-groups.sh` | Needs the ekabuild sandbox enabled in the test profile. |

**INFERENCE:** the daemon-relevant core is about half the suite. That is still the most valuable external oracle available, because every assertion was written by people who know the semantics.

### 1.3 What breaks when ekabuild is substituted

1. **`clearStore` under a live daemon** (40 scripts call it).
   - The C++ daemon forks per connection and reopens `db.sqlite` each time, so wiping it works upstream.
   - A long-lived ekabuild process holding a DB, a CAS index and caches will be corrupted or will serve stale data.
   - Fix: override `doClearStore` to `killDaemon; wipe store, state and ekabuild state; startDaemon`. Alternatively, ekabuild could offer a test-only `Reset` admin op on a separate socket.
2. **`nix-store --init` creates a C++ `db.sqlite`** before the daemon starts (`init.sh:67-69`).
   - ekabuild must tolerate this file (Decision 12 says read-only).
   - It must **not import** the file, or test isolation breaks. It is empty, so importing is harmless today. Make the import an explicit flag anyway.
3. **Non-default store dir, unprivileged, `sandbox = false`, `build-users-group =`.**
   - The store dir changes every store path hash, so ekabuild must thread `storeDir` through everything.
   - ekabuild needs a single-user, non-root mode. This is also the `functional_unprivileged-daemon` case.
4. **Config surface.** Tests append to `nix.conf` and `restartDaemon` (for example `ca/common.sh` adds `secret-key-files` and `trusted-public-keys`). ekabuild must parse `include`/`!include`, `extra-*` and the settings named in tests. Unknown settings must warn, not fail.
5. **Version gating.** `nix daemon --version` must print a third field that is ≥ `2.36pre`, or about 20 tests and the whole `ca` suite are skipped. The shim prints `nix (Nix) 2.37.0`; the protocol handshake can carry `2.37.0+ekabuild.X` (H-wire ≥1.33 version string). **INFERENCE:** `compareVersions` treats `+ekabuild` as a suffix, so it still compares ≥ 2.37.0. Verify this before relying on it.
6. **Exit status.** `fetchurl.sh:87` and `dyn-drv/failing-outer.sh:9` already expect status 1 instead of 100 with *any* foreign daemon. ekabuild should return 100/101/102/104 the way the C++ local store does. If it does, these tests show "unexpected pass", which is a good signal.
7. **Daemon-side test hooks.** Implement `_NIX_TEST_GC_SYNC_1/2`, `_NIX_TEST_FREE_SPACE_FILE` and `_NIX_TEST_COPY_STORE_PATH_WAIT_FOR` in ekabuild, gated behind a test-only Cargo feature. `gc-non-blocking.sh` and `gc-auto.sh` can then run against the daemon. They are skipped upstream because the C++ hooks only fire in the local-store process.

### 1.4 NixOS VM tests (`nix:tests/nixos/`, 29 entries, ~38 attrs including the version variants)

| Test | What it covers | Reuse for ekabuild |
|---|---|---|
| `functional_{user,trusted,root,symlinked-home,unprivileged-daemon}` | Full functional suite against the system daemon (`isTestOnNixOS`) | **High.** Replace `systemd.services.nix-daemon` with ekabuild. This is the cleanest real-world harness: `/nix/store`, root daemon, real build users and sandbox. It loses the 78 `TODO_NixOS` scripts. |
| `authorization` | `allowed-users`/`trusted-users` on the socket | High (H17, H18) |
| `remoteBuilds`, `remoteBuildsSshNg`, plus `_remote_/_local_` × {2.13, 2.18} | ssh/ssh-ng remote builds in both directions with old Nix | **High.** ekabuild needs `nix-daemon --stdio` (H34) and, for `ssh://`, the C++ `nix-store --serve` talking to ekabuild through `store=daemon` |
| `nix-copy-closure`, `nix-copy` | Copy over ssh, signatures | High |
| `ca-fd-leak` (`smuggler.c`, `sender.c`) | PoC for CVE-2024-27297 | **High (security)** |
| `user-sandboxing` (`attacker.c`) | Build-dir chmod and setuid leak (CVE-2024-38531 class) | **High (security)** |
| `setuid` | Seccomp blocks setuid/setgid bits | **High (security)** |
| `cgroups`, `containers` (uid-range, nspawn) | `use-cgroups`, `uid-range` | Medium, if ekabuild implements them |
| `nix-ninja` | Dynamic derivations, `builder-rpc-v0`, floating CA (`nix-ninja.nix:1-8`) | **High** for Decision 14 |
| `nss-preload`, `fetchurl`, `fetchersSubstitute`, `s3-binary-cache-store`, `content-encoding` | FOD environment, `builtin:fetchurl`, substitution | Medium |
| `fsync`, `chrootStore`, `storeRemount` | Mostly client-local stores (`fsync.nix:45` uses `nix copy --to /mnt`) | Low, but `storeRemount` is relevant to a read-only `/nix/store` remount |
| `githubFlakes`, `sourcehutFlakes`, `tarballFlakes`, `fetch-git`, `gitSubmodules`, `nix-docker`, `upgrade-nix*` | Client fetchers, packaging | Low or excluded |

### 1.5 Unit-test golden data (`nix:src/libstore-tests/data/`, `src/libutil-tests/data/`)

| Directory | Files | Notes |
|---|---|---|
| `worker-protocol/` | 58 | `.bin` with `.json` siblings, per protocol version: `build-result-1.27…1.37`, `valid-path-info-1.15/1.16`, `derived-path-1.29/1.30`, `client-handshake-info_1_30/33/35`, `handshake-to-client.bin`, realisations. There are 27 `VERSIONED_[READ_]CHARACTERIZATION_TEST`s in `worker-protocol.cc`. |
| `serve-protocol/` | 45 | 21 tests in `serve-protocol.cc` |
| `common-protocol/` | 20 | 12 tests |
| `derivation/` | 24 + `ca/`, `ia/`, `invariants/`, `masked/`, `try-resolve/` | ATerm `.drv` and JSON. Includes `bad-*.drv` negatives, `dyn-dep-derivation`, the masked self-hash |
| `nar-info/`, `path-info/`, `realisation/`, `content-address/`, `derived-path/`, `outputs-spec/`, `store-path/`, `store-reference/`, `build-result/`, `machines/`, `worker-substitution/` | 2–23 each | JSON and text formats |
| `libutil-tests/data/nars/` | 12 | **Negative NARs**: `dotdot`, `dot`, `slash`, `nul-character`, `name-after-node`, `executable-after-contents`, non-zero padding, truncation (H27) |
| `tests/functional/{case-collision,duplicate,unnormalized,case}.nar` | 4 | NAR strictness |
| fuzz seeds: `libstore-tests/fuzz/data/{derivations,store-paths}`, `libutil-tests/fuzz/data/nars` (+ `.dict`) | 40 | Seed corpora for ekabuild fuzzers |

The `.bin` files hold encodings only. The expected decoded values live in the C++ test bodies. For most of them the `.json` sibling is a machine-readable statement of the value, which is how harmonia consumes them (`wire_upstream/test_infra.rs:19-31`). The few without a JSON sibling need the value transcribed from the `.cc` file.

### 1.6 CA and dynamic-derivation suites

- **`ca/` (25 scripts, `ca/meson.build`).** Most are thin wrappers: `export NIX_TESTS_CA_BY_DEFAULT=1; source ../gc.sh` (`ca/gc.sh`). They rerun the main tests with floating-CA outputs, via `config.nix.in:2`.
  - Native CA tests: `concurrent-builds` (marked buggy with the daemon), `duplicate-realisation-in-closure`, `issue-13247`, `signatures`, `substitute` (needs a local store), `build-trace-delete` (needs a local store), `nix-copy`.
  - Gated on daemon ≥ 2.35.0pre (`ca/common.sh`).
- **`dyn-drv/` (10 scripts).** `text-hashed-output`, `recursive-mod-json`, `build-built-drv`, `eval-outputOf`, `failing-outer`, `dep-built-drv{,-2,-submitted}`, `submit-failure`, `submit-reference`. Several call `startDaemon` themselves for recursive-nix or `builder-rpc-v0`.
- **VM:** `nix-ninja`.
- **Unit:** `derivation/{ca,dyn-dep-derivation,try-resolve,masked}`, `realisation/*`, and the `worker-protocol/*realisation*` vectors (H26, H33).

### 1.7 Licence

Upstream is **LGPL-2.1-or-later** (`nix:COPYING`, `tests/functional/meson.build:11`). ekabuild is MIT/Apache (Decision 11).

**INFERENCE (not legal advice):** running LGPL test scripts and reading LGPL data files at test time does not make ekabuild's binaries derivative works. Copying them into the repo puts LGPL files in the tree. Therefore:
- (a) take the Nix source as a pinned `flake = false` input, and point tests at it through `NIX_UPSTREAM_SRC` (harmonia's pattern);
- (b) keep any overrides or patches of upstream files in `conformance/upstream/`, with an LGPL notice on that directory only;
- (c) write ekabuild's own tests (§2–§6) from scratch, citing upstream behaviour rather than copying it.

### 1.8 Proposed mechanism: an overlay, an expectations file, and release-tracking CI

```
conformance/upstream/          (LGPL-2.1 directory; small)
  overrides.sh                 # sourced after common/functions.sh: doClearStore, startDaemon (ekabuild flags), wrappers
  expectations.toml            # per-test: pass | skip | xfail{reason, issue, decision} | exclude{reason}
  patches/<test>.patch         # rare; only where a test asserts on LocalStore internals but is otherwise valuable
  shim/bin/nix                 # `nix [--log-format raw] daemon [...]` -> ekabuild-daemon; `nix daemon --version` -> "nix (Nix) 2.37.0"
  shim/bin/nix-daemon          # `--stdio`, `--force-untrusted`, `--process-ops` (H34)
nix/conformance.nix            # functional-tests.override { test-daemon = shim; } + overrideAttrs (postPatch applies overrides)
```

1. **Wiring.**
   - Use upstream's own derivation: `nixComponents.nix-functional-tests.override { test-daemon = ekabuild-shim; }`, the same call as `testNixVersions` (`hydra.nix:22-29`).
   - `postPatch` appends `source $overrides` to `common/functions.sh`, so overrides win; edits are needed only there.
   - It also replaces `common/nix2-daemon-stdio.sh` so that it execs the shim's `nix-daemon`, and prepends `shim/bin` to the `PATH` used by daemon-spawning tests such as `nix-daemon-acceptor-trust.sh`.
   - The C++ client comes from the same pinned Nix. That gives one **client version per run**, and the matrix (§7.2) varies it.
2. **Runner.**
   - Do not rely on meson `should_fail`. A small runner (`cargo xtask conformance`) runs `meson test --list`, filters out the `exclude` entries, runs the rest with `--num-processes N`, and parses `meson-logs/testlog.json`.
   - Each outcome is compared with `expectations.toml`.
   - **Unexpected pass is a failure**, which forces expectations to be tightened.
   - Exit 77 counts as skip. Skips are recorded with their reason string, so that a skip ekabuild should not hit (for example "Daemon is too old") is flagged.
3. **Seeding the expectations.**
   - Before any ekabuild code exists, run the overlay against the **C++ daemon of the same pin** through the shim, swapping the backend binary.
   - Every test that fails there is an overlay bug or an environment problem, not an ekabuild bug.
   - This "control run" stays in CI permanently, as upstream's `againstSelf` does.
4. **Expected deltas.** Every `xfail`/`exclude` names one of:
   - `decision-2` (no `db.sqlite`; e.g. `remote-store.sh:39-41`, `referrers.sh:39`);
   - `no-dot-links` (CAS replaces `.links`; `optimise-store.sh`, `gc.sh:72`). Retired 2026-12-23: the store dir keeps upstream's `.links` (Decision 3), and `optimise-store` passes;
   - `local-store-only` (`chroot-store.sh`, `read-only-store.sh`, `local-overlay-store/*`);
   - `client-only`;
   - `bug`, with an issue link.

   Excluding a test with no reason is rejected by the runner.
5. **Re-targeted tests.** For the five `needLocalStore` tests that exercise daemon-side logic (`gc-non-blocking`, `gc-auto`, `linux-sandbox`, `timeout`, `check`), add `patches/` that drop the `needLocalStore` line, and pass the hook env vars to the daemon via `_NIX_TEST_EXTRA_DAEMON_FLAGS` or the daemon's environment.
6. **Keeping in sync.**
   - A scheduled CI job (weekly, plus on every `NixOS/nix` tag) bumps the pinned input to the newest release tag.
   - It runs both the control run and the ekabuild run, and opens a PR with the diff of outcomes: new tests, newly failing, newly passing, patches that no longer apply.
   - Track **release tags**, not master. Master tests gate on `pre` versions the shim does not claim.
   - Keep the previous pin in the matrix for one cycle.
7. **The NixOS variant.** `tests/nixos/functional/*.nix` re-imported with `services.ekabuild` replacing `nix-daemon` (same `run-test-suite` script, `isTestOnNixOS=1`). Here `clearStore` is a no-op (`clearStoreIfPossible`) and the daemon is root with the real sandbox and build users. This complements item 1, which runs unprivileged in the build sandbox.

---

## 2. Protocol conformance

### 2.1 Golden vectors (reuse upstream's binaries directly)

- **Test crate `ekabuild-proto-golden`.** It reads `$NIX_UPSTREAM_SRC/src/libstore-tests/data/{worker,serve,common}-protocol/*.bin`. For each stem:
  - **read test:** decode at the version in the stem, deserialise the `.json` sibling into the same Rust type, and `assert_eq!`;
  - **write test:** encode the JSON value and compare the bytes exactly (upstream `writeTest`, `nix:src/libstore-test-support/include/nix/store/tests/protocol.hh:56-80`);
  - for `VERSIONED_READ_CHARACTERIZATION_TEST` stems (legacy compatibility forms), read only.
- **Coverage gate.** A test enumerates every file in the data dirs and fails if a file is not claimed by some test. New upstream vectors then become visible on the next pin bump.
- **Derivations.**
  - Parse every `derivation/**/*.drv`, check it against the `.json`, re-serialise byte-exactly, and reject the `bad-*.drv` files.
  - Recompute `hashDerivationModulo` and output paths for `ca/`, `ia/` and `masked/`.
- **NAR.** All 12 `libutil-tests/data/nars` files and the 4 functional `.nar` files: accept or reject with the right error class (H6, H27).
- **Own vectors.** Add ekabuild-authored vectors for things upstream lacks:
  - the error frame (H13);
  - activity start/stop/result frames;
  - `STDERR_READ` and framed streams (H5);
  - the `AddMultipleToStore` inner 1.16 layout (H7);
  - pre-1.30 `DerivedPath` (H11);
  - legacy `builtOutputs` with basenames (H10).

  Generate them **from the C++ implementation** with a tiny recorder (§2.3), so they are oracles rather than self-fulfilling.

### 2.2 Property tests (proptest)

For every wire type T and every version v in 18..=38 crossed with each feature subset:
- `decode_v(encode_v(t)) == t`.
- `encode_v(decode_v(b)) == b` for the golden `b` (canonical encoding).
- Strictness: a non-zero pad byte, a bool not in {0,1}, a string over its limit, or a truncated frame must give `Err`, never a panic (H4).
- **Version monotonicity:** fields gated by `≥ v` are absent below v. Compare against a table generated from [protocol-and-store.md §2.4](nix-daemon/protocol-and-store.md#24-protocol-minor-version-history-as-gated-in-237-code).
- NAR: `dump(restore(nar)) == nar` for generated canonical trees, and restore rejects unsorted, duplicate, `..` and `/` names.
- Store path computation, nix32, base16/base64 and SRI round-trips. An optional oracle mode calls C++ `nix-store --print-fixed-path` and `nix hash path` on random inputs (in ekabuild CI only).
- ATerm: `parse(print(drv)) == drv`, and `hashDerivationModulo` is stable under input reordering in the JSON form.

snix uses proptest for its `nix-compat` wire types (`snix/nix-compat/Cargo.toml:67`). The design idea is reusable; snix's code is GPL and is not (Decision 11).

### 2.3 Record/replay: numtide nix-wire (MIT, `Copyright (c) 2026 zimbatm`)

**How it records.** `nix-wire-record` is a Unix-socket proxy.
- Socket mode: it interposes on `<store>/var/nix/daemon-socket/socket`.
- Command mode: it wraps `nix-daemon --stdio`, for example as the ssh-ng `remote-program` (`docs/recording-sessions.md:7-20`, `record.rs:1-9`).

**Format `.nixwire`** (`docs/recording-format.md`):
- A 24-byte header: magic `NIXWREC\0`, version 1, epoch in ns.
- Then records of `{offset_ns u64, direction u8 (0 = client→daemon), length u32, data}`.
- Records are not aligned to messages, so readers reassemble the stream.

**Tools:**
- `decode` and `stats`;
- `replay`, which sends the client half and parses replies;
- `script unpack/pack/run`, which converts to and from `.nwscript`. That is a text DSL with handshake and per-op `expect:` assertions (`expect result.narSize: > 0`, `expect error: /not valid/`; `docs/nwscript-format.md:178-210`).

**Limits for conformance use:**
- **Replay is blind.** `replay --compare` counts only failed parses, `STDERR_ERROR`s and version mismatches (`replay.rs:150-225`). It never compares result payloads or stderr streams.
- Replies depend on store state (paths, `registrationTime`, sigs), the store dir, activity IDs (`pid<<32|n`, H14), timestamps and the daemon version string. A raw byte diff is therefore useless without normalisation.
- `Op::from_u64` covers the classic ops (`ops.rs:59-89`). Confirm coverage of 47–50 before relying on it.

**Implemented (2026-12-31), our own recorder (Decision 42 (a)):** `ekabuild-difftest record` and
`replay` (`crates/ekabuild-wire/src/recording.rs`: format `EKAWREC` v1, cut per operation with
our codecs, not nix-wire's raw chunks; `crates/ekabuild-difftest/src/replay.rs`: field-level
comparison with normalisation, the registry `conformance/difftest/divergences.toml`), samples
from `conformance/difftest/replay/record.sh`, checks `replay-control`/`replay-ekabuild`
(concerns 390, 391).

**Use.**
- (a) Depend on `nix-wire` and `nix-wire-recording` as crates, or reuse the format.
- (b) Record corpora from real C++ sessions: `nix build` of hello, `nix develop`, `nix copy` over ssh-ng, `nixos-rebuild build`, `nix-collect-garbage`, `nix flake check`. Do this per client version, *in the reference sandbox of §2.4*, so the store state is reproducible.
- (c) Replay the client half against ekabuild **through the differential harness**, which decodes both reply streams with ekabuild's typed codec and diffs them.
- (d) Check `.nwscript` files in as hand-curated regression tests.

### 2.4 Differential testing harness (`ekabuild-difftest`)

```
            ┌────────── sandbox A ──────────┐    ┌────────── sandbox B ──────────┐
 script ──► │ C++ client → rec-proxy → C++   │    │ C++ client → rec-proxy → ekabuild│
 (bash or   │   nix-daemon (pinned)          │    │   (same config, same seed store)  │
 nwscript)  └──── artefacts A ─────────────┘    └──── artefacts B ─────────────┘
                                   └──────► normalise ► diff ► report / divergences.toml
```

1. **Isolation.** Run each side in its own user and mount namespace (bubblewrap, or a NixOS VM for root mode), with the store bind-mounted at the **same logical path**, for example `/nix/store`, or `/tmp/dt/store` in both. Store hashes depend on `storeDir`, so both sides must use the same one.
   - Seed both from the same closure, imported identically. ekabuild's DB import from `db.sqlite` is itself under test here.
   - Use the same `nix.conf`, the same fixed clock (`SOURCE_DATE_EPOCH`, and `faketime` where possible), and no substituters unless a local `file://` cache is under test.
2. **Driver.** One script, run step by step on both sides in lock-step. Concurrency tests use explicit barriers. Each step records:
   - client argv, exit code, stdout and stderr;
   - the wire transcript (`.nixwire`, via the proxy);
   - wall-clock time.
3. **What is compared.**

   | Artefact | Normalisation | Diff granularity |
   |---|---|---|
   | Wire replies | Decode with the typed codec. Renumber activity IDs in first-seen order. Zero `BuildResult` timings and CPU times, `registrationTime`, `narSize` only where documented as approximate (none). Replace the daemon version string. | Per op: result value, terminal (`LAST`/`ERROR`), error message modulo a regex allow-list |
   | stderr stream | Build the activity tree (type, text, fields, parent). Drop timing-only `Result` progress messages. Keep log lines verbatim. | Tree diff. Ordering is compared within an activity, not across concurrent activities. |
   | Client output | Strip ANSI and replace temp dirs | Line diff, plus exit code (strict) |
   | Store state after each step | `nix path-info --json --all` (from each daemon), dropping `registrationTime` and optionally `signatures`. Store dir listing with modes and mtime, and the NAR hash of every path. The `gcroots`, `profiles` and `temproots` trees. The decompressed `log/drvs/**`. | Set and field diff |
   | Filesystem side effects outside the store | inotify/fanotify log of paths written in the sandbox | Unexpected writes flagged (e.g. ekabuild touching `db/`) |

4. **Divergence registry.** `divergences.toml` lists accepted differences, each with a predicate (op, field, regex) and a rationale citing a Decision or hazard. Examples:
   - single versus double `STDERR_ERROR` before `startWork` (H12);
   - extra `Determinate`-style features;
   - error wording.

   Anything not listed fails.
5. **Scripts.**
   - (a) Port the daemon-relevant upstream functional tests into scripts that need no assertions: the diff *is* the assertion. This doubles their value, because it also catches behaviour upstream never asserted on.
   - (b) Generated scripts: a **stateful random op-sequence generator** (proptest state machine) over a model of the store. It produces `AddToStore`, `QueryPathInfo`, `BuildPaths` on a small derivation universe, `CollectGarbage`, `AddTempRoot` and `AddSignatures` with random trust and versions. It runs against both daemons, then shrinks on divergence. **Implemented (2026-12-30):** `ekabuild-difftest ops` (`crates/ekabuild-difftest/src/ops.rs`, flake app `difftest-ops`), on fresh isolated stores, no client-version or untrusted variants yet; first findings are concerns 272–275.
   - (c) Replayed nix-wire corpora (§2.3).
6. **Running.** Each PR runs a fast tier (about 200 scripts, unprivileged) and nightly runs the random generator for N hours.

**INFERENCE:** this harness will find more real bugs than the upstream suite, because it checks unasserted fields: activity shapes, error-vs-close behaviour, partial `BuildResult`s.

### 2.5 Fuzzing (cargo-fuzz / libFuzzer; also run under `cargo bolero` or AFL++ for CI time-boxing)

| Target | Input | Seeds | Oracle |
|---|---|---|---|
| `nar_restore` | bytes → restore into a tmpfs dirfd | `libutil-tests/data/nars`, `fuzz/data/nars` + `.dict` | No panic. No write outside the root (checked by walking with `openat2(RESOLVE_BENEATH)`). Depth, name and target limits (CVE-2024-45593, GHSA-vh5x). |
| `nar_ingest_cas` | bytes → CAS ingest (chunking) | same | Ingest then materialise gives the same NAR, or a clean rejection |
| `worker_op_server` | bytes after a synthetic handshake at version v with feature set F | nix-wire corpora split per op | No panic or hang. Recoverable errors leave the connection usable. A bounded allocation per declared length (no `Vec::with_capacity(u64)`). |
| `handshake` | the client side of the handshake | `client-handshake-info_*.bin` | Negotiates `min(v)`. Rejects < 1.18 cleanly. |
| `framed_stream` | `FramedSource` chunks | — | Drains to 0 even on error (H5) |
| `aterm_parse` | `.drv` text | `libstore-tests/fuzz/data/derivations` + `.dict`, `data/derivation/**` | Parse then print round-trips. Invariant checks never panic. |
| `narinfo_parse`, `realisation_json`, `derived_path`, `store_path`, `nix_conf` | text | `data/nar-info`, `realisation`, `derived-path`, `fuzz/data/store-paths` | Round-trip, or a clean error |
| `daemon_session` (stateful) | `arbitrary` op sequence against an in-process daemon on a tmp store | — | Invariants: every path reported valid is complete on disk. No path outside the store or state is written. The DB and CAS stay consistent (§5.3 checker). |

- **Implemented (2026-12-31, Decision 42 (a)):** the `fuzz/` cargo-fuzz workspace (24 targets: NAR parse, restore and ingest, ATerm, narinfo, worker requests and sessions, private ops, record streams, every ekacas format, the `CasSync`/`CasStage` codecs). Its seeds are generated by ekabuild's encoders rather than taken from the upstream corpora in the table above (LGPL). How to run it: `docs/fuzzing.md`. Not yet: `handshake` alone, `framed_stream`, `realisation_json`, `derived_path`, `nix_conf`, the stateful `daemon_session`, and differential NAR fuzzing.
- **Differential NAR fuzzing:** feed the same bytes to C++ `nix-store --restore` and to ekabuild, and compare accept/reject. Rejections may be stricter only where a divergence entry is listed.
- Harmonia runs exactly three such targets (`aterm_parse`, `nar_parse`, `protocol_request`; `harmonia/fuzz/README.md`). Upstream fuzzes `parse-derivation`, `store-path`, `parse-dump` and `filter-ansi` (`nix:src/libstore-tests/fuzz/`, `src/libutil-tests/fuzz/`).
- Run every target for 5 min per PR on changed crates and for 1 h nightly. Keep corpora in a separate repo or artefact store. Consider OSS-Fuzz once public.

---

## 3. Builder-contract conformance

### 3.1 Probe derivations

Keep a set of `probe-*.nix` derivations whose builder is a static busybox or a static Rust binary (no stdenv, so it is fast and hermetic). Each writes a JSON **observation** to `$out`. Build every probe under C++ Nix and under ekabuild with identical settings, then diff the JSON with per-field allow-lists. This plugs straight into the §2.4 harness.

| Probe | Observes | Contract source |
|---|---|---|
| `env` | `environ` in **order** (from `/proc/self/environ`) and values | [build-execution §2.4](nix-daemon/build-execution.md#24-builder-environment-exact-in-order-of-assignment): `PATH=/path-not-set`, `HOME=/homeless-shelter`, `NIX_BUILD_TOP=TMPDIR=…=/build`, `NIX_LOG_FD=2`, `TERM=xterm-256color`, `NIX_OUTPUT_CHECKED` for FODs only, `NIX_BUILD_CORES` |
| `env-variants` | The same in structured attrs (`NIX_ATTRS_{SH,JSON}_FILE` only), `passAsFile` (`<name>Path`), `exportReferencesGraph`, `impureEnvVars` for FOD and impure, `__noChroot` | §2.5, §2.6 |
| `fs` | `/` listing, `/build` mode and owner, `/tmp` 01777, `/dev/*` set, the `/dev/fd` symlinks, the `/proc` and `/sys` mounts, `/etc/{passwd,group,hosts}` **byte content**, the FOD-only `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/services` and certs, and the `/bin/sh` target | §3.5 |
| `ids` | uid/gid (1000/100 in the sandbox), supplementary groups (none), `uid-range` mapping, `getpwuid` | §3.8; CVE-2025-53819 lesson |
| `proc` | `personality()` (`ADDR_NO_RANDOMIZE`), `RLIMIT_CORE`, `umask` 022, cwd, `argv[0]`, the session ID (`setsid`), stdin `/dev/null`, stdout/stderr on a **PTY** (`isatty`, termios raw), the open fd set (only 0-2), `no_new_privs` | §2.4 "Process state at exec" |
| `seccomp` | `chmod`, `fchmod`, `fchmodat` and `fchmodat2` with `S_ISUID`/`S_ISGID` give `EPERM`. `{,l,f}{get,set,list}xattr` give `ENOTSUP`. `removexattr` behaviour is recorded. x86/x32 compat syscalls through `int 0x80`. | §3.6 |
| `net` | Interfaces (only `lo`, up), reachability of the abstract socket namespace (`@probe` created on the host must be **invisible**), DNS, and for FODs: network present | §3.7 |
| `ns` | `/proc/self/ns/*` inode distinctness from the host, the cgroup path, `/proc/self/mountinfo` normalised | §3.4 |
| `output` | Build-time references detected, a self-reference in a CA output, `allowedReferences`/`disallowedRequisites` errors, a multi-output partial build, the NAR hash of an output with odd modes (setuid attempt, mtime, xattrs) **after canonicalisation** | §2.7, §4.1, H24 |
| `failure` | Exit 1, a timeout, `max-silent-time`, log-limit, a hash mismatch: the `BuildResult.status` code, the client exit code (100/101/102/104), `keep-failed` dir permissions, the `OutputRejected` wire code (H10) | §1.6, §1.7 |

Probes run in three modes: sandboxed IA, floating CA, and FOD/impure. Each mode runs as root daemon with build users and as unprivileged (`uid-range` where supported). The expected file is **not hand-written**: it is the C++ observation, with divergences listed in `divergences.toml`.

### 3.2 Reproducibility differential (nixpkgs sample)

1. **Sample.**
   - (a) The stdenv bootstrap chain (`stdenv.__bootPackages` stages through `stdenv`).
   - (b) `hello`, `coreutils`, `bash`, `python3`, `perl`.
   - (c) A few large packages: `gcc`, `rustc` (or `cargo`), `linux` (kernel), `firefox-unwrapped` (or `chromium`), and `nixos.iso_minimal` toplevel.
   - (d) Recursive-nix and CA variants: `config.contentAddressedByDefault = true` for the small set.
2. **Protocol.**
   - Build with `--option substitute false` on C++ Nix twice. That is `nix build --rebuild`, which records **intrinsic non-determinism** as baseline set N.
   - Then build once with ekabuild on a fresh store from the same bootstrap tarballs, fetched as FODs.
   - Compare per-output narHash: `ekabuild ≠ cpp ∧ path ∉ N` means a regression.
   - For floating CA, compare the resulting output **paths** too, since they derive from content.
3. **Cost.** The bootstrap plus small set takes about 1–2 h on a 16-core runner. Weekly for the large set. **INFERENCE:** the "known unreproducible" baseline can borrow from `reproducible.nixos.org` for the minimal ISO.
4. **Remote and orchestrated builds.** Run the same comparison with ekabuild dispatching to a second ekabuild executor, and to a C++ `ssh-ng` builder. This also exercises Decision 7's `verified` trust class (two builders must agree on narHash).

---

## 4. Security regression tests

All of these live in the `security` VM suite (§7.1) unless marked. "PoC" says where the attack comes from.

| Advisory | Test | PoC |
|---|---|---|
| CVE-2024-27297 (FOD fd smuggling via abstract socket) | Port `nix:tests/nixos/ca-fd-leak` (`smuggler.c`, `sender.c`) unchanged. Assert the output is unchanged after the smuggler writes. Add a variant with **two concurrent FODs** and one with a host process. | Upstream test (LGPL; reference it, do not vendor) |
| CVE-2024-38531 / CVE-2025-52991 (build-dir chmod, `/tmp` pre-seeding) | Port `tests/nixos/user-sandboxing` (`attacker.c`). Add: pre-create `build-dir/<expected name>` as another user, and assert the build refuses or uses a fresh 0700 parent. | Upstream test plus advisory |
| CVE-2024-45593 (NAR arbitrary write) | Fuzz target `nar_restore` (§2.5). Golden negative NARs with `..`, `/`, absolute symlink-then-file through `AddToStoreNar` and `AddMultipleToStore` as **untrusted**. Assert nothing is written outside staging. | Advisory description |
| CVE-2024-47174 (`builtin:fetchurl` TLS) | VM test with a MITM HTTPS server using a self-signed cert. `builtin:fetchurl` must fail. A netrc credential must never reach a non-TLS URL. | Advisory |
| CVE-2025-46415 (mixed abs/rel unlink during delete) | Builder swaps a subdirectory of its build dir for a symlink to `/etc` (looping, using inotify) while the daemon deletes the build dir after failure. Assert `/etc` is intact. Also a unit test asserting build-tree deletion APIs take `Dir` handles only (a clippy `disallowed_methods` lint). | Advisory plus the joint-disclosure write-up |
| CVE-2025-46416 (fd smuggle to setuid) | Builder hands an fd out through every reachable channel (abstract socket, `/proc/<pid>/fd` of a lingering process, the recursive-nix socket). A host listener must receive nothing. Lingering processes must be dead before registration (cgroup kill check). | Advisory |
| CVE-2025-52992 (no canonicalisation on failure) | Failing build that leaves `0777` files and a setuid attempt with `keep-failed`. Assert kept and failed outputs are not writable by the build user after the build. | Advisory |
| CVE-2025-52993 (chown race) | Builder races a symlink swap at the path the daemon chowns (output, build dir) in a tight loop for N iterations. Assert no file outside is chowned (stat `/etc/shadow` etc. before and after). | Advisory |
| CVE-2025-53819 (builds as root) | `ids` probe (§3.1) run as a **required** check on every platform and config: uid≠0, gid≠0, no supplementary groups | Advisory |
| CVE-2026-39860 (FOD temp copy in chroot via symlink) | FOD builder plants a symlink at every predictable host-side temp name for its own output copy. Assert the daemon never follows it (the target file's mtime is unchanged). | Advisory |
| GHSA-vh5x-56v6-4368 (NAR recursion) | NAR depth 65, 10 000 and 1 000 000 (streamed), plus 256-byte names and 4096-byte targets, via the daemon. Expect a clean error, a daemon that stays alive, and a crash counter that stays unchanged. | Advisory |
| CVE-2026-44029 (abs paths in archives) | `builtin:unpack-channel` with a tarball containing `/abs` and `../` entries | Advisory |
| CVE-2026-64846 (recursive-nix TOCTOU) | The builder-RPC path argument is a symlink swapped mid-call. Assert nothing outside the sandbox is truncated. | Advisory |
| GHSA-jm6c-h95p-6qhj (unsigned `RegisterDrvOutput`) | Untrusted client sends `RegisterDrvOutput` with a forged realisation. Expect a reject, and the realisation is not queryable afterwards. Also a §2.4 differential case. | Advisory / #11393 |
| CVE-2026-110450 (repair overwrite by untrusted) | Untrusted `AddToStoreNar` with `repair=1` over an existing valid path. Expect a reject, and the content hash is unchanged. | Advisory |
| CVE-2026-110453 (peer creds of build users) | A build-user peer connecting to the daemon socket from inside an unsandboxed build gets closed with no bytes (H18). `authorization.nix` port. | Advisory |
| (setuid lesson) | Port `nix:tests/nixos/setuid.nix`: the builder attempts setuid/setgid via `chmod`, `fchmodat2` and `install -m 4755`; the output has no such bits | Upstream test |

**Generic suites from the cross-cutting lessons** (`upstream/nixos-nix-build-sandbox.md` §2):
- (a) a **path-TOCTOU fuzzer**: a builder randomly swaps any directory under `/build` and `$out` for symlinks during every host-side phase (cleanup, canonicalise, copy, register), with a host canary file tree checked afterwards;
- (b) **failure-path parity**: every probe from §3.1 run once in a failing variant;
- (c) the "platform security suite" (uid≠0, no setuid, denied paths, no abstract-socket reachability, peer rejection) as a required CI job.

---

## 5. Coexistence, GC races and crash safety

### 5.1 Coexistence with C++ Nix (Decision 12)

These run in VM or namespace tests, with C++ Nix of the pinned version alongside ekabuild on the same `/nix`.

| Scenario | Expectation |
|---|---|
| Root C++ `nix-store --gc` (`store=local`) while ekabuild ingests via `AddToStoreNar` or holds temp roots for a client connection | ekabuild-protected paths survive. ekabuild writes `temproots/<pid>` under `gc.lock` and answers the GC socket (H15, H29). |
| ekabuild GC while a C++ local-store process holds `temproots/<pid>` and a GC-socket connection | Those paths survive. Stale temproots files (dead pid) are handled the same way as C++. |
| C++ `nix-store --optimise` concurrent with ekabuild materialisation | No corruption. If ekabuild has no `.links`, it must still tolerate `nlink > 1` and `.links/` appearing (H25). Or detect the conflict and refuse (Decision 12, "detect Nix running"). |
| Root C++ with `store = auto` opening the legacy DB stub | Fails cleanly with a clear message, and the stub is unchanged (Decision 2 mitigation) |
| C++ `nix-daemon` already running when ekabuild starts (or the reverse) | Detected. Documented behaviour (refuse, or take over the socket). No dual writers. |
| `flock` interop: big-lock, per-path `.lock`, `tmp-*` dirs (H21, H30) | C++ and ekabuild serialise on the same path. Kill either holder and the other proceeds. |
| GC roots conventions | Roots in `gcroots/`, `profiles/`, `gcroots/auto` indirect roots and runtime roots (`/proc` scan) are honoured. The `gc.sh` and `gc-runtime.sh` logic applies. |

**Race methodology.**
- (a) **Deterministic sync points.** ekabuild implements the same env-gated FIFOs as upstream (`_NIX_TEST_GC_SYNC_1/2`, `nix:src/libstore/gc.cc:415,564`) plus its own (`EKABUILD_TEST_SYNC=<point>:<fifo>`). Tests can then pin interleavings, as `gc-non-blocking.sh` does.
- (b) **Randomised schedules.** Run N iterations with jittered `sleep` injected at the sync points, and gate them under `--ignored` for nightly runs.
- (c) **In-process concurrency.** `loom` or `shuttle` for the lock manager and the temp-root registry.

### 5.2 Crash safety of the CAS and the DB

- **Failpoints.** Use the `fail` crate, compiled in under `--features failpoints`, at every durability boundary:
  - chunk write, chunk fsync, index insert;
  - DB txn commit, rename into `/nix/store`;
  - materialise start and finish;
  - GC mark, sweep, unlink and refcount decrement;
  - output registration.
- **Exhaustive crash-point sweep.** For each scripted workload (ingest a closure, build with three outputs, GC half the store, materialise the cold tier) and **for each failpoint**, run until `panic`/`abort` at hit k, for k in 1..K. Restart, run the **invariant checker**, then rerun the workload to completion.
- **`kill -9` fuzzing.** A real process gets SIGKILL at random times (uniform over the workload duration) for N iterations nightly.
- **Power-loss.** In a VM, use `dm-log-writes` (or `dm-flakey`) under the store FS. Replay the write log to every flush or FUA point and run the checker. That catches missing fsyncs, which SIGKILL cannot. Use ext4 and xfs, the FS matrix of upstream `fsync.nix`. **INFERENCE:** btrfs and zfs are best effort.
- **I/O faults.** `ENOSPC` from a small loop-mounted FS, `EIO` from `dm-error` on a range, `EINTR` and short writes from an `LD_PRELOAD` shim or failpoints. Expect a clean client error, no valid-but-incomplete path, and recovery after space is freed.
- **Invariant checker** (`ekabuild check --deep`, also run after every functional-test run):
  1. Every valid path exists, and its NAR hash equals the recorded narHash.
  2. No `/nix/store` entry without a DB row exists except `tmp-*` staging (H30).
  3. Every referenced chunk or blob exists. Refcounts equal the recount. Orphans are allowed but must be reported, and GC must collect them.
  4. References are closed (every reference of a valid path is valid).
  5. Realisations point to valid paths.
  6. Temp and staging dirs are cleaned on restart.
  7. The DB `PRAGMA integrity_check` (or the equivalent for the chosen engine) passes.

---

## 6. Performance regression benchmarks

All macro benchmarks report **ratio to C++ nix-daemon on the same host and run**, plus absolute values. The ratio cancels runner noise.

| Benchmark | Workload | Metrics |
|---|---|---|
| Eval-heavy daemon load | `nix-instantiate`/`nix eval .#nixosConfigurations.x.config.system.build.toplevel.drvPath` against the daemon, with a cold and a warm store. `nix-env -qaP --drv-path` over a pinned nixpkgs (upstream's metric job uses `nixpkgs-regression` with `dummy://`, `nix:packaging/hydra.nix:446`; use `daemon` here). | Wall time. Ops/s and p50/p99 per opcode (from `nix-wire-stats`). Daemon RSS and CPU. Cf. [eval-store-load.md](eval-store-load.md). |
| Connection churn | 10k connect, handshake, `SetOptions`, `IsValidPath`, close; 64 concurrent clients | Connections/s, p99 handshake latency |
| `nix copy` | Closure of the NixOS toplevel (~1.5k paths): from `file://` cache to the daemon, daemon to `ssh-ng://`, and the reverse. `AddMultipleToStore` vs per-path. | MB/s, total time, peak RSS |
| Substitution | Same closure from a local HTTP cache (nginx static, and ekapkgs-serve or harmonia castore): NAR versus chunk-aware path; cold and warm | Bytes fetched, time, CPU |
| **Update delta** (Decision 3) | Gen N present, then substitute gen N+1 for the real channel bumps in [dedup-results.md](experiments/dedup-results.md#update-deltas-what-an-update-costs-when-the-previous-generation-is-present) | **Bytes transferred** (target: about whole-file-dedup volume, ~31 MiB vs ~220 MiB), time to a runnable system, materialisation time (`experiments/materialise-bench`) |
| GC | 50k paths and 1k roots: full GC, `--max-freed 1G`, GC concurrent with a build (blocking time) | Time, paths/s, build stall time |
| Build scheduler overhead | 10k trivial derivations (`echo > $out`) with `-j64`; a deep chain of 1k | Time minus the sum of builder time; per-drv overhead |
| Materialise and cold-tier | Restore a cold previous generation | Time, IOPS, bytes read |
| Micro (criterion) | NAR parse and dump, reference scanning, nix32, ATerm parse, wire codec, chunker | ns/op, MB/s |

- **Infrastructure.** Run on a dedicated bare-metal runner with pinned CPU governor and isolated cores. Use criterion for micro benchmarks, plus `github-action-benchmark`, `bencher`, or a JSON series in a `perf-data` branch.
- **Alerts.** Flag a PR at >5% micro regression or >10% macro ratio regression, with three-run confirmation. Harmonia has a comparable `harmonia-bench` (`closure_download`, `nar_restore`, `ref_scan`, `store_path`).

---

## 7. Infrastructure

### 7.1 Repo layout and NixOS VM tests

```
conformance/
  upstream/            §1.8 overlay (LGPL notice), expectations.toml, shim
  golden/              §2.1 tests (read $NIX_UPSTREAM_SRC); own-vectors/ (MIT, generated from C++)
  difftest/            §2.4 harness crate, scripts/, corpora/ (nixwire), divergences.toml
  probes/              §3.1 probe derivations + static probe binary
  fuzz/                §2.5 cargo-fuzz targets
nix/tests/             NixOS VM tests (runNixOSTest), one file per area:
  functional-{user,trusted,root,unprivileged}.nix   upstream suite on NixOS with services.ekabuild
  remote-builds{,-ssh-ng}.nix                     ekabuild⇄C++ in both directions, × client matrix
  security/{ca-fd-leak,user-sandboxing,setuid,toctou,…}.nix
  coexistence.nix, crash-power-loss.nix, gc.nix, substitution.nix, mesh.nix (orchestrator: Decisions 6-9)
  repro.nix            §3.2 (heavy; scheduled)
```

- The VM tests use `services.ekabuild` with `nix.enable = false` (or `nix.package` limited to the client).
- `nix.settings.store = "daemon"` covers the Decision 2 hazard.
- Upstream VM test files are LGPL. Either import them from the pinned source with module overrides, which keeps them unmodified (preferred, as in `tests/nixos/default.nix:50-66`), or rewrite.

### 7.2 CI matrix

| Axis | Values |
|---|---|
| C++ client | **Floor-ish:** 2.18 (upstream's own oldest VM-tested; `nixpkgs-23-11`). **Stable:** `nixVersions.stable`. **Latest:** `nixVersions.latest`. **Pin:** the release tag used by the overlay. **git:** master, nightly and allowed to fail. **Determinate Nix client** (open-source CLI from DeterminateSystems/nix-src; exercises its negotiated features, per Decision 1). **Optional:** 2.13 (`tests/nixos/default.nix:78-91`) and 2.3 if still buildable from an old nixpkgs pin. |
| Protocol versions not covered by a real client | Synthetic `.nwscript` sessions with `protocol: 1.18`, 1.21, 1.25, … and every gate in the §2.4 table of protocol-and-store.md, through the differential harness against the C++ daemon |
| Daemon mode | unprivileged (build sandbox) / root with sandbox / `uid-range` / `--stdio` |
| Kernel | NixOS VM default plus one LTS (Landlock ≥ 6.12 versus older, for CVE-2026-39860-style mitigations) |
| Arch | x86_64-linux (required), aarch64-linux (nightly; seccomp arch differences) |

**INFERENCE (verify against each tag's `worker-protocol.hh`):** client protocol versions are roughly as follows.
- Nix 2.3 is 1.21.
- 2.4–2.12 are 1.32–1.34.
- 2.13–2.19 are 1.35.
- 2.20–2.3x are 1.37.
- Feature negotiation (1.38) arrived in the 2.3x series.

No maintained client speaks 1.18–1.20, so the README's "1.18 floor" can only be tested synthetically. The difftest log should record the negotiated version for every client in the matrix, so this table becomes a CI artefact rather than an inference.

**Tiers:**
- **per-PR**, about 20 min: unit, golden, proptest, short fuzz, difftest fast tier, upstream functional subset (unprivileged), probes (unprivileged);
- **merge queue:** adds `functional-root` VM, `security/*`, `remote-builds` × {pin, stable};
- **nightly:** full client matrix, long fuzz, random difftest, crash sweep, power-loss, perf;
- **weekly:** repro sample, upstream pin bump PR.

### 7.3 Pinning the upstream suite

- One flake input, `nix-upstream` (pinned release tag, `flake = true`), serves several purposes:
  - (a) the C++ client and reference daemon;
  - (b) `nix-functional-tests` with `test-daemon` overridden;
  - (c) `NIX_UPSTREAM_SRC` for golden data and fuzz seeds;
  - (d) the VM test modules.
- `nix-upstream-prev` keeps the previous release for one cycle. The bump job (§1.8.6) updates both and opens a PR with the expectation diff.
- Never point at master in gating jobs.

### 7.4 How harmonia and snix test their daemons

- **Harmonia** (dual EUPL-1.2/MIT per file headers):
  - It reads upstream golden data via a pinned `nix` input and `NIX_UPSTREAM_SRC` (`harmonia/flake.nix:8-10`, `nix/packages.nix:130`, `harmonia-protocol/tests/wire_upstream/*.rs` covering build_result, content_address, derived_path, drv_output, realisation, store_path and valid_path_info).
  - `harmonia-store-remote/tests/nix_daemon.rs` runs its **client** against a real C++ `nix-daemon`. It caught a desync bug (#954): trailing `1`s left unread, found only by reusing the connection.
  - Daemon unit tests use C++ `nix-store --init` and `nix copy` as fixtures (`harmonia-daemon/src/tests/sqlite_nix_store.rs`).
  - Four VM tests: `basic`, `gc`, `ca-derivations`, `chroot-store` (`nix/tests/`).
  - Three fuzz targets, plus criterion benches.
  - **It does not run upstream's functional suite.** Lesson: always test connection *reuse* (the §2.4 random sequences do).
- **snix** (GPL; ideas only):
  - It has `proptest` codecs in `nix-compat` and NAR/derivation fixtures (`snix/nix-compat/src/{nar,derivation}/tests`).
  - Its daemon is tested with three `runInLinuxVM` scenarios. A C++ client talks to the snix daemon through a `local-overlay://` store with the snix daemon as lower store (`snix/cli/nix-daemon/tests/default.nix`). Only `nixstoreQr` and `pathInfo` are CI targets; `shell` is documented as not working.
  - It does not run the upstream functional suite either.

  **INFERENCE:** running upstream's suite plus a differential harness would make ekabuild the most thoroughly cross-checked reimplementation.

---

## 8. Phased plan

| Phase | Deliverable | Exit criterion | Depends on |
|---|---|---|---|
| **0. Scaffolding** (before the daemon serves anything) | `nix-upstream` pin. Control run of the overlay against the C++ daemon through the shim (§1.8.3). Runner with `expectations.toml`. | Control run is green: every failure is explained by the environment or excluded | — |
| **1. Codecs** | Golden vector crate (§2.1) with the coverage gate. Proptest round-trips (§2.2). Fuzz targets for NAR, ATerm and the op decoder (§2.5). | All upstream `.bin` and `.drv` files are claimed and passing. 24 h fuzz clean. | wire and format crates |
| **2. Differential harness** | Namespace sandboxes, recording proxy (nix-wire crates), typed normaliser, `divergences.toml`, 30 hand scripts (handshake per version, path-info, add-to-store, build simple, error paths). Synthetic old-protocol `.nwscript`s. | ekabuild passes the fast tier for read-only ops plus `AddToStore*` | Phase 1 and a minimal daemon |
| **3. Upstream functional subset** | Run against ekabuild in the unprivileged profile, starting from the about 40 store-op tests (`add`, `dependencies`, `simple`, `path-info`, `referrers` via the daemon, `export`, `nix-copy-*`, `signing`, `binary-cache`), expanding as features land | Monotonic: a test that passes cannot regress (unexpected-fail gates the PR) | Phase 2, test profile, `clearStore` override |
| **4. Builder contract** | Probes (§3.1) in difftest. `build*.sh`, `structured-attrs`, `pass-as-file`, `check*`, `timeout`, `linux-sandbox` (re-targeted). Recorded corpora from real `nix build`/`nix develop` sessions. | Probe diff is empty modulo the registry | build executor |
| **5. VM tests** | `functional-{user,trusted,root}` with `services.ekabuild`, `authorization`, `remote-builds{,-ssh-ng}` × client matrix, `nix-copy*`, security ports (`ca-fd-leak`, `user-sandboxing`, `setuid`) plus new §4 tests | All §4 rows implemented and green. Required in the merge queue. | sandbox, `--stdio` |
| **6. CA/dyn-drv, coexistence, crash** | `ca/*`, `dyn-drv/*`, `nix-ninja` VM. §5.1 coexistence VM. §5.2 failpoint sweep, kill -9 loop, dm-log-writes. | Invariant checker clean after 10k crash iterations | CAS, GC, realisations |
| **7. Performance and reproducibility** | §6 benches on a dedicated runner. §3.2 repro sample. Update-delta benchmark tied to Decision 3 targets. | Baselines recorded. Alerts live. Repro diff empty outside set N. | substitution, orchestrator |
| **Ongoing** | Weekly pin-bump PRs. Every new upstream advisory gets a §4 row within one release. Every ekabuild bug found in the field gets a difftest script or `.nwscript`. | — | — |

**First concrete steps:**
1. Add `nix-upstream` as a flake input.
2. Write the `shim/bin/nix` and `overrides.sh` (~100 lines) and get the control run green.
3. Write `golden/` against `worker-protocol/*.bin`.
4. Stand up `difftest` with a single scenario: handshake at 1.18, 1.21, 1.32, 1.35, 1.37 and 1.38 with features.

---

## Appendix: key source locations

- Upstream harness: `nix:tests/functional/{common.sh,common/{vars,init,functions,paths}.sh,meson.build,package.nix}`; `nix:packaging/hydra.nix:22-29,473-485`; `nix:tests/nixos/{default.nix,functional/common.nix}`; `nix:doc/manual/source/development/testing.md:165-316`.
- Golden data: `nix:src/libstore-tests/data/**`, `nix:src/libutil-tests/data/nars/`, `nix:src/libstore-test-support/include/nix/store/tests/protocol.hh`, fuzz seeds `nix:src/{libstore,libutil}-tests/fuzz/data/`.
- Security PoCs: `nix:tests/nixos/{ca-fd-leak,user-sandboxing,setuid.nix}`.
- nix-wire: `docs/{recording-format,nwscript-format,recording-sessions}.md`, `crates/nix-wire-tools/src/bin/{record,replay}.rs`, `crates/nix-wire/src/ops.rs`; MIT `LICENSE`.
- Harmonia: `harmonia-protocol/tests/wire_upstream/`, `harmonia-store-remote/tests/nix_daemon.rs`, `nix/tests/*.nix`, `fuzz/`, `harmonia-bench/`.
- snix: `snix/cli/nix-daemon/tests/default.nix`, `snix/nix-compat/Cargo.toml:67`.
