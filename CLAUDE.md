# ekabuild

High-level orientation for any coding agent: `AGENTS.md`.

A Rust (MIT OR Apache-2.0), Linux-first replacement for `nix-daemon`, with a block
content-addressed store. Design and decisions live in `research/`; start with
`research/architecture-roadmap.md` and the Decisions in `research/README.md`.

## Layout

- `crates/ekabuild-core`: nix32, hashes, store paths, content addresses (upstream-exact).
- `crates/ekacas`: CAS object model (BLAKE3 blobs, `directory.v1`, FastCDC params).
- `crates/ekabuild-wire`: worker, common and serve protocol codecs.
- Other crates are placeholders for later milestones (see the roadmap).

## Build and check

The workspace builds **offline** from the local cargo cache; do not add dependencies
that are not already cached without asking. Every change must pass:

```sh
scripts/check.sh   # cargo fmt --check, clippy -D warnings, tests (offline)
```

It uses the ekapkgs-cli dev shell when that opens offline, otherwise a stable
1.98 toolchain and gcc wrapper already in `/nix/store` (the dev shell's nightly
can be garbage-collected). Run `cargo fmt --all` before it. Agents running in
parallel in this tree should share `target/` rather than per-agent target dirs (disk),
but a separate git worktree must use its own `CARGO_TARGET_DIR` and delete it after:
test binaries bake in `CARGO_MANIFEST_DIR`, so sharing `target/` across checkouts leaves
stale binaries pointing at the other checkout.

The flake is built on `ekapkgs.lib.mkFlake` (packages, `nix develop`, `nix fmt`,
`nixosModules`); the test outputs (checks, apps, `vmTests`, `lib.conformance`) keep
using nixpkgs and the pinned upstream Nix through its `extra` outputs. The first
`nix develop` or `nix build .#ekabuild` needs ekapkgs' binary cache
(`--option extra-substituters https://ekala-corepkgs.cachix.org --option
extra-trusted-public-keys ekala-corepkgs.cachix.org-1:DcZV+vegWoEzacbSdXFXU4S7728C0eS9RfGpKeyHd6w=`);
after that it works offline. Outside a dev shell, use a
`/nix/store/*-gcc-wrapper-15*/bin` whose `gcc -dumpmachine` is the host triple as the C
compiler and linker for `-sys` crates (`CC`, `CARGO_TARGET_<TRIPLE>_LINKER`; the store
also holds i686 and bootstrap wrappers that don't link x86_64). `scripts/check.sh` picks
one that links a test program, times out the dev-shell probe, and without `../nix` uses
the flake lock's `nix-upstream` source if it is in `/nix/store`. If `git` is not on `PATH`, use
`$(ls -d /nix/store/*-git-2*/bin/git | head -1)`.

## Upstream functional tests (conformance)

Upstream Nix's functional test suite (same pin as `$EKABUILD_NIX_SRC`) runs against a
daemon behind `conformance/upstream/shim.nix`, with `conformance/upstream/overrides.sh`
sourced after `common/functions.sh` (`startDaemon` kills a daemon that never makes its
socket; `doClearStore` stops the daemon, wipes store, state and ekabuild state, then
restarts it). Wiring is in `nix/conformance.nix`; `nix/package.nix` is the workspace
package (`packages.<system>.ekabuild`). Two checks, each needing network (substitutes
from cache.nixos.org, vendors crates) and a few minutes:

```sh
# Control: the C++ daemon of the pin. Must stay green; validates the harness.
nix build .#checks.x86_64-linux.conformance-control --builders '' -L
# ekabuildd (shim: `nix daemon`/`nix-daemon` -> `ekabuildd --coexistence isolated`).
nix build .#checks.x86_64-linux.conformance-ekabuild --builders '' -L
```

Each check builds `<check>.testlog` (the suite; test failures don't fail it; `$out`
holds meson's `testlog.json` and `testlog.txt`) and then gates it with
`ekabuild-conformance compare <testlog.json> conformance/upstream/expectations.toml`,
which reports unexpected failures, passes and skips (skip reasons must match), and new
or missing tests, and exits 1 on any. To inspect a run, build the log alone, e.g.
`nix build .#checks.x86_64-linux.conformance-ekabuild.testlog --builders '' -o result-log`,
then `cargo run -p ekabuild-conformance -- compare result-log/testlog.json
conformance/upstream/expectations.toml`. `ekabuild-conformance seed <testlog.json>
[<old expectations>]` prints fresh `[suite]` tables (keeping `xfail` reasons).
New files must be `git add`ed (or `git add -N`) before the flake sees them.

Control baseline: 218 pass, 26 skip, 0 fail. Per-test timeout is 600 s (nixpkgs' meson
hook disables timeouts; `nix/conformance.nix` restores them).

**A subset** (one test or a few, not the whole suite): `conformance/run.sh` (or
`nix run .#conformance --`) takes `suite/name` or `name` selectors (meson globs allowed),
runs only those against ekabuildd (`--control`: the C++ daemon) and gates the tests
that ran on `expectations.toml`:

```sh
conformance/run.sh main/simple ca/build    # ekabuildd from this checkout (--impure)
conformance/run.sh --control 'gc*'         # C++ daemon
NIX_BUILD_ARGS=--rebuild conformance/run.sh --print-log main/simple   # rerun, print log
```

It builds `self.lib.conformance { system; backend; tests; }` from `nix/conformance.nix`,
so ekabuildd is the flake package. Meson selects by name (and by suite when every
selector names one), so it may run a small superset. Results are in
`result-conformance/report.txt` and `result-conformance-testlog/testlog.txt`.

**Differential builds** (`crates/ekabuild-difftest`, m3-design §8 item 5): the probes in
`conformance/difftest/default.nix` are instantiated with the pinned C++ client and built
on two isolated daemons in turn (same store path), over the worker protocol. The tool
compares `BuildResult`s, output path infos and NAR hashes. Until M3, ekabuildd reports
every probe `unsupported` (exit 0; `--strict` makes that fail).

```sh
nix run .#difftest                          # C++ vs ekabuildd (flake package)
nix run .#difftest -- --candidate cpp       # harness self-check, C++ vs C++
nix run .#difftest -- --ekabuildd $PWD/target/debug/ekabuildd --probe trivial --keep
nix build .#checks.x86_64-linux.difftest-control --builders '' -L   # in the sandbox
```

Random operation sequences (`crates/ekabuild-difftest/src/ops.rs`): proptest generates
worker-op sequences (adds, queries, roots, GC, optimise, verify, signatures, small FOD
builds), runs each on both daemons on a fresh store and compares step by step; a
divergence is shrunk and printed as JSON for `--replay FILE`. About 1 s per case with
ekabuildd (default 64 cases); `--candidate cpp` is the self-check, `--exact-errors` also
compares messages (ANSI-only differences stay notes):

```sh
nix run .#difftest-ops -- --cases 300 --seed 7
target/debug/ekabuild-difftest ops --nix-bin DIR --ekabuildd target/debug/ekabuildd --shell $(command -v bash)
```

Protocol record/replay (Decision 42 (a); `crates/ekabuild-wire/src/recording.rs`,
`crates/ekabuild-difftest/src/replay.rs`, concern 390): `ekabuild-difftest record` is a
transparent proxy that writes every client connection, cut per worker op with our codecs,
to a `.ekwrec` recording. `replay` replays recordings on a fresh daemon at the recording's
store dir (ops of concurrent sessions in recorded order, client bytes unchanged) and
compares every answer field by field (`end`, `error.msg`, `result.*`, `stderr.activities`,
`stderr.log`, `trailing.*`, `nar.*`; the daemon version string, registration and build
times, activity ids, progress results and PIDs in paths are normalised). A difference not
accepted by `conformance/difftest/divergences.toml` (op, field, concern; optionally per
backend, `strip-ansi`, or text the values must contain) is an unknown divergence: exit 1.
The samples in `conformance/difftest/replay/recordings/` are stock `nix` sessions (add,
build, copy, gc scenarios next to them) recorded against the pinned C++ daemon by
`record.sh` on the store `/tmp/ekb-replay/store`; re-record after changing a scenario or
the pin, and keep `--backend cpp` clean. Never point `--upstream` at the host's daemon.

```sh
nix run .#difftest-replay                      # the samples on ekabuildd
nix run .#difftest-replay -- --backend cpp     # harness self-check: no difference at all
nix build .#checks.x86_64-linux.replay-ekabuild --builders '' -L   # and replay-control
DIFFTEST=target/debug/ekabuild-difftest NIX_BIN=DIR conformance/difftest/replay/record.sh [add …]
target/debug/ekabuild-difftest record --listen DIR/rec.sock --upstream DIR/socket \
  --store-dir DIR/store --out s.ekwrec      # standalone proxy, until SIGINT or --sessions N
target/debug/ekabuild-difftest replay s.ekwrec --backend ekabuild --nix-bin DIR --ekabuildd target/debug/ekabuildd
```

The full nixpkgs, FOD and stdenv runs, and how to read them, are in `docs/difftest-runbook.md`
(run on a large machine). Real nixpkgs (network; both daemons in turn on fresh relocated stores with logical
`/nix/store`, `sandbox = true` without fallback): `nix run .#difftest-nixpkgs`
(`conformance/difftest/nixpkgs-sample.nix`: inputs substituted, the sample built) and
`nix run .#difftest-stdenv` (`nixpkgs-stdenv.nix` with `--chain`: the whole closure of
`stdenv` and `hello`, from the bootstrap tools on, is built; only fixed outputs are
substituted; every derivation is compared, differences list their differing inputs).
The chain (616 derivations, 460 built, from the hex0 seed via mes/tinycc) takes
about 1 h 45 min per daemon at its defaults `--max-jobs 2 --cores 6` and ~10 GB
under `--work`; `--keep` then `--reuse` resumes an interrupted run on the kept stores. Add `--check-mismatches` (the C++ daemon rebuilds each
difference with `--check`: upstream non-determinism vs ekabuild divergence) and
`--cache-hashes` (cache.nixos.org's narHash). See concern 99.

**NixOS module and VM tests** (`nix/module.nix`, `nixosModules.default`):
`nix build .#checks.x86_64-linux.vm-module --builders '' -L` boots `services.ekabuild`
(isolated, VM-local store) and drives it with the C++ client (needs KVM, about a minute).
`checks.*.module-owner-units` evaluates owner mode next to `nix.enable`.
`vmTests.<system>.m3-builds` is the M3 skeleton; only its driver is a check until
ekabuildd builds.

## Release-readiness tests (M7b, docs/release-readiness.md)

- `nix build .#checks.x86_64-linux.vm-owner -L`: owner mode on a real `/nix/store`,
  takeover from and rollback to the C++ daemon (the dev-machine rollback guide).
- `conformance/upgrade/run.sh`: old releases (built from their commits) upgrade one
  store to HEAD.
- `nix run .#soak -- --hours H --out DIR` (`--smoke` without the channel fixture): the
  soak. Never start the 7-day run (`--hours 168`) unasked.

## Conventions

- Match upstream Nix exactly where behaviour is observable on the wire or on disk, and
  cite the upstream file (`nix:src/libstore/…`) in doc comments.
- Upstream golden data (LGPL-2.1) is **read at test time** from `$EKABUILD_NIX_SRC`
  (default: sibling checkout `../nix`, pinned at 2.37.0 `2984107c`; `scripts/check.sh`
  falls back to the pinned source in `/nix/store`). Never copy it
  into this repo.
- No `unsafe` (workspace lint), except Decision 24: fd inheritance (socket activation, fence fd, `SCM_RIGHTS`) and sandbox-helper syscalls (`unshare`, `personality`, seccomp install; only in the single-threaded helper) in the single crate `ekabuild-sys`, with `SAFETY` comments. `unwrap`/`expect` are only allowed in tests.
- Upstream reference checkouts: `../nix`, `../casita`, `../ekapkgs-cli`.
