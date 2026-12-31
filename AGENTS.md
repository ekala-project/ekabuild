# AGENTS.md

A short orientation for coding agents working on ekabuild. For build and test commands in
detail, read [CLAUDE.md](CLAUDE.md); for the current state, read [docs/status.md](docs/status.md).

## What this is

ekabuild is a Rust replacement for the Nix build daemon (`nix-daemon`), MIT OR Apache-2.0,
Linux first. It speaks the upstream worker protocol, so stock Nix clients (2.18–2.37) use it
unchanged. It adds:

- **A block content-addressed store (CAS)** beside `/nix/store`: BLAKE3 blobs, FastCDC chunks,
  packs, manifests, byte deltas. It exists for cheap updates and transfers (a weekly channel
  bump moves ~8× fewer bytes than NARs). **`/nix/store` stays authoritative and must behave
  exactly as upstream**; the CAS is a duplicated state directory, never a replacement.
- **An unprivileged daemon** (user `ekabuild`) with its own namespace sandbox, per-build
  subuids, seccomp, Landlock (opt-in) and `pasta` networking for fixed-output builds.
- **One daemon-wide scheduler**, plus remote builders, iroh peers and leases.

## Current phase: beta (correctness and parity only)

Decision 39: until ekabuildd has initial parity with `nix-daemon`, work only on correctness:
- upstream conformance;
- byte-identical builds;
- durability, isolation;
- compatibility with real clients and tools.

Benchmarks, tuning and new features are deferred. The parity triage and exit criteria are in
[docs/beta-parity.md](docs/beta-parity.md).

## Where things are

| Path | What |
|---|---|
| `crates/ekabuild-core` | Nix primitives exact to upstream: nix32, hashes, store paths, derivations |
| `crates/ekacas` | CAS object model and formats (`FORMATS.md`) |
| `crates/ekabuild-wire` | Worker, serve and private protocol codecs |
| `crates/ekabuild-store`, `-db`, `-gc`, `-subst` | Store, metadata DB, GC and roots, substitution (HTTP, S3, stores, CAS) |
| `crates/ekabuild-build`, `-sandbox`, `-builtins` | Builds, the sandbox helper, `builtin:` builders |
| `crates/ekabuild-sched`, `-peer` | Scheduler and placement, remote executors and peers |
| `crates/ekabuild-sys` | The only crate allowed `unsafe` (fd passing, sandbox syscalls) |
| `crates/ekabuildd`, `ekabuild-cli` | The daemon, and the `ekabuild` command |
| `crates/ekabuild-difftest`, `-conformance`, `-bench` | Test and benchmark tools |
| `nix/` | NixOS module (`services.ekabuild`), user unit, AppArmor profile, VM tests |
| `conformance/` | Upstream suite harness, difftest probes and samples, soak, benches |
| `research/README.md` | **Decisions 1–42: authoritative**. Read the relevant ones before design changes |
| `research/architecture-roadmap.md` | Architecture and milestones M0–M7 |
| `docs/concerns.md` | Log of every issue and divergence (~260 rows). Append new findings here |
| `docs/release-readiness.md` | Soak, owner-mode takeover and rollback, the dev-machine guide |

## Working rules

- **Match upstream exactly** where behaviour is observable: on the wire, in client output, on
  disk, and in setting semantics. Cite the upstream file (`nix:src/libstore/…`) in doc comments.
  The reference checkout is `../nix` at the pin (2.37.0, `2984107c`). When a brief and upstream
  disagree, follow upstream and say so.
- **Never copy upstream test data** (LGPL) into the repo. It is read at test time from
  `$EKABUILD_NIX_SRC`.
- **No `unsafe`** outside `ekabuild-sys`, and only within Decision 24's scope. No
  `unwrap`/`expect` outside tests.
- **No new dependencies** without approval. The workspace builds offline from the local cargo
  cache.
- **Never touch the host's Nix:**
  - no writes to `/nix/var/nix` or the host `/nix/store` outside Nix builds;
  - no connections to the host `nix-daemon` socket;
  - open Nix's `db.sqlite` read-only only.

  Tests use temporary relocated stores or VMs.
- **Don't edit host system config**, such as `/etc/subuid`.
- **Processes:** never kill with `pgrep -f`/`pkill -f` patterns that can match your own shell.
  Anchor them with `^`.
- **Disk:** clean up scratch dirs, `--keep` stores and `result*` links you create. Keep at least
  40 GB free.
- **Record what you find:** a new concern row in `docs/concerns.md` (check the highest number
  right before appending), and update `docs/beta-parity.md` when a parity item changes.
- **Changelog:** every change that adds or changes a feature adds a blurb to
  [CHANGELOG.md](CHANGELOG.md) under **Unreleased**, in the same change: what it adds and how
  to use it (setting or command), with the concern or Decision number. Upstream-parity fixes
  go under **Base**.
- **Don't push**, and never send anything to external projects or services without the user's
  approval of the exact text.

## Gates before a change is done

1. `scripts/check.sh`: fmt, clippy `-D warnings` and all workspace tests (offline).
2. If daemon behaviour changed: the upstream functional suite,
   `nix build .#checks.x86_64-linux.conformance-ekabuild --builders '' -L`. It must match
   `conformance/upstream/expectations.toml`: 224 pass, 26 skip, 3 inherent xfails.
3. If builds or the sandbox changed: `nix run .#difftest`, plus `-- --sandbox`. Must be all
   `same`.
4. If `nix/` or owner mode changed: the relevant VM checks (`vm-module`, `vm-owner`,
   `vm-owner-tooling`, `vm-uid-isolation`, …). Run one at a time.

Larger differential runs (the nixpkgs sample and the stdenv chain) are in
[docs/difftest-runbook.md](docs/difftest-runbook.md).

## Agents working in parallel

- Several agents may share this tree and its `target/` directory. A separate git worktree must
  use its own `CARGO_TARGET_DIR` and delete it afterwards.
- Don't revert or reformat others' uncommitted changes.
- New files must be `git add -N`'d before the flake can see them.
- Commit only when asked.
- **No model attribution** in commit messages or PR descriptions: no `Co-Authored-By:` lines for
  an AI model and no "Generated with …" footers.
