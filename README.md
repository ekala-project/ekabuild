# ekabuild

ekabuild is a Rust replacement for the Nix build daemon (`nix-daemon`), Linux first. It
speaks the upstream worker protocol, so unmodified Nix clients (2.18 to 2.37) talk to it as
they would to the C++ daemon. Where behaviour is observable (on the wire, in client output,
in `/nix/store` and in setting semantics) it matches upstream Nix 2.37. Where it still
differs, and why, is listed in [DIFFERENCES.md](DIFFERENCES.md).

It adds:

- **An unprivileged daemon.** ekabuildd runs as its own user with a namespace sandbox,
  per-build subordinate uids, seccomp, optional Landlock and `pasta` networking for
  fixed-output builds.
- **A block content-addressed store (CAS)** beside `/nix/store`: BLAKE3 blobs, FastCDC
  chunks, packs, manifests and byte deltas. It makes updates and transfers cheap. `/nix/store`
  stays authoritative and behaves as upstream's; the CAS is extra state, never a replacement.
- **One daemon-wide scheduler** for local builds, remote builders and iroh peers.

## Status

**Beta: correctness and parity work.** Until ekabuildd reaches initial parity with
`nix-daemon`, work is limited to correctness: upstream conformance, byte-identical builds,
durability, isolation and client compatibility. Benchmarks and new features wait.
[docs/beta-parity.md](docs/beta-parity.md) defines the beta and triages every open issue;
[docs/status.md](docs/status.md) has the current state and measured numbers.

ekabuild has not been run outside VMs yet. A 7-day VM soak has to pass before the first
dev-machine trial ([docs/release-readiness.md](docs/release-readiness.md)). Do not use it on
a machine you depend on.

What works today, with evidence in [docs/status.md](docs/status.md):

- **Drop-in daemon.** Upstream Nix's functional test suite passes against ekabuildd except
  three documented tests that drive the C++ local store directly (224 pass, and 26 skips,
  the same as the C++ control run's; [`expectations.toml`](conformance/upstream/expectations.toml)).
  Clients 2.18 to 2.37 are tested.
- **Identical builds.** Differential builds against the C++ daemon give identical outputs for
  the probe corpus with and without the sandbox; on a nixpkgs sample and the stdenv
  bootstrap chain the only differences come from upstream non-determinism.
- **NixOS module** (`services.ekabuild`): `isolated` mode (a private store next to C++ Nix)
  and `owner` mode (takes over `/nix/store`, fences C++ Nix out, with rollback to it).
- **Remote builds** (ssh, ssh-ng, other ekabuildd instances), with signed imports by default.
- **CAS transfers** (ekabuild-only, opt-in): CAS substitution and serving, with deltas. A
  weekly nixpkgs channel bump moves about 8× fewer bytes than NARs.

## Trying it

In a NixOS VM, import the flake's NixOS module (`nixosModules.default`) and enable it. The
`vm-module` check (`nix/tests/module.nix`) does this with ekabuildd as the only daemon and a
private store:

```nix
nix.enable = false;   # ekabuildd takes nix-daemon's socket here; to run it beside C++ Nix,
                      # keep nix.enable and give services.ekabuild its own socketPath
services.ekabuild = {
  enable = true;
  coexistence = "isolated";   # the default: a private store
  storeDir = "/ekabuild/store";
  stateDir = "/ekabuild/var/nix";
  logDir = "/ekabuild/var/log/nix";
  settings.trusted-users = [ "root" ];
};
```

ekabuildd listens on the standard daemon socket; a stock Nix client uses it with
`NIX_REMOTE=daemon NIX_STORE_DIR=/ekabuild/store NIX_STATE_DIR=/ekabuild/var/nix`.

Owner mode, the takeover of an existing `/nix/store` and the rollback to the C++ daemon are
described step by step in
[docs/release-readiness.md §4](docs/release-readiness.md#4-rollback-guide-dev-machine); the
`vm-owner` check rehearses them.

## Building and testing

```sh
nix build .#ekabuild        # the workspace package
nix develop                 # a shell with the Rust toolchain
scripts/check.sh            # fmt, clippy -D warnings, all workspace tests (offline)
```

Tests that compare with upstream read Nix's source at test time from `$EKABUILD_NIX_SRC`
(default: a sibling checkout `../nix` at 2.37.0, `2984107c`).

Heavier checks, each described in [CLAUDE.md](CLAUDE.md) and [AGENTS.md](AGENTS.md):

- upstream functional suite: `nix build .#checks.x86_64-linux.conformance-ekabuild`, or a
  subset with `conformance/run.sh <test>`;
- differential builds against the C++ daemon: `nix run .#difftest`;
- NixOS VM tests: `nix build .#checks.x86_64-linux.vm-module` (and `vm-owner`, …).

## Crates

| Crate | What it is |
|---|---|
| `ekabuild-core` | nix32, hashes, store paths, content addresses, derivations (exact to upstream) |
| `ekacas` | CAS object model and formats: BLAKE3 blobs, `directory.v1`, FastCDC, packs, manifests, deltas ([FORMATS.md](crates/ekacas/FORMATS.md)) |
| `ekabuild-wire` | Worker, common, serve and ekabuild protocol codecs |
| `ekabuild-nar` | NAR parser, writer and dumper |
| `ekabuild-db` | ekabuild's metadata DB; read-only access to Nix's `db.sqlite` |
| `ekabuild-store` | Ingest, CAS, NAR rendering, materialisation, takeover import |
| `ekabuild-config` | `nix.conf` parsing, daemon settings, machines files |
| `ekabuild-coexist` | Detection of a running C++ Nix; the fence |
| `ekabuild-gc` | GC roots, temp roots, liveness, `ekabuild-roots` |
| `ekabuild-subst` | Substitution: binary caches (HTTP, S3, stores) and CAS |
| `ekabuild-build` | Local builds: environment, build dir, executor, registration, uids |
| `ekabuild-sandbox` | The unprivileged namespace sandbox helper |
| `ekabuild-builtins` | `builtin:` builders (fetchurl, buildenv, unpack-channel) |
| `ekabuild-sched` | The daemon-wide scheduler, placement and orchestrator |
| `ekabuild-peer` | Remote executors (ssh, ssh-ng, unix), iroh peers, leases |
| `ekabuild-sys` | The only crate with `unsafe`: fd passing, sandbox syscalls |
| `ekabuildd` | The daemon |
| `ekabuild-cli` | The `ekabuild` command (`push`, `rollback --to-nix`, leases, …) |
| `ekabuild-difftest` | Differential builds against the C++ daemon |
| `ekabuild-conformance` | Gate for the upstream functional suite (`expectations.toml`) |
| `ekabuild-bench` | Benchmark tools |
| `ekabuild-privhelper` | Stub; a privileged helper is deferred |

## Documentation

| Where | What |
|---|---|
| [DIFFERENCES.md](DIFFERENCES.md) | Where ekabuildd differs from upstream `nix-daemon` |
| [docs/status.md](docs/status.md) | Current state, measured numbers, what is open |
| [docs/beta-parity.md](docs/beta-parity.md) | Beta exit criteria and the triage of open issues |
| [docs/concerns.md](docs/concerns.md) | Log of every issue and divergence found |
| [docs/release-readiness.md](docs/release-readiness.md) | Soak, owner-mode takeover and rollback, upgrades |
| [docs/difftest-runbook.md](docs/difftest-runbook.md) | Larger differential build runs |
| `docs/m*-design.md`, `docs/m*-results.md` | Per-milestone designs and results |
| [research/README.md](research/README.md) | Research and the numbered design decisions |
| [research/architecture-roadmap.md](research/architecture-roadmap.md) | Architecture and milestones |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## License

Copyright (c) 2026 The ekabuild contributors. ekabuild is licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

The exception is a few test scripts derived from upstream Nix's functional tests, which are
licensed under `LGPL-2.1-or-later` like their originals
([LICENSES/LGPL-2.1-or-later.txt](LICENSES/LGPL-2.1-or-later.txt)); each says so in an SPDX
header:

- `conformance/remote/*.sh` (from `tests/functional/build-remote*.sh`);
- `conformance/upstream/overrides.sh` (from `tests/functional/common/functions.sh`).

They are used only by the test harness and are never built into the binaries or the package.
Third-party material is listed in [NOTICE](NOTICE).
