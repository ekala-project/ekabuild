# ekabuild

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
nix develop /home/jon/projects/ekapkgs-cli --offline -c bash -c '
  cargo fmt --all &&
  cargo clippy --offline --workspace --all-targets -- -D warnings &&
  cargo test --offline --workspace'
```

`nix develop` on this repo's own `flake.nix` is not usable offline yet: its nixpkgs pin
isn't substituted locally and would build the toolchain from source. Outside a dev
shell, a C compiler for `-sys` crates is at
`/nix/store/zk145xfmvgslc2525hwixyyagbkl4iz5-gcc-wrapper-15.2.0/bin`.

## Upstream functional tests (conformance)

`checks.x86_64-linux.conformance-control` runs upstream Nix's functional test suite (same
pin as `$EKABUILD_NIX_SRC`) against the C++ daemon behind `conformance/upstream/shim.nix`.
It needs network (substitutes ~150 MiB) and takes a few minutes:

```sh
nix build .#checks.x86_64-linux.conformance-control --builders '' -L
```

Baseline: 218 pass, 26 skip, 0 fail. Per-test expectations live in
`conformance/upstream/expectations.toml`. From M2 the same shim points at `ekabuildd`.

## Conventions

- Match upstream Nix exactly where behaviour is observable on the wire or on disk, and
  cite the upstream file (`nix:src/libstore/…`) in doc comments.
- Upstream golden data (LGPL-2.1) is **read at test time** from `$EKABUILD_NIX_SRC`
  (default: sibling checkout `../nix`, pinned at 2.37.0 `2984107c`). Never copy it
  into this repo.
- No `unsafe` (workspace lint), except Decision 24: fd inheritance (socket activation, fence fd, `SCM_RIGHTS`) in the single crate `ekabuild-sys`, with `SAFETY` comments. `unwrap`/`expect` are only allowed in tests.
- Upstream reference checkouts: `../nix`, `../casita`, `../ekapkgs-cli`.
