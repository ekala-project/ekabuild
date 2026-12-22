# ekabuild

A Rust replacement for `nix-daemon` that serves unmodified Nix clients over the worker
protocol. It is backed by a block content-addressed store, which makes frequent updates
and retained generations cheap.

**Status:** milestone M0 (foundations). Nothing here runs as a daemon yet.

- Design, research and decisions: [`research/`](research/README.md)
- Plan and milestones: [`research/architecture-roadmap.md`](research/architecture-roadmap.md)
- Contributor notes (build and check commands): [`CLAUDE.md`](CLAUDE.md)

## Crates

| Crate | Purpose | Milestone |
|---|---|---|
| `ekabuild-core` | nix32, hashes, store paths, content addresses (upstream-exact) | M0 |
| `ekacas` | CAS object model: BLAKE3 blobs, `directory.v1`, FastCDC parameters | M0 |
| `ekabuild-wire` | Worker, common and serve protocol codecs, checked against upstream golden vectors | M0 |
| `ekabuild-store` | Metadata DB, ingest, NAR rendering, materialisation | M1 |
| `ekabuild-gc` | Roots, temp roots, marking, chunk sweep | M2 |
| `ekabuild-subst` | NAR and ekacas substitution | M2/M4 |
| `ekabuild-sched` | Global scheduler and build orchestrator | M3/M5 |
| `ekabuild-sandbox` | Linux build sandbox helper | M3 |
| `ekabuild-peer` | Peer protocol over iroh, `lease` executor | M6 |
| `ekabuild-privhelper` | Minimal root helper | M2 |
| `ekabuildd` | The daemon | M2 |

## Testing against upstream

Protocol codecs are checked byte-for-byte against upstream Nix's golden vectors. These
are read at test time from a Nix source checkout (`$EKABUILD_NIX_SRC`, default
`../nix`) and are never copied into this repository.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
