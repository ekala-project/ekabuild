//! Metadata DB, CAS ingest, NAR rendering, materialisation (M1).
//!
//! Phase 1 provides the CAS object layer ([`objects`]): packs, zstd,
//! verification on read, fsync ordering, the object index and file ingest.
//! See `docs/m1-design.md`.

pub mod objects;
