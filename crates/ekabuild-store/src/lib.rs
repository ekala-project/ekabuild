//! Metadata DB, CAS ingest, NAR rendering, materialisation (M1).
//!
//! - [`objects`]: the CAS object layer (phase 1): packs, zstd,
//!   verification on read, fsync ordering, the [`ObjectIndex`](objects::ObjectIndex)
//!   trait and file ingest.
//! - [`SqliteIndex`]: the object index on ekabuild-db's connection, with its
//!   migration ([`STORE_MIGRATIONS`]).
//! - [`Store`]: a state directory (DB + CAS + staging) with NAR ingest
//!   ([`Store::add_nar`], or [`Store::ingest_nar`] then
//!   [`Store::register_ingested`]), NAR rendering ([`Store::write_nar`]),
//!   materialisation ([`Store::materialise`]) and import from an existing
//!   Nix store ([`Store::import_from_nix`]).
//! - Build outputs: [`Store::ingest_in_place`] then
//!   [`Store::commit_outputs`] (valid ⇒ materialised without a copy),
//!   [`Store::remove_invalid_path`] (present-but-invalid recovery) and
//!   [`Store::repair_from_cas`] (CAS-first repair).
//! - [`check`]: the invariant checker used by the crash loop.
//! - [`compact`]: CAS object reclamation ([`Store::compact_objects`]):
//!   liveness from the registered roots, retention of recently deleted
//!   paths' objects, and crash-safe pack compaction.
//!
//! See `docs/m1-design.md`.

pub mod check;
pub mod coexist;
pub mod compact;
mod error;
mod fsutil;
mod import;
mod index_db;
mod ingest;
mod materialise;
pub mod objects;
pub mod optimise;
mod pipeline;
pub mod powerloss;
pub mod recovery;
mod render;
mod store;
mod syncfs;
pub mod tmpdir;
mod verify;

pub use coexist::{Coexistence, NixCoexist, StoreMode};
pub use compact::{
    CompactOptions, CompactReport, CompactStep, LAST_COMPACTION_FILE, read_last_compaction,
};
pub use error::{NarDigest, StoreError};
pub use fsutil::{make_tree_writable, remove_tree};
pub use import::{ImportFailure, ImportOptions, ImportProgress, ImportReport};
pub use index_db::{IngestFailureRecord, STORE_DOMAIN, STORE_MIGRATIONS, SqliteIndex};
pub use ingest::{AddNar, AddOutcome, IngestedNar, OutputCommit, Registration};
pub use materialise::{MaterialiseFailure, MaterialiseReport};
pub use store::CasRepair;
pub use store::{Store, StoreConfig};
pub use tmpdir::StoreTmpDir;
pub use verify::dump_digest;
