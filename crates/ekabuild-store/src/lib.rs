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
//! - M4 (`docs/m4-design.md` §5.3, §6): path manifests
//!   ([`Store::path_manifest`], [`manifest`]), verbatim record ingest
//!   ([`ObjectStore::ingest_records`](objects::ObjectStore::ingest_records)),
//!   committing trees already in the CAS ([`Store::adopt_trees`]), the
//!   `CASSig`s of paths ([`Store::path_cas_sigs`]) and the [`cold`] tier.
//! - M5 (`docs/m5-design.md` §2.4): the [`inventory`] journal of valid
//!   paths ([`Store::inventory_since`]) that ekabuildd builders serve to
//!   their orchestrators.
//! - M6c (`docs/m6-design.md` §5): [`samples`], the chunk samples that
//!   peers push with their inventories ([`Store::samples_since`],
//!   [`Store::path_samples`]).
//! - M7d (`docs/m7-design.md` §5.1): [`history`], the build history and
//!   learnt machine speeds behind placement estimates (migration v6), and
//!   each run's peak memory for memory admission (migration v10, Decision 42 (e)).
//! - Decision 42 (i): [`provenance`], Determinate Nix's unsigned provenance
//!   JSON per path ([`Store::path_provenance`], migration v9).
//!
//! See `docs/m1-design.md`.

mod adopt;
pub mod check;
pub mod coexist;
pub mod cold;
pub mod compact;
pub mod dialin;
mod error;
mod fsutil;
mod gc_graph;
pub mod history;
mod import;
mod index_db;
mod ingest;
pub mod inventory;
pub mod lease;
pub mod manifest;
mod materialise;
pub mod objects;
pub mod optimise;
mod pipeline;
pub mod powerloss;
pub mod provenance;
mod read_only;
pub mod recovery;
mod render;
mod root_hash_db;
pub mod samples;
mod store;
pub mod swap;
mod syncfs;
mod takeover;
pub mod testutil;
pub mod tmpdir;
mod verify;
pub mod writebehind;

pub use adopt::{AdoptFailure, AdoptOutcome, AdoptPath, AdoptReport, AdoptTicket, StagedTree};
pub use coexist::{Coexistence, NixCoexist, StoreMode};
pub use cold::{ColdPath, delete_paths_to_cold};
pub use compact::{
    CAS_SUBSTITUTION_FILE, CompactOptions, CompactReport, CompactStep, LAST_COMPACTION_FILE,
    read_cas_substitution, read_last_compaction,
};
pub use error::{NarDigest, StoreError};
pub use fsutil::{make_tree_writable, open_dir_beneath, remove_tree};
pub use gc_graph::GcGraphRows;
pub use import::{ImportFailure, ImportOptions, ImportProgress, ImportReport};
pub use index_db::{IngestFailureRecord, STORE_DOMAIN, STORE_MIGRATIONS, SqliteIndex};
pub use ingest::{AddNar, AddOutcome, CasTree, IngestedNar, OutputCommit, Registration};
pub use materialise::{MaterialiseFailure, MaterialiseReport};
pub use read_only::{
    ReadOnlyStore, RecordLocation, StoreRead, locate_records, pack_file, parse_pack_file_name,
};
pub use store::CasRepair;
pub use store::{Store, StoreConfig};
pub use takeover::{INCOMPLETE_MARKER, TakeoverOptions, TakeoverReport, takeover_incomplete};
pub use tmpdir::StoreTmpDir;
pub use verify::dump_digest;
pub use writebehind::{
    DeferredStage, UnnamedStage, WriteBehindConfig, WriteBehindRecovery, WriteBehindTicket,
};
