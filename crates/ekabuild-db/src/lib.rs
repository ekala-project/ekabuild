//! ekabuild metadata DB, and read-only access to Nix's `db.sqlite` (plus
//! the explicit rollback's narrow write-back, [`nixdb_rollback`]).
//!
//! # Schema (v1, domain `ekabuild-db`)
//!
//! One SQLite file (`<state>/db/ekabuild.sqlite`) in WAL mode:
//!
//! | Table | Key | Contents |
//! |---|---|---|
//! | `paths` | `id` (rowid), `base_name` unique | NAR hash (32-byte SHA-256 digest), NAR size, CAS root node (`root_kind` 0 file / 1 directory / 2 symlink, `root_digest`, `root_size`, `root_executable`, `root_target`; all NULL until ingested), deriver (base name), `ca`, `sigs` (space-separated), `ultimate`, `registration_time`, `state` (0 cas-only, 1 materialised, 2 pending) |
//! | `refs` | `(referrer, reference)`, `WITHOUT ROWID` | Nix's `Refs`: cascade on the referrer, restrict on the reference; self-references `(n, n)` are removed by a trigger on delete, like Nix's `DeleteSelfRefs` |
//! | `derivation_outputs` | `(drv, output_name)`, `WITHOUT ROWID` | Nix's `DerivationOutputs` (output path as base name) |
//! | `realisations` | `(drv_path, output_name)`, `WITHOUT ROWID` | Nix's `BuildTraceV3`: output path and signatures. No foreign key to `paths`, as upstream |
//! | `realisation_refs` | all four columns, `WITHOUT ROWID` | Nix's `RealisationsRefs`: realisations a realisation depends on (cascade / restrict) |
//! | `import_watermarks` | `source`, `WITHOUT ROWID` | Highest source id imported, e.g. `ValidPaths.id` of Nix's DB |
//! | `schema_migrations` | `(domain, version)`, `WITHOUT ROWID` | Applied migrations |
//!
//! Store paths are stored as base names; the store dir is configuration.
//! Migrations are versioned per domain ([`schema`]); other crates pass their
//! own (e.g. ekabuild-store's object index) in [`DbOptions::migrations`].
//!
//! # Concurrency model
//!
//! - **One writer thread** owns the only read-write connection. Callers
//!   submit *batches* (closures over a [`WriteTx`]) through a bounded
//!   channel with [`Db::submit`] / [`Db::write`] and get a [`WriteTicket`].
//! - **Ordered:** batches execute in submission order.
//! - **Group commit:** the writer takes every batch already queued (up to
//!   [`DbOptions::max_group`]) and runs them in one `BEGIN IMMEDIATE`
//!   transaction, each inside its own savepoint, so a failing (or
//!   panicking) batch rolls back alone. Tickets resolve only after the
//!   commit; if the commit fails, every batch of the group gets the error.
//! - **Durability per batch:** the connection runs with
//!   `synchronous=NORMAL` (consistent after a crash; the latest commits may
//!   be lost on power failure). If any batch in a group is
//!   [`Durability::Durable`], that group commits with `synchronous=FULL`,
//!   which fsyncs the WAL at commit, so the batch (and everything before
//!   it) is on disk when its ticket resolves.
//! - **Readers:** a pool of read-only connections (`query_only`). [`Db::read`]
//!   runs a closure in one read transaction, i.e. on one WAL snapshot that
//!   contains every batch whose ticket resolved before the call.
//! - Pragmas: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`
//!   (writer), `temp_store=MEMORY`, a 16 MiB page cache and a busy timeout
//!   on every connection.
//!
//! # Nix's DB
//!
//! [`nixdb`] opens Nix's `db.sqlite` strictly read-only (see its docs for
//! why `mode=ro` with Nix's own VFS, and never `immutable=1`), iterates
//! `ValidPaths`/`Refs`/`DerivationOutputs`/`BuildTraceV3` in short
//! transactions, and [`nixdb::import`]s the metadata incrementally.
//! [`nixdb_rollback`] is the one exception (Decision 37 (b)): run only by
//! `ekabuild rollback --to-nix`, with the daemon stopped and the fence
//! held, it fills content addresses and realisations into rows C++ Nix's
//! `nix-store --load-db` wrote. Never during normal operation.

mod db;
mod error;
mod model;
mod ops;

pub mod nixdb;
pub mod nixdb_rollback;
pub mod schema;
pub mod sync_note;

pub use db::{Db, DbOptions, ReadTx, WriteTicket, WriteTx, WriterStats};
pub use error::DbError;
pub use model::{Durability, NewPath, PathRecord, PathState, RealisationRecord, RootNode};
pub use schema::{CORE_MIGRATIONS, Migration, MigrationStep};
