//! Read-only access to Nix's `db.sqlite`, and import of its metadata into
//! the ekabuild DB.
//!
//! # Opening safely
//!
//! Nix opens its DB as `file:<path>?immutable=0` with the default VFS, or
//! with the `unix-dotfile` VFS when `use-sqlite-wal = false` (NFS, WSL1),
//! in which case the DB is in rollback-journal (`truncate`) mode
//! (`nix:src/libstore/sqlite.cc` `SQLite::SQLite`,
//! `nix:src/libstore/local-store.cc` `openDB`). [`NixDb::open`] mirrors that:
//!
//! - **`mode=ro`** (`SQLITE_OPEN_READONLY | SQLITE_OPEN_URI`) plus
//!   `PRAGMA query_only=1`: this connection never writes the DB or the WAL
//!   and never checkpoints. In WAL mode it still takes part in the WAL read
//!   protocol through `db.sqlite-shm` (read marks), which is how a reader
//!   tells Nix's checkpointer not to overwrite frames it is reading. If the
//!   `-shm` is not writable (unprivileged reader), SQLite uses its
//!   read-only-shm path, which works because Nix persists the WAL
//!   (`SQLITE_FCNTL_PERSIST_WAL`).
//! - **Never `immutable=1`** (nor `nolock=1`): it disables locking and change
//!   detection, so against a live nix-daemon that checkpoints into the main
//!   file it can return torn pages, stale data or `SQLITE_CORRUPT`. Nix uses
//!   it only for `read-only=true` stores on immutable media.
//! - **Same VFS as Nix**: the journal mode is read from the header (bytes
//!   18/19: 2 = WAL, 1 = rollback) *before* the first connection, and the
//!   rollback case uses `unix-dotfile`, whose `<db>.lock` is the only lock
//!   Nix's writers see there. Reading the header opens and closes an fd on
//!   `db.sqlite`, which would drop this process's POSIX locks on it (see
//!   sqlite.org/howtocorrupt.html §2.2); so it is done at most once per path
//!   per process, cached, before any connection to that file exists.
//! - **Short read transactions**: every method is one transaction over a
//!   bounded page, so the reader doesn't pin a WAL snapshot (which would stop
//!   Nix's checkpoints from resetting the WAL).
//!
//! Fencing against a concurrent Nix (the `big-lock`) is ekabuild-coexist's
//! job and is deliberately not done here.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ekabuild_core::{
    ContentAddress, Hash, Realisation, StoreDir, StorePath, UnkeyedRealisation,
    UnkeyedValidPathInfo, ValidPathInfo,
};
use parking_lot::Mutex;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row};

use crate::db::Db;
use crate::error::{DbError, corrupt};
use crate::model::{Durability, NewPath, PathState};
use crate::ops::parse_sigs;

/// How to choose the VFS for Nix's DB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NixJournal {
    /// Read the DB header once (see the module docs).
    #[default]
    Detect,
    /// WAL mode (`use-sqlite-wal = true`): default VFS.
    Wal,
    /// Rollback journal (`use-sqlite-wal = false`): `unix-dotfile` VFS.
    Rollback,
}

/// Options for [`NixDb::open`].
#[derive(Debug, Clone)]
pub struct NixDbOptions {
    /// Store dir the DB's full paths are under.
    pub store_dir: StoreDir,
    pub journal: NixJournal,
    /// Readers see `SQLITE_BUSY` only during WAL recovery in WAL mode, but
    /// for every write in rollback mode.
    pub busy_timeout: Duration,
}

impl Default for NixDbOptions {
    fn default() -> Self {
        Self {
            store_dir: StoreDir::default(),
            journal: NixJournal::Detect,
            busy_timeout: Duration::from_secs(10),
        }
    }
}

/// A `ValidPaths` row with its `Refs` and `DerivationOutputs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixPathRow {
    /// `ValidPaths.id` (autoincrement: monotonic, never reused).
    pub id: i64,
    pub info: ValidPathInfo,
    pub drv_outputs: BTreeMap<String, StorePath>,
}

/// A `BuildTraceV3` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixBuildTraceRow {
    pub id: i64,
    pub realisation: Realisation,
}

/// A read-only connection to Nix's `db.sqlite`.
#[derive(Debug)]
pub struct NixDb {
    conn: Connection,
    path: PathBuf,
    store_dir: StoreDir,
    wal: bool,
}

/// Journal modes detected per canonical DB path (see module docs).
static DETECTED: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

pub(crate) fn detect_wal(path: &Path) -> Result<bool, DbError> {
    let mut cache = DETECTED.lock();
    if let Some((_, wal)) = cache.iter().find(|(p, _)| p == path) {
        return Ok(*wal);
    }
    let io = |source| DbError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut header = [0u8; 20];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut header))
        .map_err(io)?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(DbError::UnsupportedNixDb {
            path: path.to_path_buf(),
            reason: "not an SQLite 3 database".into(),
        });
    }
    let wal = match (header[18], header[19]) {
        (2, 2) => true,
        (1, 1) => false,
        (w, r) => {
            return Err(DbError::UnsupportedNixDb {
                path: path.to_path_buf(),
                reason: format!("unexpected file format versions {w}/{r}"),
            });
        }
    };
    cache.push((path.to_path_buf(), wal));
    Ok(wal)
}

/// Percent-encode a path for an SQLite URI filename.
pub(crate) fn uri_path(path: &Path) -> String {
    let mut out = String::from("file:");
    for &b in path.as_os_str().as_encoded_bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

const VP_COLS: &str = "id, path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca";

impl NixDb {
    /// Open `db_path` (usually `/nix/var/nix/db/db.sqlite`) read-only.
    pub fn open(db_path: impl AsRef<Path>, opts: NixDbOptions) -> Result<Self, DbError> {
        let path = std::fs::canonicalize(db_path.as_ref()).map_err(|source| DbError::Io {
            path: db_path.as_ref().to_path_buf(),
            source,
        })?;
        let wal = match opts.journal {
            NixJournal::Detect => detect_wal(&path)?,
            NixJournal::Wal => true,
            NixJournal::Rollback => false,
        };
        let uri = format!("{}?mode=ro", uri_path(&path));
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = if wal {
            // The default VFS ("unix"), like Nix with use-sqlite-wal.
            Connection::open_with_flags(&uri, flags)?
        } else {
            Connection::open_with_flags_and_vfs(&uri, flags, "unix-dotfile")?
        };
        conn.busy_timeout(opts.busy_timeout)?;
        conn.pragma_update(None, "query_only", true)?;
        conn.pragma_update(None, "temp_store", "memory")?;
        let db = Self {
            conn,
            path,
            store_dir: opts.store_dir,
            wal,
        };
        if !db.has_table("ValidPaths")? || !db.has_table("Refs")? {
            return Err(DbError::UnsupportedNixDb {
                path: db.path,
                reason: "no ValidPaths/Refs tables".into(),
            });
        }
        Ok(db)
    }

    /// Canonical path of the DB file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn store_dir(&self) -> &StoreDir {
        &self.store_dir
    }

    /// Whether the DB is in WAL mode (default VFS) rather than rollback
    /// mode (`unix-dotfile`).
    pub fn is_wal(&self) -> bool {
        self.wal
    }

    /// Contents of the `schema` file next to the DB (Nix 2.x: `10`).
    pub fn schema_version(&self) -> Result<Option<u32>, DbError> {
        let Some(dir) = self.path.parent() else {
            return Ok(None);
        };
        match std::fs::read_to_string(dir.join("schema")) {
            Ok(s) => Ok(s.trim().parse().ok()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(DbError::Io {
                path: dir.join("schema"),
                source,
            }),
        }
    }

    pub fn has_table(&self, name: &str) -> Result<bool, DbError> {
        Ok(self
            .conn
            .query_row(
                "select 1 from sqlite_master where type = 'table' and name = ?1",
                [name],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Whether the pre-2.35 `Realisations` table exists. Its keys are
    /// derivation hashes modulo, not `.drv` paths, so it is not imported.
    pub fn has_legacy_realisations(&self) -> Result<bool, DbError> {
        self.has_table("Realisations")
    }

    pub fn path_count(&self) -> Result<u64, DbError> {
        let n: i64 = self
            .conn
            .query_row("select count(*) from ValidPaths", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    pub fn max_path_id(&self) -> Result<i64, DbError> {
        Ok(self
            .conn
            .query_row("select coalesce(max(id), 0) from ValidPaths", [], |r| {
                r.get(0)
            })?)
    }

    /// Up to `limit` paths with `id > after_id`, in id order, with their
    /// references and derivation outputs, read in one short transaction.
    pub fn paths_after(&self, after_id: i64, limit: usize) -> Result<Vec<NixPathRow>, DbError> {
        let tx = self.conn.unchecked_transaction()?;
        let rows = {
            let mut stmt = tx.prepare_cached(&format!(
                "select {VP_COLS} from ValidPaths where id > ?1 order by id limit ?2"
            ))?;
            let mut q = stmt.query(rusqlite::params![after_id, limit as i64])?;
            let mut rows = Vec::new();
            while let Some(r) = q.next()? {
                rows.push(self.vp_row(r)?);
            }
            rows
        };
        let rows = self.complete_rows(&tx, rows)?;
        tx.commit()?;
        Ok(rows)
    }

    /// The given paths that are valid, in one short transaction.
    pub fn paths_by_name(&self, paths: &[StorePath]) -> Result<Vec<NixPathRow>, DbError> {
        let tx = self.conn.unchecked_transaction()?;
        let rows = {
            let mut stmt =
                tx.prepare_cached(&format!("select {VP_COLS} from ValidPaths where path = ?1"))?;
            let mut rows = Vec::new();
            for p in paths {
                let mut q = stmt.query([self.store_dir.display(p)])?;
                if let Some(r) = q.next()? {
                    rows.push(self.vp_row(r)?);
                }
            }
            rows
        };
        let rows = self.complete_rows(&tx, rows)?;
        tx.commit()?;
        Ok(rows)
    }

    /// Call `f` on every valid path, `page` rows per read transaction.
    /// Pages are each consistent; the whole iteration is not a snapshot.
    pub fn for_each_path(
        &self,
        page: usize,
        mut f: impl FnMut(NixPathRow) -> Result<(), DbError>,
    ) -> Result<(), DbError> {
        let mut after = 0;
        loop {
            let rows = self.paths_after(after, page.max(1))?;
            let Some(last) = rows.last() else {
                return Ok(());
            };
            after = last.id;
            for r in rows {
                f(r)?;
            }
        }
    }

    /// Up to `limit` `BuildTraceV3` rows with `id > after_id` (empty if the
    /// table doesn't exist: `ca-derivations` never enabled).
    pub fn build_trace_after(
        &self,
        after_id: i64,
        limit: usize,
    ) -> Result<Vec<NixBuildTraceRow>, DbError> {
        if !self.has_table("BuildTraceV3")? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare_cached(
            "select id, drvPath, outputName, outputPath, signatures from BuildTraceV3 \
             where id > ?1 order by id limit ?2",
        )?;
        let mut q = stmt.query(rusqlite::params![after_id, limit as i64])?;
        let mut out = Vec::new();
        while let Some(r) = q.next()? {
            let id: i64 = r.get(0)?;
            let key = id.to_string();
            let drv: String = r.get(1)?;
            let output_name: String = r.get(2)?;
            let out_path: String = r.get(3)?;
            let sigs: Option<String> = r.get(4)?;
            out.push(NixBuildTraceRow {
                id,
                realisation: Realisation {
                    id: ekabuild_core::DrvOutput {
                        // drvPath is a base name; outputPath a full path.
                        drv_path: StorePath::from_base_name(&drv)
                            .map_err(|e| corrupt("BuildTraceV3", &key, e))?,
                        output_name,
                    },
                    value: UnkeyedRealisation {
                        out_path: self
                            .store_dir
                            .parse_path(&out_path)
                            .map_err(|e| corrupt("BuildTraceV3", &key, e))?,
                        signatures: parse_sigs("BuildTraceV3", &key, sigs.as_deref())?,
                    },
                },
            });
        }
        Ok(out)
    }

    /// Decode a `VP_COLS` row (column encodings: `nix:src/libstore/local-store.cc`
    /// `queryPathInfoInternal`).
    fn vp_row(&self, r: &Row<'_>) -> Result<NixPathRow, DbError> {
        let id: i64 = r.get(0)?;
        let full: String = r.get(1)?;
        let key = full.as_str();
        let path = self
            .store_dir
            .parse_path(&full)
            .map_err(|e| corrupt("ValidPaths", key, e))?;
        let hash: String = r.get(2)?;
        // `sha256:<base16>`; upstream reads it with `parseAnyPrefixed`.
        let nar_hash =
            Hash::parse_any_prefixed(&hash).map_err(|e| corrupt("ValidPaths", key, e))?;
        let registration_time: i64 = r.get(3)?;
        let deriver: Option<String> = r.get(4)?;
        let deriver = deriver
            .filter(|d| !d.is_empty())
            .map(|d| {
                self.store_dir
                    .parse_path(&d)
                    .map_err(|e| corrupt("ValidPaths", key, e))
            })
            .transpose()?;
        let nar_size: Option<i64> = r.get(5)?;
        let ultimate: Option<i64> = r.get(6)?;
        let sigs: Option<String> = r.get(7)?;
        let ca: Option<String> = r.get(8)?;
        let ca = match ca.as_deref() {
            None | Some("") => None,
            Some(c) => Some(ContentAddress::parse(c).map_err(|e| corrupt("ValidPaths", key, e))?),
        };
        Ok(NixPathRow {
            id,
            info: ValidPathInfo {
                path,
                info: UnkeyedValidPathInfo {
                    deriver,
                    nar_hash,
                    references: BTreeSet::new(),
                    registration_time,
                    nar_size: nar_size.unwrap_or(0).max(0) as u64,
                    ultimate: ultimate.unwrap_or(0) != 0,
                    sigs: parse_sigs("ValidPaths", key, sigs.as_deref())?,
                    ca,
                    provenance: None,
                },
            },
            drv_outputs: BTreeMap::new(),
        })
    }

    /// Fill references and derivation outputs, inside the caller's
    /// transaction.
    fn complete_rows(
        &self,
        conn: &Connection,
        mut rows: Vec<NixPathRow>,
    ) -> Result<Vec<NixPathRow>, DbError> {
        let mut refs = conn.prepare_cached(
            "select p.path from Refs r join ValidPaths p on p.id = r.reference where r.referrer = ?1",
        )?;
        let mut outs =
            conn.prepare_cached("select id, path from DerivationOutputs where drv = ?1")?;
        for row in &mut rows {
            let key = row.id.to_string();
            let mut q = refs.query([row.id])?;
            while let Some(r) = q.next()? {
                let p: String = r.get(0)?;
                let p = self
                    .store_dir
                    .parse_path(&p)
                    .map_err(|e| corrupt("Refs", &key, e))?;
                row.info.info.references.insert(p);
            }
            if row.info.path.is_derivation() {
                let mut q = outs.query([row.id])?;
                while let Some(r) = q.next()? {
                    let name: String = r.get(0)?;
                    let p: String = r.get(1)?;
                    let p = self
                        .store_dir
                        .parse_path(&p)
                        .map_err(|e| corrupt("DerivationOutputs", &key, e))?;
                    row.drv_outputs.insert(name, p);
                }
            }
        }
        Ok(rows)
    }

    fn source(&self, table: &str) -> String {
        format!("{}#{table}", self.path.display())
    }
}

/// Options for [`import`].
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// `ValidPaths` rows per read transaction and per write batch.
    pub page_size: usize,
    pub durability: Durability,
    /// Also import `BuildTraceV3` realisations.
    pub realisations: bool,
    /// Import `ValidPaths` (as `cas-only` rows). Off for the owner-mode
    /// takeover, which registers paths itself, as valid, in place.
    pub paths: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            page_size: 5000,
            durability: Durability::Relaxed,
            realisations: true,
            paths: true,
        }
    }
}

/// What an [`import`] run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// `ValidPaths` rows read past the watermark.
    pub scanned: u64,
    /// Rows inserted into the ekabuild DB.
    pub imported: u64,
    /// Rows skipped because the ekabuild DB already had the path.
    pub already_present: u64,
    /// Rows above the page fetched early because a page row refers to them.
    pub pulled_forward: u64,
    /// Rows dropped because Nix deleted (a reference of) them meanwhile.
    pub vanished: u64,
    pub pages: u64,
    /// `ValidPaths.id` watermark after the run.
    pub last_id: i64,
    pub realisations_imported: u64,
    /// Build-trace rows conflicting with a local realisation (skipped).
    pub realisation_conflicts: u64,
}

fn to_new_path(r: NixPathRow) -> NewPath {
    NewPath {
        info: r.info,
        state: PathState::CasOnly,
        root: None,
        drv_outputs: r.drv_outputs,
    }
}

/// Copy metadata from Nix's DB into the ekabuild DB: every `ValidPaths` row
/// above the stored watermark becomes a `cas-only` path with no root node
/// (ekabuild-store ingests content later), keeping registration time, sigs,
/// ca, deriver, ultimate, references and derivation outputs.
///
/// Incremental and idempotent: the watermark (highest `ValidPaths.id`
/// copied) advances in the same transaction as each page's rows, and paths
/// already in the ekabuild DB are left untouched. Each page is read in its
/// own short transaction; references to paths not yet imported (Nix inserts
/// a batch in input order, so a referrer can have a lower id than its
/// reference) are fetched along with the page, and rows whose references
/// Nix deleted between reads are dropped (they were deleted too).
pub fn import(nix: &NixDb, db: &Db, opts: &ImportOptions) -> Result<ImportReport, DbError> {
    let mut report = ImportReport::default();
    let source = nix.source("ValidPaths");
    let page = opts.page_size.max(1);
    loop {
        if !opts.paths {
            break;
        }
        let src = source.clone();
        let after = db.read(move |r| r.watermark(&src))?;
        let mut batch = nix.paths_after(after, page)?;
        let Some(hi) = batch.last().map(|r| r.id) else {
            report.last_id = after;
            break;
        };
        report.pages += 1;
        report.scanned += batch.len() as u64;

        // Close the batch over references the ekabuild DB doesn't have.
        let mut in_batch: HashSet<StorePath> = batch.iter().map(|r| r.info.path.clone()).collect();
        let mut vanished: HashSet<StorePath> = HashSet::new();
        loop {
            let targets: Vec<StorePath> = batch
                .iter()
                .flat_map(|r| r.info.info.references.iter())
                .filter(|p| !in_batch.contains(*p) && !vanished.contains(*p))
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if targets.is_empty() {
                break;
            }
            let present = db.read(|r| r.query_registered(&targets))?;
            let missing: Vec<StorePath> = targets
                .into_iter()
                .filter(|p| !present.contains(p))
                .collect();
            if missing.is_empty() {
                break;
            }
            let fetched = nix.paths_by_name(&missing)?;
            for f in &fetched {
                in_batch.insert(f.info.path.clone());
            }
            report.pulled_forward += fetched.len() as u64;
            batch.extend(fetched);
            for m in missing {
                if !in_batch.contains(&m) {
                    vanished.insert(m);
                }
            }
        }
        if !vanished.is_empty() {
            loop {
                let before = batch.len();
                batch.retain(|r| {
                    let gone = r.info.info.references.iter().any(|p| vanished.contains(p));
                    if gone {
                        vanished.insert(r.info.path.clone());
                    }
                    !gone
                });
                report.vanished += (before - batch.len()) as u64;
                if batch.len() == before {
                    break;
                }
            }
        }

        let n = batch.len() as u64;
        let paths: Vec<NewPath> = batch.into_iter().map(to_new_path).collect();
        let src = source.clone();
        let inserted = db.write(opts.durability, move |t| {
            let k = t.import_paths(&paths)?;
            t.set_watermark(&src, hi)?;
            Ok(k)
        })?;
        report.imported += inserted;
        report.already_present += n - inserted;
        report.last_id = hi;
    }

    if opts.realisations {
        let source = nix.source("BuildTraceV3");
        loop {
            let src = source.clone();
            let after = db.read(move |r| r.watermark(&src))?;
            let rows = nix.build_trace_after(after, page)?;
            let Some(hi) = rows.last().map(|r| r.id) else {
                break;
            };
            let src = source.clone();
            let (ok, conflicts) = db.write(opts.durability, move |t| {
                let (mut ok, mut conflicts) = (0u64, 0u64);
                for r in &rows {
                    match t.register_realisation(&r.realisation, &BTreeSet::new()) {
                        Ok(()) => ok += 1,
                        Err(DbError::RealisationConflict { .. }) => conflicts += 1,
                        Err(e) => return Err(e),
                    }
                }
                t.set_watermark(&src, hi)?;
                Ok((ok, conflicts))
            })?;
            report.realisations_imported += ok;
            report.realisation_conflicts += conflicts;
        }
    }
    Ok(report)
}
