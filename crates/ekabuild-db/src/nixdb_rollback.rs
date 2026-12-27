//! The **only** writer of Nix's `db.sqlite`: the explicit rollback to C++
//! Nix (Decision 37 (b), a narrow exception to Decision 12; concern 211).
//!
//! The rollback guide (`docs/release-readiness.md` §4.3) has C++ Nix
//! register every ekabuild-era path itself (`nix-store --load-db`, which
//! writes the rows with C++'s own schema and triggers). That format
//! (`makeValidityRegistration`, `nix:src/libstore/store-api.cc`) carries
//! only path, narHash, narSize, deriver and references: the content
//! address, `ultimate`, the registration time and the realisations of
//! ekabuild-era paths are lost, and C++ Nix has no command that sets a
//! valid path's `ca` without copying its NAR again. [`write_back`] fills
//! exactly those fields into rows C++ already wrote:
//!
//! - `ValidPaths.ca` where C++ has none and ekabuild's content address
//!   reproduces the store path (upstream's `isContentAddressed` check in
//!   `LocalStore::addValidPath`); a different existing `ca` is a conflict
//!   and left alone;
//! - `sigs`: the union (what `nix store copy-sigs` would add);
//! - `ultimate`, if ekabuild built the path;
//! - `registrationTime`, if ekabuild's is earlier (`--load-db` stamps "now");
//! - `BuildTraceV3` rows (`LocalStore::registerDrvOutputUnchecked`), only
//!   if C++ created the table (`ca-derivations`) and only for outputs valid
//!   in `db.sqlite`; never replacing an existing realisation.
//!
//! Only rows whose narHash and narSize equal ekabuild's are touched; every
//! update is one `UPDATE … WHERE id = ?` on a row C++ wrote, in one
//! `BEGIN IMMEDIATE` transaction with Nix's own VFS (as
//! [`crate::nixdb::NixDb::open`]). Nothing is ever inserted into
//! `ValidPaths` or `Refs`.
//!
//! Callers (only `ekabuild rollback --to-nix`) must hold the fence
//! (`db/big-lock`, so no C++ `LocalStore` is open) and the ekabuild state
//! lock (so ekabuildd is stopped). ekabuildd never links this module's
//! entry point; a workspace test (`crates/ekabuild-db/tests/rollback.rs`)
//! asserts that no other source file calls it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use ekabuild_core::{
    ContentAddressMethod, Hash, Realisation, Signature, StoreDir, StorePath, ValidPathInfo,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::error::{DbError, corrupt};
use crate::nixdb::{detect_wal, uri_path};
use crate::ops::parse_sigs;

/// Options for [`write_back`].
#[derive(Debug, Clone)]
pub struct WriteBackOptions {
    /// The store dir `db.sqlite` names paths under.
    pub store_dir: StoreDir,
    /// SQLite busy timeout.
    pub busy_timeout: Duration,
    /// Compute the report, then roll the transaction back.
    pub dry_run: bool,
}

impl Default for WriteBackOptions {
    fn default() -> Self {
        Self {
            store_dir: StoreDir::default(),
            busy_timeout: Duration::from_secs(60),
            dry_run: false,
        }
    }
}

/// What [`write_back`] did (or, with `dry_run`, would do).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WriteBackReport {
    /// ekabuild-valid paths considered.
    pub paths: u64,
    /// Not valid in `db.sqlite` (run `nix-store --load-db` first).
    pub not_in_nix: u64,
    /// Valid there with another narHash or narSize: left alone.
    pub different: u64,
    /// `ca` set.
    pub ca_set: u64,
    /// `ca` already equal.
    pub ca_present: u64,
    /// `db.sqlite` has another `ca`: left alone.
    pub ca_conflicts: Vec<StorePath>,
    /// ekabuild's `ca` does not reproduce the store path: not written.
    pub ca_invalid: Vec<StorePath>,
    /// Rows that gained signatures.
    pub sigs_added: u64,
    /// Rows whose `ultimate` was set.
    pub ultimate_set: u64,
    /// Rows whose registration time moved back to ekabuild's.
    pub registration_times: u64,
    /// `BuildTraceV3` rows inserted.
    pub realisations_added: u64,
    /// Realisations already there with the same output.
    pub realisations_present: u64,
    /// Realisations there with another output: left alone.
    pub realisation_conflicts: u64,
    /// Realisations not written: no `BuildTraceV3` table (`ca-derivations`
    /// never enabled in C++ Nix), or the output is not valid in `db.sqlite`.
    pub realisations_skipped: u64,
    /// Whether the transaction was committed.
    pub committed: bool,
}

/// Whether `ca` (with `info`'s references) reproduces `info.path`
/// (`ValidPathInfo::isContentAddressed`, `nix:src/libstore/path-info.cc`).
pub fn ca_matches_path(store_dir: &StoreDir, info: &ValidPathInfo) -> bool {
    let Some(ca) = &info.info.ca else {
        return false;
    };
    let self_ref = info.info.references.contains(&info.path);
    if self_ref && ca.method == ContentAddressMethod::Text {
        return false;
    }
    let others: BTreeSet<StorePath> = info
        .info
        .references
        .iter()
        .filter(|r| **r != info.path)
        .cloned()
        .collect();
    store_dir
        .make_fixed_output_path(info.path.name(), ca.method, &ca.hash, &others, self_ref)
        .is_ok_and(|p| p == info.path)
}

fn open_rw(db_path: &Path, opts: &WriteBackOptions) -> Result<Connection, DbError> {
    let path = std::fs::canonicalize(db_path).map_err(|source| DbError::Io {
        path: db_path.to_path_buf(),
        source,
    })?;
    let wal = detect_wal(&path)?;
    // `mode=rw`: never create; Nix's own VFS (see `nixdb` module docs).
    let uri = format!("{}?mode=rw", uri_path(&path));
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = if wal {
        Connection::open_with_flags(&uri, flags)?
    } else {
        Connection::open_with_flags_and_vfs(&uri, flags, "unix-dotfile")?
    };
    conn.busy_timeout(opts.busy_timeout)?;
    // As `LocalStore::openDB`.
    conn.pragma_update(None, "foreign_keys", true)?;
    let has = |t: &str| -> Result<bool, DbError> {
        Ok(conn
            .query_row(
                "select 1 from sqlite_master where type = 'table' and name = ?1",
                [t],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    };
    if !has("ValidPaths")? || !has("Refs")? {
        return Err(DbError::UnsupportedNixDb {
            path,
            reason: "no ValidPaths/Refs tables".into(),
        });
    }
    Ok(conn)
}

/// Write the fields `nix-store --load-db` cannot carry (module docs) for
/// `infos` (ekabuild's valid paths) and `realisations` into `db_path`.
///
/// The caller holds the fence and the ekabuild state lock.
pub fn write_back(
    db_path: &Path,
    infos: &[ValidPathInfo],
    realisations: &[Realisation],
    opts: &WriteBackOptions,
) -> Result<WriteBackReport, DbError> {
    let sd = &opts.store_dir;
    let mut conn = open_rw(db_path, opts)?;
    let has_trace = conn
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'BuildTraceV3'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut r = WriteBackReport::default();
    {
        let mut get = tx.prepare(
            "select id, hash, narSize, registrationTime, ultimate, sigs, ca \
             from ValidPaths where path = ?1",
        )?;
        let mut set = tx.prepare(
            "update ValidPaths set registrationTime = ?2, ultimate = ?3, sigs = ?4, ca = ?5 \
             where id = ?1",
        )?;
        for info in infos {
            r.paths += 1;
            let full = sd.display(&info.path);
            let row = get
                .query_row([&full], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                })
                .optional()?;
            let Some((id, hash, nar_size, reg, ultimate, sigs, ca)) = row else {
                r.not_in_nix += 1;
                continue;
            };
            let key = full.as_str();
            let nar_hash =
                Hash::parse_any_prefixed(&hash).map_err(|e| corrupt("ValidPaths", key, e))?;
            let e = &info.info;
            if nar_hash != e.nar_hash || nar_size.unwrap_or(0).max(0) as u64 != e.nar_size {
                r.different += 1;
                continue;
            }
            let mut changed = false;
            // ca
            let mut new_ca = ca.clone().filter(|c| !c.is_empty());
            if let Some(eca) = &e.ca {
                let eca_s = eca.to_string();
                match &new_ca {
                    Some(c) if *c == eca_s => r.ca_present += 1,
                    Some(_) => r.ca_conflicts.push(info.path.clone()),
                    None if ca_matches_path(sd, info) => {
                        new_ca = Some(eca_s);
                        r.ca_set += 1;
                        changed = true;
                    }
                    None => r.ca_invalid.push(info.path.clone()),
                }
            }
            // sigs
            let mut all: BTreeSet<Signature> = parse_sigs("ValidPaths", key, sigs.as_deref())?;
            let before = all.len();
            all.extend(e.sigs.iter().cloned());
            if all.len() != before {
                r.sigs_added += 1;
                changed = true;
            }
            // ultimate
            let mut new_ultimate = ultimate.unwrap_or(0) != 0;
            if e.ultimate && !new_ultimate {
                new_ultimate = true;
                r.ultimate_set += 1;
                changed = true;
            }
            // registration time
            let mut new_reg = reg;
            if e.registration_time > 0 && e.registration_time < reg {
                new_reg = e.registration_time;
                r.registration_times += 1;
                changed = true;
            }
            if changed {
                let sigs_text = all
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                // NULL where upstream binds "not present" (`addValidPath`).
                set.execute(rusqlite::params![
                    id,
                    new_reg,
                    new_ultimate.then_some(1i64),
                    (!sigs_text.is_empty()).then_some(sigs_text),
                    new_ca,
                ])?;
            }
        }

        if has_trace {
            let mut valid = tx.prepare("select 1 from ValidPaths where path = ?1")?;
            let mut get = tx.prepare(
                "select outputPath from BuildTraceV3 where drvPath = ?1 and outputName = ?2",
            )?;
            let mut put = tx.prepare(
                "insert into BuildTraceV3 (drvPath, outputName, outputPath, signatures) \
                 values (?1, ?2, ?3, ?4)",
            )?;
            // One per key, as ekabuild's own table.
            let by_key: BTreeMap<(String, String), &Realisation> = realisations
                .iter()
                .map(|x| ((x.id.drv_path.to_string(), x.id.output_name.clone()), x))
                .collect();
            for ((drv, output), x) in by_key {
                let out = sd.display(&x.value.out_path);
                if valid.query_row([&out], |_| Ok(())).optional()?.is_none() {
                    r.realisations_skipped += 1;
                    continue;
                }
                match get
                    .query_row([&drv, &output], |row| row.get::<_, String>(0))
                    .optional()?
                {
                    Some(o) if o == out => r.realisations_present += 1,
                    Some(_) => r.realisation_conflicts += 1,
                    None => {
                        let sigs = x
                            .value
                            .signatures
                            .iter()
                            .map(|s| s.to_string())
                            .collect::<Vec<_>>()
                            .join(" ");
                        put.execute(rusqlite::params![drv, output, out, sigs])?;
                        r.realisations_added += 1;
                    }
                }
            }
        } else {
            r.realisations_skipped += realisations.len() as u64;
        }
    }
    if opts.dry_run {
        tx.rollback()?;
    } else {
        tx.commit()?;
        r.committed = true;
    }
    Ok(r)
}

/// ekabuild's side of the rollback, read from its DB (read-only): every
/// materialised valid path with its full metadata, and every realisation.
pub fn read_ekabuild(db: &crate::Db) -> Result<(Vec<ValidPathInfo>, Vec<Realisation>), DbError> {
    db.read(|r| {
        let names: Vec<String> = {
            let mut stmt = r
                .conn()
                .prepare("select base_name from paths where state = 1 order by base_name")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let mut infos = Vec::with_capacity(names.len());
        for n in names {
            let p = StorePath::from_base_name(&n).map_err(|e| corrupt("paths", &n, e))?;
            if let Some(rec) = r.path_info(&p)? {
                infos.push(rec.info);
            }
        }
        let mut stmt = r.conn().prepare(
            "select drv_path, output_name, out_path, sigs from realisations \
             order by drv_path, output_name",
        )?;
        let mut q = stmt.query([])?;
        let mut reals = Vec::new();
        while let Some(row) = q.next()? {
            let drv: String = row.get(0)?;
            let output_name: String = row.get(1)?;
            let out: String = row.get(2)?;
            let sigs: Option<String> = row.get(3)?;
            let key = format!("{drv}^{output_name}");
            reals.push(Realisation {
                id: ekabuild_core::DrvOutput {
                    drv_path: StorePath::from_base_name(&drv)
                        .map_err(|e| corrupt("realisations", &key, e))?,
                    output_name,
                },
                value: ekabuild_core::UnkeyedRealisation {
                    out_path: StorePath::from_base_name(&out)
                        .map_err(|e| corrupt("realisations", &key, e))?,
                    signatures: parse_sigs("realisations", &key, sigs.as_deref())?,
                },
            });
        }
        Ok((infos, reals))
    })
}
