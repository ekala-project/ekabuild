//! Queries and writes on a connection; used by both [`crate::ReadTx`] and
//! [`crate::WriteTx`].

use std::collections::{BTreeMap, BTreeSet, HashMap};

use ekabuild_core::{
    ContentAddress, DrvOutput, Hash, HashAlgo, Realisation, Signature, StorePath,
    UnkeyedRealisation, UnkeyedValidPathInfo, ValidPathInfo,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::error::{DbError, corrupt};
use crate::model::{NewPath, PathRecord, PathState, RealisationRecord, RootNode};

/// Max host parameters per `IN (…)` chunk.
const CHUNK: usize = 500;

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

pub(crate) fn sigs_to_text<'a>(sigs: impl IntoIterator<Item = &'a Signature>) -> Option<String> {
    let s = sigs
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    (!s.is_empty()).then_some(s)
}

pub(crate) fn parse_sigs(
    table: &'static str,
    key: &str,
    text: Option<&str>,
) -> Result<BTreeSet<Signature>, DbError> {
    text.unwrap_or("")
        .split_ascii_whitespace()
        .map(|s| Signature::parse(s).map_err(|e| corrupt(table, key, format!("signature: {e}"))))
        .collect()
}

pub(crate) fn parse_base_name(
    table: &'static str,
    key: &str,
    s: &str,
) -> Result<StorePath, DbError> {
    StorePath::from_base_name(s).map_err(|e| corrupt(table, key, e))
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `(root_kind, root_digest, root_size, root_executable, root_target)`.
type RootCols<'a> = (
    Option<i64>,
    Option<&'a [u8]>,
    Option<i64>,
    Option<i64>,
    Option<&'a [u8]>,
);

fn root_columns(root: Option<&RootNode>) -> RootCols<'_> {
    match root {
        None => (None, None, None, None, None),
        Some(RootNode::File {
            digest,
            size,
            executable,
        }) => (
            Some(RootNode::KIND_FILE),
            Some(&digest[..]),
            Some(*size as i64),
            Some(i64::from(*executable)),
            None,
        ),
        Some(RootNode::Directory { digest, size }) => (
            Some(RootNode::KIND_DIRECTORY),
            Some(&digest[..]),
            Some(*size as i64),
            None,
            None,
        ),
        Some(RootNode::Symlink { target }) => (
            Some(RootNode::KIND_SYMLINK),
            None,
            None,
            None,
            Some(&target[..]),
        ),
    }
}

const PATH_COLS: &str = "id, base_name, nar_hash, nar_size, root_kind, root_digest, root_size, \
     root_executable, root_target, deriver, ca, sigs, ultimate, registration_time, state";

/// Decode a `PATH_COLS` row; references are left empty.
fn path_row(r: &Row<'_>) -> Result<PathRecord, DbError> {
    let id: i64 = r.get(0)?;
    let base: String = r.get(1)?;
    let key = base.as_str();
    let path = parse_base_name("paths", key, key)?;
    let nar: Vec<u8> = r.get(2)?;
    let nar_hash = Hash::from_digest(HashAlgo::Sha256, &nar)
        .ok_or_else(|| corrupt("paths", key, "nar_hash is not 32 bytes"))?;
    let nar_size: i64 = r.get(3)?;
    let kind: Option<i64> = r.get(4)?;
    let digest: Option<Vec<u8>> = r.get(5)?;
    let size: Option<i64> = r.get(6)?;
    let exec: Option<i64> = r.get(7)?;
    let target: Option<Vec<u8>> = r.get(8)?;
    let digest32 = || -> Result<[u8; 32], DbError> {
        digest
            .as_deref()
            .and_then(|d| <[u8; 32]>::try_from(d).ok())
            .ok_or_else(|| corrupt("paths", key, "root_digest"))
    };
    let root = match kind {
        None => None,
        Some(RootNode::KIND_FILE) => Some(RootNode::File {
            digest: digest32()?,
            size: size.unwrap_or(0) as u64,
            executable: exec == Some(1),
        }),
        Some(RootNode::KIND_DIRECTORY) => Some(RootNode::Directory {
            digest: digest32()?,
            size: size.unwrap_or(0) as u64,
        }),
        Some(RootNode::KIND_SYMLINK) => Some(RootNode::Symlink {
            target: target.unwrap_or_default(),
        }),
        Some(k) => return Err(corrupt("paths", key, format!("root_kind {k}"))),
    };
    let deriver: Option<String> = r.get(9)?;
    let deriver = deriver
        .map(|d| parse_base_name("paths", key, &d))
        .transpose()?;
    let ca: Option<String> = r.get(10)?;
    let ca = ca
        .map(|c| ContentAddress::parse(&c).map_err(|e| corrupt("paths", key, e)))
        .transpose()?;
    let sigs: Option<String> = r.get(11)?;
    let sigs = parse_sigs("paths", key, sigs.as_deref())?;
    let ultimate: i64 = r.get(12)?;
    let registration_time: i64 = r.get(13)?;
    let state: i64 = r.get(14)?;
    let state = PathState::from_i64(state)
        .ok_or_else(|| corrupt("paths", key, format!("state {state}")))?;
    Ok(PathRecord {
        id,
        info: ValidPathInfo {
            path,
            info: UnkeyedValidPathInfo {
                deriver,
                nar_hash,
                references: BTreeSet::new(),
                registration_time,
                nar_size: nar_size as u64,
                ultimate: ultimate != 0,
                sigs,
                ca,
                provenance: None,
            },
        },
        state,
        root,
    })
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

pub(crate) fn path_id(conn: &Connection, path: &StorePath) -> Result<Option<i64>, DbError> {
    Ok(conn
        .prepare_cached("select id from paths where base_name = ?1")?
        .query_row([path.base_name()], |r| r.get(0))
        .optional()?)
}

fn require_id(conn: &Connection, path: &StorePath) -> Result<i64, DbError> {
    path_id(conn, path)?.ok_or_else(|| DbError::InvalidPath(path.to_string()))
}

pub(crate) fn path_info(
    conn: &Connection,
    path: &StorePath,
) -> Result<Option<PathRecord>, DbError> {
    let mut stmt = conn.prepare_cached(&format!(
        "select {PATH_COLS} from paths where base_name = ?1"
    ))?;
    let mut rows = stmt.query([path.base_name()])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut rec = path_row(row)?;
    rec.info.info.references = references_by_id(conn, rec.id)?;
    Ok(Some(rec))
}

fn references_by_id(conn: &Connection, id: i64) -> Result<BTreeSet<StorePath>, DbError> {
    let mut stmt = conn.prepare_cached(
        "select p.base_name from refs r join paths p on p.id = r.reference where r.referrer = ?1",
    )?;
    let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
    rows.map(|b| parse_base_name("refs", &id.to_string(), &b?))
        .collect()
}

pub(crate) fn references(
    conn: &Connection,
    path: &StorePath,
) -> Result<BTreeSet<StorePath>, DbError> {
    let id = require_id(conn, path)?;
    references_by_id(conn, id)
}

pub(crate) fn referrers(
    conn: &Connection,
    path: &StorePath,
) -> Result<BTreeSet<StorePath>, DbError> {
    let id = require_id(conn, path)?;
    let mut stmt = conn.prepare_cached(
        "select p.base_name from refs r join paths p on p.id = r.referrer where r.reference = ?1",
    )?;
    let rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
    rows.map(|b| parse_base_name("refs", path.base_name(), &b?))
        .collect()
}

/// State of each given path that is registered (absent ones are omitted).
pub(crate) fn query_states(
    conn: &Connection,
    paths: &[StorePath],
) -> Result<HashMap<StorePath, PathState>, DbError> {
    let mut out = HashMap::with_capacity(paths.len());
    for chunk in paths.chunks(CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "select base_name, state from paths where base_name in ({placeholders})"
        ))?;
        let names = chunk.iter().map(|p| p.base_name());
        let mut rows = stmt.query(rusqlite::params_from_iter(names))?;
        while let Some(r) = rows.next()? {
            let b: String = r.get(0)?;
            let s: i64 = r.get(1)?;
            let p = parse_base_name("paths", &b, &b)?;
            let s = PathState::from_i64(s).ok_or_else(|| corrupt("paths", &b, "state"))?;
            out.insert(p, s);
        }
    }
    Ok(out)
}

/// How many of `paths` (distinct) are in state `state`.
pub(crate) fn count_in_state(
    conn: &Connection,
    paths: &[StorePath],
    state: PathState,
) -> Result<usize, DbError> {
    let mut n = 0usize;
    for chunk in paths.chunks(CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(",");
        let mut stmt = conn.prepare_cached(&format!(
            "select count(*) from paths where state = {} and base_name in ({placeholders})",
            state.as_i64()
        ))?;
        let names = chunk.iter().map(|p| p.base_name());
        let c: i64 = stmt.query_row(rusqlite::params_from_iter(names), |r| r.get(0))?;
        n += c as usize;
    }
    Ok(n)
}

pub(crate) fn query_path_from_hash_part(
    conn: &Connection,
    hash_part: &str,
) -> Result<Option<StorePath>, DbError> {
    let b: Option<String> = conn
        .prepare_cached(
            "select base_name from paths where base_name >= ?1 order by base_name limit 1",
        )?
        .query_row([hash_part], |r| r.get(0))
        .optional()?;
    match b {
        Some(b)
            if b.len() > hash_part.len()
                && b.starts_with(hash_part)
                && b.as_bytes()[hash_part.len()] == b'-' =>
        {
            Ok(Some(parse_base_name("paths", &b, &b)?))
        }
        _ => Ok(None),
    }
}

pub(crate) fn path_count(conn: &Connection) -> Result<u64, DbError> {
    let n: i64 = conn.query_row("select count(*) from paths", [], |r| r.get(0))?;
    Ok(n as u64)
}

pub(crate) fn derivation_outputs(
    conn: &Connection,
    drv: &StorePath,
) -> Result<BTreeMap<String, StorePath>, DbError> {
    let id = require_id(conn, drv)?;
    let mut stmt =
        conn.prepare_cached("select output_name, out_path from derivation_outputs where drv = ?1")?;
    let rows = stmt.query_map([id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    rows.map(|r| {
        let (n, p) = r?;
        Ok((
            n,
            parse_base_name("derivation_outputs", drv.base_name(), &p)?,
        ))
    })
    .collect()
}

/// Registered derivations that list `out` as an output (`queryValidDerivers`).
pub(crate) fn valid_derivers(
    conn: &Connection,
    out: &StorePath,
) -> Result<BTreeSet<StorePath>, DbError> {
    let mut stmt = conn.prepare_cached(
        "select p.base_name from derivation_outputs d join paths p on p.id = d.drv \
         where d.out_path = ?1",
    )?;
    let rows = stmt.query_map([out.base_name()], |r| r.get::<_, String>(0))?;
    rows.map(|b| parse_base_name("derivation_outputs", out.base_name(), &b?))
        .collect()
}

pub(crate) fn realisation(
    conn: &Connection,
    id: &DrvOutput,
) -> Result<Option<RealisationRecord>, DbError> {
    let key = id.to_string();
    let row: Option<(String, Option<String>)> = conn
        .prepare_cached(
            "select out_path, sigs from realisations where drv_path = ?1 and output_name = ?2",
        )?
        .query_row(params![id.drv_path.base_name(), id.output_name], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((out, sigs)) = row else {
        return Ok(None);
    };
    let mut stmt = conn.prepare_cached(
        "select dep_drv_path, dep_output_name from realisation_refs \
         where drv_path = ?1 and output_name = ?2",
    )?;
    let deps = stmt
        .query_map(params![id.drv_path.base_name(), id.output_name], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .map(|r| {
            let (d, o) = r?;
            Ok(DrvOutput {
                drv_path: parse_base_name("realisation_refs", &key, &d)?,
                output_name: o,
            })
        })
        .collect::<Result<BTreeSet<_>, DbError>>()?;
    Ok(Some(RealisationRecord {
        realisation: Realisation {
            id: id.clone(),
            value: UnkeyedRealisation {
                out_path: parse_base_name("realisations", &key, &out)?,
                signatures: parse_sigs("realisations", &key, sigs.as_deref())?,
            },
        },
        dependencies: deps,
    }))
}

pub(crate) fn watermark(conn: &Connection, source: &str) -> Result<i64, DbError> {
    Ok(conn
        .prepare_cached("select last_id from import_watermarks where source = ?1")?
        .query_row([source], |r| r.get(0))
        .optional()?
        .unwrap_or(0))
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------

/// How an insert treats an existing row with the same base name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnConflict {
    /// As upstream `registerValidPath` on a valid path: update nar_size,
    /// nar_hash, ultimate, sigs, ca (and the root node if one is given);
    /// keep deriver, registration time and state.
    UpdateMetadata,
    /// Keep the existing row untouched (import).
    Ignore,
}

/// Insert or update one `paths` row; returns `(id, inserted)`. `inserted`
/// is false when the row already existed.
pub(crate) fn upsert_path(
    conn: &Connection,
    np: &NewPath,
    on_conflict: OnConflict,
) -> Result<(i64, bool), DbError> {
    let info = &np.info.info;
    let base = np.info.path.base_name();
    if info.nar_hash.algo() != HashAlgo::Sha256 {
        return Err(DbError::NarHashNotSha256 {
            path: np.info.path.to_string(),
            algo: info.nar_hash.algo().to_string(),
        });
    }
    let existing = path_id(conn, &np.info.path)?;
    let (kind, digest, size, exec, target) = root_columns(np.root.as_ref());
    let sigs = sigs_to_text(&info.sigs);
    let ca = info.ca.as_ref().map(|c| c.to_string());
    let nar_size = i64::try_from(info.nar_size)
        .map_err(|_| corrupt("paths", base, "nar_size out of range"))?;
    match (existing, on_conflict) {
        (Some(id), OnConflict::Ignore) => Ok((id, false)),
        (Some(id), OnConflict::UpdateMetadata) => {
            conn.prepare_cached(
                "update paths set nar_size = ?2, nar_hash = ?3, ultimate = ?4, sigs = ?5, ca = ?6 \
                 where id = ?1",
            )?
            .execute(params![
                id,
                nar_size,
                info.nar_hash.digest(),
                i64::from(info.ultimate),
                sigs,
                ca
            ])?;
            if kind.is_some() {
                conn.prepare_cached(
                    "update paths set root_kind = ?2, root_digest = ?3, root_size = ?4, \
                     root_executable = ?5, root_target = ?6 where id = ?1",
                )?
                .execute(params![id, kind, digest, size, exec, target])?;
            }
            Ok((id, false))
        }
        (None, _) => {
            let time = if info.registration_time == 0 {
                now_secs()
            } else {
                info.registration_time
            };
            let id: i64 = conn
                .prepare_cached(
                    "insert into paths (base_name, nar_hash, nar_size, root_kind, root_digest, \
                     root_size, root_executable, root_target, deriver, ca, sigs, ultimate, \
                     registration_time, state) \
                     values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14) \
                     returning id",
                )?
                .query_row(
                    params![
                        base,
                        info.nar_hash.digest(),
                        nar_size,
                        kind,
                        digest,
                        size,
                        exec,
                        target,
                        info.deriver.as_ref().map(|d| d.base_name()),
                        ca,
                        sigs,
                        i64::from(info.ultimate),
                        time,
                        np.state.as_i64(),
                    ],
                    |r| r.get(0),
                )?;
            Ok((id, true))
        }
    }
}

fn insert_drv_outputs(conn: &Connection, id: i64, np: &NewPath) -> Result<(), DbError> {
    let mut stmt = conn.prepare_cached(
        "insert or ignore into derivation_outputs (drv, output_name, out_path) values (?1, ?2, ?3)",
    )?;
    for (name, out) in &np.drv_outputs {
        stmt.execute(params![id, name, out.base_name()])?;
    }
    Ok(())
}

/// Insert reference rows of the given paths. `ids` maps base names already
/// known (this batch) to ids; others are looked up.
fn insert_refs(
    conn: &Connection,
    batch: &[(&NewPath, i64)],
    ids: &HashMap<&str, i64>,
) -> Result<(), DbError> {
    let mut stmt =
        conn.prepare_cached("insert or ignore into refs (referrer, reference) values (?1, ?2)")?;
    for (np, id) in batch {
        for r in &np.info.info.references {
            let rid = match ids.get(r.base_name()) {
                Some(&rid) => rid,
                None => path_id(conn, r)?.ok_or_else(|| DbError::InvalidPath(r.to_string()))?,
            };
            stmt.execute(params![id, rid])?;
        }
    }
    Ok(())
}

/// `registerValidPaths` (`nix:src/libstore/local-store.cc`): insert or
/// update every path, then the references (which must be registered or in
/// this batch), then reject reference cycles inside the batch.
pub(crate) fn register_valid_paths(conn: &Connection, paths: &[NewPath]) -> Result<(), DbError> {
    let mut ids: HashMap<&str, i64> = HashMap::with_capacity(paths.len());
    let mut batch = Vec::with_capacity(paths.len());
    for np in paths {
        let (id, _) = upsert_path(conn, np, OnConflict::UpdateMetadata)?;
        insert_drv_outputs(conn, id, np)?;
        ids.insert(np.info.path.base_name(), id);
        batch.push((np, id));
    }
    insert_refs(conn, &batch, &ids)?;
    check_acyclic(paths)
}

/// Topologically sort the batch over in-batch references (self-edges
/// skipped), failing on a cycle with upstream's message.
fn check_acyclic(paths: &[NewPath]) -> Result<(), DbError> {
    let index: HashMap<&StorePath, usize> = paths
        .iter()
        .enumerate()
        .map(|(i, np)| (&np.info.path, i))
        .collect();
    // 0 unvisited, 1 on stack, 2 done. Iterative DFS.
    let mut mark = vec![0u8; paths.len()];
    for start in 0..paths.len() {
        if mark[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, Vec<usize>)> = vec![(start, edges(paths, &index, start))];
        mark[start] = 1;
        while let Some((node, pending)) = stack.last_mut() {
            let node = *node;
            match pending.pop() {
                Some(next) => match mark[next] {
                    0 => {
                        mark[next] = 1;
                        let e = edges(paths, &index, next);
                        stack.push((next, e));
                    }
                    1 => {
                        return Err(DbError::Cycle {
                            path: paths[next].info.path.to_string(),
                            parent: paths[node].info.path.to_string(),
                        });
                    }
                    _ => {}
                },
                None => {
                    mark[node] = 2;
                    stack.pop();
                }
            }
        }
    }
    Ok(())
}

fn edges(paths: &[NewPath], index: &HashMap<&StorePath, usize>, i: usize) -> Vec<usize> {
    let me = &paths[i].info.path;
    paths[i]
        .info
        .info
        .references
        .iter()
        .filter(|r| *r != me)
        .filter_map(|r| index.get(r).copied())
        .collect()
}

/// Overwrite every column of an existing row with `np` (metadata, root
/// node, state, registration time), and replace its references and
/// derivation outputs. For a row that never became valid (cas-only) being
/// registered again with different metadata. Fails with `InvalidPath` if
/// the row does not exist.
pub(crate) fn replace_path(conn: &Connection, np: &NewPath) -> Result<(), DbError> {
    let info = &np.info.info;
    let base = np.info.path.base_name();
    if info.nar_hash.algo() != HashAlgo::Sha256 {
        return Err(DbError::NarHashNotSha256 {
            path: np.info.path.to_string(),
            algo: info.nar_hash.algo().to_string(),
        });
    }
    let id = require_id(conn, &np.info.path)?;
    let (kind, digest, size, exec, target) = root_columns(np.root.as_ref());
    let nar_size = i64::try_from(info.nar_size)
        .map_err(|_| corrupt("paths", base, "nar_size out of range"))?;
    let time = if info.registration_time == 0 {
        now_secs()
    } else {
        info.registration_time
    };
    conn.prepare_cached(
        "update paths set nar_hash = ?2, nar_size = ?3, root_kind = ?4, root_digest = ?5, \
         root_size = ?6, root_executable = ?7, root_target = ?8, deriver = ?9, ca = ?10, \
         sigs = ?11, ultimate = ?12, registration_time = ?13, state = ?14 where id = ?1",
    )?
    .execute(params![
        id,
        info.nar_hash.digest(),
        nar_size,
        kind,
        digest,
        size,
        exec,
        target,
        info.deriver.as_ref().map(|d| d.base_name()),
        info.ca.as_ref().map(|c| c.to_string()),
        sigs_to_text(&info.sigs),
        i64::from(info.ultimate),
        time,
        np.state.as_i64(),
    ])?;
    conn.prepare_cached("delete from refs where referrer = ?1")?
        .execute([id])?;
    conn.prepare_cached("delete from derivation_outputs where drv = ?1")?
        .execute([id])?;
    insert_drv_outputs(conn, id, np)?;
    let ids = HashMap::from([(base, id)]);
    insert_refs(conn, &[(np, id)], &ids)
}

/// Insert paths copied from another DB, keeping existing rows untouched.
/// Returns the number of rows inserted. References of skipped rows are not
/// touched.
pub(crate) fn import_paths(conn: &Connection, paths: &[NewPath]) -> Result<u64, DbError> {
    let mut ids: HashMap<&str, i64> = HashMap::with_capacity(paths.len());
    let mut fresh = Vec::new();
    for np in paths {
        let (id, inserted) = upsert_path(conn, np, OnConflict::Ignore)?;
        ids.insert(np.info.path.base_name(), id);
        if inserted {
            fresh.push((np, id));
        }
    }
    for (np, id) in &fresh {
        insert_drv_outputs(conn, *id, np)?;
    }
    insert_refs(conn, &fresh, &ids)?;
    Ok(fresh.len() as u64)
}

pub(crate) fn set_watermark(conn: &Connection, source: &str, last_id: i64) -> Result<(), DbError> {
    conn.prepare_cached(
        "insert into import_watermarks (source, last_id) values (?1, ?2) \
         on conflict(source) do update set last_id = max(last_id, excluded.last_id)",
    )?
    .execute(params![source, last_id])?;
    Ok(())
}

pub(crate) fn set_state(
    conn: &Connection,
    path: &StorePath,
    state: PathState,
) -> Result<(), DbError> {
    let n = conn
        .prepare_cached("update paths set state = ?2 where base_name = ?1")?
        .execute(params![path.base_name(), state.as_i64()])?;
    if n == 0 {
        return Err(DbError::InvalidPath(path.to_string()));
    }
    Ok(())
}

pub(crate) fn set_root(
    conn: &Connection,
    path: &StorePath,
    root: Option<&RootNode>,
) -> Result<(), DbError> {
    let (kind, digest, size, exec, target) = root_columns(root);
    let n = conn
        .prepare_cached(
            "update paths set root_kind = ?2, root_digest = ?3, root_size = ?4, \
             root_executable = ?5, root_target = ?6 where base_name = ?1",
        )?
        .execute(params![path.base_name(), kind, digest, size, exec, target])?;
    if n == 0 {
        return Err(DbError::InvalidPath(path.to_string()));
    }
    Ok(())
}

/// Delete a set of paths (`invalidatePathChecked` for a whole set): fails
/// with `PathInUse` if a path outside the set refers to one inside it.
/// Unregistered paths are ignored. Returns the number deleted.
pub(crate) fn delete_paths(conn: &Connection, paths: &[StorePath]) -> Result<u64, DbError> {
    conn.execute_batch(
        "create temp table if not exists del_set (id integer primary key); delete from temp.del_set;",
    )?;
    {
        let mut ins = conn.prepare_cached("insert or ignore into temp.del_set (id) values (?1)")?;
        for p in paths {
            if let Some(id) = path_id(conn, p)? {
                ins.execute([id])?;
            }
        }
    }
    let in_use: Option<(String, String)> = conn
        .query_row(
            "select t.base_name, s.base_name from refs r \
             join paths t on t.id = r.reference join paths s on s.id = r.referrer \
             where r.reference in (select id from temp.del_set) \
             and r.referrer not in (select id from temp.del_set) limit 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((path, referrer)) = in_use {
        conn.execute_batch("delete from temp.del_set;")?;
        return Err(DbError::PathInUse { path, referrer });
    }
    // Drop edges inside the set first so `on delete restrict` doesn't fire.
    conn.execute(
        "delete from refs where referrer in (select id from temp.del_set)",
        [],
    )?;
    let n = conn.execute(
        "delete from paths where id in (select id from temp.del_set)",
        [],
    )?;
    conn.execute_batch("delete from temp.del_set;")?;
    Ok(n as u64)
}

/// `registerDrvOutput`: insert, or merge signatures into a compatible
/// (same output path) existing realisation; a different output path is a
/// [`DbError::RealisationConflict`]. Dependencies must be registered.
pub(crate) fn register_realisation(
    conn: &Connection,
    r: &Realisation,
    deps: &BTreeSet<DrvOutput>,
) -> Result<(), DbError> {
    let drv = r.id.drv_path.base_name();
    let out = &r.value.out_path;
    match realisation(conn, &r.id)? {
        Some(old) => {
            let old = old.realisation;
            if old.value.out_path != *out {
                return Err(DbError::RealisationConflict {
                    id: r.id.to_string(),
                    local: old.value.out_path.to_string(),
                    new: out.to_string(),
                });
            }
            let mut sigs = old.value.signatures;
            sigs.extend(r.value.signatures.iter().cloned());
            conn.prepare_cached(
                "update realisations set sigs = ?3 where drv_path = ?1 and output_name = ?2",
            )?
            .execute(params![drv, r.id.output_name, sigs_to_text(&sigs)])?;
        }
        None => {
            conn.prepare_cached(
                "insert into realisations (drv_path, output_name, out_path, sigs) \
                 values (?1, ?2, ?3, ?4)",
            )?
            .execute(params![
                drv,
                r.id.output_name,
                out.base_name(),
                sigs_to_text(&r.value.signatures)
            ])?;
        }
    }
    let mut stmt = conn.prepare_cached(
        "insert or ignore into realisation_refs \
         (drv_path, output_name, dep_drv_path, dep_output_name) values (?1, ?2, ?3, ?4)",
    )?;
    for d in deps {
        let res = stmt.execute(params![
            drv,
            r.id.output_name,
            d.drv_path.base_name(),
            d.output_name
        ]);
        if let Err(rusqlite::Error::SqliteFailure(e, _)) = &res
            && e.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return Err(DbError::InvalidPath(format!("realisation {d}")));
        }
        res?;
    }
    Ok(())
}

/// Delete a realisation; returns whether it existed.
pub(crate) fn delete_realisation(conn: &Connection, id: &DrvOutput) -> Result<bool, DbError> {
    let n = conn
        .prepare_cached("delete from realisations where drv_path = ?1 and output_name = ?2")?
        .execute(params![id.drv_path.base_name(), id.output_name])?;
    Ok(n > 0)
}
