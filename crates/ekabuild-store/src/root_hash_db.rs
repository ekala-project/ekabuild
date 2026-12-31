//! The persistent tier of the `(root → hash)` cache (concern 204;
//! [`crate::manifest::RootHashCache`] is the in-memory tier).
//!
//! Table `root_hashes` (store migration 8, [`ROOT_HASHES_SCHEMA`]): one row
//! per (CAS root node, hashing method), holding a hash **this daemon
//! computed** over the verified content of that root: the narHash and
//! narSize an ingest computed while parsing the NAR (written in the
//! transaction that registers the path, `Store::register_batch_inner`), or a
//! Git or non-SHA-256 NAR hash the daemon walked the CAS for. Nothing a
//! client sends is ever written here.
//!
//! **Invalidation.** A row lives only while a registered path (`paths` row,
//! any state) has its root:
//!
//! - inserts are guarded in SQL by `exists (… paths with that root)`, in
//!   the writer's transaction, so a row is never created for a root that
//!   was just collected;
//! - triggers on `paths` (delete, and a change of the root columns) delete
//!   a root's rows in the same transaction as the last path with that root
//!   goes: garbage collection, `nix-store --delete`, invalidation, a
//!   rollback of a cas-only row, a repair that replaces the root;
//! - reads check the row again: its BLAKE3 checksum over every column
//!   (a damaged or hand-edited row is rejected), the hash length, that a
//!   path with the root is still registered, and for the narHash that such
//!   a path's own `nar_hash`/`nar_size` agree. A rejected row is deleted.
//!
//! The hashes are pure functions of the Merkle root, so a row cannot go
//! stale while its root is registered; tying it to `paths` bounds the table
//! by the store and means an entry never outlives the tree it describes.
//! Like the memory tier, only trees whose NAR is at least
//! [`crate::manifest::ROOT_HASH_MIN_NAR`] bytes get rows (other kinds
//! follow the narHash row).

use ekabuild_core::{Hash, HashAlgo};
use ekabuild_db::DbError;
use ekacas::Node;
use rusqlite::{Connection, OptionalExtension, params};

use crate::manifest::RootHashKind;

/// Store schema v8: the persistent `(root → hash)` tier, the index on
/// `paths`' root that its liveness checks (and concern 213's "is this tree
/// already in the store") need, and the triggers that delete a root's rows
/// with the last registered path that has it.
pub(crate) const ROOT_HASHES_SCHEMA: &str = r#"
create table root_hashes (
    root_kind       integer not null check (root_kind in (0, 1)),       -- paths.root_kind: file, directory
    root_digest     blob    not null check (length(root_digest) = 32),
    root_size       integer not null,                                   -- as paths.root_size
    root_executable integer not null check (root_executable in (0, 1)
                                            and (root_kind = 0 or root_executable = 0)),
    method          integer not null check (method in (0, 1)),          -- nar, git
    algo            text    not null check (algo in ('md5', 'sha1', 'sha256', 'sha512', 'blake3')),
    hash            blob    not null,
    nar_size        integer check ((method = 0) = (nar_size is not null) and coalesce(nar_size, 0) >= 0),
    checksum        blob    not null check (length(checksum) = 32),     -- BLAKE3 over the row
    primary key (root_digest, root_kind, root_size, root_executable, method, algo)
) without rowid;

create index paths_root on paths (root_digest) where root_digest is not null;

create trigger root_hashes_on_delete after delete on paths
when old.root_kind in (0, 1)
begin
    delete from root_hashes
    where root_digest = old.root_digest and root_kind = old.root_kind
      and root_size = old.root_size and root_executable = coalesce(old.root_executable, 0)
      and not exists (select 1 from paths p
                      where p.root_digest = old.root_digest and p.root_kind = old.root_kind
                        and p.root_size = old.root_size
                        and coalesce(p.root_executable, 0) = coalesce(old.root_executable, 0));
end;

create trigger root_hashes_on_update after update of root_kind, root_digest, root_size, root_executable on paths
when old.root_kind in (0, 1)
     and (new.root_kind is not old.root_kind or new.root_digest is not old.root_digest
          or new.root_size is not old.root_size or new.root_executable is not old.root_executable)
begin
    delete from root_hashes
    where root_digest = old.root_digest and root_kind = old.root_kind
      and root_size = old.root_size and root_executable = coalesce(old.root_executable, 0)
      and not exists (select 1 from paths p
                      where p.root_digest = old.root_digest and p.root_kind = old.root_kind
                        and p.root_size = old.root_size
                        and coalesce(p.root_executable, 0) = coalesce(old.root_executable, 0));
end;
"#;

/// The key columns of a root: `(root_kind, root_digest, root_size,
/// root_executable)` as `paths` stores them (`ekabuild_db` `root_columns`;
/// `root_executable` 0 for a directory). `None` for a symlink, which is
/// never cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RootKey {
    kind: i64,
    digest: [u8; 32],
    size: i64,
    executable: i64,
}

impl RootKey {
    pub(crate) fn of(root: &Node) -> Option<Self> {
        // `as i64`: the same encoding as `paths.root_size`.
        match root {
            Node::File {
                digest,
                size,
                executable,
            } => Some(Self {
                kind: 0,
                digest: *digest.as_bytes(),
                size: *size as i64,
                executable: i64::from(*executable),
            }),
            Node::Directory { digest, size } => Some(Self {
                kind: 1,
                digest: *digest.as_bytes(),
                size: *size as i64,
                executable: 0,
            }),
            Node::Symlink { .. } => None,
        }
    }
}

fn kind_cols(kind: RootHashKind) -> (i64, HashAlgo) {
    match kind {
        RootHashKind::Nar(a) => (0, a),
        RootHashKind::Git(a) => (1, a),
    }
}

/// A row's checksum: BLAKE3 (derived key, so it is no plain hash of the
/// columns) over every column, fixed-width or length-prefixed.
fn checksum(key: &RootKey, kind: RootHashKind, hash: &[u8], nar_size: Option<u64>) -> [u8; 32] {
    let (method, algo) = kind_cols(kind);
    let mut h = blake3::Hasher::new_derive_key("ekabuild-store root_hashes row v1");
    h.update(&key.kind.to_le_bytes());
    h.update(&key.digest);
    h.update(&key.size.to_le_bytes());
    h.update(&key.executable.to_le_bytes());
    h.update(&method.to_le_bytes());
    h.update(&(algo.name().len() as u64).to_le_bytes());
    h.update(algo.name().as_bytes());
    h.update(&(hash.len() as u64).to_le_bytes());
    h.update(hash);
    match nar_size {
        Some(n) => {
            h.update(&[1]);
            h.update(&n.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
    *h.finalize().as_bytes()
}

/// `exists (a registered path with this root)`, for the key bound as
/// `?1`–`?4` (digest, kind, size, executable).
const LIVE: &str = "exists (select 1 from paths p where p.root_digest = ?1 and p.root_kind = ?2 \
                    and p.root_size = ?3 and coalesce(p.root_executable, 0) = ?4)";

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Lookup {
    /// A verified row: the hash, and the narSize of a NAR entry.
    Hit(Hash, Option<u64>),
    /// No row.
    Miss,
    /// A row that failed a check (and should be deleted), with the reason.
    Rejected(&'static str),
}

/// Whether some registered path has `root` as its content.
pub(crate) fn root_registered(conn: &Connection, key: &RootKey) -> Result<bool, DbError> {
    let sql = format!("select {LIVE}");
    Ok(conn.prepare_cached(&sql)?.query_row(
        params![&key.digest[..], key.kind, key.size, key.executable],
        |r| r.get::<_, bool>(0),
    )?)
}

/// Looks up and checks the row of (`key`, `kind`).
pub(crate) fn lookup(
    conn: &Connection,
    key: &RootKey,
    kind: RootHashKind,
) -> Result<Lookup, DbError> {
    let (method, algo) = kind_cols(kind);
    let sql = format!(
        "select hash, nar_size, checksum, {LIVE} from root_hashes \
         where root_digest = ?1 and root_kind = ?2 and root_size = ?3 and root_executable = ?4 \
           and method = ?5 and algo = ?6"
    );
    let row = conn
        .prepare_cached(&sql)?
        .query_row(
            params![
                &key.digest[..],
                key.kind,
                key.size,
                key.executable,
                method,
                algo.name()
            ],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<i64>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((hash, nar_size, sum, live)) = row else {
        return Ok(Lookup::Miss);
    };
    let nar_size = match nar_size.map(u64::try_from) {
        None => None,
        Some(Ok(n)) => Some(n),
        Some(Err(_)) => return Ok(Lookup::Rejected("negative narSize")),
    };
    if sum[..] != checksum(key, kind, &hash, nar_size) {
        return Ok(Lookup::Rejected("checksum mismatch"));
    }
    if !live {
        return Ok(Lookup::Rejected("no registered path has the root"));
    }
    let Some(h) = Hash::from_digest(algo, &hash) else {
        return Ok(Lookup::Rejected("hash has the wrong length"));
    };
    match (kind, nar_size) {
        (RootHashKind::Nar(_), None) | (RootHashKind::Git(_), Some(_)) => {
            return Ok(Lookup::Rejected("narSize does not match the method"));
        }
        (RootHashKind::Nar(HashAlgo::Sha256), Some(n)) => {
            // The narHash is also the registered narHash of a path with
            // this root (every registration of ingested content writes the
            // ingest's own narHash): a row that disagrees is not used.
            let agrees: bool = conn
                .prepare_cached(
                    "select exists (select 1 from paths p where p.root_digest = ?1 \
                     and p.root_kind = ?2 and p.root_size = ?3 \
                     and coalesce(p.root_executable, 0) = ?4 and p.nar_hash = ?5 \
                     and p.nar_size = ?6)",
                )?
                .query_row(
                    params![
                        &key.digest[..],
                        key.kind,
                        key.size,
                        key.executable,
                        h.digest(),
                        i64::try_from(n).unwrap_or(-1)
                    ],
                    |r| r.get(0),
                )?;
            if !agrees {
                return Ok(Lookup::Rejected(
                    "no registered path with the root has this narHash",
                ));
            }
        }
        _ => {}
    }
    Ok(Lookup::Hit(h, nar_size))
}

/// Writes the row of (`key`, `kind`) if a registered path has the root
/// (checked in the same statement). Returns whether a row was written.
pub(crate) fn insert(
    conn: &Connection,
    key: &RootKey,
    kind: RootHashKind,
    hash: &Hash,
    nar_size: Option<u64>,
) -> Result<bool, DbError> {
    let (method, algo) = kind_cols(kind);
    if hash.algo() != algo || matches!(kind, RootHashKind::Nar(_)) != nar_size.is_some() {
        return Ok(false);
    }
    let Some(size) = nar_size.map(i64::try_from).transpose().ok() else {
        return Ok(false);
    };
    let sum = checksum(key, kind, hash.digest(), nar_size);
    let sql = format!(
        "insert or replace into root_hashes (root_digest, root_kind, root_size, root_executable, \
         method, algo, hash, nar_size, checksum) \
         select ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 where {LIVE}"
    );
    let n = conn.prepare_cached(&sql)?.execute(params![
        &key.digest[..],
        key.kind,
        key.size,
        key.executable,
        method,
        algo.name(),
        hash.digest(),
        size,
        &sum[..]
    ])?;
    Ok(n > 0)
}

/// Deletes the row of (`key`, `kind`) (a rejected one).
pub(crate) fn delete(conn: &Connection, key: &RootKey, kind: RootHashKind) -> Result<(), DbError> {
    let (method, algo) = kind_cols(kind);
    conn.prepare_cached(
        "delete from root_hashes where root_digest = ?1 and root_kind = ?2 and root_size = ?3 \
         and root_executable = ?4 and method = ?5 and algo = ?6",
    )?
    .execute(params![
        &key.digest[..],
        key.kind,
        key.size,
        key.executable,
        method,
        algo.name()
    ])?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Write as _;

    use ekabuild_core::{StorePath, UnkeyedValidPathInfo, nix32};
    use ekabuild_db::Durability;
    use ekabuild_nar::NarWriter;

    use super::*;
    use crate::testutil::TestDir;
    use crate::{Registration, Store, StoreConfig};

    fn big_nar(seed: u8) -> Vec<u8> {
        let mut w = NarWriter::new(Vec::new()).unwrap();
        let data: Vec<u8> = (0..300 * 1024u32)
            .map(|i| (i as u8).wrapping_mul(7) ^ seed)
            .collect();
        w.file(true, data.len() as u64).unwrap();
        w.write_all(&data).unwrap();
        w.finish().unwrap()
    }

    fn path() -> StorePath {
        StorePath::from_base_name(&format!("{}-x", nix32::encode(&[3u8; 20]))).unwrap()
    }

    /// A row with a valid checksum but a narHash no registered path with
    /// the root has (a row written by mistake, or copied from elsewhere)
    /// is rejected; inserts for roots no path has write nothing.
    #[test]
    fn checks_beyond_the_checksum() {
        let dir = TestDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::isolated()).unwrap();
        let ing = store.ingest_nar(&big_nar(1)[..], None).unwrap();
        let root = ing.root().clone();
        let nar = ing.nar().clone();
        let key = RootKey::of(&root).unwrap();
        let sha = RootHashKind::Nar(HashAlgo::Sha256);
        let wrong = Hash::compute(HashAlgo::Sha256, b"not the narHash");
        // Not registered yet: no row.
        let (k, w) = (key, wrong.clone());
        let wrote = store
            .db()
            .write(Durability::Durable, move |t| {
                insert(t.conn(), &k, sha, &w, Some(1))
            })
            .unwrap();
        assert!(!wrote);
        let info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
        store
            .register_ingested(ing, &Registration::new(path(), Some(info)))
            .unwrap();
        let read = |kind| store.db().read(|r| lookup(r.conn(), &key, kind)).unwrap();
        assert_eq!(read(sha), Lookup::Hit(nar.hash.clone(), Some(nar.size)));
        // Same size, wrong hash, valid checksum.
        let (k, w, n) = (key, wrong.clone(), nar.size);
        let wrote = store
            .db()
            .write(Durability::Durable, move |t| {
                insert(t.conn(), &k, sha, &w, Some(n))
            })
            .unwrap();
        assert!(wrote);
        assert!(matches!(read(sha), Lookup::Rejected(_)));
        // Mismatched method and size, or algorithm and hash: refused.
        let (k, w) = (key, wrong.clone());
        let wrote = store
            .db()
            .write(Durability::Durable, move |t| {
                Ok(insert(
                    t.conn(),
                    &k,
                    RootHashKind::Git(HashAlgo::Sha256),
                    &w,
                    Some(1),
                )? || insert(t.conn(), &k, RootHashKind::Nar(HashAlgo::Sha1), &w, Some(1))?
                    || insert(t.conn(), &k, sha, &w, None)?)
            })
            .unwrap();
        assert!(!wrote);
        // The executable bit is part of the key.
        let Node::File { digest, size, .. } = root else {
            panic!("{root:?}")
        };
        let other = RootKey::of(&Node::File {
            digest,
            size,
            executable: false,
        })
        .unwrap();
        assert_ne!(other, key);
        let found = store.db().read(|r| lookup(r.conn(), &other, sha)).unwrap();
        assert_eq!(found, Lookup::Miss);
    }
}
