//! Chunk samples (`docs/m6-design.md` §5, M6c WP7; `research/orchestrator.md`
//! §3.2): a deterministic 1-in-[`SAMPLE_DIVISOR`] sample of this store's
//! chunks, so an orchestrator can estimate how many bytes of a job's
//! inputs a peer is missing *at the chunk level*, where path-level
//! affinity sees nothing after a mass rebuild (OR §3.1).
//!
//! - **The rule** ([`ekacas::Digest::is_sampled`]): a chunk object (kind 1,
//!   which includes single-chunk files) is sampled iff the first eight
//!   bytes of its BLAKE3 digest, little-endian, are below `2⁶⁴ / k`. With
//!   `k = 64` that is "byte 7 < 4", which the triggers below test in SQL.
//!   Every party samples the same digests.
//! - **`sampled`**: the sampled rows of `objects`, with their raw and
//!   stored sizes. Kept by triggers on `objects`, so every way an object
//!   row appears or goes (ingest, adoption, record ingest, compaction,
//!   recovery of a torn pack) is covered without that code knowing. About
//!   1/64 of the chunks: ~80k rows per 5 M objects. Objects kept only for
//!   retention (dead paths' content) count: a transfer would not resend
//!   them either.
//! - **`sample_journal`**: one row per change of `sampled`, the `±samples`
//!   that `InventoryWatch` pushes. A watcher that is behind the trimmed
//!   floor (or new) gets a snapshot ([`Store::samples_since`]).
//! - **`path_samples`**: the sampled chunk digests of each path (its `K_p`),
//!   computed by walking the path's tree the first time they are asked
//!   for ([`Store::path_samples`]) and kept until the row is deleted or
//!   its root replaced (cascade and a trigger). `path_samples_done` marks
//!   the paths whose list is complete (a path may have none).

use std::collections::{BTreeMap, HashSet};

use ekabuild_core::StorePath;
use ekacas::{Digest, SAMPLE_DIVISOR};
use rusqlite::{OptionalExtension, params};

use crate::error::StoreError;
use crate::manifest::{object_keys, tree_of};
use crate::objects::ObjectKind;
use crate::store::{Store, node_from_root};

/// Journal entries kept; older ones are trimmed.
pub const MAX_SAMPLE_JOURNAL: u64 = 1 << 20;

/// The schema of the chunk samples (a store migration). The SQL sample
/// test `substr(digest, 8, 1) < x'04'` is [`ekacas::Digest::is_sampled`]
/// for `k = 64` ([`SAMPLE_DIVISOR`]; checked by a test).
pub(crate) const SAMPLES_SCHEMA: &str = r#"
create table sampled (
    digest     blob    primary key check (length(digest) = 32),
    raw_len    integer not null check (raw_len >= 0),
    stored_len integer not null check (stored_len >= 0)
) without rowid;
insert into sampled (digest, raw_len, stored_len)
select digest, raw_len, stored_len from objects
where kind = 1 and substr(digest, 8, 1) < x'04';

create table sample_meta (
    id    integer primary key check (id = 1),
    floor integer not null                          -- last trimmed seq
);
insert into sample_meta (id, floor) values (1, 0);

create table sample_journal (
    seq        integer primary key autoincrement,
    digest     blob    not null,
    stored_len integer not null,
    present    integer not null check (present in (0, 1))
);

create trigger sampled_on_insert after insert on objects
when new.kind = 1 and substr(new.digest, 8, 1) < x'04'
begin
    insert or replace into sampled (digest, raw_len, stored_len)
    values (new.digest, new.raw_len, new.stored_len);
    insert into sample_journal (digest, stored_len, present)
    values (new.digest, new.stored_len, 1);
end;

create trigger sampled_on_delete after delete on objects
when old.kind = 1 and substr(old.digest, 8, 1) < x'04'
begin
    delete from sampled where digest = old.digest;
    insert into sample_journal (digest, stored_len, present)
    values (old.digest, old.stored_len, 0);
end;

create table path_samples (
    path_id integer not null references paths(id) on delete cascade,
    digest  blob    not null check (length(digest) = 32),
    primary key (path_id, digest)
) without rowid;

create table path_samples_done (
    path_id integer primary key references paths(id) on delete cascade
);

create trigger path_samples_on_root after update of root_kind, root_digest on paths
when new.root_kind is not old.root_kind or new.root_digest is not old.root_digest
begin
    delete from path_samples where path_id = old.id;
    delete from path_samples_done where path_id = old.id;
end;
"#;

/// One sampled chunk: its digest and its stored (compressed) size here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChunkSample {
    pub digest: Digest,
    pub stored_len: u64,
}

/// The answer to [`Store::samples_since`]: the `±samples` of a watch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SampleAnswer {
    /// The last journal entry included.
    pub seq: u64,
    /// `added` is the whole sample, and `removed` empty.
    pub full: bool,
    pub added: Vec<ChunkSample>,
    pub removed: Vec<Digest>,
}

fn u(i: i64) -> u64 {
    u64::try_from(i).unwrap_or(0)
}

fn digest_of(b: &[u8]) -> Option<Digest> {
    <[u8; 32]>::try_from(b).ok().map(Digest::from_bytes)
}

impl Store {
    /// The sample journal's last `seq`.
    pub fn sample_position(&self) -> Result<u64, StoreError> {
        Ok(self.db().read(|r| last_seq(r.conn()))?)
    }

    /// The `±samples` since `seq` (a delta, a digest changed several times
    /// appearing once with its latest state), or the whole sample with
    /// `full` if `seq` is `None`, behind the trimmed floor or ahead of the
    /// journal.
    pub fn samples_since(&self, seq: Option<u64>) -> Result<SampleAnswer, StoreError> {
        let ans = self.db().read(|r| {
            let c = r.conn();
            let floor: i64 = c.query_row("select floor from sample_meta", [], |r| r.get(0))?;
            let last = last_seq(c)?;
            let mut ans = SampleAnswer {
                seq: last,
                ..SampleAnswer::default()
            };
            match seq {
                Some(seq) if seq >= u(floor) && seq <= last => {
                    let mut stmt = c.prepare_cached(
                        "select digest, stored_len, present from sample_journal \
                         where seq > ?1 order by seq",
                    )?;
                    let rows =
                        stmt.query_map(params![i64::try_from(seq).unwrap_or(i64::MAX)], |r| {
                            Ok((
                                r.get::<_, Vec<u8>>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, bool>(2)?,
                            ))
                        })?;
                    let mut latest: BTreeMap<Digest, Option<u64>> = BTreeMap::new();
                    for row in rows {
                        let (d, len, present) = row?;
                        if let Some(d) = digest_of(&d) {
                            latest.insert(d, present.then_some(u(len)));
                        }
                    }
                    for (digest, len) in latest {
                        match len {
                            Some(stored_len) => ans.added.push(ChunkSample { digest, stored_len }),
                            None => ans.removed.push(digest),
                        }
                    }
                }
                _ => {
                    ans.full = true;
                    let mut stmt =
                        c.prepare_cached("select digest, stored_len from sampled order by digest")?;
                    let rows =
                        stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
                    for row in rows {
                        let (d, len) = row?;
                        if let Some(digest) = digest_of(&d) {
                            ans.added.push(ChunkSample {
                                digest,
                                stored_len: u(len),
                            });
                        }
                    }
                }
            }
            Ok(ans)
        })?;
        let first = self.db().read(|r| {
            Ok(r.conn()
                .query_row("select min(seq) from sample_journal", [], |r| {
                    r.get::<_, Option<i64>>(0)
                })
                .optional()?
                .flatten())
        })?;
        if let Some(first) = first.map(u)
            && ans.seq.saturating_sub(first) >= MAX_SAMPLE_JOURNAL + MAX_SAMPLE_JOURNAL / 4
        {
            self.trim_samples(ans.seq.saturating_sub(MAX_SAMPLE_JOURNAL))?;
        }
        Ok(ans)
    }

    /// Drops sample journal entries up to and including `upto`.
    pub fn trim_samples(&self, upto: u64) -> Result<(), StoreError> {
        let upto = i64::try_from(upto).unwrap_or(i64::MAX);
        self.db()
            .write(ekabuild_db::Durability::Relaxed, move |t| {
                let c = t.conn();
                c.execute("delete from sample_journal where seq <= ?1", params![upto])?;
                c.execute(
                    "update sample_meta set floor = max(floor, ?1)",
                    params![upto],
                )?;
                Ok(())
            })?;
        Ok(())
    }

    /// The sampled chunks of each of `paths` (`K_p`, with their stored
    /// sizes), computing and keeping them for paths not seen before.
    /// Paths that are not registered or have no content yet are left out.
    /// A sampled chunk of a path that is not (or no longer) in the CAS is
    /// left out too: it cannot be shipped from here.
    pub fn path_samples(
        &self,
        paths: &[StorePath],
    ) -> Result<Vec<(StorePath, Vec<ChunkSample>)>, StoreError> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let Some(rec) = self.db().path_info(p)? else {
                continue;
            };
            let Some(root) = rec.root.as_ref() else {
                continue;
            };
            let done = self.db().read(|r| {
                Ok(r.conn()
                    .query_row(
                        "select 1 from path_samples_done where path_id = ?1",
                        params![rec.id],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some())
            })?;
            if !done {
                let node = node_from_root(root)?;
                let tree = tree_of(self.objects(), &node)?;
                let keys: Vec<[u8; 32]> = object_keys(&tree, &node)?
                    .into_iter()
                    .filter(|k| k.kind == ObjectKind::Chunk && k.digest.is_sampled(SAMPLE_DIVISOR))
                    .map(|k| *k.digest.as_bytes())
                    .collect();
                let (id, root_digest) = (rec.id, root_digest_of(root));
                self.db()
                    .write(ekabuild_db::Durability::Relaxed, move |t| {
                        let c = t.conn();
                        // Only if the row (and its content) is still the
                        // one that was walked.
                        let same: bool = c
                            .query_row(
                                "select 1 from paths where id = ?1 and root_digest is ?2",
                                params![id, root_digest],
                                |_| Ok(()),
                            )
                            .optional()?
                            .is_some();
                        if !same {
                            return Ok(());
                        }
                        let mut ins = c.prepare_cached(
                            "insert or ignore into path_samples (path_id, digest) values (?1, ?2)",
                        )?;
                        for k in &keys {
                            ins.execute(params![id, &k[..]])?;
                        }
                        c.execute(
                            "insert or ignore into path_samples_done (path_id) values (?1)",
                            params![id],
                        )?;
                        Ok(())
                    })?;
            }
            let samples = self.db().read(|r| {
                let mut stmt = r.conn().prepare_cached(
                    "select s.digest, s.stored_len from path_samples p \
                     join sampled s on s.digest = p.digest where p.path_id = ?1 order by 1",
                )?;
                let rows = stmt.query_map(params![rec.id], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
                })?;
                let mut v = Vec::new();
                for row in rows {
                    let (d, len) = row?;
                    if let Some(digest) = digest_of(&d) {
                        v.push(ChunkSample {
                            digest,
                            stored_len: u(len),
                        });
                    }
                }
                Ok(v)
            })?;
            out.push((p.clone(), samples));
        }
        Ok(out)
    }

    /// Every sampled chunk digest of the store (for tests and tools).
    pub fn sampled_digests(&self) -> Result<HashSet<Digest>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r.conn().prepare_cached("select digest from sampled")?;
            let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
            let mut s = HashSet::new();
            for row in rows {
                if let Some(d) = digest_of(&row?) {
                    s.insert(d);
                }
            }
            Ok(s)
        })?)
    }
}

/// `paths.root_digest` of a root node (NULL for a symlink).
fn root_digest_of(root: &ekabuild_db::RootNode) -> Option<Vec<u8>> {
    match root {
        ekabuild_db::RootNode::File { digest, .. }
        | ekabuild_db::RootNode::Directory { digest, .. } => Some(digest.to_vec()),
        ekabuild_db::RootNode::Symlink { .. } => None,
    }
}

/// The last `seq` handed out (`sqlite_sequence`, which survives trimming).
fn last_seq(c: &rusqlite::Connection) -> Result<u64, ekabuild_db::DbError> {
    let s: Option<i64> = c
        .query_row(
            "select seq from sqlite_sequence where name = 'sample_journal'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(s.map_or(0, u))
}
