//! The lease tables (`docs/m6-design.md` §3, M6b WP6): leases this daemon
//! lent and leases it borrowed, persisted until they end.
//!
//! They are their own migration domain, [`LEASE_DOMAIN`], applied after
//! ekabuild-store's (`lease_paths` names store paths by base name, as the
//! store's tables do), so lease schema changes never interleave with the
//! store's version numbers. The daemon owns the meaning of the JSON
//! columns (`ekabuild-peer::lease::wire`); this module only stores rows.
//!
//! - `lease_lent`: one row per issued lease. The secret is never stored,
//!   only its BLAKE3 hash (§8.3). `redeemed_by` binds the lease to the
//!   first node that redeemed it.
//! - `lease_paths`: the lease set's roots (paths the borrower uploaded or
//!   built under the lease); what it may read is their closure.
//! - `lease_borrowed`: one row per accepted ticket, so the lease executor
//!   comes back after a restart until the lease ends.

use ekabuild_core::StorePath;
use ekabuild_db::{Durability, Migration, MigrationStep};
use rusqlite::{OptionalExtension, params};

use crate::error::StoreError;
use crate::store::Store;

/// The migration domain of the lease tables.
pub const LEASE_DOMAIN: &str = "ekabuild-lease";

const LEASE_SCHEMA_V1: &str = r#"
create table lease_lent (
    id          text    primary key,                -- 32 hex digits
    secret_hash blob    not null check (length(secret_hash) = 32), -- BLAKE3(secret)
    created     integer not null,                   -- unix seconds
    expiry      integer not null,                   -- unix seconds
    limits      text    not null,                   -- JSON
    systems     text    not null,                   -- JSON array
    features    text    not null,                   -- JSON array
    redeemed_by text,                               -- node id (hex)
    attempts    integer not null default 0,         -- failed redemptions
    state       text    not null,                   -- open|active|draining|revoked|expired
    usage       text    not null default '{}'       -- JSON counters
) without rowid;
create index lease_lent_node on lease_lent(redeemed_by);

create table lease_paths (
    lease     text not null references lease_lent(id) on delete cascade,
    base_name text not null,
    primary key (lease, base_name)
) without rowid;

create table lease_borrowed (
    id       text    primary key,
    ticket   text    not null,
    lender   text    not null,                      -- node id (hex)
    expiry   integer not null,
    trust    text    not null,
    speed    real    not null,
    terms    text    not null,                      -- JSON: the lender's answer
    state    text    not null,
    accepted integer not null
) without rowid;
"#;

/// The lease tables' migrations; pass them in
/// [`DbOptions::migrations`](ekabuild_db::DbOptions::migrations) after
/// [`crate::STORE_MIGRATIONS`].
pub const LEASE_MIGRATIONS: &[Migration] = &[Migration {
    domain: LEASE_DOMAIN,
    version: 1,
    name: "leases",
    step: MigrationStep::Sql(LEASE_SCHEMA_V1),
}];

/// A row of `lease_lent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LentRow {
    pub id: String,
    pub secret_hash: [u8; 32],
    pub created: u64,
    pub expiry: u64,
    pub limits: String,
    pub systems: String,
    pub features: String,
    pub redeemed_by: Option<String>,
    pub attempts: u32,
    pub state: String,
    pub usage: String,
}

/// A row of `lease_borrowed`.
#[derive(Debug, Clone, PartialEq)]
pub struct BorrowedRow {
    pub id: String,
    pub ticket: String,
    pub lender: String,
    pub expiry: u64,
    pub trust: String,
    pub speed: f64,
    pub terms: String,
    pub state: String,
    pub accepted: u64,
}

fn i(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl Store {
    /// Insert or replace a lent lease.
    pub fn lease_put_lent(&self, r: LentRow) -> Result<(), StoreError> {
        Ok(self.db().write(Durability::Durable, move |t| {
            t.conn().execute(
                "insert or replace into lease_lent (id, secret_hash, created, expiry, limits, \
                 systems, features, redeemed_by, attempts, state, usage) \
                 values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    r.id,
                    &r.secret_hash[..],
                    i(r.created),
                    i(r.expiry),
                    r.limits,
                    r.systems,
                    r.features,
                    r.redeemed_by,
                    r.attempts,
                    r.state,
                    r.usage
                ],
            )?;
            Ok(())
        })?)
    }

    /// Update a lent lease's state, binding, attempts and counters.
    pub fn lease_update_lent(
        &self,
        id: &str,
        state: &str,
        redeemed_by: Option<&str>,
        attempts: u32,
        usage: &str,
    ) -> Result<(), StoreError> {
        let (id, state, node, usage) = (
            id.to_owned(),
            state.to_owned(),
            redeemed_by.map(str::to_owned),
            usage.to_owned(),
        );
        Ok(self.db().write(Durability::Durable, move |t| {
            t.conn().execute(
                "update lease_lent set state = ?2, redeemed_by = ?3, attempts = ?4, usage = ?5 \
                 where id = ?1",
                params![id, state, node, attempts, usage],
            )?;
            Ok(())
        })?)
    }

    /// Every lent lease.
    pub fn lease_lent(&self) -> Result<Vec<LentRow>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r.conn().prepare(
                "select id, secret_hash, created, expiry, limits, systems, features, \
                 redeemed_by, attempts, state, usage from lease_lent order by created",
            )?;
            let rows = stmt.query_map([], |row| {
                let h: Vec<u8> = row.get(1)?;
                let mut secret_hash = [0u8; 32];
                if h.len() == 32 {
                    secret_hash.copy_from_slice(&h);
                }
                Ok(LentRow {
                    id: row.get(0)?,
                    secret_hash,
                    created: u(row.get(2)?),
                    expiry: u(row.get(3)?),
                    limits: row.get(4)?,
                    systems: row.get(5)?,
                    features: row.get(6)?,
                    redeemed_by: row.get(7)?,
                    attempts: row.get(8)?,
                    state: row.get(9)?,
                    usage: row.get(10)?,
                })
            })?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?)
    }

    /// Delete lent leases that ended before `before` (Unix seconds), with
    /// their lease sets.
    pub fn lease_prune_lent(&self, before: u64) -> Result<usize, StoreError> {
        Ok(self.db().write(Durability::Relaxed, move |t| {
            let c = t.conn();
            c.execute(
                "delete from lease_paths where lease in (select id from lease_lent \
                 where state in ('revoked', 'expired') and expiry < ?1)",
                params![i(before)],
            )?;
            Ok(c.execute(
                "delete from lease_lent where state in ('revoked', 'expired') and expiry < ?1",
                params![i(before)],
            )?)
        })?)
    }

    /// Add `paths` to a lease set's roots.
    pub fn lease_add_paths(&self, lease: &str, paths: Vec<StorePath>) -> Result<(), StoreError> {
        let lease = lease.to_owned();
        Ok(self.db().write(Durability::Relaxed, move |t| {
            let mut stmt = t.conn().prepare_cached(
                "insert or ignore into lease_paths (lease, base_name) values (?1, ?2)",
            )?;
            for p in &paths {
                stmt.execute(params![lease, p.base_name()])?;
            }
            Ok(())
        })?)
    }

    /// A lease set's roots (base names that no longer parse are skipped).
    pub fn lease_paths(&self, lease: &str) -> Result<Vec<StorePath>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r
                .conn()
                .prepare_cached("select base_name from lease_paths where lease = ?1")?;
            let rows = stmt.query_map(params![lease], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for n in rows {
                if let Ok(p) = StorePath::from_base_name(&n?) {
                    out.push(p);
                }
            }
            Ok(out)
        })?)
    }

    /// Insert or replace a borrowed lease.
    pub fn lease_put_borrowed(&self, r: BorrowedRow) -> Result<(), StoreError> {
        Ok(self.db().write(Durability::Durable, move |t| {
            t.conn().execute(
                "insert or replace into lease_borrowed (id, ticket, lender, expiry, trust, speed, \
                 terms, state, accepted) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    r.id,
                    r.ticket,
                    r.lender,
                    i(r.expiry),
                    r.trust,
                    r.speed,
                    r.terms,
                    r.state,
                    i(r.accepted)
                ],
            )?;
            Ok(())
        })?)
    }

    /// Set a borrowed lease's state.
    pub fn lease_set_borrowed_state(&self, id: &str, state: &str) -> Result<(), StoreError> {
        let (id, state) = (id.to_owned(), state.to_owned());
        Ok(self.db().write(Durability::Durable, move |t| {
            t.conn().execute(
                "update lease_borrowed set state = ?2 where id = ?1",
                params![id, state],
            )?;
            Ok(())
        })?)
    }

    /// One borrowed lease.
    pub fn lease_borrowed_one(&self, id: &str) -> Result<Option<BorrowedRow>, StoreError> {
        Ok(self.db().read(|r| {
            Ok(r.conn()
                .query_row(
                    "select id, ticket, lender, expiry, trust, speed, terms, state, accepted \
                     from lease_borrowed where id = ?1",
                    params![id],
                    borrowed_row,
                )
                .optional()?)
        })?)
    }

    /// Every borrowed lease.
    pub fn lease_borrowed(&self) -> Result<Vec<BorrowedRow>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r.conn().prepare(
                "select id, ticket, lender, expiry, trust, speed, terms, state, accepted \
                 from lease_borrowed order by accepted",
            )?;
            let rows = stmt.query_map([], borrowed_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?)
    }
}

fn borrowed_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BorrowedRow> {
    Ok(BorrowedRow {
        id: row.get(0)?,
        ticket: row.get(1)?,
        lender: row.get(2)?,
        expiry: u(row.get(3)?),
        trust: row.get(4)?,
        speed: row.get(5)?,
        terms: row.get(6)?,
        state: row.get(7)?,
        accepted: u(row.get(8)?),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::StoreConfig;
    use crate::testutil::TestDir;

    fn lent(id: &str, state: &str, expiry: u64) -> LentRow {
        LentRow {
            id: id.into(),
            secret_hash: [7u8; 32],
            created: 1,
            expiry,
            limits: r#"{"jobs":2}"#.into(),
            systems: "[]".into(),
            features: "[]".into(),
            redeemed_by: None,
            attempts: 0,
            state: state.into(),
            usage: "{}".into(),
        }
    }

    #[test]
    fn lent_borrowed_and_lease_sets_persist() {
        let dir = TestDir::new().unwrap();
        let s = &Store::open(dir.path(), StoreConfig::isolated()).unwrap();
        s.lease_put_lent(lent("a", "open", 100)).unwrap();
        s.lease_put_lent(lent("b", "revoked", 50)).unwrap();
        s.lease_update_lent("a", "active", Some("node"), 1, r#"{"builds":1}"#)
            .unwrap();
        let rows = s.lease_lent().unwrap();
        assert_eq!(rows.len(), 2);
        let a = rows.iter().find(|r| r.id == "a").unwrap();
        assert_eq!(a.state, "active");
        assert_eq!(a.redeemed_by.as_deref(), Some("node"));
        assert_eq!(a.attempts, 1);
        assert_eq!(a.secret_hash, [7u8; 32]);

        let p = StorePath::from_base_name("7rjj86a15146cq1d3qy068lml7n8ykzm-hello").unwrap();
        s.lease_add_paths("a", vec![p.clone(), p.clone()]).unwrap();
        s.lease_add_paths("b", vec![p.clone()]).unwrap();
        assert_eq!(s.lease_paths("a").unwrap(), vec![p.clone()]);
        // Ended leases are pruned with their sets.
        assert_eq!(s.lease_prune_lent(60).unwrap(), 1);
        assert!(s.lease_paths("b").unwrap().is_empty());
        assert_eq!(s.lease_lent().unwrap().len(), 1);

        let b = BorrowedRow {
            id: "c".into(),
            ticket: "ekalease2…".into(),
            lender: "node".into(),
            expiry: 100,
            trust: "verified".into(),
            speed: 1.5,
            terms: "{}".into(),
            state: "active".into(),
            accepted: 2,
        };
        s.lease_put_borrowed(b.clone()).unwrap();
        s.lease_set_borrowed_state("c", "draining").unwrap();
        let got = s.lease_borrowed_one("c").unwrap().unwrap();
        assert_eq!(got.state, "draining");
        assert_eq!(got.speed, 1.5);
        assert_eq!(s.lease_borrowed().unwrap().len(), 1);
        assert!(s.lease_borrowed_one("x").unwrap().is_none());
    }
}
