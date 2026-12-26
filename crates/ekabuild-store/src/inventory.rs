//! The inventory journal (`docs/m5-design.md` §2.4, §3.1): what this store
//! holds, as a journal another machine can follow (`InventorySince`).
//!
//! A remote orchestrator keeps an inventory of every builder it uses
//! (`ekabuild-sched::place::PathInventory`). For an ekabuildd builder it
//! does not have to probe path by path: it asks this journal for what
//! changed since the last answer it saw, `(epoch, seq)`.
//!
//! - **Triggers** on ekabuild-db's `paths` table append one row per change
//!   of validity (a path registered valid, or materialised; a valid path
//!   deleted, or no longer materialised), so every way a path becomes valid
//!   or invalid is covered without the registering or deleting code knowing
//!   about the journal (the same technique as `cas_dead_roots`).
//! - **Epoch**: a random number chosen when the journal is created (schema
//!   v4) and kept across restarts, so a client's `(epoch, seq)` stays
//!   usable after this daemon restarts: it gets a delta, not a snapshot.
//! - **Trimming**: the journal keeps at most [`MAX_JOURNAL`] entries; older
//!   ones are dropped and `floor` remembers the last dropped `seq`. A client
//!   behind the floor, or with another epoch, gets a **full** answer: every
//!   valid path, and the `seq` it covers, read in one snapshot.
//!
//! The journal is a hint for placement, never trusted for correctness:
//! staging always re-queries the remote.
//!
//! **Watching** (M6, `InventoryWatch`): a watcher polls
//! [`Store::inventory_generation`] (an in-memory counter of DB commits)
//! and reads the journal only after it changed, so pushing deltas to
//! peers costs no query while the store is quiet.

use std::collections::BTreeMap;

use ekabuild_core::StorePath;
use rusqlite::{OptionalExtension, params};

use crate::error::StoreError;
use crate::store::Store;

/// Journal entries kept; older ones are trimmed.
pub const MAX_JOURNAL: u64 = 1 << 20;

/// Schema v4 of ekabuild-store's tables: the inventory journal.
pub(crate) const STORE_SCHEMA_V4: &str = r#"
create table inventory_meta (
    id    integer primary key check (id = 1),
    epoch integer not null,                         -- random, never 0
    floor integer not null                          -- last trimmed seq
);
insert into inventory_meta (id, epoch, floor)
values (1, (random() & 9223372036854775807) | 1, 0);

create table inventory_journal (
    seq       integer primary key autoincrement,
    base_name text    not null,
    valid     integer not null check (valid in (0, 1))
);

create trigger inventory_on_insert after insert on paths
when new.state = 1
begin
    insert into inventory_journal (base_name, valid) values (new.base_name, 1);
end;

create trigger inventory_on_update after update of state on paths
when (old.state = 1) <> (new.state = 1)
begin
    insert into inventory_journal (base_name, valid) values (new.base_name, new.state = 1);
end;

create trigger inventory_on_delete after delete on paths
when old.state = 1
begin
    insert into inventory_journal (base_name, valid) values (old.base_name, 0);
end;
"#;

/// The answer to [`Store::inventory_since`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryAnswer {
    pub epoch: u64,
    /// The last journal entry included.
    pub seq: u64,
    /// `added` holds every valid path (the client's epoch or position was
    /// unusable); `removed` is empty.
    pub full: bool,
    pub added: Vec<StorePath>,
    pub removed: Vec<StorePath>,
}

fn u(i: i64) -> u64 {
    u64::try_from(i).unwrap_or(0)
}

impl Store {
    /// A number that changes whenever the metadata DB commits (and so
    /// whenever the journal may have moved): a free check before
    /// [`Store::inventory_since`] for a watcher (`InventoryWatch`,
    /// `docs/m6-design.md` §4.3). Never decreases while the store is open.
    pub fn inventory_generation(&self) -> u64 {
        self.db().stats().commits
    }

    /// The journal's epoch and its last `seq`.
    pub fn inventory_position(&self) -> Result<(u64, u64), StoreError> {
        Ok(self.db().read(|r| {
            let c = r.conn();
            let epoch: i64 = c.query_row("select epoch from inventory_meta", [], |r| r.get(0))?;
            Ok((u(epoch), last_seq(c)?))
        })?)
    }

    /// What changed among the valid paths since `(epoch, seq)`, or every
    /// valid path if the journal cannot say (see the module docs). For a
    /// delta, a path changed several times appears once, with its latest
    /// state.
    pub fn inventory_since(&self, epoch: u64, seq: u64) -> Result<InventoryAnswer, StoreError> {
        let ans = self.db().read(|r| {
            let c = r.conn();
            let (cur, floor): (i64, i64) =
                c.query_row("select epoch, floor from inventory_meta", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            let last = last_seq(c)?;
            let mut ans = InventoryAnswer {
                epoch: u(cur),
                seq: last,
                ..InventoryAnswer::default()
            };
            if epoch == u(cur) && seq >= u(floor) && seq <= last {
                let mut stmt = c.prepare_cached(
                    "select base_name, valid from inventory_journal where seq > ?1 order by seq",
                )?;
                let rows = stmt
                    .query_map(params![i64::try_from(seq).unwrap_or(i64::MAX)], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?))
                    })?;
                let mut latest: BTreeMap<String, bool> = BTreeMap::new();
                for row in rows {
                    let (name, valid) = row?;
                    latest.insert(name, valid);
                }
                for (name, valid) in latest {
                    let Ok(p) = StorePath::from_base_name(&name) else {
                        continue;
                    };
                    if valid {
                        ans.added.push(p);
                    } else {
                        ans.removed.push(p);
                    }
                }
            } else {
                ans.full = true;
                let mut stmt =
                    c.prepare_cached("select base_name from paths where state = 1 order by 1")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for row in rows {
                    if let Ok(p) = StorePath::from_base_name(&row?) {
                        ans.added.push(p);
                    }
                }
            }
            Ok(ans)
        })?;
        let first = self
            .db()
            .read(|r| {
                Ok(r.conn()
                    .query_row("select min(seq) from inventory_journal", [], |r| {
                        r.get::<_, Option<i64>>(0)
                    })
                    .optional()?
                    .flatten())
            })?
            .map(u);
        if let Some(first) = first
            && ans.seq.saturating_sub(first) >= MAX_JOURNAL + MAX_JOURNAL / 4
        {
            self.trim_inventory(ans.seq.saturating_sub(MAX_JOURNAL))?;
        }
        Ok(ans)
    }

    /// Drops journal entries up to and including `upto`.
    pub fn trim_inventory(&self, upto: u64) -> Result<(), StoreError> {
        let upto = i64::try_from(upto).unwrap_or(i64::MAX);
        self.db()
            .write(ekabuild_db::Durability::Relaxed, move |t| {
                let c = t.conn();
                c.execute(
                    "delete from inventory_journal where seq <= ?1",
                    params![upto],
                )?;
                c.execute(
                    "update inventory_meta set floor = max(floor, ?1)",
                    params![upto],
                )?;
                Ok(())
            })?;
        Ok(())
    }
}

/// The last `seq` handed out (`sqlite_sequence`, which survives trimming).
fn last_seq(c: &rusqlite::Connection) -> Result<u64, ekabuild_db::DbError> {
    let s: Option<i64> = c
        .query_row(
            "select seq from sqlite_sequence where name = 'inventory_journal'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok(s.map_or(0, u))
}
