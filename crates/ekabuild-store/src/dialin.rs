//! The dial-in token table (`docs/m8-dialin-design.md` §3): join tokens
//! this daemon issued as an orchestrator.
//!
//! Its own migration domain, [`DIALIN_DOMAIN`], so an older ekabuildd
//! (which skips unknown domains) still opens the DB after a rollback. The
//! secret is never stored, only its BLAKE3 hash; the daemon owns the
//! meaning of the JSON column.

use ekabuild_db::{Durability, Migration, MigrationStep};
use rusqlite::params;

use crate::error::StoreError;
use crate::store::Store;

/// The migration domain of the dial-in table.
pub const DIALIN_DOMAIN: &str = "ekabuild-dialin";

const DIALIN_SCHEMA_V1: &str = r#"
create table dialin_tokens (
    id           text    primary key,               -- 32 hex digits
    secret_hash  blob    not null check (length(secret_hash) = 32), -- BLAKE3(secret)
    name         text    not null default '',
    created      integer not null,                  -- unix seconds
    expiry       integer not null,                  -- unix seconds
    revoked      integer not null default 0,        -- unix seconds, 0: not
    max_builders integer not null default 0,        -- 0: any number
    trust        text    not null,                  -- builder-trust class
    keys         text    not null default '[]',     -- JSON array: builder-keys
    joins        integer not null default 0         -- successful joins
) without rowid;
"#;

/// The dial-in table's migrations; pass them in
/// [`DbOptions::migrations`](ekabuild_db::DbOptions::migrations) after
/// [`crate::STORE_MIGRATIONS`].
pub const DIALIN_MIGRATIONS: &[Migration] = &[Migration {
    domain: DIALIN_DOMAIN,
    version: 1,
    name: "dial-in tokens",
    step: MigrationStep::Sql(DIALIN_SCHEMA_V1),
}];

/// A row of `dialin_tokens`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRow {
    pub id: String,
    pub secret_hash: [u8; 32],
    pub name: String,
    pub created: u64,
    pub expiry: u64,
    pub revoked: u64,
    pub max_builders: u32,
    pub trust: String,
    pub keys: String,
    pub joins: u64,
}

fn i(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn u(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

impl Store {
    /// Insert or replace a token.
    pub fn dialin_put_token(&self, r: TokenRow) -> Result<(), StoreError> {
        Ok(self.db().write(Durability::Durable, move |t| {
            t.conn().execute(
                "insert or replace into dialin_tokens (id, secret_hash, name, created, expiry, \
                 revoked, max_builders, trust, keys, joins) \
                 values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    r.id,
                    &r.secret_hash[..],
                    r.name,
                    i(r.created),
                    i(r.expiry),
                    i(r.revoked),
                    r.max_builders,
                    r.trust,
                    r.keys,
                    i(r.joins)
                ],
            )?;
            Ok(())
        })?)
    }

    /// Every token, oldest first.
    pub fn dialin_tokens(&self) -> Result<Vec<TokenRow>, StoreError> {
        Ok(self.db().read(|r| {
            let mut stmt = r.conn().prepare(
                "select id, secret_hash, name, created, expiry, revoked, max_builders, trust, \
                 keys, joins from dialin_tokens order by created",
            )?;
            let rows = stmt.query_map([], |row| {
                let h: Vec<u8> = row.get(1)?;
                let mut secret_hash = [0u8; 32];
                if h.len() == 32 {
                    secret_hash.copy_from_slice(&h);
                }
                Ok(TokenRow {
                    id: row.get(0)?,
                    secret_hash,
                    name: row.get(2)?,
                    created: u(row.get(3)?),
                    expiry: u(row.get(4)?),
                    revoked: u(row.get(5)?),
                    max_builders: row.get(6)?,
                    trust: row.get(7)?,
                    keys: row.get(8)?,
                    joins: u(row.get(9)?),
                })
            })?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })?)
    }

    /// Delete tokens that expired or were revoked before `before` (Unix
    /// seconds).
    pub fn dialin_prune_tokens(&self, before: u64) -> Result<usize, StoreError> {
        Ok(self.db().write(Durability::Relaxed, move |t| {
            Ok(t.conn().execute(
                "delete from dialin_tokens where expiry < ?1 or (revoked > 0 and revoked < ?1)",
                params![i(before)],
            )?)
        })?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::StoreConfig;
    use crate::testutil::TestDir;

    #[test]
    fn tokens_round_trip() {
        let dir = TestDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::isolated()).unwrap();
        let row = TokenRow {
            id: "ab".repeat(16),
            secret_hash: [7; 32],
            name: "asg-x86".into(),
            created: 100,
            expiry: 1000,
            revoked: 0,
            max_builders: 4,
            trust: "trusted".into(),
            keys: r#"["fleet:AAAA"]"#.into(),
            joins: 0,
        };
        store.dialin_put_token(row.clone()).unwrap();
        assert_eq!(store.dialin_tokens().unwrap(), vec![row.clone()]);
        let mut r2 = row.clone();
        r2.revoked = 500;
        r2.joins = 3;
        store.dialin_put_token(r2.clone()).unwrap();
        assert_eq!(store.dialin_tokens().unwrap(), vec![r2]);
        assert_eq!(store.dialin_prune_tokens(400).unwrap(), 0);
        assert_eq!(store.dialin_prune_tokens(600).unwrap(), 1);
        assert!(store.dialin_tokens().unwrap().is_empty());
    }
}
