//! Versioned schema migrations.
//!
//! Migrations are grouped by **domain** (a crate or subsystem, e.g.
//! `ekabuild-db`, later `ekabuild-store` for the object index). Within a
//! domain, versions run 1, 2, 3, … without gaps and each is applied exactly
//! once, in its own `BEGIN IMMEDIATE` transaction, together with its
//! `schema_migrations` row. Domains are applied in the order given to
//! [`crate::DbOptions`], after this crate's own [`CORE_MIGRATIONS`], so a
//! later domain may reference earlier domains' tables.
//!
//! A DB with an applied version newer than any known one is refused
//! ([`DbError::SchemaTooNew`]); an applied version whose name differs from
//! the known one is refused too (two branches diverged).

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::error::DbError;

/// One migration step.
#[derive(Debug, Clone, Copy)]
pub enum MigrationStep {
    /// SQL run with `execute_batch`.
    Sql(&'static str),
    /// Arbitrary code, for data migrations.
    Code(fn(&Transaction<'_>) -> rusqlite::Result<()>),
}

/// A versioned migration of one domain.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub domain: &'static str,
    pub version: u32,
    /// Short identifier, recorded and checked on later opens.
    pub name: &'static str,
    pub step: MigrationStep,
}

/// Domain of this crate's own schema.
pub const CORE_DOMAIN: &str = "ekabuild-db";

/// Schema v1 of the metadata DB.
pub const SCHEMA_V1: &str = r#"
-- One row per registered store path.
create table paths (
    id                integer primary key,          -- stable row id, used by refs
    base_name         text not null unique,         -- '<hash>-<name>'
    nar_hash          blob not null check (length(nar_hash) = 32), -- SHA-256 digest
    nar_size          integer not null check (nar_size >= 0),
    -- Root node of the content in the CAS; all NULL until ingested.
    root_kind         integer,                      -- 0 file, 1 directory, 2 symlink
    root_digest       blob,                         -- BLAKE3 (file/directory)
    root_size         integer,                      -- file/directory
    root_executable   integer,                      -- file
    root_target       blob,                         -- symlink
    deriver           text,                         -- base name
    ca                text,                         -- ContentAddress::render()
    sigs              text,                         -- space-separated
    ultimate          integer not null default 0 check (ultimate in (0, 1)),
    registration_time integer not null,             -- unix seconds
    state             integer not null check (state in (0, 1, 2)), -- cas-only, materialised, pending
    check (
        (root_kind is null and root_digest is null and root_size is null
            and root_executable is null and root_target is null)
     or (root_kind = 0 and length(root_digest) = 32 and root_size is not null
            and root_executable in (0, 1) and root_target is null)
     or (root_kind = 1 and length(root_digest) = 32 and root_size is not null
            and root_executable is null and root_target is null)
     or (root_kind = 2 and root_digest is null and root_size is null
            and root_executable is null and root_target is not null)
    )
);

-- References between paths (Nix's Refs). Self-references are (n, n).
create table refs (
    referrer  integer not null references paths(id) on delete cascade,
    reference integer not null references paths(id) on delete restrict,
    primary key (referrer, reference)
) without rowid;
create index refs_reference on refs(reference);

-- As Nix's DeleteSelfRefs: a self-reference must not block deletion.
create trigger paths_delete_self_refs before delete on paths
begin
    delete from refs where referrer = old.id and reference = old.id;
end;

-- Statically known outputs of a registered .drv (Nix's DerivationOutputs).
create table derivation_outputs (
    drv         integer not null references paths(id) on delete cascade,
    output_name text not null,
    out_path    text not null,                      -- base name
    primary key (drv, output_name)
) without rowid;
create index derivation_outputs_out_path on derivation_outputs(out_path);

-- Realisations of derivation outputs (Nix's BuildTraceV3 / Realisations).
-- No foreign key to paths: a realisation may name an absent output path.
create table realisations (
    drv_path    text not null,                      -- base name of the .drv
    output_name text not null,
    out_path    text not null,                      -- base name
    sigs        text,                               -- space-separated
    primary key (drv_path, output_name)
) without rowid;
create index realisations_out_path on realisations(out_path);

-- Realisations a realisation depends on (Nix's RealisationsRefs).
create table realisation_refs (
    drv_path        text not null,
    output_name     text not null,
    dep_drv_path    text not null,
    dep_output_name text not null,
    primary key (drv_path, output_name, dep_drv_path, dep_output_name),
    foreign key (drv_path, output_name)
        references realisations(drv_path, output_name) on delete cascade,
    foreign key (dep_drv_path, dep_output_name)
        references realisations(drv_path, output_name) on delete restrict
) without rowid;
create index realisation_refs_dep on realisation_refs(dep_drv_path, dep_output_name);

-- Incremental import watermarks: highest source row id copied, per source.
create table import_watermarks (
    source  text primary key,                       -- e.g. '/nix/var/nix/db/db.sqlite#ValidPaths'
    last_id integer not null
) without rowid;
"#;

/// This crate's migrations.
pub const CORE_MIGRATIONS: &[Migration] = &[Migration {
    domain: CORE_DOMAIN,
    version: 1,
    name: "initial",
    step: MigrationStep::Sql(SCHEMA_V1),
}];

const BOOTSTRAP: &str = "
create table if not exists schema_migrations (
    domain     text not null,
    version    integer not null,
    name       text not null,
    applied_at integer not null,
    primary key (domain, version)
) without rowid;";

/// Check that each domain appears once, with versions 1..=n in order.
fn validate(sets: &[&[Migration]]) -> Result<(), DbError> {
    let mut last: BTreeMap<&str, u32> = BTreeMap::new();
    let mut closed: BTreeSet<&str> = BTreeSet::new();
    for set in sets {
        let mut here = BTreeSet::new();
        for m in *set {
            if closed.contains(m.domain) {
                return Err(mig_err(m, "domain split across migration sets"));
            }
            let prev = last.get(m.domain).copied().unwrap_or(0);
            if m.version != prev + 1 {
                return Err(mig_err(m, format!("expected version {}", prev + 1)));
            }
            last.insert(m.domain, m.version);
            here.insert(m.domain);
        }
        closed.extend(here);
    }
    Ok(())
}

fn mig_err(m: &Migration, reason: impl Into<String>) -> DbError {
    DbError::Migration {
        domain: m.domain.to_owned(),
        version: m.version,
        reason: reason.into(),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Apply every not-yet-applied migration; returns the `(domain, version)`
/// pairs applied by this call.
pub fn apply_migrations(
    conn: &mut Connection,
    sets: &[&[Migration]],
) -> Result<Vec<(String, u32)>, DbError> {
    validate(sets)?;
    conn.execute_batch(BOOTSTRAP)?;

    // Refuse newer or diverged schemas before changing anything.
    let mut known_max: BTreeMap<&str, u32> = BTreeMap::new();
    for m in sets.iter().flat_map(|s| s.iter()) {
        known_max.insert(m.domain, m.version);
    }
    {
        let mut stmt = conn.prepare("select domain, version, name from schema_migrations")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (domain, version, name) = row?;
            let Some(&known) = known_max.get(domain.as_str()) else {
                // A domain this binary doesn't use (e.g. opened by a tool
                // that doesn't register ekabuild-store's migrations): leave it.
                continue;
            };
            if version > known {
                return Err(DbError::SchemaTooNew {
                    domain,
                    found: version,
                    known,
                });
            }
            let m = sets
                .iter()
                .flat_map(|s| s.iter())
                .find(|m| m.domain == domain && m.version == version);
            if let Some(m) = m
                && m.name != name
            {
                return Err(mig_err(
                    m,
                    format!("applied as '{name}', but this build calls it '{}'", m.name),
                ));
            }
        }
    }

    let mut applied = Vec::new();
    for m in sets.iter().flat_map(|s| s.iter()) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Re-check under the write lock: another process may have won.
        let done: Option<i64> = tx
            .query_row(
                "select 1 from schema_migrations where domain = ?1 and version = ?2",
                params![m.domain, m.version],
                |r| r.get(0),
            )
            .optional()?;
        if done.is_some() {
            continue;
        }
        let res = match m.step {
            MigrationStep::Sql(sql) => tx.execute_batch(sql),
            MigrationStep::Code(f) => f(&tx),
        };
        res.map_err(|e| mig_err(m, e.to_string()))?;
        tx.execute(
            "insert into schema_migrations (domain, version, name, applied_at) values (?1, ?2, ?3, ?4)",
            params![m.domain, m.version, m.name, now()],
        )?;
        tx.commit()?;
        applied.push((m.domain.to_owned(), m.version));
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Connection {
        Connection::open_in_memory().expect("open")
    }

    const EXTRA: &[Migration] = &[
        Migration {
            domain: "test-ext",
            version: 1,
            name: "objects",
            step: MigrationStep::Sql(
                "create table objects (digest blob primary key) without rowid;",
            ),
        },
        Migration {
            domain: "test-ext",
            version: 2,
            name: "seed",
            step: MigrationStep::Code(|tx| {
                tx.execute("insert into objects values (x'00')", [])
                    .map(|_| ())
            }),
        },
    ];

    #[test]
    fn applies_once_in_order() {
        let mut c = mem();
        let a = apply_migrations(&mut c, &[CORE_MIGRATIONS, EXTRA]).expect("apply");
        assert_eq!(
            a,
            vec![
                ("ekabuild-db".to_owned(), 1),
                ("test-ext".to_owned(), 1),
                ("test-ext".to_owned(), 2)
            ]
        );
        let again = apply_migrations(&mut c, &[CORE_MIGRATIONS, EXTRA]).expect("apply");
        assert!(again.is_empty());
        let n: i64 = c
            .query_row("select count(*) from objects", [], |r| r.get(0))
            .expect("count");
        assert_eq!(n, 1);
    }

    #[test]
    fn later_domain_added_later() {
        let mut c = mem();
        apply_migrations(&mut c, &[CORE_MIGRATIONS]).expect("apply");
        let a = apply_migrations(&mut c, &[CORE_MIGRATIONS, &EXTRA[..1]]).expect("apply");
        assert_eq!(a, vec![("test-ext".to_owned(), 1)]);
        let a = apply_migrations(&mut c, &[CORE_MIGRATIONS, EXTRA]).expect("apply");
        assert_eq!(a, vec![("test-ext".to_owned(), 2)]);
    }

    #[test]
    fn refuses_newer_schema() {
        let mut c = mem();
        apply_migrations(&mut c, &[CORE_MIGRATIONS, EXTRA]).expect("apply");
        let err = apply_migrations(&mut c, &[CORE_MIGRATIONS, &EXTRA[..1]]).unwrap_err();
        assert!(matches!(
            err,
            DbError::SchemaTooNew {
                found: 2,
                known: 1,
                ..
            }
        ));
    }

    #[test]
    fn refuses_renamed_migration() {
        let mut c = mem();
        apply_migrations(&mut c, &[CORE_MIGRATIONS, &EXTRA[..1]]).expect("apply");
        let renamed = [Migration {
            name: "other",
            ..EXTRA[0]
        }];
        let err = apply_migrations(&mut c, &[CORE_MIGRATIONS, &renamed]).unwrap_err();
        assert!(matches!(err, DbError::Migration { .. }), "{err}");
    }

    #[test]
    fn rejects_gaps_and_failing_migration_rolls_back() {
        let mut c = mem();
        let gap = [Migration {
            version: 2,
            ..EXTRA[0]
        }];
        assert!(apply_migrations(&mut c, &[CORE_MIGRATIONS, &gap]).is_err());

        let bad = [Migration {
            domain: "bad",
            version: 1,
            name: "bad",
            step: MigrationStep::Sql("create table t (x); select * from nonexistent;"),
        }];
        assert!(apply_migrations(&mut c, &[CORE_MIGRATIONS, &bad]).is_err());
        let t: Option<String> = c
            .query_row("select name from sqlite_master where name = 't'", [], |r| {
                r.get(0)
            })
            .optional()
            .expect("query");
        assert!(t.is_none(), "failed migration must roll back");
        let n: i64 = c
            .query_row(
                "select count(*) from schema_migrations where domain = 'bad'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(n, 0);
    }

    #[test]
    fn schema_is_without_rowid_where_natural() {
        let mut c = mem();
        apply_migrations(&mut c, &[CORE_MIGRATIONS]).expect("apply");
        for t in [
            "refs",
            "derivation_outputs",
            "realisations",
            "realisation_refs",
            "import_watermarks",
            "schema_migrations",
        ] {
            let sql: String = c
                .query_row("select sql from sqlite_master where name = ?1", [t], |r| {
                    r.get(0)
                })
                .expect("table");
            assert!(sql.contains("without rowid"), "{t}");
        }
    }
}
