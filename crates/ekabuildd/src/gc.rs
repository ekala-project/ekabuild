//! Garbage collection: [`GcView`] (the daemon's store as an
//! [`ekabuild_gc::GcStore`]), `CollectGarbage` and `FindRoots`.
//!
//! Upstream: `LocalStore::collectGarbage`/`findRoots`
//! (`nix:src/libstore/gc.cc`), `invalidatePathChecked` and
//! `deleteStorePath` (`nix:src/libstore/local-store.cc`). The walk itself,
//! the temp-root handshake, `gc.lock`, `gc-socket` and `temproots/*` are in
//! `ekabuild-gc`; this module supplies the store operations.
//!
//! Deleting a path removes its DB row (with its references and derivation
//! outputs) and its materialised tree, which is all `bytesFreed` counts,
//! exactly as upstream's `deletePath` (the store dir is the authoritative
//! store). The CAS is a second copy kept for cheap updates and transfers:
//! after a deleting run, [`compact_cas`] reclaims pack space by the
//! `cas-*` retention policy (`ekabuild_store::compact`), and reports it
//! separately, as a log line to the client and in the daemon's log.

use ekabuild_core::{StoreDir, StorePath};
use ekabuild_db::{DbError, Durability, PathState};
use ekabuild_gc::{
    BoxError, DeleteError, GarbageCollector, GcAction, GcError, GcOptions, GcPathInfo, GcPaths,
    GcResults, GcSettings, GcStore, PathValidity, Roots, fsutil,
};
use ekabuild_store::CompactOptions;
use ekabuild_wire::daemon::{self as wire, OpError};
use ekabuild_wire::worker::GcAction as WireAction;

use crate::session::output_map;
use crate::state::Daemon;

/// The daemon's store, as the garbage collector sees it.
pub(crate) struct GcView<'a>(pub(crate) &'a Daemon);

fn boxed(e: impl std::fmt::Display) -> BoxError {
    e.to_string().into()
}

impl PathValidity for GcView<'_> {
    fn is_valid_path(&self, path: &StorePath) -> Result<bool, BoxError> {
        self.0.is_valid(path).map_err(boxed)
    }
}

impl GcStore for GcView<'_> {
    fn store_dir(&self) -> &StoreDir {
        self.0.store_dir()
    }

    fn query_path_info(&self, path: &StorePath) -> Result<Option<GcPathInfo>, BoxError> {
        Ok(self
            .0
            .valid_record(path)
            .map_err(boxed)?
            .map(|r| GcPathInfo {
                references: r.info.info.references.into_iter().collect(),
                deriver: r.info.info.deriver,
            }))
    }

    fn query_referrers(&self, path: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        let all: Vec<StorePath> = self.0.store.db().referrers(path)?.into_iter().collect();
        Ok(self
            .0
            .valid_subset(&all)
            .map_err(boxed)?
            .into_iter()
            .collect())
    }

    fn query_derivation_outputs(
        &self,
        drv: &StorePath,
    ) -> Result<Vec<Option<StorePath>>, BoxError> {
        if !self.0.is_valid(drv).map_err(boxed)? {
            return Ok(Vec::new());
        }
        Ok(output_map(self.0, drv)
            .map_err(boxed)?
            .into_values()
            .collect())
    }

    fn query_valid_derivers(&self, path: &StorePath) -> Result<Vec<StorePath>, BoxError> {
        let all: Vec<StorePath> = self
            .0
            .store
            .db()
            .read(|r| r.valid_derivers(path))?
            .into_iter()
            .collect();
        Ok(self
            .0
            .valid_subset(&all)
            .map_err(boxed)?
            .into_iter()
            .collect())
    }

    fn list_store_dir(&self) -> Result<Vec<String>, BoxError> {
        let dir = &self.0.store_dir_path;
        let mut names = Vec::new();
        for e in std::fs::read_dir(dir)
            .map_err(|e| format!("reading directory '{}': {e}", dir.display()))?
        {
            let e = e.map_err(|e| format!("reading directory '{}': {e}", dir.display()))?;
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    /// `invalidatePathChecked` then `deleteStorePath`: the DB row goes
    /// first (failing if a valid path still refers to it), then the tree.
    /// A row that never became valid (cas-only) is removed too.
    fn delete_path(&self, path: &StorePath) -> Result<u64, DeleteError> {
        let d = self.0;
        let other = |e: BoxError| DeleteError::Other(e);
        if d.is_valid(path).map_err(|e| other(boxed(e)))? {
            let referrers: Vec<StorePath> = d
                .store
                .db()
                .referrers(path)
                .map_err(|e| other(e.into()))?
                .into_iter()
                .filter(|r| r != path)
                .collect();
            let valid = d.valid_subset(&referrers).map_err(|e| other(boxed(e)))?;
            if !valid.is_empty() {
                let shown: Vec<String> =
                    valid.iter().map(|r| format!("'{}'", d.print(r))).collect();
                return Err(DeleteError::PathInUse(format!(
                    "cannot delete path '{}' because it is in use by {}",
                    d.print(path),
                    shown.join(", ")
                )));
            }
        }
        let p = path.clone();
        let deleted = d
            .store
            .db()
            .write(Durability::Relaxed, move |t| match t.path_info(&p)? {
                Some(rec) if matches!(rec.state, PathState::Materialised | PathState::CasOnly) => {
                    t.delete_paths(std::slice::from_ref(&p))
                }
                _ => Ok(0),
            });
        match deleted {
            Ok(_) => {}
            Err(DbError::PathInUse { path: _, referrer }) => {
                return Err(DeleteError::PathInUse(format!(
                    "cannot delete path '{}' because it is in use by '{}/{referrer}'",
                    d.print(path),
                    d.store_dir().as_str()
                )));
            }
            Err(e) => return Err(other(e.into())),
        }
        let real = d.store_dir_path.join(path.base_name());
        fsutil::delete_path(&real)
            .map_err(|e| other(format!("deleting '{}': {e}", real.display()).into()))
    }

    fn delete_entry(&self, name: &str) -> Result<Option<u64>, DeleteError> {
        fsutil::delete_store_entry(&self.0.store_dir_path, name)
            .map_err(|e| DeleteError::Other(e.into()))
    }

    fn deletion_finished(&self) -> Result<(), BoxError> {
        // Upstream `removeUnusedLinks`: `.links` entries that `OptimiseStore`
        // or `auto-optimise-store` (or a C++ client) made and nothing uses.
        fsutil::clean_links_dir(&self.0.store_dir_path.join(".links"))?;
        Ok(())
    }
}

/// The scheduler's temp roots as a session of the registry, held while
/// the guard lives (`{temp:builds}`).
fn scheduler_roots(d: &Daemon) -> Option<ekabuild_gc::TempRootSession> {
    let b = d.builds.get()?;
    let s = d.temp_roots.session("builds");
    s.add_all(&b.scheduler.temp_roots());
    Some(s)
}

/// The GC settings of a session.
fn gc_settings(d: &Daemon, s: &ekabuild_config::DaemonSettings) -> Option<GcSettings> {
    let interop = d.gc_interop()?;
    Some(GcSettings {
        keep_derivations: s.keep_derivations,
        keep_outputs: s.keep_outputs,
        interop,
        ..GcSettings::default()
    })
}

fn gc_err(e: GcError) -> OpError {
    OpError::new(e.to_string())
}

/// `FindRoots` (op 14): permanent, runtime and temp roots; `censor` hides
/// runtime and temp-root labels from untrusted clients.
pub(crate) fn find_roots(
    d: &Daemon,
    s: &ekabuild_config::DaemonSettings,
    censor: bool,
) -> Result<wire::Roots, OpError> {
    // Finding roots takes no lock; a guest reads them too.
    let settings = gc_settings(d, s).unwrap_or_default();
    let _builds = scheduler_roots(d);
    let view = GcView(d);
    let gc = GarbageCollector::new(&view, &d.gc_layout, &d.temp_roots, settings);
    let roots: Roots = gc.find_roots(censor).map_err(gc_err)?;
    Ok(roots)
}

/// The compaction policy from the daemon's `cas-*` settings.
pub(crate) fn compact_options(s: &ekabuild_config::DaemonSettings) -> CompactOptions {
    CompactOptions::default()
        .with_retention_period(std::time::Duration::from_secs(s.cas_retention_period))
        .with_retention_max_bytes(s.cas_retention_max_size)
        .with_min_dead_percent(s.cas_compaction_dead_percent)
        // A GC reply should not wait long behind a running substitution.
        .with_lease_timeout(std::time::Duration::from_secs(10))
}

/// Reclaims CAS pack space after a deleting GC (`cas-compact-on-gc`).
/// Never fails the GC: returns the line to log to the client.
pub(crate) fn compact_cas(d: &Daemon) -> Option<String> {
    if !d.settings.cas_compact_on_gc {
        return None;
    }
    let line = match d.store.compact_objects(&compact_options(&d.settings)) {
        Ok(r) => {
            tracing::info!(
                reclaimed_bytes = r.reclaimed_bytes,
                retained_bytes = r.retained_bytes,
                packs_compacted = r.packs_compacted.len(),
                "{}",
                r.summary()
            );
            r.summary()
        }
        Err(e) => {
            let msg = format!("CAS compaction failed: {e}");
            tracing::warn!("{msg}");
            msg
        }
    };
    Some(line)
}

/// `CollectGarbage` (op 20). Blocking. Returns the results and, after a
/// deleting run, the CAS compaction line for the client's log.
pub(crate) fn collect_garbage(
    d: &Daemon,
    s: &ekabuild_config::DaemonSettings,
    opts: wire::GcOptions,
) -> Result<(wire::GcResults, Option<String>), OpError> {
    // `daemon.cc`: refused for every client.
    if opts.ignore_liveness {
        return Err(OpError::new("you are not allowed to ignore liveness"));
    }
    let settings = gc_settings(d, s).ok_or_else(|| {
        OpError::new(
            "garbage collection is not available in coexistence mode 'guest': \
             the Nix daemon owning this store collects garbage",
        )
    })?;
    let action = match opts.action {
        WireAction::ReturnLive => GcAction::ReturnLive,
        WireAction::ReturnDead => GcAction::ReturnDead,
        WireAction::DeleteDead => GcAction::DeleteDead,
        WireAction::DeleteSpecific => GcAction::DeleteSpecific,
    };
    let paths_to_delete = match opts.paths {
        wire::GcPaths::WholeStore => GcPaths::WholeStore,
        wire::GcPaths::Specific {
            paths,
            delete_referrers,
        } => GcPaths::SpecificPaths {
            paths,
            delete_referrers,
        },
    };
    // What running builds need (their inputs, derivations and known
    // outputs) is rooted for the whole run.
    let _builds = scheduler_roots(d);
    let view = GcView(d);
    let gc = GarbageCollector::new(&view, &d.gc_layout, &d.temp_roots, settings);
    let r: GcResults = gc
        .collect_garbage(&GcOptions {
            action,
            ignore_liveness: false,
            paths_to_delete,
            max_freed: opts.max_freed,
        })
        .map_err(gc_err)?;
    // After the path-level run (and outside `gc.lock`): CAS objects are
    // never roots or paths, and compaction never changes what is valid.
    drop(_builds);
    let cas = matches!(action, GcAction::DeleteDead | GcAction::DeleteSpecific)
        .then(|| compact_cas(d))
        .flatten();
    Ok((
        wire::GcResults {
            paths: r.paths,
            bytes_freed: r.bytes_freed,
        },
        cas,
    ))
}
