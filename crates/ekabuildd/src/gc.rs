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
//! after a deleting run has replied, [`schedule_compaction`] reclaims pack
//! space by the `cas-*` retention policy (`ekabuild_store::compact`) in the
//! background ([`crate::compactor`]), and reports it separately: in the
//! daemon's log and in `<state>/cas/last-compaction`.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ekabuild_core::{StoreDir, StorePath};
use ekabuild_db::{DbError, Durability, PathState};
use ekabuild_gc::{
    BoxError, DeleteError, GarbageCollector, GcAction, GcError, GcOptions, GcPathInfo, GcPaths,
    GcResults, GcRetention, GcSettings, GcSnapshot, GcStore, MarkStrategy, PathValidity, Roots,
    fsutil,
};
use ekabuild_store::CompactOptions;
use ekabuild_wire::daemon::{self as wire, OpError};
use ekabuild_wire::worker::GcAction as WireAction;

use crate::session::output_map;
use crate::state::Daemon;

/// The daemon's store, as the garbage collector sees it, with the NAR
/// bytes of the deleted paths that had CAS content (a cheap estimate of
/// the CAS bytes the run made dead), whether deleted valid paths go to
/// the cold tier (`ekabuild_store::cold`: a GC by liveness only, D12), and
/// the trash deleted trees go to (`gc-trash`).
pub(crate) struct GcView<'a>(
    pub(crate) &'a Daemon,
    AtomicU64,
    bool,
    Option<Arc<ekabuild_gc::Trash>>,
    Option<&'a ekabuild_config::DaemonSettings>,
);

impl<'a> GcView<'a> {
    pub(crate) fn new(d: &'a Daemon) -> Self {
        Self(d, AtomicU64::new(0), false, None, None)
    }

    /// The session's settings, for [`GcStore::restorable`]
    /// (`gc-retention-unsubstitutable`).
    pub(crate) fn with_settings(mut self, s: &'a ekabuild_config::DaemonSettings) -> Self {
        self.4 = Some(s);
        self
    }

    /// Deleted valid paths go to the cold tier.
    pub(crate) fn with_cold_tier(mut self, cold: bool) -> Self {
        self.2 = cold;
        self
    }

    /// Deleted trees go to `trash` (see [`ekabuild_gc::trash`]).
    pub(crate) fn with_trash(mut self, trash: Option<Arc<ekabuild_gc::Trash>>) -> Self {
        self.3 = trash;
        self
    }
}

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
                nar_size: r.info.info.nar_size,
                registration_time: u64::try_from(r.info.info.registration_time).unwrap_or(0),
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
        let cold = self.2;
        let deleted = d
            .store
            .db()
            .write(Durability::Relaxed, move |t| match t.path_info(&p)? {
                Some(rec) if matches!(rec.state, PathState::Materialised | PathState::CasOnly) => {
                    let set = std::slice::from_ref(&p);
                    if cold {
                        ekabuild_store::delete_paths_to_cold(t, set)?;
                    } else {
                        t.delete_paths(set)?;
                    }
                    Ok(rec.root.map_or(0, |_| rec.info.info.nar_size))
                }
                _ => Ok(0),
            });
        match deleted {
            Ok(n) => {
                self.1.fetch_add(n, Ordering::Relaxed);
            }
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
        // The row is gone: one rename takes the tree out of the store dir,
        // and its bytes are counted as `deletePath` would (`gc-trash`).
        if let Some(trash) = &self.3 {
            match trash.move_in(&real) {
                Ok(n) => return Ok(n),
                Err(e) => tracing::debug!(
                    "moving '{}' to the GC trash: {e}; deleting in place",
                    real.display()
                ),
            }
        }
        fsutil::delete_path(&real)
            .map_err(|e| other(format!("deleting '{}': {e}", real.display()).into()))
    }

    fn delete_entry(&self, name: &str) -> Result<Option<u64>, DeleteError> {
        fsutil::delete_store_entry(&self.0.store_dir_path, name)
            .map_err(|e| DeleteError::Other(e.into()))
    }

    /// One scan of `paths` and `refs` (`Store::gc_graph`) for the
    /// in-memory mark; validity is the materialised state, as
    /// [`Self::is_valid_path`].
    fn graph_snapshot(&self) -> Result<Option<GcSnapshot>, BoxError> {
        let g = self.0.store.gc_graph().map_err(boxed)?;
        Ok(Some(GcSnapshot {
            paths: g.paths,
            valid: g.valid,
            deriver: g.deriver,
            refs: g.refs,
            nar_size: g.nar_size,
            registration_time: g.registration_time,
        }))
    }

    /// `gc-retention-unsubstitutable`: a dead path can be given back if it
    /// goes to the cold tier (content in the CAS, `cas-cold-tier`) or a
    /// configured substituter has it (`querySubstitutablePaths`). Either
    /// needs substitution configured (`substitute`, a substituter;
    /// Decision 31: the cold tier restores only then). Without a runtime to
    /// ask substituters on (an auto-GC started by a build's background
    /// check), only the cold tier counts, which keeps more.
    fn restorable(&self, paths: &[StorePath]) -> Result<HashSet<StorePath>, BoxError> {
        let (d, Some(s)) = (self.0, self.4) else {
            return Ok(HashSet::new());
        };
        let Some(sub) = d.subst.get(s) else {
            return Ok(HashSet::new());
        };
        let mut out = HashSet::new();
        let mut rest = std::collections::BTreeSet::new();
        for p in paths {
            let cold = s.cas_cold_tier
                && d.store
                    .path_record(p)
                    .map_err(boxed)?
                    .is_some_and(|r| r.root.is_some());
            if cold {
                out.insert(p.clone());
            } else {
                rest.insert(p.clone());
            }
        }
        if !rest.is_empty() {
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => out.extend(rt.block_on(sub.query_substitutable_paths(rest))),
                Err(_) => tracing::debug!(
                    "gc-retention-unsubstitutable: no runtime to ask the substituters; \
                     keeping {} paths only they could give back",
                    rest.len()
                ),
            }
        }
        Ok(out)
    }

    fn gc_started(&self, deleting: bool) -> Result<(), BoxError> {
        // The previous run's trash is unlinked first, so that this run's
        // byte and `.links` accounting starts from real link counts.
        if deleting && let Some(trash) = &self.3 {
            trash.begin_run();
        }
        Ok(())
    }

    fn deletion_finished(&self) -> Result<(), BoxError> {
        // Upstream `removeUnusedLinks`: `.links` entries that `OptimiseStore`
        // or `auto-optimise-store` (or a C++ client) made and nothing uses.
        // Links of trees in the trash count as unlinked already.
        let links = self.0.store_dir_path.join(".links");
        match &self.3 {
            Some(trash) => fsutil::clean_links_dir_adjusted(&links, &trash.moved_links())?,
            None => fsutil::clean_links_dir(&links)?,
        };
        Ok(())
    }
}

/// Where the last uses of paths (`gc-retention-period`) persist across
/// restarts: `<ekabuild state>/gc-last-use`.
pub(crate) fn last_uses_path(d: &Daemon) -> std::path::PathBuf {
    d.store.state_dir().join("gc-last-use")
}

/// Persist the registry's last uses (after each GC and at exit); entries
/// older than a year are dropped. Errors are logged.
pub(crate) fn save_last_uses(d: &Daemon) {
    if d.gc_interop().is_none() {
        return;
    }
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
        .saturating_sub(366 * 24 * 3600);
    d.temp_roots.retain_last_uses(|_, t| t >= cutoff);
    let path = last_uses_path(d);
    if let Err(e) = ekabuild_gc::policy::write_last_uses(&path, &d.temp_roots.last_uses()) {
        tracing::warn!("saving '{}': {e}", path.display());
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
    let mark = match s.gc_mark.as_str() {
        "walk" => MarkStrategy::Walk,
        "memory" => MarkStrategy::InMemory,
        _ => MarkStrategy::default(),
    };
    Some(GcSettings {
        keep_derivations: s.keep_derivations,
        keep_outputs: s.keep_outputs,
        ignore_delete_failure: d.ignore_gc_delete_failure,
        interop,
        mark,
        retention: GcRetention {
            period: s.gc_retention_period,
            max_size: s.gc_retention_max_size,
            unsubstitutable: s.gc_retention_unsubstitutable,
            now: None,
        },
        last_uses: None,
    })
}

fn gc_err(e: GcError) -> OpError {
    let trace = e.trace();
    let msg = match &e {
        // The path in magenta, as upstream's `HintFmt` (`gc.cc`, concern 274).
        GcError::StillAlive { path, .. } => e.to_string().replacen(
            &format!("'{path}'"),
            &format!("'{}'", wire::magenta(path)),
            1,
        ),
        _ => e.to_string(),
    };
    let err = OpError::new(msg);
    match trace {
        Some(t) => err.with_trace(t),
        None => err,
    }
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
    let view = GcView::new(d);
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
        // Objects of abandoned ingests and pushes (concern 80).
        .with_pending_expiry(
            (s.cas_pending_expiry > 0)
                .then(|| std::time::Duration::from_secs(s.cas_pending_expiry)),
        )
        // A GC reply should not wait long behind a running substitution.
        .with_lease_timeout(std::time::Duration::from_secs(10))
}

/// What a deleting GC asks of the CAS compactor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompactRequest {
    /// A whole-store GC (`DeleteDead`): always worth a run.
    pub(crate) whole_store: bool,
    /// NAR bytes of the deleted paths that had CAS content.
    pub(crate) dead_estimate: u64,
}

/// Whether `pending` estimated dead bytes justify a run after a
/// `DeleteSpecific`: once they reach `dead_percent` of the pack bytes, at
/// least that share of the packs could be reclaimable (NAR bytes
/// overestimate compressed pack bytes, so this errs towards running).
pub(crate) fn worth_compacting(pending: u64, pack_bytes: u64, dead_percent: u8) -> bool {
    pending > 0 && u128::from(pending) * 100 >= u128::from(pack_bytes) * u128::from(dead_percent)
}

/// One compaction run (`cas-*` policy), logged and recorded in
/// `<state>/cas/last-compaction`. Never fails the caller.
pub(crate) fn run_compaction(d: &Daemon, cancel: &Arc<AtomicBool>) {
    // Deletions from now on count towards the next run.
    d.compactor.pending_dead.store(0, Ordering::Relaxed);
    // The served delta packs' blobs (concern 199): their liveness comes
    // back in the report.
    let deltas = d.delta_packs.get();
    let (watch, upto) = deltas.map(|p| p.watch()).unwrap_or_default();
    let opts = compact_options(&d.settings)
        .with_cancel(Arc::clone(cancel))
        .with_watch_blobs(watch);
    let line = match d.store.compact_objects(&opts) {
        Ok(r) => {
            tracing::info!(
                reclaimed_bytes = r.reclaimed_bytes,
                retained_bytes = r.retained_bytes,
                packs_compacted = r.packs_compacted.len(),
                "{}",
                r.summary()
            );
            let mut line = r.summary();
            if let Some(p) = deltas
                && r.skipped.is_none()
            {
                let dead = p.collect_dead(&r.watched_dead, upto);
                let capped = p.enforce_cap(None);
                if dead.packs + capped.packs + dead.deferred > 0 {
                    let more = format!(
                        "; delta packs: {} of dead blobs and {} over cas-serve-delta-max-size \
                         removed ({:.1} MiB), {} deferred while served",
                        dead.packs,
                        capped.packs,
                        (dead.bytes + capped.bytes) as f64 / f64::from(1u32 << 20),
                        dead.deferred,
                    );
                    tracing::info!("{}", &more[2..]);
                    line.push_str(&more);
                }
            }
            line
        }
        Err(e) => {
            let msg = format!("CAS compaction failed: {e}");
            tracing::warn!("{msg}");
            msg
        }
    };
    if let Err(e) = d.store.record_last_compaction(&line) {
        tracing::warn!("recording the CAS compaction outcome: {e}");
    }
}

/// After a deleting GC has replied: start (or queue) a background CAS
/// compaction if `cas-compact-on-gc` is set and, for `DeleteSpecific`,
/// enough dead bytes have accumulated ([`worth_compacting`]). Blocking (a
/// `stat` per pack).
pub(crate) fn schedule_compaction(d: &Arc<Daemon>, req: CompactRequest) {
    if !d.settings.cas_compact_on_gc {
        return;
    }
    let c = &d.compactor;
    let pending = c
        .pending_dead
        .fetch_add(req.dead_estimate, Ordering::Relaxed)
        .saturating_add(req.dead_estimate);
    if !req.whole_store {
        let pack_bytes = match d.store.pack_bytes() {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!("CAS compaction: {e}");
                return;
            }
        };
        if !worth_compacting(pending, pack_bytes, d.settings.cas_compaction_dead_percent) {
            tracing::debug!(
                pending,
                pack_bytes,
                "CAS compaction deferred: too few dead bytes"
            );
            return;
        }
    }
    let daemon = Arc::clone(d);
    let r = c.request(Box::new(move |cancel| run_compaction(&daemon, cancel)));
    tracing::debug!(?r, pending, "CAS compaction requested");
}

/// `gc-reserved-space` (default 8 MiB;
/// `nix:src/libstore/include/nix/store/local-settings.hh`).
fn reserved_size(s: &ekabuild_config::DaemonSettings) -> u64 {
    s.other
        .get("gc-reserved-space")
        .and_then(|v| {
            ekabuild_config::settings::parse_int::<u64>("gc-reserved-space", v.trim()).ok()
        })
        .unwrap_or(8 << 20)
}

/// The disk-full reserve: `<ekabuild state dir>/reserved`, next to
/// ekabuild's database (upstream: `<state>/db/reserved`, next to
/// `db.sqlite`).
pub(crate) fn reserved_path(d: &Daemon) -> std::path::PathBuf {
    d.store.state_dir().join("reserved")
}

/// Upstream's `LocalStore` constructor (`nix:src/libstore/local-store.cc`):
/// a database cannot commit on a full disk, which would stop the garbage
/// collector when it is needed most, so `gc-reserved-space` bytes are kept
/// in a file that a deleting GC removes first. (Re)created when it is
/// missing or of another size, with `posix_fallocate`, else written out;
/// errors are ignored, as upstream. Not in guest mode (no GC).
pub(crate) fn reserve_space(d: &Daemon) {
    if d.gc_interop().is_none() {
        return;
    }
    let size = reserved_size(&d.settings);
    let path = reserved_path(d);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() == size) {
        return;
    }
    let res = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
        if rustix::fs::fallocate(&f, rustix::fs::FallocateFlags::empty(), 0, size).is_err() {
            let chunk = vec![b'X'; (size as usize).min(1 << 20)];
            let mut left = size;
            while left > 0 {
                let n = left.min(chunk.len() as u64) as usize;
                f.write_all(&chunk[..n])?;
                left -= n as u64;
            }
        }
        f.set_len(size)
    })();
    if let Err(e) = res {
        tracing::debug!("reserving {size} bytes in '{}': {e}", path.display());
    }
}

/// `CollectGarbage` (op 20). Blocking. Returns the results and, after a
/// deleting run, what to ask of the CAS compactor
/// ([`schedule_compaction`], once the reply is sent).
/// The last progress counters of a run (Determinate's `nix.gc.*`).
#[derive(Default)]
pub(crate) struct LastProgress(std::sync::Mutex<ekabuild_gc::GcProgress>);

impl LastProgress {
    pub(crate) fn get(&self) -> ekabuild_gc::GcProgress {
        *crate::state::lock(&self.0)
    }
}

impl ekabuild_gc::GcObserver for LastProgress {
    fn progress(&self, p: &ekabuild_gc::GcProgress) {
        *crate::state::lock(&self.0) = *p;
    }
}

/// `CollectGarbage`; `progress`, if given, receives the run's counters.
pub(crate) fn collect_garbage(
    d: &Daemon,
    s: &ekabuild_config::DaemonSettings,
    opts: wire::GcOptions,
    progress: Option<&LastProgress>,
) -> Result<(wire::GcResults, Option<CompactRequest>), OpError> {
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
    // An owner-mode takeover import that has not finished (concern 210):
    // a deleting GC would delete every store entry not imported yet.
    if matches!(
        opts.action,
        WireAction::DeleteDead | WireAction::DeleteSpecific
    ) && ekabuild_store::takeover_incomplete(d.store.state_dir())
    {
        return Err(OpError::new(format!(
            "refusing to delete garbage: the takeover import from Nix's database has not \
             finished ('{}' exists); run 'ekabuild-store-check import-nix-db' to completion",
            d.store
                .state_dir()
                .join(ekabuild_store::INCOMPLETE_MARKER)
                .display()
        )));
    }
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
    // D12: deleted valid paths go to the cold tier for deletions by
    // liveness only, unless the session turned `cas-cold-tier` off.
    let deleting = matches!(action, GcAction::DeleteDead | GcAction::DeleteSpecific);
    let trash = d.gc_trash.clone().filter(|_| deleting);
    let view = GcView::new(d)
        .with_cold_tier(action == GcAction::DeleteDead && s.cas_cold_tier)
        .with_trash(trash.clone())
        .with_settings(s);
    let mut gc = GarbageCollector::new(&view, &d.gc_layout, &d.temp_roots, settings);
    if let Some(p) = progress {
        gc = gc.with_observer(p);
    }
    // `collectGarbage` (`nix:src/libstore/gc.cc`): free the reserve before
    // anything else, so that the database can commit the deletions on a
    // full disk. Upstream's next `LocalStore` (the next connection) makes
    // it again; here the end of the run does.
    if deleting {
        let _ = std::fs::remove_file(reserved_path(d));
    }
    let r = gc.collect_garbage(&GcOptions {
        action,
        ignore_liveness: false,
        paths_to_delete,
        max_freed: opts.max_freed,
    });
    // `gc.lock` is released: the trash is unlinked in the background.
    if let Some(t) = &trash {
        t.end_run();
    }
    if deleting {
        reserve_space(d);
    }
    let r: GcResults = r.map_err(gc_err)?;
    // Last uses of deleted paths are forgotten; the rest is persisted.
    if deleting {
        let gone: HashSet<&str> = r
            .paths
            .iter()
            .filter_map(|p| p.rsplit('/').next())
            .filter_map(|b| b.get(..32))
            .collect();
        d.temp_roots.retain_last_uses(|h, _| !gone.contains(h));
    }
    save_last_uses(d);
    // After the path-level run (and outside `gc.lock`): CAS objects are
    // never roots or paths, and compaction never changes what is valid.
    drop(_builds);
    let cas =
        matches!(action, GcAction::DeleteDead | GcAction::DeleteSpecific).then(|| CompactRequest {
            whole_store: action == GcAction::DeleteDead,
            dead_estimate: view.1.load(Ordering::Relaxed),
        });
    Ok((
        wire::GcResults {
            paths: r.paths,
            bytes_freed: r.bytes_freed,
        },
        cas,
    ))
}

#[cfg(test)]
mod tests {
    use super::worth_compacting;

    #[test]
    fn delete_specific_compacts_once_enough_is_dead() {
        assert!(!worth_compacting(0, 0, 50));
        assert!(worth_compacting(1, 0, 50));
        assert!(!worth_compacting(499, 1000, 50));
        assert!(worth_compacting(500, 1000, 50));
        assert!(worth_compacting(10, 1000, 1));
        assert!(worth_compacting(u64::MAX, u64::MAX, 100));
    }
}
