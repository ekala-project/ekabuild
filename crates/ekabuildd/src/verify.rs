//! `VerifyStore` (`nix-store --verify [--check-contents] [--repair]`),
//! against the store dir.
//!
//! Upstream: `LocalStore::verifyStore`, `verifyAllValidPaths` and
//! `verifyPath` (`nix:src/libstore/local-store.cc`). The store dir is the
//! truth being checked: existence is read from the store dir's listing and
//! contents are hashed from the store dir (`dumpPath(toRealPath(path))`),
//! never from the CAS. The CAS is only a repair source:
//!
//! - **Existence**: a valid path missing from the store dir is invalidated
//!   (`path '…' disappeared, removing from database...`) unless a valid
//!   referrer remains (`…, but it still has valid referrers!`, an error,
//!   repaired with `--repair`). Invalidation marks the record cas-only,
//!   which every query treats as invalid, as upstream's row deletion.
//! - **`--check-contents`**: every `.links` entry is hashed against its
//!   name (`link … was modified!`; `--repair` unlinks it), then every
//!   valid path against its narHash (`path '…' was modified!`).
//! - **`--repair`**: upstream's `repairPath` substitutes the path again or
//!   rebuilds its deriver. ekabuild first rewrites the tree from the CAS
//!   ([`ekabuild_store::Store::repair_from_cas`], which checks the CAS
//!   content against the registered narHash before writing it), and only
//!   when that is impossible does what upstream does ([`repair_path`]):
//!   a repairing substitution, else a rebuild of the valid deriver in
//!   repair mode, else `cannot repair path '…'`. Every repair replaces the
//!   tree by an atomic swap: the path never becomes invalid (concern 64).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use ekabuild_core::{DerivedPath, HashFormat, OutputsSpec, StorePath};
use ekabuild_db::{Durability, PathState};
use ekabuild_store::CasRepair;
use ekabuild_wire::daemon::{OpContext, OpError, OpResult, Verbosity, VerifyStoreRequest};
use rustix::fs::{FlockOperation, flock};
use tokio::sync::mpsc;

use crate::build_ops::{self, RequestCx};
use crate::state::Daemon;

/// A message for the client: `printInfo`/`printMsg` (`false`) or
/// `printError` (`true`).
type Msg = (Verbosity, String, bool);

struct Out<'a>(&'a mpsc::UnboundedSender<Msg>);

impl Out<'_> {
    fn info(&self, m: String) {
        let _ = self.0.send((Verbosity::Info, m, false));
    }
    fn talk(&self, m: String) {
        let _ = self.0.send((Verbosity::Talkative, m, false));
    }
    fn error(&self, m: String) {
        let _ = self.0.send((Verbosity::Error, m, true));
    }
    fn warn(&self, m: String) {
        let _ = self.0.send((Verbosity::Warn, m, true));
    }
}

/// What the blocking pass leaves to the scheduler.
#[derive(Default)]
struct Pass {
    errors: bool,
    /// Paths the CAS could not repair, and whether upstream reports a
    /// failure to repair it as an error (`path '…' was modified!`,
    /// `logError`) rather than a warning (a missing path with valid
    /// referrers, `logWarning`).
    to_repair: Vec<(StorePath, bool)>,
}

/// Holds `<state>/gc.lock` shared (upstream `FdLock(fdGCLock, ltRead,
/// true, …)`), for a consistent view of existing and valid paths.
fn gc_lock_shared(d: &Daemon, out: &Out<'_>) -> Option<std::fs::File> {
    let p = d.gc_layout.gc_lock_path();
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&p)
        .ok()?;
    if flock(&f, FlockOperation::NonBlockingLockShared).is_err() {
        out.info("waiting for the big garbage collector lock...".into());
        flock(&f, FlockOperation::LockShared).ok()?;
    }
    Some(f)
}

/// `repairPath`, CAS first. `Ok(false)`: the CAS cannot repair it.
fn repair_from_cas(d: &Daemon, p: &StorePath, out: &Out<'_>) -> Result<bool, OpError> {
    let _guard = d.path_lock(p);
    match d.store.repair_from_cas(&d.store_dir_path, p) {
        Ok(CasRepair::Repaired) => Ok(true),
        Ok(CasRepair::NoContent) => Ok(false),
        Ok(CasRepair::Corrupt(why)) => {
            out.warn(format!(
                "cannot repair '{}' from the CAS: {why}",
                d.print(p)
            ));
            Ok(false)
        }
        Err(e) => Err(OpError::new(format!(
            "repairing '{}' from the CAS: {e}",
            d.print(p)
        ))),
    }
}

/// `verifyPath`: recursive over referrers of a missing path.
#[allow(clippy::too_many_arguments)]
fn verify_path(
    d: &Daemon,
    path: &StorePath,
    in_store_dir: &HashSet<String>,
    done: &mut BTreeSet<StorePath>,
    valid_paths: &mut BTreeSet<StorePath>,
    repair: bool,
    pass: &mut Pass,
    out: &Out<'_>,
) -> Result<(), OpError> {
    if !done.insert(path.clone()) {
        return Ok(());
    }
    if in_store_dir.contains(path.base_name()) {
        valid_paths.insert(path.clone());
        return Ok(());
    }
    // Check referrers first: if they can be invalidated, so can this.
    let mut can_invalidate = true;
    let referrers = d.store.db().referrers(path).map_err(crate::state::op_err)?;
    for r in d.valid_subset(&referrers.into_iter().collect::<Vec<_>>())? {
        if r != *path {
            verify_path(d, &r, in_store_dir, done, valid_paths, repair, pass, out)?;
            if valid_paths.contains(&r) {
                can_invalidate = false;
            }
        }
    }
    let shown = d.print(path);
    if can_invalidate {
        out.info(format!(
            "path '{shown}' disappeared, removing from database..."
        ));
        d.store
            .db()
            .set_state(path.clone(), PathState::CasOnly, Durability::Durable)
            .map_err(crate::state::op_err)?;
    } else {
        out.error(format!(
            "path '{shown}' disappeared, but it still has valid referrers!"
        ));
        if repair {
            match repair_from_cas(d, path, out) {
                Ok(true) => {}
                Ok(false) => pass.to_repair.push((path.clone(), false)),
                Err(e) => {
                    out.warn(e.msg);
                    pass.errors = true;
                }
            }
        } else {
            pass.errors = true;
        }
    }
    Ok(())
}

/// The blocking part of `verifyStore`.
fn verify(
    d: &Daemon,
    check_contents: bool,
    repair: bool,
    tx: &mpsc::UnboundedSender<Msg>,
) -> Result<Pass, OpError> {
    let out = Out(tx);
    out.info("reading the Nix store...".into());
    let _lock = gc_lock_shared(d, &out);

    // `verifyAllValidPaths`: the store dir's listing, not the DB.
    let sd = &d.store_dir_path;
    let mut in_store_dir = HashSet::new();
    for e in std::fs::read_dir(sd)
        .map_err(|e| OpError::new(format!("reading directory \"{}\": {e}", sd.display())))?
    {
        let e =
            e.map_err(|e| OpError::new(format!("reading directory \"{}\": {e}", sd.display())))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if StorePath::from_base_name(&name).is_ok() {
            in_store_dir.insert(name);
        }
    }
    out.info("checking path existence...".into());
    let mut pass = Pass::default();
    let mut done = BTreeSet::new();
    let mut valid_paths = BTreeSet::new();
    for p in d.store.materialised_paths().map_err(crate::state::op_err)? {
        verify_path(
            d,
            &p,
            &in_store_dir,
            &mut done,
            &mut valid_paths,
            repair,
            &mut pass,
            &out,
        )?;
    }

    if !check_contents {
        return Ok(pass);
    }

    out.info("checking link hashes...".into());
    let links = ekabuild_store::optimise::links_dir(sd);
    if let Ok(entries) = std::fs::read_dir(&links) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            out.talk(format!("checking contents of \"{name}\""));
            let got = match ekabuild_store::dump_digest(&path) {
                Ok(g) => g.hash.to_string_as(HashFormat::Nix32, false),
                Err(err) => {
                    out.error(format!("hashing \"{}\": {err}", path.display()));
                    pass.errors = true;
                    continue;
                }
            };
            if got != name {
                out.error(format!(
                    "link \"{}\" was modified! expected hash {name}, got '{got}'",
                    path.display()
                ));
                if repair {
                    let _ = std::fs::remove_file(&path);
                    out.info(format!("removed link \"{}\"", path.display()));
                } else {
                    pass.errors = true;
                }
            }
        }
    }

    out.info("checking store hashes...".into());
    for p in &valid_paths {
        let shown = d.print(p);
        let Some(rec) = d.valid_record(p)? else {
            // GC'ed meanwhile (upstream: a warning about an invalid path).
            out.warn(format!("path '{shown}' is not valid"));
            pass.errors = true;
            continue;
        };
        out.talk(format!("checking contents of '{shown}'"));
        let want = &rec.info.info.nar_hash;
        match ekabuild_store::dump_digest(&sd.join(p.base_name())) {
            Ok(got) if got.hash == *want => {}
            Ok(got) => {
                out.error(format!(
                    "path '{shown}' was modified! expected hash '{}', got '{}'",
                    want.to_string_as(HashFormat::Nix32, true),
                    got.hash.to_string_as(HashFormat::Nix32, true)
                ));
                if repair {
                    match repair_from_cas(d, p, &out) {
                        Ok(true) => {}
                        Ok(false) => pass.to_repair.push((p.clone(), true)),
                        Err(e) => {
                            out.error(e.msg);
                            pass.errors = true;
                        }
                    }
                } else {
                    pass.errors = true;
                }
            }
            Err(e) => {
                if d.is_valid(p)? {
                    out.error(e.to_string());
                } else {
                    out.warn(e.to_string());
                }
                pass.errors = true;
            }
        }
    }
    Ok(pass)
}

/// Whether every result of a build request succeeded.
async fn run_ok(rcx: &RequestCx<'_>, cx: &OpContext, target: DerivedPath) -> bool {
    let targets = build_ops::path_targets(&[target]);
    match build_ops::run(rcx, cx, targets, ekabuild_sched::BuildMode::Repair).await {
        Ok(results) => !results.iter().any(|r| match r {
            None => true,
            Some(r) => matches!(
                r.outcome,
                ekabuild_core::build_result::BuildOutcome::Failure(_)
            ),
        }),
        Err(e) => {
            cx.logger.warn(&e.msg).await;
            false
        }
    }
}

/// `Worker::repairPath` (`nix:src/libstore/build/entry-points.cc`), after
/// the CAS: substitute the path again (`bmRepair`); if that fails and its
/// deriver is valid, rebuild the deriver's outputs in repair mode (whose
/// failure the build reports itself, as upstream, without failing the
/// verification); otherwise `cannot repair path '…'`.
pub(crate) async fn repair_path(
    rcx: &RequestCx<'_>,
    cx: &OpContext,
    p: &StorePath,
) -> Result<(), String> {
    let d = rcx.daemon;
    if run_ok(rcx, cx, DerivedPath::Opaque(p.clone())).await {
        return Ok(());
    }
    let deriver = d
        .valid_record(p)
        .ok()
        .flatten()
        .and_then(|r| r.info.info.deriver);
    match deriver {
        Some(drv) if d.is_valid(&drv).unwrap_or(false) => {
            let _ = run_ok(rcx, cx, DerivedPath::built(drv, OutputsSpec::All)).await;
            Ok(())
        }
        _ => Err(format!("cannot repair path '{}'", d.print(p))),
    }
}

/// `VerifyStore` (op 35). Returns upstream's `errors`.
pub(crate) async fn serve(
    rcx: &RequestCx<'_>,
    cx: &OpContext,
    req: VerifyStoreRequest,
) -> OpResult<bool> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Msg>();
    let d = Arc::clone(rcx.daemon);
    let (check, repair) = (req.check_contents, req.repair);
    let job = tokio::task::spawn_blocking(move || verify(&d, check, repair, &tx));
    while let Some((level, msg, ei)) = rx.recv().await {
        if ei {
            cx.logger.log_error_info(level, &msg).await;
        } else {
            cx.logger.log(level, &msg).await;
        }
    }
    let pass = job
        .await
        .map_err(|e| OpError::new(format!("internal error: {e}")))??;
    let mut errors = pass.errors;
    // What the CAS could not repair: `Worker::repairPath`.
    for (p, as_error) in pass.to_repair {
        if let Err(msg) = repair_path(rcx, cx, &p).await {
            if as_error && rcx.daemon.is_valid(&p).unwrap_or(false) {
                cx.logger.log_error_info(Verbosity::Error, &msg).await;
            } else {
                cx.logger.warn(&msg).await;
            }
            errors = true;
        }
    }
    Ok(errors)
}
