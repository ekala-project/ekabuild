//! Restoring paths from the cold tier (`docs/m4-design.md` §6.2, D12):
//! the daemon side of [`ekabuild_subst::NarSink::adopt_local`].
//!
//! A garbage collection **by liveness** (`DeleteDead`, with `cas-cold-tier`)
//! keeps the metadata of the valid paths it deletes
//! (`ekabuild_store::cold`). A client with `substitute = true` gets such a
//! path back before any cache is asked, with no download and no signature
//! check (it was valid in this store before): its tree is staged from the
//! CAS, its NAR rendered and compared with the recorded narHash (which
//! catches CAS rot), then it is registered. Cold rows are never valid:
//! validity, path info and the garbage collector never read them.
//!
//! A path is restored together with every cold path of its closure that is
//! not valid, in **one** adoption batch (one `syncfs` pair and one durable
//! write), so rolling back to a collected generation costs one commit. If
//! the closure has a reference that is neither valid nor cold, nothing is
//! restored: the substituter then substitutes the references (from the
//! cold tier or a cache) and asks again for the path alone.

use std::collections::HashSet;

use ekabuild_core::StorePath;
use ekabuild_store::{AdoptFailure, AdoptPath, ColdPath};
use ekabuild_wire::daemon::OpError;

use crate::add::{self, Roots};
use crate::state::{Daemon, op_err};

/// The cold closure of `path`: `path` and every cold path it reaches
/// through references that are not valid. `None` if `path` is not cold or
/// a reference is neither valid nor cold.
fn closure(d: &Daemon, path: &StorePath) -> Result<Option<Vec<ColdPath>>, OpError> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut todo = vec![path.clone()];
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) || (p != *path && d.is_valid(&p)?) {
            continue;
        }
        let Some(c) = d.store.cold_path(&p).map_err(op_err)? else {
            return Ok(None);
        };
        todo.extend(c.info.info.references.iter().filter(|r| **r != p).cloned());
        items.push(c);
    }
    Ok(Some(items))
}

/// Restores `path` (cold) with its cold closure; see the
/// [module docs](self). `Ok(true)` once `path` is valid, `Ok(false)` if it
/// could not be restored now (nothing registered for it). Blocking.
pub(crate) fn restore(
    d: &Daemon,
    roots: &Roots,
    optimise: bool,
    path: &StorePath,
) -> Result<bool, OpError> {
    let Some(items) = closure(d, path)? else {
        return d.is_valid(path);
    };
    let paths: Vec<StorePath> = items.iter().map(|c| c.info.path.clone()).collect();
    // Temp-rooted before anything is written, as for any substitution.
    roots.add_all(&paths);
    // The path's own lock is waited for (as a NAR substitution's `begin`
    // does); a reference held by someone else (being substituted) makes
    // this a single-path restore later, never a wait (no lock order).
    let mut guards = vec![d.path_lock(path)];
    if d.is_valid(path)? {
        return Ok(true);
    }
    let mut batch = Vec::with_capacity(items.len());
    for c in items {
        if c.info.path != *path {
            match d.try_path_lock(&c.info.path) {
                Some(g) => guards.push(g),
                None => return Ok(false),
            }
            if d.is_valid(&c.info.path)? {
                continue;
            }
        }
        batch.push(c);
    }

    // Derivation outputs are not kept in the cold tier: read them back
    // from the `.drv` (it was valid here before, so its invariants held).
    let mut gone = Vec::new();
    let mut adopt: Vec<AdoptPath> = Vec::with_capacity(batch.len());
    for c in &batch {
        let mut item = c.adopt_path();
        if item.info.path.is_derivation() {
            match add::drv_outputs_unchecked(d, &item.info.path, &item.root) {
                Ok(outs) => item.drv_outputs = outs,
                Err(e) => {
                    tracing::debug!("cold tier: '{}': {}", d.print(&item.info.path), e.msg);
                    gone.push(item.info.path.clone());
                    continue;
                }
            }
        }
        adopt.push(item);
    }
    let report = if gone.is_empty() {
        d.store
            .adopt_trees(&d.store_dir_path, adopt)
            .map_err(op_err)?
    } else {
        // Unreadable: forget it, and let the substituter retry path by path.
        forget(d, &gone);
        return Ok(false);
    };

    for (p, f) in &report.failed {
        match f {
            AdoptFailure::NarMismatch { .. } => tracing::warn!(
                "the cold-tier copy of '{}' is damaged ({f}); it is substituted normally",
                d.print(p)
            ),
            _ => tracing::debug!("cold tier: not restoring '{}': {f}", d.print(p)),
        }
        if matches!(
            f,
            AdoptFailure::MissingObjects(_) | AdoptFailure::NarMismatch { .. }
        ) {
            gone.push(p.clone());
        }
    }
    forget(d, &gone);
    for p in &report.adopted {
        crate::optimise::auto_optimise_path(d, optimise, p);
    }
    if !report.adopted.is_empty() {
        tracing::debug!(
            "cold tier: restored {} paths ({} files, {} bytes) for '{}'",
            report.adopted.len(),
            report.files,
            report.bytes,
            d.print(path)
        );
        d.subst
            .note_restored(report.adopted.len() as u64, report.bytes);
    }
    drop(guards);
    Ok(report.adopted.contains(path) || report.already.contains(path))
}

/// Drops cold rows whose objects are gone or damaged.
fn forget(d: &Daemon, paths: &[StorePath]) {
    if paths.is_empty() {
        return;
    }
    if let Err(e) = d.store.forget_cold_paths(paths) {
        tracing::warn!("forgetting cold-tier paths: {e}");
    }
}

/// What the cold tier offers for `path` (`querySubstitutablePathInfos`):
/// its references, deriver and NAR size; nothing to download. Blocking.
pub(crate) fn info(
    d: &Daemon,
    path: &StorePath,
) -> Result<Option<ekabuild_subst::SubstitutablePathInfo>, OpError> {
    Ok(d.store
        .cold_path(path)
        .map_err(op_err)?
        .map(|c| ekabuild_subst::SubstitutablePathInfo {
            deriver: c.info.info.deriver,
            references: c.info.info.references,
            download_size: 0,
            nar_size: c.info.info.nar_size,
        }))
}
