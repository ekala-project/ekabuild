//! `OptimiseStore` and `auto-optimise-store`: upstream's hard-link
//! deduplication of the store dir ([`ekabuild_store::optimise`]).
//!
//! Upstream: `LocalStore::optimiseStore` and `LocalStore::optimisePath`
//! (`nix:src/libstore/optimise-store.cc`), served by `performOp`
//! (`nix:src/libstore/daemon.cc`, `Op::OptimiseStore`), so `nix-store
//! --optimise` and `nix store optimise` through the daemon print
//! `<size> freed by hard-linking <n> files`.

use std::sync::Arc;

use ekabuild_config::DaemonSettings;
use ekabuild_config::settings::parse_bool;
use ekabuild_core::StorePath;
use ekabuild_store::optimise::{OptimiseLog, OptimiseStats, Optimiser, StderrLog, render_size};
use ekabuild_wire::daemon::{
    ActivityType, Field, OpContext, OpError, OpResult, ResultType, Verbosity,
};
use tokio::sync::mpsc;

use crate::add::Roots;
use crate::state::Daemon;

/// The session's `auto-optimise-store` (default `false`; a trusted client
/// may set it, as `nix-build --auto-optimise-store` does).
pub(crate) fn auto_optimise(settings: &DaemonSettings) -> bool {
    settings
        .other
        .get("auto-optimise-store")
        .and_then(|v| parse_bool("auto-optimise-store", v.trim()).ok())
        .unwrap_or(false)
}

/// Upstream `LocalStore::optimisePath(realPath, NoRepair)` after a path
/// was added, substituted or built: with `auto-optimise-store`, its files
/// are hard-linked to `.links` (with an empty inode hash, as upstream).
/// Blocking.
///
/// Upstream optimises before registering and fails the operation on an
/// error; here the path is already valid, so an error is only logged (the
/// path stays correct, just not deduplicated).
pub(crate) fn auto_optimise_path(d: &Daemon, enabled: bool, path: &StorePath) {
    if !enabled {
        return;
    }
    let real = d.store_dir_path.join(path.base_name());
    let mut log = StderrLog;
    let mut o = Optimiser::new(&d.store_dir_path, false, &mut log);
    if let Err(e) = o.optimise_path(&real) {
        eprintln!("warning: optimising '{}': {e}", d.print(path));
    }
}

/// What the optimiser thread reports to the client.
enum Event {
    Path(String),
    PathDone,
    Linked(u64, u64),
    Progress(u64, u64),
    Warn(String),
    Info(String),
}

struct ChanLog<'a>(&'a mpsc::UnboundedSender<Event>);

impl OptimiseLog for ChanLog<'_> {
    fn warn(&mut self, msg: &str) {
        let _ = self.0.send(Event::Warn(msg.to_owned()));
    }

    fn info(&mut self, msg: &str) {
        let _ = self.0.send(Event::Info(msg.to_owned()));
    }

    fn file_linked(&mut self, size: u64, blocks: u64) {
        let _ = self.0.send(Event::Linked(size, blocks));
    }
}

/// Upstream `LocalStore::optimiseStore(stats)`: every valid path,
/// temp-rooted and checked for validity first (a GC may have deleted it).
/// Blocking.
fn optimise_store(
    d: &Daemon,
    roots: &Roots,
    tx: &mpsc::UnboundedSender<Event>,
) -> Result<OptimiseStats, OpError> {
    let paths = d
        .store
        .materialised_paths()
        .map_err(|e| OpError::new(e.to_string()))?;
    let mut log = ChanLog(tx);
    let mut o = Optimiser::new(&d.store_dir_path, false, &mut log);
    o.load_inode_hash()
        .map_err(|e| OpError::new(e.to_string()))?;
    let total = paths.len() as u64;
    let _ = tx.send(Event::Progress(0, total));
    let mut done = 0;
    for p in &paths {
        roots.add(p);
        if !d.is_valid(p)? {
            continue; // GC'ed, probably
        }
        let _ = tx.send(Event::Path(format!("optimising path '{}'", d.print(p))));
        let r = o.optimise_path(&d.store_dir_path.join(p.base_name()));
        let _ = tx.send(Event::PathDone);
        r.map_err(|e| OpError::new(e.to_string()))?;
        done += 1;
        let _ = tx.send(Event::Progress(done, total));
    }
    Ok(o.stats)
}

/// `OptimiseStore` (op 34): the `actOptimiseStore` activity with its
/// progress and `resFileLinked` results, then upstream's notice.
pub(crate) async fn serve(daemon: &Arc<Daemon>, roots: &Roots, cx: &OpContext) -> OpResult<()> {
    let logger = &cx.logger;
    // Upstream's short `Activity(logger, type)` constructor starts it at
    // `lvlError` (`nix:src/libstore/optimise-store.cc`, concern 391).
    let act = logger
        .start_activity(
            Verbosity::Error,
            ActivityType::OPTIMISE_STORE,
            "",
            Vec::new(),
            0,
        )
        .await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let d = Arc::clone(daemon);
    let roots = Arc::clone(roots);
    let job = tokio::task::spawn_blocking(move || optimise_store(&d, &roots, &tx));
    let mut path_act = None;
    while let Some(ev) = rx.recv().await {
        match ev {
            Event::Path(text) => {
                path_act = Some(
                    logger
                        // No parent: upstream never pushes `actOptimiseStore`
                        // as the current activity (`optimise-store.cc`), so
                        // its per-path activities start at the top level.
                        .start_activity(
                            Verbosity::Talkative,
                            ActivityType::UNKNOWN,
                            &text,
                            Vec::new(),
                            0,
                        )
                        .await,
                );
            }
            Event::PathDone => {
                if let Some(id) = path_act.take() {
                    logger.stop_activity(id).await;
                }
            }
            Event::Linked(size, blocks) => {
                if let Some(id) = path_act {
                    logger
                        .result(
                            id,
                            ResultType::FILE_LINKED,
                            vec![Field::Int(size), Field::Int(blocks)],
                        )
                        .await;
                }
            }
            Event::Progress(done, total) => {
                logger
                    .result(
                        act,
                        ResultType::PROGRESS,
                        vec![
                            Field::Int(done),
                            Field::Int(total),
                            Field::Int(0),
                            Field::Int(0),
                        ],
                    )
                    .await;
            }
            Event::Warn(m) => logger.warn(&m).await,
            Event::Info(m) => logger.log(Verbosity::Info, &m).await,
        }
    }
    let r = job
        .await
        .map_err(|e| OpError::new(format!("internal error: {e}")));
    if let Some(id) = path_act {
        logger.stop_activity(id).await;
    }
    logger.stop_activity(act).await;
    let stats = r??;
    logger
        .log(
            Verbosity::Notice,
            &format!(
                "{} freed by hard-linking {} files",
                render_size(stats.bytes_freed as i64),
                stats.files_linked
            ),
        )
        .await;
    Ok(())
}
