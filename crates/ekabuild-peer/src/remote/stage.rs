//! Staging inputs over NARs (`docs/m5-design.md` §4.1).
//!
//! Staging always re-queries (`QueryValidPaths(substitute = false)`): the
//! plan comes from an inventory that is never trusted for correctness.
//! Then, references first:
//! - `SelfSubstitute` paths are asked for with `substitute = true` (the
//!   remote substitutes them, `builders-use-substitutes`); the rest of
//!   them fall back to home;
//! - home and relayed paths are streamed, one `AddMultipleToStore` per run
//!   of paths from the same source (`ssh-ng`), or `ImportPaths`
//!   (`AddToStoreNar` for paths with a content address or signatures,
//!   which `ImportPaths` would drop) for `nix-store --serve`. As
//!   upstream's `copyPaths(…, NoCheckSigs)`, signatures are not checked
//!   when the remote trusts us; an untrusted remote checks them.
//!
//! With an ekabuildd remote and a source that has a CAS (home, or another
//! ekabuildd), a run goes by CAS delta instead ([`super::cas`]); whatever
//! that cannot move still goes as NARs.
//!
//! **Deduplication.** Concurrent stagings to one machine share uploads: a
//! path being uploaded by one staging is not uploaded by another, which
//! waits for it and re-probes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ekabuild_core::{StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_sched::executor::{BuildEvent, EventSink, Lost, LostAt};
use ekabuild_sched::place::{ObservedSource, StageSource, StagingPlan};
use ekabuild_wire::client::ClientResult;
use ekabuild_wire::worker::TrustedFlag;
use futures::{StreamExt, TryStreamExt};
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::io::StreamReader;

use super::pool::{Client, RemoteConn};
use super::{Core, NarStream, PathSource, topo_sort};

/// Rounds of waiting for other stagings before uploading regardless.
const MAX_ROUNDS: usize = 8;

/// Paths some staging is uploading now.
#[derive(Debug, Default)]
pub(crate) struct Inflight(Mutex<HashMap<StorePath, watch::Receiver<()>>>);

/// Paths this staging uploads; dropping it wakes the waiters.
struct Claim<'a> {
    inflight: &'a Inflight,
    paths: Vec<StorePath>,
    tx: watch::Sender<()>,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut m = self.inflight.0.lock();
        for p in &self.paths {
            if m.get(p)
                .is_some_and(|rx| rx.same_channel(&self.tx.subscribe()))
            {
                m.remove(p);
            }
        }
    }
}

impl Inflight {
    /// Claim the paths of `missing` nobody uploads; the receivers of the
    /// others.
    fn claim(&self, missing: &[StorePath]) -> (Claim<'_>, Vec<watch::Receiver<()>>) {
        let (tx, rx) = watch::channel(());
        let mut m = self.0.lock();
        let mut mine = Vec::new();
        let mut theirs = Vec::new();
        for p in missing {
            match m.get(p) {
                Some(r) if r.has_changed().is_ok() => theirs.push(r.clone()),
                _ => {
                    m.insert(p.clone(), rx.clone());
                    mine.push(p.clone());
                }
            }
        }
        (
            Claim {
                inflight: self,
                paths: mine,
                tx,
            },
            theirs,
        )
    }
}

/// A NAR read lazily from `src`, once the upload reaches it.
type LazyNar = StreamReader<NarStream, bytes::Bytes>;

fn lazy_nar(src: Arc<dyn PathSource>, path: StorePath) -> LazyNar {
    let s = futures::stream::once(async move { src.nar(path).await.map_err(io::Error::other) })
        .try_flatten()
        .boxed();
    StreamReader::new(s)
}

/// Make `plan`'s closure valid on the machine.
pub(crate) async fn stage(
    core: &Arc<Core>,
    plan: &StagingPlan,
    events: &EventSink,
) -> Result<(), Lost> {
    let mut all: BTreeSet<StorePath> = plan.closure.iter().cloned().collect();
    all.extend(plan.missing.iter().map(|m| m.path.clone()));
    if all.is_empty() {
        return Ok(());
    }
    let sources: HashMap<&StorePath, &StageSource> =
        plan.missing.iter().map(|m| (&m.path, &m.source)).collect();
    let asked: Vec<StorePath> = all.iter().cloned().collect();
    for round in 0..=MAX_ROUNDS {
        let mut conn = core.transfer.get().await?;
        let t0 = Instant::now();
        let valid =
            match tokio::time::timeout(core.settings.op_timeout, conn.query_valid(&all, false))
                .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => return Err(core.lost(LostAt::Staging, Some(&conn), "querying", e)),
                Err(_) => {
                    return Err(core.lost(LostAt::Staging, Some(&conn), "querying", "timed out"));
                }
            };
        core.calib.lock().c_fixed.update(t0.elapsed().as_secs_f64());
        core.inventory.record_probe(&asked, &valid, Instant::now());
        let missing: Vec<StorePath> = all.difference(&valid).cloned().collect();
        if missing.is_empty() {
            conn.release();
            return Ok(());
        }
        let (claim, theirs) = core.inflight.claim(&missing);
        if theirs.is_empty() || round == MAX_ROUNDS {
            upload(core, &mut conn, &missing, &sources, events).await?;
            conn.release();
            drop(claim);
            core.inventory
                .mark_present(all.iter(), ObservedSource::Staged, Instant::now());
            return Ok(());
        }
        // Someone else is uploading part of it: let them finish (without
        // holding claims they might wait for), then look again.
        conn.release();
        drop(claim);
        for mut rx in theirs {
            let _ = rx.changed().await;
        }
    }
    Err(Lost::new(
        LostAt::Staging,
        format!("copying inputs to '{}': gave up", core.uri),
    ))
}

/// Upload `missing` (all invalid on the remote) from their sources.
async fn upload(
    core: &Arc<Core>,
    conn: &mut RemoteConn,
    missing: &[StorePath],
    sources: &HashMap<&StorePath, &StageSource>,
    events: &EventSink,
) -> Result<(), Lost> {
    let lost = |m: String| {
        Lost::new(
            LostAt::Staging,
            format!("copying inputs to '{}': {m}", core.uri),
        )
    };
    let source_of = |p: &StorePath| -> StageSource {
        sources
            .get(p)
            .map(|s| (*s).clone())
            .unwrap_or(StageSource::Home)
    };
    let mut todo: Vec<StorePath> = missing.to_vec();

    // The remote substitutes what it can.
    let subst: BTreeSet<StorePath> = todo
        .iter()
        .filter(|p| core.settings.use_substitutes && source_of(p) == StageSource::SelfSubstitute)
        .cloned()
        .collect();
    if !subst.is_empty() {
        let got = conn
            .query_valid(&subst, true)
            .await
            .map_err(|e| core.lost(LostAt::Staging, Some(conn), "substituting on", e))?;
        todo.retain(|p| !got.contains(p));
    }
    if todo.is_empty() {
        return Ok(());
    }

    // Path infos from each source.
    let mut by_source: BTreeMap<String, (Arc<dyn PathSource>, Vec<StorePath>)> = BTreeMap::new();
    let mut src_key: HashMap<StorePath, String> = HashMap::new();
    for p in &todo {
        let (key, src) = match source_of(p) {
            StageSource::Relay(e) => {
                let s = core
                    .relays
                    .get(&e)
                    .ok_or_else(|| lost(format!("'{}' is gone", e.0)))?;
                (format!("relay:{}", e.0), s)
            }
            StageSource::Home | StageSource::SelfSubstitute => {
                ("home".to_owned(), Arc::clone(&core.home))
            }
        };
        by_source
            .entry(key.clone())
            .or_insert_with(|| (src, Vec::new()))
            .1
            .push(p.clone());
        src_key.insert(p.clone(), key);
    }
    let mut infos: HashMap<StorePath, UnkeyedValidPathInfo> = HashMap::new();
    for (src, paths) in by_source.values() {
        let got = src.path_infos(paths.clone()).await.map_err(&lost)?;
        for p in paths {
            let i = got.get(p).ok_or_else(|| {
                lost(format!(
                    "'{}' is not valid at {}",
                    core.store_dir.display(p),
                    src.name()
                ))
            })?;
            infos.insert(p.clone(), i.clone());
        }
    }

    let order = topo_sort(&todo, |p| {
        infos
            .get(p)
            .map(|i| i.references.iter().cloned().collect())
            .unwrap_or_default()
    });
    let bytes: u64 = order.iter().map(|p| infos[p].nar_size).sum();
    events.send(BuildEvent::Waiting(format!(
        "copying {} paths ({:.2} MiB) to '{}'",
        order.len(),
        bytes as f64 / f64::from(1u32 << 20),
        core.uri
    )));
    tracing::debug!(
        "staging {} paths ({bytes} bytes) to '{}'",
        order.len(),
        core.uri
    );

    // One upload per run of paths from the same source: by CAS delta when
    // the source and the remote both can (§2.4), the rest as NARs.
    let t0 = Instant::now();
    let mut wire_bytes = 0u64;
    let mut i = 0;
    while i < order.len() {
        let key = &src_key[&order[i]];
        let mut j = i;
        while j < order.len() && src_key[&order[j]] == *key {
            j += 1;
        }
        let src = Arc::clone(&by_source[key].0);
        let mut run: Vec<StorePath> = order[i..j].to_vec();
        if let Some(cas_src) = src.cas()
            && super::cas::client(conn, super::cas::STAGE).is_some()
        {
            let nar: u64 = run.iter().map(|p| infos[p].nar_size).sum();
            let (rest, sent) = super::cas::stage(core, conn, &cas_src, &run, nar).await?;
            wire_bytes += sent;
            run = rest;
        }
        if run.is_empty() {
            i = j;
            continue;
        }
        wire_bytes += run.iter().map(|p| infos[p].nar_size).sum::<u64>();
        let items: Vec<(ValidPathInfo, LazyNar)> = run
            .iter()
            .map(|p| {
                (
                    ValidPathInfo {
                        path: p.clone(),
                        info: infos[p].clone(),
                    },
                    lazy_nar(Arc::clone(&src), p.clone()),
                )
            })
            .collect();
        send(conn, items)
            .await
            .map_err(|e| core.lost(LostAt::Staging, Some(conn), "copying inputs to", e))?;
        i = j;
    }
    let n = order.len() as u64;
    core.counters.staged_paths.fetch_add(n, Ordering::Relaxed);
    core.counters
        .staged_bytes
        .fetch_add(wire_bytes, Ordering::Relaxed);
    core.calib
        .lock()
        .transfer(true, n, wire_bytes, t0.elapsed().as_secs_f64());
    Ok(())
}

/// Upload `items` (references first) on `conn`.
async fn send(conn: &mut RemoteConn, items: Vec<(ValidPathInfo, LazyNar)>) -> ClientResult<()> {
    match &mut conn.client {
        Client::Worker(c) => {
            // Pre-1.35 remotes don't say; like upstream, assume trusted.
            let trusted = c.remote_trusts_us() != Some(TrustedFlag::NotTrusted);
            c.add_multiple_to_store(items, false, trusted).await
        }
        Client::Serve(c) => {
            let plain = items
                .iter()
                .all(|(i, _)| i.info.ca.is_none() && i.info.sigs.is_empty());
            if plain {
                c.import_paths(items).await
            } else {
                for (info, nar) in items {
                    c.add_to_store_nar(&info, nar).await?;
                }
                Ok(())
            }
        }
    }
}
