//! Copy-back over NARs (`docs/m5-design.md` §4.2): the remote's path infos,
//! then each NAR streamed into the scheduler's [`ImportSink`], references
//! first. The sink (ekabuildd's, WP5) checks signatures or content
//! addresses before anything becomes valid at home.
//!
//! From an ekabuildd remote, with a sink that has a CAS side, paths come
//! back by CAS delta instead ([`super::cas::fetch`]), through the same
//! trust check.
//!
//! Also the relay side: a machine as a [`PathSource`] for staging on
//! another machine (§4.1, through home without registering).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ekabuild_core::{StorePath, UnkeyedValidPathInfo};
use ekabuild_sched::executor::{FetchError, ImportSink, Lost, LostAt};
use futures::StreamExt;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::time::Instant;
use tokio_util::io::ReaderStream;

use super::{Core, NarStream, PathSource, topo_sort};

/// Pipe buffer between the connection and the sink.
const PIPE: usize = 256 << 10;

/// Copy `paths` home through `sink`.
pub(crate) async fn fetch(
    core: &Arc<Core>,
    paths: Vec<StorePath>,
    sink: Arc<dyn ImportSink>,
) -> Result<(), FetchError> {
    if paths.is_empty() {
        return Ok(());
    }
    let lost = |l: Lost| {
        FetchError::Lost(Lost {
            at: LostAt::AfterBuild,
            ..l
        })
    };
    let mut conn = core.transfer.get().await.map_err(lost)?;
    let set: BTreeSet<StorePath> = paths.iter().cloned().collect();
    let infos = match tokio::time::timeout(core.settings.op_timeout, conn.query_infos(&set)).await {
        Ok(Ok(i)) => i,
        Ok(Err(e)) => {
            return Err(lost(core.lost(
                LostAt::AfterBuild,
                Some(&conn),
                "querying",
                e,
            )));
        }
        Err(_) => {
            return Err(lost(core.lost(
                LostAt::AfterBuild,
                Some(&conn),
                "querying",
                "timed out",
            )));
        }
    };
    let gone: Vec<&StorePath> = paths.iter().filter(|p| !infos.contains_key(*p)).collect();
    if !gone.is_empty() {
        conn.release();
        core.inventory
            .mark_absent(gone.iter().copied(), Instant::now());
        return Err(FetchError::Lost(Lost::new(
            LostAt::AfterBuild,
            format!(
                "'{}' is no longer valid on '{}'",
                core.store_dir.display(gone[0]),
                core.uri
            ),
        )));
    }
    let order = topo_sort(&paths, |p| {
        infos
            .get(p)
            .map(|i| i.references.iter().cloned().collect())
            .unwrap_or_default()
    });
    let t0 = Instant::now();
    let mut bytes = 0u64;
    // By CAS delta when the remote and the sink both can (§2.4); the
    // rest as NARs.
    let mut order = order;
    if let Some(cas_sink) = sink.cas()
        && super::cas::client(&mut conn, super::cas::READ).is_some()
    {
        let (rest, got) = super::cas::fetch(core, &mut conn, &cas_sink, &order).await?;
        bytes += got;
        order = rest;
    }
    let total = paths.len();
    for p in &order {
        let info = &infos[p];
        let (tx, rx) = tokio::io::duplex(PIPE);
        let nar: NarStream = ReaderStream::new(rx).boxed();
        let import = sink.import(&core.id, core.class(), p, info, nar);
        let copy = async {
            let mut tx = tx;
            conn.nar_from_path(p, &mut tx).await
        };
        let (copied, imported) = tokio::join!(copy, import);
        match copied {
            Ok(n) => bytes += n,
            // The sink stopped reading: its own error says why.
            Err(ekabuild_wire::client::ClientError::Local(_)) => {}
            Err(e) => {
                return Err(lost(core.lost(
                    LostAt::AfterBuild,
                    Some(&conn),
                    "copying outputs from",
                    e,
                )));
            }
        }
        imported?;
    }
    conn.release();
    core.counters
        .fetched_paths
        .fetch_add(total as u64, Ordering::Relaxed);
    core.counters
        .fetched_bytes
        .fetch_add(bytes, Ordering::Relaxed);
    core.calib
        .lock()
        .transfer(false, total as u64, bytes, t0.elapsed().as_secs_f64());
    Ok(())
}

/// A machine as a relay source.
pub(crate) struct MachineSource(pub(crate) Arc<Core>);

impl PathSource for MachineSource {
    fn name(&self) -> String {
        format!("'{}'", self.0.uri)
    }

    fn path_infos(
        &self,
        paths: Vec<StorePath>,
    ) -> BoxFuture<'static, Result<BTreeMap<StorePath, UnkeyedValidPathInfo>, String>> {
        let core = Arc::clone(&self.0);
        Box::pin(async move {
            let mut conn = core.control.get().await.map_err(|l| l.reason)?;
            let set: BTreeSet<StorePath> = paths.into_iter().collect();
            match tokio::time::timeout(core.settings.op_timeout, conn.query_infos(&set)).await {
                Ok(Ok(i)) => {
                    conn.release();
                    Ok(i)
                }
                Ok(Err(e)) => Err(core
                    .lost(LostAt::Staging, Some(&conn), "querying", e)
                    .reason),
                Err(_) => Err(format!("querying '{}': timed out", core.uri)),
            }
        })
    }

    fn cas(&self) -> Option<Arc<dyn super::CasSource>> {
        Some(Arc::new(super::cas::MachineCas(Arc::clone(&self.0))))
    }

    fn nar(&self, path: StorePath) -> BoxFuture<'static, Result<NarStream, String>> {
        let core = Arc::clone(&self.0);
        Box::pin(async move {
            let mut conn = core.transfer.get().await.map_err(|l| l.reason)?;
            let (mut tx, rx) = tokio::io::duplex(PIPE);
            let err: Arc<Mutex<Option<String>>> = Arc::default();
            let err2 = Arc::clone(&err);
            tokio::spawn(async move {
                match conn.nar_from_path(&path, &mut tx).await {
                    Ok(_) => conn.release(),
                    Err(e) => {
                        *err2.lock() = Some(
                            core.lost(LostAt::Staging, Some(&conn), "relaying from", e)
                                .reason,
                        );
                    }
                }
                // Dropping `tx` ends the stream; the error (if any) is
                // already recorded.
            });
            let tail = futures::stream::once(async move {
                err.lock().take().map(|e| Err(std::io::Error::other(e)))
            })
            .filter_map(futures::future::ready);
            Ok(ReaderStream::new(rx).chain(tail).boxed())
        })
    }
}
