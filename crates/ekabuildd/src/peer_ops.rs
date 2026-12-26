//! The builder side of `ekabuild-peer-1` (`docs/m6-design.md` §2.3, §4.3,
//! M6 WP4): `PeerHello`, `Ping` and `InventoryWatch`.
//!
//! - `PeerHello`: this node's information ([`node_info`]) and the roles
//!   the caller holds here. What the caller says about itself is logged,
//!   never trusted (§2.4).
//! - `Ping`: slots, queue, PSI and free disk ([`load`]).
//! - `InventoryWatch`: the inventory journal pushed as it moves
//!   ([`watch`]). The session task checks the store's commit counter
//!   ([`ekabuild_store::Store::inventory_generation`]) every
//!   [`WATCH_TICK`] and reads the journal only when it changed, so a quiet
//!   store costs nothing; a heartbeat every
//!   [`WATCH_HEARTBEAT`](ekabuild_wire::peer::WATCH_HEARTBEAT) finds a
//!   watcher that went away.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ekabuild_config::DaemonSettings;
use ekabuild_wire::cas::{InventoryDelta, StreamWriter};
use ekabuild_wire::daemon::{NarSink, OpError};
use ekabuild_wire::peer::{NodeInfo, PeerLoad, SAMPLE_DIVISOR, WATCH_HEARTBEAT, WatchRequest};
use tokio::time::Instant;

use crate::state::{Daemon, op_err};

/// How often a watch checks whether the store committed.
pub(crate) const WATCH_TICK: Duration = Duration::from_millis(100);

/// CAS transfers being served now (for `Ping`).
static TRANSFERS: AtomicU64 = AtomicU64::new(0);

/// Counts one served transfer while it lives.
pub(crate) struct TransferGuard;

impl TransferGuard {
    pub(crate) fn new() -> Self {
        TRANSFERS.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Drop for TransferGuard {
    fn drop(&mut self) {
        TRANSFERS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn other_list(s: &DaemonSettings, name: &str) -> Option<Vec<String>> {
    s.other
        .get(name)
        .map(|v| v.split_whitespace().map(str::to_owned).collect())
}

/// The name of a `name:key` entry.
fn key_name(entry: &str) -> Option<String> {
    entry
        .split_once(':')
        .map(|(n, _)| n.trim().to_owned())
        .filter(|n| !n.is_empty())
}

/// Physical memory (`MemTotal`), bytes.
fn mem_total() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("MemTotal:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        })
        .map_or(0, |kb| kb * 1024)
}

/// This node as `PeerHello` describes it, with `roles` for the caller.
pub(crate) fn node_info(d: &Daemon, roles: Vec<String>) -> NodeInfo {
    let s = &d.settings;
    let mut systems = vec![
        s.other
            .get("system")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(crate::build_ops::native_system),
    ];
    for p in other_list(s, "extra-platforms").unwrap_or_default() {
        if !systems.contains(&p) {
            systems.push(p);
        }
    }
    let cores = if s.cores > 0 {
        u64::from(s.cores)
    } else {
        std::thread::available_parallelism().map_or(1, |n| n.get() as u64)
    };
    let signing_keys = s
        .secret_key_files
        .iter()
        .filter_map(|f| std::fs::read_to_string(f).ok())
        .filter_map(|t| key_name(t.trim()))
        .collect();
    use ekacas::chunking::{CHUNK_AVG, CHUNK_MAX, CHUNK_MIN};
    NodeInfo {
        version: format!("ekabuildd {}", env!("CARGO_PKG_VERSION")),
        systems,
        features: other_list(s, "system-features").unwrap_or_default(),
        mandatory_features: Vec::new(),
        cores,
        memory: mem_total(),
        chunker: (CHUNK_MIN.into(), CHUNK_AVG.into(), CHUNK_MAX.into()),
        sample_divisor: SAMPLE_DIVISOR,
        store_dir: d.store_dir().as_str().to_owned(),
        signing_keys,
        trusted_keys: s
            .trusted_public_keys
            .iter()
            .filter_map(|k| key_name(k))
            .collect(),
        roles,
    }
}

/// PSI `some avg10` of `/proc/pressure/<what>`, in hundredths of a
/// percent.
fn psi(what: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/pressure/{what}"))
        .ok()
        .and_then(|t| {
            let line = t.lines().find(|l| l.starts_with("some"))?;
            let v = line
                .split_whitespace()
                .find_map(|f| f.strip_prefix("avg10="))?;
            v.parse::<f64>().ok()
        })
        .map_or(0, |p| (p * 100.0).round() as u64)
}

fn free_bytes(path: &std::path::Path) -> u64 {
    rustix::fs::statvfs(path).map_or(0, |st| st.f_bavail.saturating_mul(st.f_frsize))
}

/// The daemon's load now (`Ping`).
pub(crate) fn load(d: &Arc<Daemon>) -> PeerLoad {
    let pool = d.builds().scheduler.pool();
    let (slots, _) = pool.limits();
    let (used, _) = pool.in_use();
    PeerLoad {
        slots_free: u64::from(slots.saturating_sub(used)),
        slots_total: u64::from(slots),
        running: u64::from(used),
        queued: pool.waiting() as u64,
        psi_cpu: psi("cpu"),
        psi_mem: psi("memory"),
        psi_io: psi("io"),
        free_store: free_bytes(&d.store_dir_path),
        free_build: free_bytes(&d.paths.state_dir.join("builds")).max(free_bytes(&d.tmp_dir)),
        transfers: TRANSFERS.load(Ordering::Relaxed),
    }
}

async fn inventory(d: &Arc<Daemon>, epoch: u64, seq: u64) -> Result<InventoryDelta, OpError> {
    let d = Arc::clone(d);
    let a = tokio::task::spawn_blocking(move || d.store.inventory_since(epoch, seq))
        .await
        .map_err(|e| OpError::new(format!("internal error: {e}")))?
        .map_err(op_err)?;
    Ok(InventoryDelta {
        epoch: a.epoch,
        seq: a.seq,
        full: a.full,
        added: a.added,
        removed: a.removed,
    })
}

/// Serve `InventoryWatch` until the watcher goes away (a write fails) or
/// the daemon stops.
pub(crate) async fn watch(
    d: &Arc<Daemon>,
    body: &[u8],
    out: &mut StreamWriter<NarSink>,
) -> Result<(), OpError> {
    let req = WatchRequest::decode(body).map_err(op_err)?;
    if req.samples {
        // M6c; the request was checked already, so this is fatal.
        return Err(OpError::new(
            "InventoryWatch: chunk samples are not supported by this daemon",
        ));
    }
    let weak = Arc::downgrade(d);
    let mut seen = d.store.inventory_generation();
    let mut cur = inventory(d, req.epoch, req.seq).await?;
    tracing::debug!(
        "inventory watch from ({:x}, {}): {} ({} paths)",
        req.epoch,
        req.seq,
        if cur.full { "snapshot" } else { "delta" },
        cur.added.len() + cur.removed.len()
    );
    out.record(&cur.encode()).await.map_err(op_err)?;
    out.flush().await.map_err(op_err)?;
    let mut last_sent = Instant::now();
    loop {
        tokio::time::sleep(WATCH_TICK).await;
        let Some(d) = weak.upgrade() else {
            return Ok(());
        };
        let now_gen = d.store.inventory_generation();
        let delta = if now_gen != seen {
            seen = now_gen;
            let next = inventory(&d, cur.epoch, cur.seq).await?;
            (next.full || !next.added.is_empty() || !next.removed.is_empty() || next.seq != cur.seq)
                .then_some(next)
        } else {
            None
        };
        drop(d);
        let entry = match delta {
            Some(next) => {
                cur = InventoryDelta {
                    epoch: next.epoch,
                    seq: next.seq,
                    ..InventoryDelta::default()
                };
                next
            }
            None if last_sent.elapsed() >= WATCH_HEARTBEAT => InventoryDelta {
                epoch: cur.epoch,
                seq: cur.seq,
                ..InventoryDelta::default()
            },
            None => continue,
        };
        out.record(&entry.encode()).await.map_err(op_err)?;
        out.flush().await.map_err(op_err)?;
        last_sent = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names() {
        assert_eq!(
            key_name("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=").as_deref(),
            Some("cache.nixos.org-1")
        );
        assert_eq!(key_name("nonsense"), None);
        assert_eq!(key_name(":abc"), None);
    }
}
