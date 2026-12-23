//! Power-loss simulation for the crash loop (test tooling).
//!
//! With [`StoreConfig::sync_log`](crate::StoreConfig::sync_log) set, the
//! store keeps *durable-extent notes* ([`ekabuild_db::sync_note`]): for each
//! pack, an upper bound on how much of it may have been fdatasynced, noted
//! before every fdatasync; and for the WAL, an upper bound on its synced
//! prefix, noted at every point where SQLite syncs it (see
//! [`DbOptions::sync_log`](ekabuild_db::DbOptions::sync_log)).
//!
//! After the process is SIGKILLed, [`simulate_power_loss`] turns the
//! surviving page-cache state into a state that a power loss at the same
//! moment could have left:
//!
//! - every pack is truncated to a random length in `[note, len]` (no note:
//!   `[0, len]`, the pack was never synced);
//! - the WAL is truncated to a random length in `[note, len]` (no note:
//!   untouched if absent, `[0, len]` otherwise): SQLite's recovery then
//!   replays the longest valid prefix of frames, i.e. the commits that
//!   survived are a prefix of those made;
//! - the `-shm` wal-index is deleted (it is rebuilt from the WAL on open).
//!
//! Because each note is an upper bound on what was synced, no truncation
//! ever removes bytes that were really durable. What is *not* simulated:
//! reordering of unsynced writes within a file other than as a lost
//! suffix, lost directory entries (a pack created but whose directory was
//! not yet fsynced), torn sectors inside the synced prefix, and loss of the
//! materialised trees' unsynced renames (the materialiser `syncfs`es
//! before its durable DB commit, so a lost rename only leaves a cas-only
//! path, which the materialiser re-creates or adopts).

use std::io;
use std::path::{Path, PathBuf};

use ekabuild_db::sync_note::read_note;

use crate::objects::{list_packs, pack_sync_note};

/// Name of the WAL's note inside the sync-log directory.
pub const WAL_SYNC_LOG: &str = "db-wal.durable";

/// One truncated file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Truncation {
    /// The file.
    pub path: PathBuf,
    /// Its length after the kill.
    pub len: u64,
    /// Its durable-extent note, if any.
    pub durable: Option<u64>,
    /// The length it was truncated to.
    pub new_len: u64,
}

impl Truncation {
    /// Bytes cut off.
    pub fn lost(&self) -> u64 {
        self.len - self.new_len
    }
}

/// What [`simulate_power_loss`] did.
#[derive(Debug, Clone, Default)]
pub struct PowerLossReport {
    /// Every pack (truncated or not).
    pub packs: Vec<Truncation>,
    /// The WAL, if it existed.
    pub wal: Option<Truncation>,
    /// Whether a `-shm` file was removed.
    pub shm_removed: bool,
}

/// Picks a length in `[lo, hi]`: a quarter of the time `lo` (everything not
/// synced is lost), a quarter `hi` (nothing lost), otherwise uniform.
fn pick(lo: u64, hi: u64, rng: &mut dyn FnMut() -> u64) -> u64 {
    if lo >= hi {
        return hi;
    }
    match rng() % 4 {
        0 => lo,
        1 => hi,
        _ => lo + rng() % (hi - lo + 1),
    }
}

fn truncate(
    path: &Path,
    durable: Option<u64>,
    rng: &mut dyn FnMut() -> u64,
) -> io::Result<Truncation> {
    let len = std::fs::metadata(path)?.len();
    let new_len = pick(durable.unwrap_or(0).min(len), len, rng);
    if new_len < len {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(new_len)?;
    }
    Ok(Truncation {
        path: path.to_path_buf(),
        len,
        durable,
        new_len,
    })
}

/// Simulates a power loss on the (closed) store in `state_dir` whose
/// durable-extent notes are in `log_dir`. Call it only while no process
/// has the store open (after the writer was killed).
pub fn simulate_power_loss(
    state_dir: &Path,
    log_dir: &Path,
    rng: &mut dyn FnMut() -> u64,
) -> io::Result<PowerLossReport> {
    let mut report = PowerLossReport::default();
    let packs = list_packs(&state_dir.join("cas/packs")).map_err(io::Error::other)?;
    for (id, path) in packs {
        let durable = read_note(&pack_sync_note(log_dir, id));
        report.packs.push(truncate(&path, durable, rng)?);
    }
    let db = state_dir.join("db/ekabuild.sqlite");
    let wal = PathBuf::from(format!("{}-wal", db.display()));
    if wal.exists() {
        let durable = read_note(&log_dir.join(WAL_SYNC_LOG));
        report.wal = Some(truncate(&wal, durable, rng)?);
    }
    let shm = PathBuf::from(format!("{}-shm", db.display()));
    if shm.exists() {
        std::fs::remove_file(&shm)?;
        report.shm_removed = true;
    }
    Ok(report)
}
