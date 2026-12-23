//! Durable-extent notes: a test hook for power-loss simulation.
//!
//! A *note* is a small file holding one decimal number: an upper bound on
//! how much of some file (a WAL, a pack) may have reached stable storage.
//! Writers update a note **before** the operation that may make those bytes
//! durable (fsync, checkpoint) or, for a commit that nobody has observed
//! yet, right after it. Every byte below the noted length that the
//! simulator keeps is therefore a possible post-power-loss state, and
//! truncating a file to any length at or above its note never removes
//! bytes that were really synced. Notes are replaced atomically
//! (write + rename), so a crash never leaves a torn note.
//!
//! Notes cost a small write per sync and are only enabled when a test asks
//! for them ([`DbOptions::sync_log`](crate::DbOptions::sync_log)).

use std::io;
use std::path::Path;

/// Replaces the note at `path` with `len`.
pub fn write_note(path: &Path, len: u64) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    std::fs::write(&tmp, len.to_string())?;
    std::fs::rename(&tmp, path)
}

/// Reads the note at `path`, if there is one.
pub fn read_note(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}
