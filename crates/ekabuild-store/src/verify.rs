//! Hashing filesystem trees and stored paths as NARs, for verification.

use std::io::{self, BufWriter};
use std::path::Path;

use ekabuild_nar::{NarError, NarHasher, dump_path};

use crate::error::NarDigest;

/// Buffer between the NAR writer's small token writes and the hasher.
const HASH_BUF: usize = 256 * 1024;

/// The narHash and narSize of the filesystem object at `path`, computed by
/// serialising it exactly like `nix-store --dump` (never following
/// symlinks) into a SHA-256 tee. Nothing is stored.
pub fn dump_digest(path: &Path) -> Result<NarDigest, NarError> {
    let sink = BufWriter::with_capacity(HASH_BUF, NarHasher::new(io::sink()));
    let sink = dump_path(path, sink)?;
    let hasher = sink
        .into_inner()
        .map_err(|e| NarError::from_io(e.into_error()))?;
    let (_, hash, size) = hasher.finish();
    Ok(NarDigest { hash, size })
}
