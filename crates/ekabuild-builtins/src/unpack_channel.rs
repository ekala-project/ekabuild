//! `builtin:unpack-channel` (`nix:src/libstore/builtins/unpack-channel.cc`).
//!
//! Unpacks the tarball `src` into `$out`, which must then hold exactly one
//! entry; that entry is renamed to `$out/<channelName>`. `channelName` may
//! not contain a `/` (upstream compares it with its `filename()`).

use crate::attrs::Attrs;
use crate::error::{Error, hl, hl_path};
use crate::tar;

/// The builtin.
pub fn run(attrs: &Attrs) -> Result<(), Error> {
    let out = attrs.output("out").ok_or_else(|| {
        Error::new("'builtin:unpack-channel' requires an 'out' output".to_owned())
    })?;
    let channel_name = attrs.require("channelName")?;
    let src = attrs.require("src")?;

    // `path{channelName}.filename() != channelName` iff it contains a '/'.
    if channel_name.contains('/') {
        return Err(Error::new(format!(
            "channelName is not allowed to contain filesystem separators, got {}",
            hl(&channel_name)
        )));
    }

    std::fs::create_dir_all(&out)
        .map_err(|e| Error::io(format!("creating directory {}", hl_path(&out)), &e))?;

    tar::unpack_tarfile(src.as_ref(), &out)?;

    let read_err =
        |e: std::io::Error| Error::io(format!("reading directory {}", hl_path(&out)), &e);
    let mut entries = std::fs::read_dir(&out).map_err(read_err)?;
    let first = match entries.next() {
        None => {
            return Err(Error::new(format!(
                "channel tarball '{}' is empty",
                hl(&src)
            )));
        }
        Some(e) => e.map_err(read_err)?.path(),
    };
    if entries.next().is_some() {
        return Err(Error::new(format!(
            "channel tarball '{}' contains more than one file",
            hl(&src)
        )));
    }

    let target = out.join(&channel_name);
    std::fs::rename(&first, &target).map_err(|e| {
        Error::io(
            format!(
                "failed to rename {} to {}",
                hl(first.display()),
                hl(target.display())
            ),
            &e,
        )
    })
}
