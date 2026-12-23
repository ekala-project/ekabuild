//! Content addresses of floating CA, fixed-output and impure outputs
//! (`newInfoFromCA` in `nix:src/libstore/build/derivation-builder-impl.cc:381-443`).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::hash::{Hash, HashAlgo};
use ekabuild_core::store_path::StoreDir;
use ekabuild_core::{StorePath, ValidPathInfo};
use ekabuild_nar::tap::dump_to_tap;
use ekabuild_nar::{DumpOptions, NarTap};
use rustix::fs::{Mode, OFlags, openat};

use super::error::RegisterError;
use super::fsops::{file_name, open_parent};
use super::rewrite::MaskedHashSink;

/// Whether `method` hashes a single file's contents
/// (`getFileIngestionMethod() == Flat`: `flat` and `text`).
pub fn is_flat(method: ContentAddressMethod) -> bool {
    matches!(
        method,
        ContentAddressMethod::Flat | ContentAddressMethod::Text
    )
}

/// The content hash of the output at `path`, computed as upstream does
/// for a floating output: the NAR (`nar`) or the file's contents (`flat`,
/// `text`) through a [`MaskedHashSink`] that zeroes the scratch path's
/// hash part `modulus` (self-references), or the Git tree hash (`git`,
/// unmasked as upstream).
pub fn ca_hash(
    method: ContentAddressMethod,
    algo: HashAlgo,
    path: &Path,
    modulus: &str,
) -> Result<Hash, RegisterError> {
    match method {
        ContentAddressMethod::Git => {
            let pfd = open_parent(path)?;
            Ok(ekabuild_nar::git::dump_hash_at(
                algo,
                std::os::fd::AsFd::as_fd(&pfd),
                file_name(path)?,
            )?
            .1)
        }
        ContentAddressMethod::NixArchive => {
            let pfd = open_parent(path)?;
            let mut sink = MaskedHashSink::new(algo, modulus.as_bytes());
            dump_to_tap(
                std::os::fd::AsFd::as_fd(&pfd),
                file_name(path)?,
                DumpOptions::default(),
                &mut sink,
            )?;
            Ok(sink.finish().0)
        }
        ContentAddressMethod::Flat | ContentAddressMethod::Text => {
            let pfd = open_parent(path)?;
            let fd = openat(
                &pfd,
                file_name(path)?,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
                Mode::empty(),
            )
            .map_err(|e| {
                RegisterError::sys(
                    format!("opening {}", path.display()),
                    std::io::Error::from(e),
                )
            })?;
            let mut f = File::from(fd);
            let mut sink = MaskedHashSink::new(algo, modulus.as_bytes());
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                sink.tap(&buf[..n]);
            }
            Ok(sink.finish().0)
        }
    }
}

/// `ValidPathInfo::makeFromCA` for an output: the path for `hash` with
/// references `others` (plus `self` if `self_ref`), named
/// `output_path_name`. The narHash is a placeholder until the output is
/// ingested.
pub(super) fn info_from_ca(
    store_dir: &StoreDir,
    name: &str,
    method: ContentAddressMethod,
    hash: Hash,
    others: BTreeSet<StorePath>,
    self_ref: bool,
) -> Result<ValidPathInfo, RegisterError> {
    Ok(ValidPathInfo::make_from_ca(
        store_dir,
        name,
        method,
        hash,
        others,
        self_ref,
        ekabuild_core::UnkeyedValidPathInfo::dummy_hash(),
    )?)
}
