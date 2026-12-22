//! Upstream NAR vectors from `$EKABUILD_NIX_SRC/src/libutil-tests/data/nars/`,
//! with the expectations of `nix:src/libutil-tests/archive.cc`. The data is
//! read at test time and never copied into this repository.

#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;
use std::io::{Cursor, Read};
use std::path::PathBuf;

use ekabuild_nar::{Event, NarError, NarReader, copy_nar};

fn nars_dir() -> PathBuf {
    let root = std::env::var_os("EKABUILD_NIX_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../nix"));
    let dir = root.join("src/libutil-tests/data/nars");
    assert!(
        dir.is_dir(),
        "upstream Nix source not found: {} does not exist. Set EKABUILD_NIX_SRC to a \
         checkout of Nix 2.37.0 (2984107c); golden tests must not pass silently without it.",
        dir.display()
    );
    dir
}

fn read_vector(stem: &str) -> Vec<u8> {
    std::fs::read(nars_dir().join(format!("{stem}.nar"))).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Mode {
    /// Never read file contents (upstream `skipContents`).
    Skip,
    /// Read every file's contents (upstream `drainInto`).
    Drain,
}

/// Parse a whole NAR; returns the number of input bytes consumed.
fn parse(data: &[u8], mode: Mode) -> Result<u64, NarError> {
    let mut r = NarReader::new(Cursor::new(data));
    while let Some(ev) = r.next_event()? {
        if let (Event::File { .. }, Mode::Drain) = (ev, mode) {
            let mut sink = Vec::new();
            r.contents()
                .read_to_end(&mut sink)
                .map_err(NarError::from_io)?;
        }
    }
    Ok(r.into_inner().position())
}

/// `InvalidNarTest` in upstream `archive.cc`: (stem, message substring).
const INVALID: &[(&str, &str)] = &[
    (
        "invalid-tag-instead-of-contents",
        "bad archive: expected tag 'contents', got 'AAAAAAAA'",
    ),
    (
        "nul-character",
        "bad archive: NAR contains invalid file name 'f",
    ),
    (
        "dot",
        "bad archive: NAR contains invalid file name '.': cannot be '.'",
    ),
    (
        "dotdot",
        "bad archive: NAR contains invalid file name '..': cannot be '..'",
    ),
    (
        "slash",
        "bad archive: NAR contains invalid file name 'x/y': cannot contain '/'",
    ),
    (
        "empty",
        "bad archive: NAR contains invalid file name '': cannot be empty",
    ),
    (
        "executable-after-contents",
        "bad archive: expected tag ')', got 'executable'",
    ),
    ("name-after-node", "bad archive: expected tag 'name'"),
];

#[test]
fn invalid_nars_are_rejected_with_upstream_messages() {
    for (stem, message) in INVALID {
        let data = read_vector(stem);
        for mode in [Mode::Skip, Mode::Drain] {
            let err = parse(&data, mode).expect_err(stem);
            let shown = err.to_string();
            assert!(
                shown.contains(message),
                "{stem} ({mode:?}): got {shown:?}, want substring {message:?}"
            );
        }
    }
}

#[test]
fn one_byte_regular_file_parses_with_both_content_modes() {
    let data = read_vector("regular-one-byte-zero-padding");
    for mode in [Mode::Skip, Mode::Drain] {
        assert_eq!(parse(&data, mode).unwrap(), data.len() as u64);
    }
    // And it round-trips byte for byte.
    assert_eq!(copy_nar(&data[..], Vec::new()).unwrap(), data);
}

#[test]
fn non_zero_content_padding_fails_with_both_content_modes() {
    let data = read_vector("regular-one-byte-non-zero-padding");
    for mode in [Mode::Skip, Mode::Drain] {
        let err = parse(&data, mode).unwrap_err();
        assert!(matches!(err, NarError::NonZeroPadding), "{mode:?}: {err}");
        assert!(err.to_string().contains("non-zero padding"));
    }
}

#[test]
fn truncated_large_contents_fails_with_both_content_modes() {
    let data = read_vector("regular-truncated-large-contents");
    for mode in [Mode::Skip, Mode::Drain] {
        let err = parse(&data, mode).unwrap_err();
        assert!(matches!(err, NarError::Truncated), "{mode:?}: {err}");
    }
}

#[test]
fn truncated_content_padding_fails_with_both_content_modes() {
    let data = read_vector("regular-truncated-padding");
    for mode in [Mode::Skip, Mode::Drain] {
        let err = parse(&data, mode).unwrap_err();
        assert!(matches!(err, NarError::Truncated), "{mode:?}: {err}");
    }
}

#[test]
fn trailing_bytes_remain_unread_with_both_content_modes() {
    let data = read_vector("regular-one-byte-zero-padding");
    let mut with_sentinel = data.clone();
    with_sentinel.extend_from_slice(b"sentinel");
    for mode in [Mode::Skip, Mode::Drain] {
        assert_eq!(parse(&with_sentinel, mode).unwrap(), data.len() as u64);
    }
}

/// Every file in the upstream directory is covered by a check above.
#[test]
fn every_upstream_vector_is_covered() {
    let mut covered: BTreeSet<String> = INVALID.iter().map(|(s, _)| s.to_string()).collect();
    for stem in [
        "regular-one-byte-zero-padding",
        "regular-one-byte-non-zero-padding",
        "regular-truncated-large-contents",
        "regular-truncated-padding",
    ] {
        covered.insert(stem.to_owned());
    }
    let present: BTreeSet<String> = std::fs::read_dir(nars_dir())
        .unwrap()
        .map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".nar").unwrap().to_owned()
        })
        .collect();
    assert_eq!(present, covered);
}
