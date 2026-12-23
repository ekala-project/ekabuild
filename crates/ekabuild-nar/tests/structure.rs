//! Parser, writer and hasher rules, plus property tests over generated trees.

#![allow(clippy::unwrap_used)]
use std::io::{Cursor, Read, Write};

use ekabuild_core::hash::{Hash, HashAlgo};
use ekabuild_nar::{
    Event, InvalidName, NAR_MAX_DEPTH, NarError, NarHasher, NarReader, NarWriter, copy_nar,
};
use proptest::prelude::*;

mod common;
use common::{to_nar, tree};

// ---------------------------------------------------------------------------
// Raw token encoder, independent of the crate's writer
// ---------------------------------------------------------------------------

fn tok(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s);
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
}

fn raw(tokens: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for t in tokens {
        tok(&mut out, t);
    }
    out
}

fn parse_all(data: &[u8]) -> Result<Vec<Event>, NarError> {
    let mut r = NarReader::new(data);
    let mut evs = Vec::new();
    while let Some(ev) = r.next_event()? {
        if let Event::File { .. } = ev {
            let mut v = Vec::new();
            r.contents()
                .read_to_end(&mut v)
                .map_err(NarError::from_io)?;
        }
        evs.push(ev);
    }
    Ok(evs)
}

fn dir_with(names: &[&[u8]]) -> Vec<u8> {
    let mut t: Vec<&[u8]> = vec![b"nix-archive-1", b"(", b"type", b"directory"];
    for n in names {
        t.extend_from_slice(&[b"entry", b"(", b"name", n, b"node"]);
        t.extend_from_slice(&[b"(", b"type", b"symlink", b"target", b"x", b")", b")"]);
    }
    t.push(b")");
    raw(&t)
}

fn symlink_nar(target: &[u8]) -> Vec<u8> {
    raw(&[
        b"nix-archive-1",
        b"(",
        b"type",
        b"symlink",
        b"target",
        target,
        b")",
    ])
}

// ---------------------------------------------------------------------------
// Parser rules
// ---------------------------------------------------------------------------

#[test]
fn simple_file() {
    let nar = raw(&[
        b"nix-archive-1",
        b"(",
        b"type",
        b"regular",
        b"executable",
        b"",
        b"contents",
        b"hello",
        b")",
    ]);
    let mut r = NarReader::new(&nar[..]);
    assert_eq!(
        r.next_event().unwrap(),
        Some(Event::File {
            executable: true,
            size: 5
        })
    );
    let mut s = String::new();
    r.contents().read_to_string(&mut s).unwrap();
    assert_eq!(s, "hello");
    assert_eq!(r.next_event().unwrap(), None);
    assert!(r.is_done());
    assert_eq!(r.next_event().unwrap(), None);
    assert_eq!(copy_nar(&nar[..], Vec::new()).unwrap(), nar);
}

#[test]
fn partially_read_contents_are_skipped() {
    let nar = raw(&[
        b"nix-archive-1",
        b"(",
        b"type",
        b"regular",
        b"contents",
        b"0123456789",
        b")",
    ]);
    let mut r = NarReader::new(&nar[..]);
    assert!(matches!(
        r.next_event().unwrap(),
        Some(Event::File { size: 10, .. })
    ));
    let mut c = r.contents();
    let mut buf = [0u8; 3];
    c.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"012");
    assert_eq!(c.remaining(), 7);
    assert_eq!(r.next_event().unwrap(), None);
}

#[test]
fn bad_magic() {
    for nar in [
        raw(&[b"nix-archive-2", b"(", b")"]),
        raw(&[b"nix-archive-10", b"("]),
        raw(&[b""]),
    ] {
        assert!(matches!(parse_all(&nar), Err(NarError::NotNar)), "{nar:?}");
    }
    assert!(matches!(parse_all(b""), Err(NarError::Truncated)));
}

#[test]
fn names_must_strictly_increase() {
    assert!(parse_all(&dir_with(&[b"a", b"b", b"ba"])).is_ok());
    assert!(matches!(
        parse_all(&dir_with(&[b"b", b"a"])),
        Err(NarError::NotSorted)
    ));
    assert!(matches!(
        parse_all(&dir_with(&[b"a", b"a"])),
        Err(NarError::NotSorted)
    ));
    // Bytewise, not case-insensitive or locale order.
    assert!(parse_all(&dir_with(&[b"B", b"a", b"\xff"])).is_ok());
    assert!(matches!(
        parse_all(&dir_with(&[b"a", b"B"])),
        Err(NarError::NotSorted)
    ));
}

#[test]
fn name_rules() {
    let long = vec![b'x'; 255];
    assert!(parse_all(&dir_with(&[&long])).is_ok());
    let too_long = vec![b'x'; 256];
    assert!(matches!(
        parse_all(&dir_with(&[&too_long])),
        Err(NarError::StringTooLong)
    ));
    for (name, problem) in [
        (&b""[..], InvalidName::Empty),
        (b".", InvalidName::Dot),
        (b"..", InvalidName::DotDot),
        (b"a/b", InvalidName::Slash),
        (b"a\0b", InvalidName::Nul),
    ] {
        match parse_all(&dir_with(&[name])) {
            Err(NarError::InvalidName { problem: p, .. }) => assert_eq!(p, problem),
            other => panic!("{name:?}: {other:?}"),
        }
    }
    // `...` and `.a` are fine.
    assert!(parse_all(&dir_with(&[b"...", b".a"])).is_ok());
}

#[test]
fn symlink_target_rules() {
    assert!(parse_all(&symlink_nar(&vec![b'x'; 4095])).is_ok());
    assert!(matches!(
        parse_all(&symlink_nar(&vec![b'x'; 4096])),
        Err(NarError::StringTooLong)
    ));
    assert!(matches!(
        parse_all(&symlink_nar(b"")),
        Err(NarError::InvalidSymlinkTarget)
    ));
    assert!(matches!(
        parse_all(&symlink_nar(b"a\0")),
        Err(NarError::InvalidSymlinkTarget)
    ));
}

#[test]
fn executable_marker_must_be_empty() {
    let nar = raw(&[
        b"nix-archive-1",
        b"(",
        b"type",
        b"regular",
        b"executable",
        b"x",
        b"contents",
        b"",
        b")",
    ]);
    assert!(matches!(parse_all(&nar), Err(NarError::StringTooLong)));
}

#[test]
fn unknown_type_and_long_tags() {
    let nar = raw(&[b"nix-archive-1", b"(", b"type", b"fifo", b")"]);
    assert!(matches!(parse_all(&nar), Err(NarError::UnknownType(_))));
    let nar = raw(&[b"nix-archive-1", b"(", b"type", &[b'a'; 33]]);
    assert!(matches!(parse_all(&nar), Err(NarError::StringTooLong)));
    // A huge length prefix is rejected without allocating.
    let mut nar = raw(&[b"nix-archive-1", b"("]);
    nar.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(parse_all(&nar), Err(NarError::StringTooLong)));
}

#[test]
fn huge_file_size_is_streamed_not_allocated() {
    let mut nar = raw(&[b"nix-archive-1", b"(", b"type", b"regular", b"contents"]);
    nar.extend_from_slice(&u64::MAX.to_le_bytes());
    nar.extend_from_slice(b"abc");
    assert!(matches!(parse_all(&nar), Err(NarError::Truncated)));
    let mut r = NarReader::new(&nar[..]);
    r.next_event().unwrap();
    assert!(matches!(r.next_event(), Err(NarError::Truncated)));
    assert!(matches!(r.next_event(), Err(NarError::Poisoned)));
}

#[test]
fn token_padding_must_be_zero() {
    let mut nar = raw(&[
        b"nix-archive-1",
        b"(",
        b"type",
        b"symlink",
        b"target",
        b"x",
        b")",
    ]);
    // Corrupt the padding after the "x" target (length 8 + 1 byte + 7 padding).
    let pos = nar.len() - 16 - 1;
    nar[pos] = 1;
    assert!(matches!(parse_all(&nar), Err(NarError::NonZeroPadding)));
}

/// Nested directories `a/a/a/…`, with the innermost node at depth `depth`.
fn nested_raw(depth: usize) -> Vec<u8> {
    let mut t: Vec<&[u8]> = vec![b"nix-archive-1"];
    for _ in 0..depth {
        t.extend_from_slice(&[
            b"(",
            b"type",
            b"directory",
            b"entry",
            b"(",
            b"name",
            b"a",
            b"node",
        ]);
    }
    t.extend_from_slice(&[b"(", b"type", b"directory", b")"]);
    for _ in 0..depth {
        t.extend_from_slice(&[b")", b")"]);
    }
    raw(&t)
}

#[test]
fn depth_limit_matches_upstream() {
    assert_eq!(NAR_MAX_DEPTH, 64);
    let ok = nested_raw(63);
    assert!(parse_all(&ok).is_ok());
    assert!(matches!(parse_all(&nested_raw(64)), Err(NarError::TooDeep)));

    // The writer produces the same bytes and enforces the same limit.
    let mut w = NarWriter::new(Vec::new()).unwrap();
    for _ in 0..63 {
        w.directory().unwrap();
        w.entry(b"a").unwrap();
    }
    w.directory().unwrap();
    w.end_directory().unwrap();
    for _ in 0..63 {
        w.end_directory().unwrap();
    }
    assert_eq!(w.finish().unwrap(), ok);

    let mut w = NarWriter::new(Vec::new()).unwrap();
    for _ in 0..64 {
        w.directory().unwrap();
        w.entry(b"a").unwrap();
    }
    assert!(matches!(w.directory(), Err(NarError::TooDeep)));
}

// ---------------------------------------------------------------------------
// Writer rules
// ---------------------------------------------------------------------------

#[test]
fn writer_rejects_misuse() {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"b").unwrap();
    w.symlink(b"t").unwrap();
    assert!(matches!(w.entry(b"a"), Err(NarError::NotSorted)));
    // Poisoned after an error.
    assert!(w.end_directory().is_err());

    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    assert!(matches!(w.entry(b".."), Err(NarError::InvalidName { .. })));

    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.file(false, 3).unwrap();
    w.write_all(b"ab").unwrap();
    assert!(matches!(
        w.finish(),
        Err(NarError::SizeMismatch { expected: 3 })
    ));

    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.file(false, 1).unwrap();
    assert!(w.write_all(b"ab").is_err());

    let mut w = NarWriter::new(Vec::new()).unwrap();
    assert!(w.entry(b"a").is_err());

    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    assert!(w.finish().is_err());

    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.symlink(b"t").unwrap();
    assert!(w.symlink(b"t").is_err());

    let mut w = NarWriter::new(Vec::new()).unwrap();
    assert!(matches!(
        w.symlink(b""),
        Err(NarError::InvalidSymlinkTarget)
    ));
}

#[test]
fn writer_matches_raw_encoding() {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"bin").unwrap();
    w.directory().unwrap();
    w.entry(b"hello").unwrap();
    w.file(true, 2).unwrap();
    w.write_all(b"hi").unwrap();
    w.end_directory().unwrap();
    w.entry(b"empty").unwrap();
    w.file(false, 0).unwrap();
    w.entry(b"link").unwrap();
    w.symlink(b"bin/hello").unwrap();
    w.end_directory().unwrap();
    let got = w.finish().unwrap();

    let want = raw(&[
        b"nix-archive-1",
        b"(",
        b"type",
        b"directory",
        b"entry",
        b"(",
        b"name",
        b"bin",
        b"node",
        b"(",
        b"type",
        b"directory",
        b"entry",
        b"(",
        b"name",
        b"hello",
        b"node",
        b"(",
        b"type",
        b"regular",
        b"executable",
        b"",
        b"contents",
        b"hi",
        b")",
        b")",
        b")",
        b")",
        b"entry",
        b"(",
        b"name",
        b"empty",
        b"node",
        b"(",
        b"type",
        b"regular",
        b"contents",
        b"",
        b")",
        b")",
        b"entry",
        b"(",
        b"name",
        b"link",
        b"node",
        b"(",
        b"type",
        b"symlink",
        b"target",
        b"bin/hello",
        b")",
        b")",
        b")",
    ]);
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------
// Hasher
// ---------------------------------------------------------------------------

#[test]
fn hasher_as_reader_and_writer() {
    let nar = dir_with(&[b"a", b"b"]);
    let want = Hash::compute(HashAlgo::Sha256, &nar);

    let mut tee = NarHasher::new(Vec::new());
    tee.write_all(&nar).unwrap();
    let (out, hash, size) = tee.finish();
    assert_eq!((hash.clone(), size), (want.clone(), nar.len() as u64));
    assert_eq!(out, nar);

    // As a reader under the parser, with trailing garbage left unhashed.
    let mut with_trailer = nar.clone();
    with_trailer.extend_from_slice(&[0xff; 9]);
    let mut r = NarReader::new(NarHasher::new(&with_trailer[..]));
    while r.next_event().unwrap().is_some() {}
    let (_, hash, size) = r.into_inner().finish();
    assert_eq!((hash, size), (want, nar.len() as u64));
}

// ---------------------------------------------------------------------------
// Property tests
// ---------------------------------------------------------------------------

proptest! {
    #[test]
    fn write_parse_write_is_stable(t in tree()) {
        let nar = to_nar(&t);
        prop_assert_eq!(copy_nar(&nar[..], Vec::new()).unwrap(), nar.clone());
        // Consumes exactly the NAR.
        let mut r = NarReader::new(Cursor::new(&nar));
        while r.next_event().unwrap().is_some() {}
        prop_assert_eq!(r.into_inner().position(), nar.len() as u64);
    }

    #[test]
    fn truncation_is_always_an_error(t in tree(), cut in any::<prop::sample::Index>()) {
        let nar = to_nar(&t);
        let len = cut.index(nar.len());
        prop_assert!(parse_all(&nar[..len]).is_err());
        prop_assert!(copy_nar(&nar[..len], Vec::new()).is_err());
    }

    /// A corrupted NAR is either rejected, or (when the corruption hit file
    /// contents or produced another valid name/target) accepted only if it is
    /// itself canonical: the parser never accepts non-canonical bytes.
    #[test]
    fn corruption_is_rejected_or_canonical(
        t in tree(),
        pos in any::<prop::sample::Index>(),
        xor in 1u8..=255,
    ) {
        let mut nar = to_nar(&t);
        let i = pos.index(nar.len());
        nar[i] ^= xor;
        if let Ok(out) = copy_nar(&nar[..], Vec::new()) {
            // Trailing bytes are left unread, so compare the consumed prefix.
            prop_assert_eq!(&out[..], &nar[..out.len()]);
        }
    }

    /// Flipping any byte outside file contents, names and symlink targets
    /// (i.e. in a length, keyword or padding) is an error. The one
    /// exception: a file's contents length may move within its padding
    /// when the bytes changing role are zeros (e.g. 33 zero bytes read as
    /// 35); the result is then another canonical NAR.
    #[test]
    fn structural_corruption_is_always_an_error(
        t in tree(),
        pos in any::<prop::sample::Index>(),
        xor in 1u8..=255,
    ) {
        let nar = to_nar(&t);
        let (structural, contents_lengths) = structural_positions(&nar);
        let i = structural[pos.index(structural.len())];
        let mut bad = nar.clone();
        bad[i] ^= xor;
        if parse_all(&bad).is_ok() {
            prop_assert!(contents_lengths.contains(&i), "flip at {} accepted", i);
            prop_assert_eq!(copy_nar(&bad[..], Vec::new()).unwrap(), bad);
        }
    }
}

/// Byte offsets of a canonical NAR that are lengths, keywords or padding,
/// and the subset that are the length words of file contents.
fn structural_positions(nar: &[u8]) -> (Vec<usize>, Vec<usize>) {
    // Walk the token stream; a string following `name`, `target` or
    // `contents` is a payload whose bytes (not length/padding) are excluded.
    let mut out = Vec::new();
    let mut contents_lengths = Vec::new();
    let mut i = 0;
    let mut prev: &[u8] = b"";
    while i < nar.len() {
        let len = u64::from_le_bytes(nar[i..i + 8].try_into().unwrap()) as usize;
        let payload = matches!(prev, b"name" | b"target" | b"contents");
        if prev == b"contents" {
            contents_lengths.extend(i..i + 8);
        }
        out.extend(i..i + 8);
        let body = i + 8..i + 8 + len;
        if !payload {
            out.extend(body.clone());
        }
        let padded = len.div_ceil(8) * 8;
        out.extend(i + 8 + len..i + 8 + padded);
        prev = &nar[body];
        if payload {
            prev = b"";
        }
        i += 8 + padded;
    }
    (out, contents_lengths)
}
