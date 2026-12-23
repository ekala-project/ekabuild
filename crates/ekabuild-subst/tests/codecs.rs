//! Decoder round trips and corrupt-stream errors for every supported codec.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::Read;

use common::{compress, nar_dir};
use ekabuild_subst::Compression;
use ekabuild_subst::compression::decompress_bounded;

const CODECS: [Compression; 6] = [
    Compression::None,
    Compression::Xz,
    Compression::Bzip2,
    Compression::Zstd,
    Compression::Brotli,
    Compression::Gzip,
];

fn data() -> Vec<u8> {
    // Compressible but not trivial, a bit over 1 MiB.
    let mut v = Vec::new();
    let mut x: u32 = 1;
    while v.len() < (1 << 20) + 12345 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        v.extend_from_slice(format!("line {} {}\n", x >> 16, x % 97).as_bytes());
    }
    v
}

fn decode_all(c: Compression, input: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    // Read in odd-sized pieces to exercise the streaming paths.
    let mut d = c.decoder(input).map_err(std::io::Error::other)?;
    let mut buf = [0u8; 4093];
    loop {
        let n = d.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
    }
}

#[test]
fn round_trip_every_codec() {
    let d = data();
    for c in CODECS {
        let z = compress(c, &d);
        if c != Compression::None {
            assert!(z.len() < d.len() / 2, "{c} didn't compress");
        }
        assert_eq!(decode_all(c, &z).unwrap(), d, "{c}");
        // Empty input compresses and decodes too.
        assert_eq!(decode_all(c, &compress(c, b"")).unwrap(), b"", "{c} empty");
    }
}

#[test]
fn concatenated_streams_decode_as_one() {
    let (a, b) = (b"first part ".repeat(100), b"second part".repeat(100));
    let mut whole = a.clone();
    whole.extend_from_slice(&b);
    for c in [
        Compression::Xz,
        Compression::Bzip2,
        Compression::Zstd,
        Compression::Gzip,
    ] {
        let mut z = compress(c, &a);
        z.extend(compress(c, &b));
        assert_eq!(decode_all(c, &z).unwrap(), whole, "{c}");
    }
}

#[test]
fn corrupt_streams_error() {
    let d = nar_dir(&[("a", &b"hello".repeat(5000)), ("b", b"world")]);
    for c in CODECS.into_iter().filter(|c| *c != Compression::None) {
        let z = compress(c, &d);
        // Flip bytes in the middle.
        let mut bad = z.clone();
        let mid = bad.len() / 2;
        let end = (mid + 8).min(bad.len());
        for b in &mut bad[mid..end] {
            *b ^= 0x5a;
        }
        let r = decode_all(c, &bad);
        assert!(r.is_err() || r.as_ref().unwrap() != &d, "{c}: flipped");
        // Truncated.
        let r = decode_all(c, &z[..z.len() / 2]);
        assert!(r.is_err(), "{c}: truncated stream must be an error");
        // Garbage.
        assert!(
            decode_all(c, b"this is not compressed at all, no").is_err(),
            "{c}: garbage"
        );
    }
}

#[test]
fn bounded_decompression() {
    let z = compress(Compression::Zstd, &vec![0u8; 1 << 20]);
    assert!(decompress_bounded(Compression::Zstd, &z, 1000).is_err());
    assert_eq!(
        decompress_bounded(Compression::Zstd, &z, 1 << 20)
            .unwrap()
            .len(),
        1 << 20
    );
}
