//! Golden `directory.v1` encodings and digests.
//!
//! The byte vectors are casita's own literal vectors, rebuilt here with the
//! same inputs to show byte-identical encoding:
//!
//! - empty directory: `casita:crates/casita/tests/generic_encodings.rs:43-46`
//! - every entry kind: `casita:crates/casita/tests/generic_encodings.rs:48-99`
//! - non-UTF-8 name: `casita:crates/casita/tests/generic_encodings.rs:101-113`
//!
//! casita pins only the encoded bytes of directories, not their digests. The
//! digest strings below are therefore ekacas's own known answers. They follow
//! from casita's definition (`Directory::digest` = `blake3::hash(encode)`,
//! `casita:crates/casita/src/directory.rs`) and the matching bytes, but
//! casita has no published directory digest to compare against.

// Test-only file: helpers outside `#[test]` fns may unwrap too.
#![allow(clippy::unwrap_used)]

use ekacas::{BlobDigest, DecodeError, Directory, DirectoryDigest, Name, Node, SymlinkTarget};

fn name(b: &[u8]) -> Name {
    Name::new(b).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn check(dir: &Directory, expected: &[u8], digest_hex: &str, digest_text: &str) {
    assert_eq!(hex(&dir.encode()), hex(expected));
    assert_eq!(Directory::decode(expected).unwrap(), *dir);
    let d = dir.digest();
    assert_eq!(d.digest().to_hex(), digest_hex);
    assert_eq!(d.to_string(), digest_text);
    assert_eq!(digest_text.parse::<DirectoryDigest>().unwrap(), d);
}

#[test]
fn empty_directory() {
    let dir = Directory::new();
    assert_eq!(dir.size(), 0);
    check(
        &dir,
        &[0; 8],
        "71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb",
        "blake3-ceCpkXNWSTHAuKzFLSaFqOOcZNxS49AjkP2sKhKxVcs",
    );
}

/// A file, an executable file, a symlink and a subdirectory, as in
/// `casita:crates/casita/tests/generic_encodings.rs:48-99`.
#[test]
fn every_entry_kind() {
    // Inserted out of order to show canonical sorting.
    let dir = Directory::try_from_entries([
        (
            name(b"readme"),
            Node::File {
                digest: BlobDigest::from_bytes([0x33; 32]),
                size: 5,
                executable: false,
            },
        ),
        (
            name(b"link"),
            Node::Symlink {
                target: SymlinkTarget::new(b"../bin").unwrap(),
            },
        ),
        (
            name(b"empty"),
            Node::Directory {
                digest: DirectoryDigest::from_bytes([0x11; 32]),
                size: 0,
            },
        ),
        (
            name(b"bin"),
            Node::File {
                digest: BlobDigest::from_bytes([0x22; 32]),
                size: 3,
                executable: true,
            },
        ),
    ])
    .unwrap();
    assert_eq!(dir.size(), 4);

    let expected = [
        &b"\x04\0\0\0\0\0\0\0"[..],
        b"\x01\x03\0\0\0\0\0\0\0bin",
        &[0x22; 32],
        b"\x03\0\0\0\0\0\0\0\x01",
        b"\x00\x05\0\0\0\0\0\0\0empty",
        &[0x11; 32],
        b"\0\0\0\0\0\0\0\0",
        b"\x02\x04\0\0\0\0\0\0\0link\x06\0\0\0\0\0\0\0../bin",
        b"\x01\x06\0\0\0\0\0\0\0readme",
        &[0x33; 32],
        b"\x05\0\0\0\0\0\0\0\x00",
    ]
    .concat();
    check(
        &dir,
        &expected,
        "641a5f1f5616967d10bef11710feaa64c3214a83521ada30f16b82f65f35e683",
        "blake3-ZBpfH1YWln0QvvEXEP6qZMMhSoNSGtow8WuC9l815oM",
    );
}

/// `casita:crates/casita/tests/generic_encodings.rs:101-113`.
#[test]
fn non_utf8_name() {
    let dir = Directory::try_from_entries([(
        name(b"\xff"),
        Node::Symlink {
            target: SymlinkTarget::new(b"x").unwrap(),
        },
    )])
    .unwrap();
    check(
        &dir,
        b"\x01\0\0\0\0\0\0\0\x02\x01\0\0\0\0\0\0\0\xff\x01\0\0\0\0\0\0\0x",
        "bf9577e1c05748dd59e23ef615321aadde584ebb39268df2053458a10f2f82fb",
        "blake3-v5V34cBXSN1Z4j72FTIard5YTrs5Jo3yBTRYoQ8vgvs",
    );
}

/// A real nested tree built bottom-up: the parent commits to the child's
/// real digest and recursive size.
#[test]
fn nested_tree() {
    let hello = b"hello\n";
    let bin = Directory::try_from_entries([(
        name(b"hello"),
        Node::File {
            digest: BlobDigest::of(hello),
            size: hello.len() as u64,
            executable: true,
        },
    )])
    .unwrap();
    let root = Directory::try_from_entries([
        (name(b"bin"), bin.as_node()),
        (
            name(b"lib"),
            Node::Symlink {
                target: SymlinkTarget::new(b"bin").unwrap(),
            },
        ),
    ])
    .unwrap();
    assert_eq!(root.size(), 3);
    assert_eq!(
        root.digest().to_string(),
        "blake3-JItd5PN3V-YCmTOsUcY45AMsAheLWp6WcEAiN8LIk6M"
    );
    assert_eq!(
        bin.digest().to_string(),
        "blake3-eXaXaGHgJUG8MWVRzkjFaim63MlVcO6VwJtJ1z0RwIU"
    );
}

#[test]
fn golden_bytes_reject_single_byte_corruption_of_exec_flag() {
    let mut b = Directory::try_from_entries([(
        name(b"f"),
        Node::File {
            digest: BlobDigest::of(b""),
            size: 0,
            executable: true,
        },
    )])
    .unwrap()
    .encode();
    *b.last_mut().unwrap() = 2;
    assert_eq!(
        Directory::decode(&b),
        Err(DecodeError::InvalidExecutable(2))
    );
}
