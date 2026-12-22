//! Generated trees shared by the property tests.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::io::Write;

use ekabuild_nar::NarWriter;
use proptest::prelude::*;

#[derive(Debug, Clone)]
pub enum Tree {
    File { executable: bool, contents: Vec<u8> },
    Symlink(Vec<u8>),
    Dir(BTreeMap<Vec<u8>, Tree>),
}

pub fn name() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        any::<u8>().prop_filter("no / or NUL", |b| *b != b'/' && *b != 0),
        1..6,
    )
    .prop_filter("not . or ..", |n| n != b"." && n != b"..")
}

pub fn tree() -> impl Strategy<Value = Tree> {
    let leaf = prop_oneof![
        (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..40)).prop_map(
            |(executable, contents)| Tree::File {
                executable,
                contents
            }
        ),
        proptest::collection::vec(1u8..=255, 1..20).prop_map(Tree::Symlink),
    ];
    leaf.prop_recursive(5, 48, 6, |inner| {
        proptest::collection::btree_map(name(), inner, 0..6).prop_map(Tree::Dir)
    })
}

pub fn write_tree<W: Write>(w: &mut NarWriter<W>, t: &Tree) {
    match t {
        Tree::File {
            executable,
            contents,
        } => {
            w.file(*executable, contents.len() as u64).unwrap();
            w.write_all(contents).unwrap();
        }
        Tree::Symlink(target) => w.symlink(target).unwrap(),
        Tree::Dir(entries) => {
            w.directory().unwrap();
            for (n, child) in entries {
                w.entry(n).unwrap();
                write_tree(w, child);
            }
            w.end_directory().unwrap();
        }
    }
}

pub fn to_nar(t: &Tree) -> Vec<u8> {
    let mut w = NarWriter::new(Vec::new()).unwrap();
    write_tree(&mut w, t);
    w.finish().unwrap()
}
