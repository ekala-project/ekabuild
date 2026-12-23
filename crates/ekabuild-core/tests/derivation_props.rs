//! Property tests: ATerm and JSON round trips of arbitrary derivations.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use ekabuild_core::content_address::{ContentAddress, ContentAddressMethod};
use ekabuild_core::derivation::{
    ByteString, Derivation, DerivationInputs, DerivationOutput, ExperimentalFeatures, InputNode,
    StructuredAttrs, aterm, json,
};
use ekabuild_core::hash::{Hash, HashAlgo};
use ekabuild_core::nix32;
use ekabuild_core::{StoreDir, StorePath};
use proptest::prelude::*;
use serde_json::{Map, Value};

fn name() -> impl Strategy<Value = String> + Clone {
    "[a-z][a-z0-9+_?=-]{0,8}"
}

fn store_path(suffix: &'static str) -> impl Strategy<Value = StorePath> {
    (proptest::collection::vec(any::<u8>(), 20), name()).prop_map(move |(h, n)| {
        StorePath::from_base_name(&format!("{}-{n}{suffix}", nix32::encode(&h))).unwrap()
    })
}

fn algo() -> impl Strategy<Value = HashAlgo> {
    prop_oneof![
        Just(HashAlgo::Md5),
        Just(HashAlgo::Sha1),
        Just(HashAlgo::Sha256),
        Just(HashAlgo::Sha512)
    ]
}

fn method() -> impl Strategy<Value = ContentAddressMethod> {
    prop_oneof![
        Just(ContentAddressMethod::Flat),
        Just(ContentAddressMethod::NixArchive),
        Just(ContentAddressMethod::Text),
        Just(ContentAddressMethod::Git),
    ]
}

fn output() -> impl Strategy<Value = DerivationOutput> {
    prop_oneof![
        store_path("").prop_map(|path| DerivationOutput::InputAddressed { path }),
        (method(), algo(), any::<u64>()).prop_map(|(method, algo, seed)| {
            // Text needs SHA-256; Git needs SHA-1 or SHA-256.
            let algo = match method {
                ContentAddressMethod::Text => HashAlgo::Sha256,
                ContentAddressMethod::Git if algo != HashAlgo::Sha1 => HashAlgo::Sha256,
                _ => algo,
            };
            DerivationOutput::CaFixed {
                ca: ContentAddress {
                    method,
                    hash: Hash::compute(algo, &seed.to_le_bytes()),
                },
            }
        }),
        (method(), algo()).prop_map(|(method, algo)| DerivationOutput::CaFloating { method, algo }),
        Just(DerivationOutput::Deferred),
        (method(), algo()).prop_map(|(method, algo)| DerivationOutput::Impure { method, algo }),
    ]
}

fn node() -> impl Strategy<Value = InputNode> {
    let outputs = proptest::collection::btree_set(name(), 1..3);
    outputs
        .clone()
        .prop_map(InputNode::outputs)
        .prop_recursive(2, 6, 2, move |inner| {
            (
                proptest::collection::btree_set(name(), 0..2),
                proptest::collection::btree_map(name(), inner, 1..2),
            )
                .prop_map(|(outputs, dynamic_outputs)| InputNode {
                    outputs,
                    dynamic_outputs,
                })
        })
}

fn bytes() -> impl Strategy<Value = ByteString> + Clone {
    proptest::collection::vec(any::<u8>(), 0..12).prop_map(ByteString::from)
}

fn utf8() -> impl Strategy<Value = ByteString> + Clone {
    "\\PC{0,8}|[\"\\\\\n\t\r ]{0,3}".prop_map(ByteString::from)
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        (-1e20f64..1e20).prop_map(Value::from),
        "\\PC{0,6}".prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..3).prop_map(Value::Array),
            proptest::collection::btree_map("\\PC{0,4}", inner, 0..3)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn structured_attrs() -> impl Strategy<Value = Option<StructuredAttrs>> {
    proptest::option::of(
        proptest::collection::btree_map("\\PC{0,4}", json_value(), 0..4)
            .prop_map(|m| StructuredAttrs::new(m.into_iter().collect::<Map<_, _>>())),
    )
}

fn derivation(
    string: impl Strategy<Value = ByteString> + Clone,
) -> impl Strategy<Value = Derivation> {
    (
        name(),
        proptest::collection::btree_map(name(), output(), 0..3),
        proptest::collection::btree_set(store_path(""), 0..3),
        proptest::collection::btree_map(store_path(".drv"), node(), 0..3),
        // Platform is printed unquoted: no `"` or `\`.
        "[a-z0-9_ -]{0,8}".prop_map(ByteString::from),
        string.clone(),
        proptest::collection::vec(string.clone(), 0..3),
        proptest::collection::btree_map(string.clone(), string, 0..4),
        structured_attrs(),
    )
        .prop_map(
            |(name, outputs, srcs, drvs, platform, builder, args, mut env, structured_attrs)| {
                env.remove(b"__json".as_slice());
                Derivation {
                    name,
                    outputs,
                    inputs: DerivationInputs { srcs, drvs },
                    platform,
                    builder,
                    args,
                    env,
                    structured_attrs,
                }
            },
        )
}

proptest! {
    #[test]
    fn aterm_round_trip(drv in derivation(bytes()), windows in any::<bool>()) {
        let dir = StoreDir::default();
        let printed = aterm::unparse(&drv, &dir, windows).unwrap();
        let parsed = aterm::parse(&dir, &printed, &drv.name, ExperimentalFeatures::ALL, windows).unwrap();
        prop_assert_eq!(&parsed, &drv);
        prop_assert_eq!(aterm::unparse(&parsed, &dir, windows).unwrap(), printed);
    }

    #[test]
    fn json_round_trip(drv in derivation(utf8())) {
        let dir = StoreDir::default();
        let j = json::to_json(&drv).unwrap();
        let back: Derivation = json::from_json(&j, ExperimentalFeatures::ALL).unwrap();
        prop_assert_eq!(&back, &drv);
        prop_assert_eq!(back.to_aterm(&dir).unwrap(), drv.to_aterm(&dir).unwrap());
    }

    /// Strictness: any single-byte change to a valid ATerm either fails to
    /// parse or parses to something that prints back to the changed bytes
    /// (each value has one spelling). Fixed outputs are excluded: as
    /// upstream, their base-16 hash also parses in upper case.
    #[test]
    fn one_spelling(drv in derivation(bytes()), pos in any::<prop::sample::Index>(), byte in any::<u8>()) {
        prop_assume!(!drv.outputs.values().any(|o| matches!(o, DerivationOutput::CaFixed { .. })));
        let dir = StoreDir::default();
        let mut printed = drv.to_aterm(&dir).unwrap();
        let i = pos.index(printed.len());
        printed[i] = byte;
        if let Ok(parsed) = Derivation::parse_aterm(&dir, &printed, &drv.name, ExperimentalFeatures::ALL) {
            prop_assert_eq!(parsed.to_aterm(&dir).unwrap(), printed);
        }
    }
}

#[test]
fn byte_string_ordering_is_bytewise() {
    let a = ByteString::from(vec![0x7f]);
    let b = ByteString::from(vec![0x80]);
    assert!(a < b);
    let set: BTreeSet<ByteString> = [b.clone(), a.clone()].into();
    assert_eq!(set.into_iter().collect::<Vec<_>>(), vec![a, b]);
    let _ = BTreeMap::<ByteString, ByteString>::new();
}
