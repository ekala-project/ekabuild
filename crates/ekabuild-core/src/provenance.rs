//! Determinate Nix's provenance: an unsigned JSON record per store path of
//! where it came from (`research/upstream/determinate-nix.md` §2.2).
//!
//! The record is a chain: each record has a `type` and most have a `next`,
//! the provenance of what it was made from. The types Determinate defines
//! (schema `provenance-v1`, `det:src/libstore/include/nix/store/provenance.hh`)
//! are `build{drv, output, buildHost, system, tags, next}`,
//! `copied{from, next}`, `derivation{meta, next}`,
//! `flake{flakeOutput, pure, next}`, `subpath{subpath, next}`, `tree{attrs}`
//! and `fetchurl`; the schema says to preserve unknown types unchanged.
//!
//! ekabuild treats a record as opaque JSON: it checks that it parses, stores
//! it, serves it, and only ever wraps one in a record of its own (`build` for
//! a local build's outputs, `copied` for a substitution). It is never part of
//! a signature's fingerprint and is only as trustworthy as whoever served it.
//!
//! Keys are written sorted, as Determinate's `nlohmann::json` objects are.
//! A missing `next` is written as `null`, and store paths as base names, as
//! upstream's JSON for a `StorePath` (`nix:src/libstore/path.cc`); both are
//! inferred from the research notes, not read in Determinate's source.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::store_path::StorePath;

/// A provenance string that does not parse as JSON.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid provenance JSON: {0}")]
pub struct ProvenanceError(String);

/// The provenance carried on the wire or in a narinfo: `""` (and
/// whitespace) means none; anything else must be JSON, and is kept as
/// sent.
pub fn parse_wire(s: &str) -> Result<Option<String>, ProvenanceError> {
    if s.trim().is_empty() {
        return Ok(None);
    }
    serde_json::from_str::<Value>(s).map_err(|e| ProvenanceError(e.to_string()))?;
    Ok(Some(s.to_owned()))
}

/// The wire form of an optional provenance: the JSON, or `""`.
pub fn to_wire(p: Option<&str>) -> &str {
    p.unwrap_or("")
}

/// `next` as a JSON value: the parsed record, or `null` (also for a record
/// that does not parse, which [`parse_wire`] keeps from being stored).
fn next_value(next: Option<&str>) -> Value {
    next.and_then(|n| serde_json::from_str(n).ok())
        .unwrap_or(Value::Null)
}

/// A `build` record: output `output` of derivation `drv` was built on
/// `build_host` for `system`, with the daemon's `build-provenance-tags`;
/// `next` is the derivation's own provenance.
pub fn build(
    drv: &StorePath,
    output: &str,
    build_host: Option<&str>,
    system: &str,
    tags: &BTreeMap<String, String>,
    next: Option<&str>,
) -> String {
    let mut m = Map::new();
    m.insert("type".into(), "build".into());
    m.insert("drv".into(), drv.base_name().into());
    m.insert("output".into(), output.into());
    m.insert(
        "buildHost".into(),
        build_host.map_or(Value::Null, Value::from),
    );
    m.insert("system".into(), system.into());
    m.insert(
        "tags".into(),
        Value::Object(
            tags.iter()
                .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
                .collect(),
        ),
    );
    m.insert("next".into(), next_value(next));
    Value::Object(m).to_string()
}

/// A `copied` record: the path was copied (substituted) from the store
/// `from`, whose own provenance for it is `next`.
pub fn copied(from: &str, next: Option<&str>) -> String {
    let mut m = Map::new();
    m.insert("type".into(), "copied".into());
    m.insert("from".into(), from.into());
    m.insert("next".into(), next_value(next));
    Value::Object(m).to_string()
}

/// `build-provenance-tags` (Determinate's `JSONSetting<StringMap>`,
/// `det:src/libstore/include/nix/store/worker-settings.hh`,
/// `det:src/libstore/globals.cc`): a JSON object of strings, e.g.
/// `{"ci": "1", "team": "core"}`; empty is `{}` (its default). Tag names
/// must match `^[A-Za-z_][A-Za-z0-9_+-]*$` (`checkProvenanceTagName`,
/// `det:src/libstore/provenance.cc`).
pub fn parse_tags(value: &str) -> Result<BTreeMap<String, String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(BTreeMap::new());
    }
    let tags: BTreeMap<String, String> = serde_json::from_str(value)
        .map_err(|e| format!("parsing setting 'build-provenance-tags': {e}"))?;
    for name in tags.keys() {
        let mut chars = name.chars();
        let ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-'));
        if !ok {
            return Err(format!("tag name '{name}' is invalid"));
        }
    }
    Ok(tags)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn drv() -> StorePath {
        StorePath::from_base_name("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv").unwrap()
    }

    #[test]
    fn wire_strings() {
        assert_eq!(parse_wire("").unwrap(), None);
        assert_eq!(parse_wire("  ").unwrap(), None);
        let s = r#"{"type":"tree","attrs":{}}"#;
        assert_eq!(parse_wire(s).unwrap().as_deref(), Some(s));
        assert!(parse_wire("{").is_err());
        assert_eq!(to_wire(None), "");
    }

    #[test]
    fn build_chain() {
        let next = r#"{"type":"derivation","meta":{"x":1},"next":{"type":"zz-unknown","k":[1]}}"#;
        let tags = parse_tags(r#"{"ci": "1", "team": "core", "flag": ""}"#).unwrap();
        assert!(parse_tags("").unwrap().is_empty());
        assert!(parse_tags("ci=1").is_err());
        assert_eq!(
            parse_tags(r#"{"1ci": "x"}"#).unwrap_err(),
            "tag name '1ci' is invalid"
        );
        assert!(parse_tags(r#"{"a_b+c-d": "x"}"#).is_ok());
        let b = build(
            &drv(),
            "out",
            Some("host"),
            "x86_64-linux",
            &tags,
            Some(next),
        );
        assert_eq!(
            b,
            "{\"buildHost\":\"host\",\"drv\":\"g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv\",\
             \"next\":{\"meta\":{\"x\":1},\"next\":{\"k\":[1],\"type\":\"zz-unknown\"},\
             \"type\":\"derivation\"},\"output\":\"out\",\"system\":\"x86_64-linux\",\
             \"tags\":{\"ci\":\"1\",\"flag\":\"\",\"team\":\"core\"},\"type\":\"build\"}"
        );
        let c = copied("https://cache.example.org", Some(&b));
        let v: Value = serde_json::from_str(&c).unwrap();
        assert_eq!(v["type"], "copied");
        assert_eq!(v["next"]["type"], "build");
        assert_eq!(v["next"]["next"]["next"]["type"], "zz-unknown");
        assert_eq!(
            copied("file:///c", None),
            r#"{"from":"file:///c","next":null,"type":"copied"}"#
        );
    }
}
