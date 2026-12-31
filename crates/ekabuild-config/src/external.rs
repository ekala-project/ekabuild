//! `external-builders` (upstream 2.37, behind the `external-builders`
//! experimental feature): helper programs that build derivations of the
//! systems they list, e.g. through an emulator.
//!
//! The setting is a JSON array of objects with `systems` (strings),
//! `program` (a path) and `args` (strings), all three required, extra keys
//! ignored (`nix:src/libstore/build/derivation-builder.cc`
//! `adl_serializer<ExternalBuilder>::from_json`); it is parsed with
//! `BaseSetting<ExternalBuilders>::parse` and printed compactly with
//! `to_string` (`nix:src/libstore/globals.cc`). The first entry whose
//! `systems` contains a derivation's `system` builds it
//! (`LocalSettings::findExternalDerivationBuilderIfSupported`,
//! `nix:src/libstore/globals.cc`).

use std::collections::BTreeSet;

use serde_json::Value;

/// One `external-builders` entry (`nix:src/libstore/include/nix/store/build/derivation-builder.hh`
/// `ExternalBuilder`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalBuilder {
    /// The systems it builds for (a `StringSet`, so sorted and unique).
    pub systems: BTreeSet<String>,
    /// The program, run with [`Self::args`] and the path of the build's
    /// JSON description.
    pub program: String,
    pub args: Vec<String>,
}

/// nlohmann's `type_name()`.
fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// nlohmann's `dump()`: compact, keys sorted.
fn dump(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

/// nlohmann's implicit conversion to a string.
fn string(v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        v => Err(format!(
            "[json.exception.type_error.302] type must be string, but is {}",
            type_name(v)
        )),
    }
}

/// nlohmann's implicit conversion to a container of strings.
fn strings(v: &Value) -> Result<Vec<String>, String> {
    match v {
        Value::Array(a) => a.iter().map(string).collect(),
        v => Err(format!(
            "[json.exception.type_error.302] type must be array, but is {}",
            type_name(v)
        )),
    }
}

fn entry(v: &Value) -> Result<ExternalBuilder, String> {
    // `getObject`.
    let Value::Object(obj) = v else {
        return Err(format!(
            "Expected JSON value to be of type 'object' but it is of type '{}': {}",
            type_name(v),
            dump(v)
        ));
    };
    // `valueAt`.
    let at = |key: &str| {
        obj.get(key).ok_or_else(|| {
            format!(
                "Expected JSON object to contain key '{key}' but it doesn't: {}",
                dump(v)
            )
        })
    };
    Ok(ExternalBuilder {
        systems: strings(at("systems")?)?.into_iter().collect(),
        program: string(at("program")?)?,
        args: strings(at("args")?)?,
    })
}

/// `BaseSetting<ExternalBuilders>::parse`, without the `parsing setting
/// '…': ` prefix.
pub fn parse_external_builders(s: &str) -> Result<Vec<ExternalBuilder>, String> {
    let v: Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
    match &v {
        Value::Array(a) => a.iter().map(entry).collect(),
        v => Err(format!(
            "[json.exception.type_error.302] type must be array, but is {}",
            type_name(v)
        )),
    }
}

/// `BaseSetting<ExternalBuilders>::to_string`.
pub fn render_external_builders(v: &[ExternalBuilder]) -> String {
    let a: Vec<Value> = v
        .iter()
        .map(|b| {
            serde_json::json!({
                "systems": b.systems,
                "program": b.program,
                "args": b.args,
            })
        })
        .collect();
    dump(&Value::Array(a))
}

/// `findExternalDerivationBuilderIfSupported`: the first entry listing
/// `system`.
pub fn find_external_builder<'a>(
    builders: &'a [ExternalBuilder],
    system: &str,
) -> Option<&'a ExternalBuilder> {
    builders.iter().find(|b| b.systems.contains(system))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn parses_upstreams_example() {
        // `nix:src/libstore/include/nix/store/local-settings.hh`, and the
        // functional test's value (`tests/functional/external-builders.sh`).
        let v = parse_external_builders(
            r#"[ {"systems": ["aarch64-linux", "x68_46-xunil"], "program": "/path/to/helper", "args": ["bla"], "extra": 1} ]"#,
        )
        .unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(
            v[0].systems,
            BTreeSet::from(["aarch64-linux".to_owned(), "x68_46-xunil".to_owned()])
        );
        assert_eq!(v[0].program, "/path/to/helper");
        assert_eq!(v[0].args, ["bla"]);
        assert_eq!(
            render_external_builders(&v),
            r#"[{"args":["bla"],"program":"/path/to/helper","systems":["aarch64-linux","x68_46-xunil"]}]"#
        );
        assert_eq!(parse_external_builders("[]").unwrap(), []);
        let first = find_external_builder(&v, "x68_46-xunil").unwrap();
        assert_eq!(first.program, "/path/to/helper");
        assert!(find_external_builder(&v, "x86_64-linux").is_none());
    }

    #[test]
    fn errors_as_upstream() {
        assert_eq!(
            parse_external_builders(r#"[{"systems": [], "program": "/p"}]"#).unwrap_err(),
            r#"Expected JSON object to contain key 'args' but it doesn't: {"program":"/p","systems":[]}"#
        );
        assert_eq!(
            parse_external_builders(r#"[1]"#).unwrap_err(),
            "Expected JSON value to be of type 'object' but it is of type 'number': 1"
        );
        assert_eq!(
            parse_external_builders(r#"{}"#).unwrap_err(),
            "[json.exception.type_error.302] type must be array, but is object"
        );
        assert_eq!(
            parse_external_builders(r#"[{"systems": "x", "program": "/p", "args": []}]"#)
                .unwrap_err(),
            "[json.exception.type_error.302] type must be array, but is string"
        );
        assert!(parse_external_builders("not json").is_err());
    }

    #[test]
    fn is_a_daemon_setting() {
        let mut s = crate::DaemonSettings::default();
        assert!(s.external_builders.is_empty());
        assert!(s.to_key_value().contains("\nexternal-builders = []\n"));
        s.set(
            "external-builders",
            r#"[{"systems": ["x68_46-xunil"], "args": ["bla"], "program": "/b"}]"#,
        )
        .unwrap();
        assert_eq!(s.external_builders[0].program, "/b");
        assert!(s.to_key_value().contains(
            r#"external-builders = [{"args":["bla"],"program":"/b","systems":["x68_46-xunil"]}]"#
        ));
        assert_eq!(
            s.set("external-builders", "{}").unwrap_err().to_string(),
            "parsing setting 'external-builders': [json.exception.type_error.302] type must be \
             array, but is object"
        );
    }
}
