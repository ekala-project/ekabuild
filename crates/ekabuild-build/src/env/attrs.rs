//! Structured attributes for the builder: `.attrs.json` and `.attrs.sh`.
//!
//! Mirrors `nix:src/libstore/derivation/structured-attrs.cc:69-215`
//! (`pathInfoToJSON`, `prepareStructuredAttrs`, `writeShell`) and
//! `Store::exportReferences` (`nix:src/libstore/store-api.cc:856-891`).

use std::collections::{BTreeMap, BTreeSet};

use ekabuild_core::derivation::{
    DerivationOptions, DerivationOutput, StructuredAttrs, hash_placeholder,
};
use ekabuild_core::hash::HashFormat;
use ekabuild_core::store_path::StorePath;
use serde_json::{Map, Value};

use super::json::sorted_entries;
use super::{EnvError, EnvStore};

/// `computeFSClosure(paths, …)` with the default flags (forward
/// references, no outputs, no derivers), added to `out`.
pub fn compute_fs_closure(
    store: &dyn EnvStore,
    start: impl IntoIterator<Item = StorePath>,
    out: &mut BTreeSet<StorePath>,
) -> Result<(), EnvError> {
    let mut stack: Vec<StorePath> = start.into_iter().collect();
    while let Some(p) = stack.pop() {
        if out.contains(&p) {
            continue;
        }
        let info = store.query_path_info(&p)?;
        out.insert(p);
        stack.extend(info.references.into_iter().filter(|r| !out.contains(r)));
    }
    Ok(())
}

/// `Store::exportReferences`: the closure of `store_paths`, each of
/// which must be in `input_paths`, plus the closures of the outputs of
/// any derivation in it.
pub fn export_references(
    store: &dyn EnvStore,
    store_paths: &BTreeSet<StorePath>,
    input_paths: &BTreeSet<StorePath>,
) -> Result<BTreeSet<StorePath>, EnvError> {
    let mut paths = BTreeSet::new();
    for p in store_paths {
        if !input_paths.contains(p) {
            return Err(EnvError::InputRejected(format!(
                "cannot export references of path '{}' because it is not in the input closure of the derivation",
                store.store_dir().display(p)
            )));
        }
        compute_fs_closure(store, [p.clone()], &mut paths)?;
    }
    let drvs: Vec<StorePath> = paths
        .iter()
        .filter(|p| p.is_derivation())
        .cloned()
        .collect();
    for d in drvs {
        let drv = store.read_derivation(&d)?;
        let outs = drv
            .outputs_and_opt_paths(store.store_dir())
            .map_err(|e| EnvError::Derivation(e.into()))?;
        for (_, (_, path)) in outs {
            let Some(path) = path else {
                return Err(EnvError::Unimplemented(
                    "exportReferences on CA derivations is not yet implemented".to_owned(),
                ));
            };
            compute_fs_closure(store, [path], &mut paths)?;
        }
    }
    Ok(paths)
}

/// `pathInfoToJSON`: the `exportReferencesGraph` entries of structured
/// attrs. Deliberately frozen upstream (not `ValidPathInfo::toJSON`).
pub fn path_info_to_json(
    store: &dyn EnvStore,
    store_paths: &BTreeSet<StorePath>,
) -> Result<Value, EnvError> {
    let dir = store.store_dir();
    let mut list = Vec::with_capacity(store_paths.len());
    for p in store_paths {
        let info = store.query_path_info(p)?;
        let mut o = Map::new();
        o.insert(
            "narHash".into(),
            info.nar_hash.to_string_as(HashFormat::Nix32, true).into(),
        );
        o.insert("narSize".into(), info.nar_size.into());
        o.insert(
            "references".into(),
            Value::Array(
                info.references
                    .iter()
                    .map(|r| Value::String(dir.display(r)))
                    .collect(),
            ),
        );
        if let Some(ca) = &info.ca {
            o.insert("ca".into(), ca.to_string().into());
        }
        o.insert("path".into(), dir.display(p).into());
        o.insert("valid".into(), true.into());
        let mut closure = BTreeSet::new();
        compute_fs_closure(store, [p.clone()], &mut closure)?;
        let mut total: u64 = 0;
        for q in &closure {
            total = total.wrapping_add(store.query_path_info(q)?.nar_size);
        }
        o.insert("closureSize".into(), total.into());
        list.push(Value::Object(o));
    }
    Ok(Value::Array(list))
}

/// `StructuredAttrs::prepareStructuredAttrs`: the attrs with `outputs`
/// replaced by `{name: hashPlaceholder(name)}` and each
/// `exportReferencesGraph` key set to its path info list. Placeholders
/// are rewritten to scratch paths later, when the file is written.
pub fn prepare_structured_attrs(
    attrs: &StructuredAttrs,
    store: &dyn EnvStore,
    options: &DerivationOptions<StorePath>,
    input_paths: &BTreeSet<StorePath>,
    outputs: &BTreeMap<String, DerivationOutput>,
) -> Result<Map<String, Value>, EnvError> {
    let mut json = attrs.attrs.clone();
    // A default-constructed nlohmann value is `null`; it only becomes an
    // object once an output is inserted.
    let outputs_json = if outputs.is_empty() {
        Value::Null
    } else {
        Value::Object(
            outputs
                .keys()
                .map(|n| (n.clone(), Value::String(hash_placeholder(n))))
                .collect(),
        )
    };
    json.insert("outputs".into(), outputs_json);
    for (key, paths) in &options.export_references_graph {
        let refs = export_references(store, paths, input_paths)?;
        json.insert(key.clone(), path_info_to_json(store, &refs)?);
    }
    Ok(json)
}

/// The `.attrs.json` contents: nlohmann `dump()` of the prepared attrs.
pub fn render_attrs_json(json: &Map<String, Value>) -> String {
    super::json::dump_object(json)
}

/// `escapeShellArgAlways` (`nix:src/libutil/util.cc`).
pub fn escape_shell_arg_always(s: &str) -> String {
    let mut r = String::with_capacity(s.len() + 2);
    r.push('\'');
    for c in s.chars() {
        if c == '\'' {
            r.push_str("'\\''");
        } else {
            r.push(c);
        }
    }
    r.push('\'');
    r
}

/// `[A-Za-z_][A-Za-z0-9_]*`, matched in full.
fn is_sh_var_name(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// `static_cast<int>(double)` as compiled for the host. Out of range is
/// UB in C++; x86-64 (`cvttsd2si`) yields `INT_MIN`, AArch64 (`fcvtzs`)
/// saturates, which is what Rust's `as` does.
fn double_to_int(d: f64) -> i32 {
    if cfg!(target_arch = "x86_64") || cfg!(target_arch = "x86") {
        if d > -2_147_483_649.0 && d < 2_147_483_648.0 {
            d as i32
        } else {
            i32::MIN
        }
    } else {
        d as i32
    }
}

/// `handleSimpleType` in `writeShell`. Numbers are judged through
/// `get<float>()`, then printed with `get<int>()`, so large or tiny
/// values print surprising (but upstream-exact) integers, and integers
/// wrap to 32 bits.
fn handle_simple_type(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(escape_shell_arg_always(s)),
        Value::Number(n) => {
            let (f, i) = if let Some(u) = n.as_u64() {
                (u as f32, u as i32)
            } else if let Some(i) = n.as_i64() {
                (i as f32, i as i32)
            } else {
                let d = n.as_f64()?;
                (d as f32, double_to_int(d))
            };
            (f.ceil() == f).then(|| i.to_string())
        }
        Value::Null => Some("''".to_owned()),
        Value::Bool(b) => Some(if *b { "1" } else { "" }.to_owned()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// `StructuredAttrs::writeShell`: the `.attrs.sh` contents. Keys that
/// are not shell variable names, and values that are not (arrays or
/// objects of) simple values, are skipped.
pub fn write_shell(json: &Map<String, Value>) -> String {
    let mut sh = String::new();
    for (key, value) in sorted_entries(json) {
        if !is_sh_var_name(key) {
            continue;
        }
        if let Some(s) = handle_simple_type(value) {
            sh.push_str(&format!("declare {key}={s}\n"));
        } else if let Value::Array(a) = value {
            let mut s2 = String::new();
            let good = a.iter().all(|v| match handle_simple_type(v) {
                Some(s3) => {
                    s2.push_str(&s3);
                    s2.push(' ');
                    true
                }
                None => false,
            });
            if good {
                sh.push_str(&format!("declare -a {key}=({s2})\n"));
            }
        } else if let Value::Object(o) = value {
            let mut s2 = String::new();
            let good = sorted_entries(o)
                .into_iter()
                .all(|(k2, v2)| match handle_simple_type(v2) {
                    Some(s3) => {
                        s2.push_str(&format!("[{}]={s3} ", escape_shell_arg_always(k2)));
                        true
                    }
                    None => false,
                });
            if good {
                sh.push_str(&format!("declare -A {key}=({s2})\n"));
            }
        }
    }
    sh
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sh(v: Value) -> String {
        match v {
            Value::Object(m) => write_shell(&m),
            _ => unreachable!(),
        }
    }

    /// Hand-derived from `writeShell` (and the functional test
    /// `structured-attrs.nix`).
    #[test]
    fn write_shell_cases() {
        let out = sh(json!({
            "int": 123456789,
            "float": 123.456,
            "intFloat": 3.0,
            "boolTrue": true,
            "boolFalse": false,
            "nothing": null,
            "buildInputs": ["a", "b", "c", 123, "'", "\"", null],
            "hardening": {"format": true, "fortify": false},
            "outer": {"inner": [1, 2, 3]},
            "mixed": [1, 1.5],
            "empty": [],
            "emptyObj": {},
            "foo bar": "BAD",
            "1foobar": "BAD",
            "foo$": "BAD",
            "_x": "it's",
            "big": 4_294_967_297u64,
            "neg": -5,
            "tiny": 1e-50,
            "nearInt": 1.000_000_01,
        }));
        assert_eq!(
            out,
            "declare _x='it'\\''s'\n\
             declare big=1\n\
             declare boolFalse=\n\
             declare boolTrue=1\n\
             declare -a buildInputs=('a' 'b' 'c' 123 ''\\''' '\"' '' )\n\
             declare -a empty=()\n\
             declare -A emptyObj=()\n\
             declare -A hardening=(['format']=1 ['fortify']= )\n\
             declare int=123456789\n\
             declare intFloat=3\n\
             declare nearInt=1\n\
             declare neg=-5\n\
             declare nothing=''\n\
             declare tiny=0\n"
        );
    }

    /// `static_cast<int>(1e20)` is `INT_MIN` on x86-64.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn write_shell_out_of_range_float() {
        assert_eq!(
            sh(json!({"huge": 1e20, "neg": -1e300, "inf32": 1e39})),
            "declare huge=-2147483648\ndeclare inf32=-2147483648\ndeclare neg=-2147483648\n"
        );
    }
}
