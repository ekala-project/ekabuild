//! Derivation attributes as a builtin sees them.
//!
//! Upstream builtins read `ctx.drv.env` (and, for the output, `ctx.outputs`,
//! the scratch paths). Here the builtin is a separate process, so the same
//! values come from the builder environment the executor builds
//! (`initEnv`, `nix:src/libstore/unix/build/unix-derivation-builder.cc`) and
//! the desugaring of `nix:src/libstore/build/derivation-env-desugar.cc`:
//!
//! - plain mode: the variable itself, or for a `passAsFile` attribute the
//!   file named by `<name>Path`;
//! - structured mode (`$NIX_ATTRS_JSON_FILE` set): the attribute in
//!   `.attrs.json`, coerced to a string the way `derivationStrict` coerces
//!   env values (`true` is `"1"`, `false` and `null` are `""`, lists are
//!   space-separated). Upstream's builtins don't support structured attrs
//!   at all (`drv.env` then only holds `__json`); this is an extension.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::error::{Error, hl, hl_path};

/// Where attributes come from; see the [module docs](self).
#[derive(Debug, Clone, Default)]
pub struct Attrs {
    env: BTreeMap<String, OsString>,
    structured: Option<serde_json::Map<String, Value>>,
}

impl Attrs {
    /// From the process environment (and `$NIX_ATTRS_JSON_FILE`).
    pub fn from_env() -> Result<Self, Error> {
        let env = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v)))
            .collect();
        Self::from_vars(env)
    }

    /// From an explicit environment (for tests and embedding).
    pub fn from_vars(env: BTreeMap<String, OsString>) -> Result<Self, Error> {
        let structured = match env.get("NIX_ATTRS_JSON_FILE") {
            None => None,
            Some(p) => {
                let p = Path::new(p);
                let s = std::fs::read_to_string(p)
                    .map_err(|e| Error::io(format!("reading {}", hl_path(p)), &e))?;
                match serde_json::from_str(&s) {
                    Ok(Value::Object(m)) => Some(m),
                    Ok(_) => {
                        return Err(Error::new(format!(
                            "{} does not contain a JSON object",
                            hl_path(p)
                        )));
                    }
                    Err(e) => {
                        return Err(Error::new(format!("parsing {}: {e}", hl_path(p))));
                    }
                }
            }
        };
        Ok(Self { env, structured })
    }

    /// The attribute `name`, if present.
    pub fn get(&self, name: &str) -> Result<Option<String>, Error> {
        if let Some(m) = &self.structured {
            return match m.get(name) {
                None => Ok(None),
                Some(v) => coerce(name, v).map(Some),
            };
        }
        if let Some(v) = self.env.get(name) {
            return Ok(Some(v.to_string_lossy().into_owned()));
        }
        let pass_as_file = self
            .env
            .get("passAsFile")
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        if pass_as_file.split_ascii_whitespace().any(|n| n == name)
            && let Some(p) = self.env.get(&format!("{name}Path"))
        {
            let p = Path::new(p);
            let s =
                std::fs::read(p).map_err(|e| Error::io(format!("reading {}", hl_path(p)), &e))?;
            return Ok(Some(String::from_utf8_lossy(&s).into_owned()));
        }
        Ok(None)
    }

    /// The attribute `name`, or upstream's `attribute '<name>' missing`.
    pub fn require(&self, name: &str) -> Result<String, Error> {
        self.get(name)?
            .ok_or_else(|| Error::new(format!("attribute '{}' missing", hl(name))))
    }

    /// The path of output `name` (`ctx.outputs`), if the derivation has it.
    pub fn output(&self, name: &str) -> Option<PathBuf> {
        match &self.structured {
            Some(m) => m
                .get("outputs")
                .and_then(|o| o.get(name))
                .and_then(Value::as_str)
                .map(PathBuf::from),
            None => self.env.get(name).map(PathBuf::from),
        }
    }
}

fn coerce(name: &str, v: &Value) -> Result<String, Error> {
    let mut out = String::new();
    coerce_into(name, v, &mut out)?;
    Ok(out)
}

fn coerce_into(name: &str, v: &Value, out: &mut String) -> Result<(), Error> {
    match v {
        Value::String(s) => out.push_str(s),
        Value::Bool(true) => out.push('1'),
        Value::Bool(false) | Value::Null => {}
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                coerce_into(name, x, out)?;
            }
        }
        Value::Object(_) => {
            return Err(Error::new(format!(
                "attribute '{}' is an attribute set, which cannot be coerced to a string",
                hl(name)
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(kv: &[(&str, &str)]) -> BTreeMap<String, OsString> {
        kv.iter().map(|(k, v)| (k.to_string(), v.into())).collect()
    }

    #[test]
    fn plain_and_pass_as_file() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("p");
        std::fs::write(&f, "from file").unwrap();
        let a = Attrs::from_vars(vars(&[
            ("url", "http://x"),
            ("out", "/nix/store/x"),
            ("passAsFile", "big other"),
            ("bigPath", f.to_str().unwrap()),
        ]))
        .unwrap();
        assert_eq!(a.get("url").unwrap().as_deref(), Some("http://x"));
        assert_eq!(a.get("big").unwrap().as_deref(), Some("from file"));
        assert_eq!(a.get("other").unwrap(), None);
        assert_eq!(a.output("out"), Some(PathBuf::from("/nix/store/x")));
        assert!(a.require("nope").unwrap_err().msg().contains("missing"));
    }

    #[test]
    fn structured() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join(".attrs.json");
        std::fs::write(
            &f,
            r#"{"url":"u","unpack":true,"executable":false,"n":5,
                "derivations":[["true",5,1,"/a"],["false",3,1,"/b"]],
                "outputs":{"out":"/nix/store/o"},"x":{"y":1}}"#,
        )
        .unwrap();
        let a = Attrs::from_vars(vars(&[
            ("NIX_ATTRS_JSON_FILE", f.to_str().unwrap()),
            ("url", "ignored"),
        ]))
        .unwrap();
        assert_eq!(a.get("url").unwrap().as_deref(), Some("u"));
        assert_eq!(a.get("unpack").unwrap().as_deref(), Some("1"));
        assert_eq!(a.get("executable").unwrap().as_deref(), Some(""));
        assert_eq!(a.get("n").unwrap().as_deref(), Some("5"));
        assert_eq!(
            a.get("derivations").unwrap().as_deref(),
            Some("true 5 1 /a false 3 1 /b")
        );
        assert_eq!(a.output("out"), Some(PathBuf::from("/nix/store/o")));
        assert!(a.get("x").is_err());
    }
}
