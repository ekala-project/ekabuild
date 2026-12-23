//! Structured attributes: the `__json` environment variable.
//!
//! Mirrors `nix:src/libstore/derivation/structured-attrs.cc`. A derivation
//! read from ATerm keeps the exact `__json` text (`verbatim`), because that
//! text is part of its identity; one built from JSON has none and prints
//! the canonical nlohmann `dump()`, which [`dump_canonical`] reproduces.

use serde_json::{Map, Value};

use super::DerivationError;
use super::bytes::ByteString;

/// The structured attributes of a derivation.
#[derive(Debug, Clone)]
pub struct StructuredAttrs {
    /// The parsed attributes.
    pub attrs: Map<String, Value>,
    /// The encoding read from the derivation, kept because it need not be
    /// canonical.
    pub verbatim: Option<String>,
}

impl StructuredAttrs {
    /// The reserved environment variable name.
    pub const ENV_VAR_NAME: &'static str = "__json";

    /// Attributes with no verbatim encoding (printed canonically).
    pub fn new(attrs: Map<String, Value>) -> Self {
        Self {
            attrs,
            verbatim: None,
        }
    }

    /// `StructuredAttrs::parse`: parse a JSON object, keeping the text.
    pub fn parse(encoded: &[u8]) -> Result<Self, DerivationError> {
        let err = |e: &dyn std::fmt::Display| {
            DerivationError::Invalid(format!(
                "cannot process {} attribute: {e}",
                Self::ENV_VAR_NAME
            ))
        };
        let text = std::str::from_utf8(encoded).map_err(|e| err(&e))?;
        let value: Value = serde_json::from_str(text).map_err(|e| err(&e))?;
        let Value::Object(attrs) = value else {
            // nlohmann's object_t conversion would throw a type_error.
            return Err(err(&format_args!(
                "[json.exception.type_error.302] type must be object, but is {}",
                json_type_name(&value)
            )));
        };
        Ok(Self {
            attrs,
            verbatim: Some(text.to_owned()),
        })
    }

    /// `tryExtract`: remove and parse `__json` from `env`, if present.
    pub fn try_extract(
        env: &mut std::collections::BTreeMap<ByteString, ByteString>,
    ) -> Result<Option<Self>, DerivationError> {
        match env.remove(Self::ENV_VAR_NAME.as_bytes()) {
            Some(v) => Self::parse(&v).map(Some),
            None => Ok(None),
        }
    }

    /// `unparse`: the `__json` value, verbatim if we have it.
    pub fn unparse(&self) -> String {
        match &self.verbatim {
            Some(v) => v.clone(),
            None => dump_canonical_object(&self.attrs),
        }
    }

    /// `checkKeyNotInUse`.
    pub fn check_key_not_in_use(
        env: &std::collections::BTreeMap<ByteString, ByteString>,
    ) -> Result<(), DerivationError> {
        if env.contains_key(Self::ENV_VAR_NAME.as_bytes()) {
            Err(DerivationError::Invalid(
                "Cannot have an environment variable named '__json'. This key is reserved for encoding structured attrs".to_owned(),
            ))
        } else {
            Ok(())
        }
    }
}

/// Compares encodings, as upstream does: what must round-trip is the text.
impl PartialEq for StructuredAttrs {
    fn eq(&self, other: &Self) -> bool {
        match (&self.verbatim, &other.verbatim) {
            (Some(a), Some(b)) => a == b,
            (None, None) => self.attrs == other.attrs,
            (Some(a), None) => *a == other.unparse(),
            (None, Some(b)) => self.unparse() == *b,
        }
    }
}

impl Eq for StructuredAttrs {}

/// nlohmann's `type_name()`.
pub(crate) fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// nlohmann `json::dump()` (compact, no `ensure_ascii`): keys sorted
/// bytewise, strings escaped and numbers formatted (Grisu2) as nlohmann
/// does ([`crate::json`]). Used for `__json` of attributes without a
/// verbatim form.
pub fn dump_canonical(v: &Value) -> String {
    crate::json::dump(v)
}

fn dump_canonical_object(m: &Map<String, Value>) -> String {
    crate::json::dump_object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_like_nlohmann() {
        for (x, s) in [
            (1.5, "1.5"),
            (1.0, "1.0"),
            (100.0, "100.0"),
            (0.001, "0.001"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1e14, "100000000000000.0"),
            (1e15, "1e+15"),
            (1e16, "1e+16"),
            (1.25e100, "1.25e+100"),
            (-2.5, "-2.5"),
            (0.0, "0.0"),
            (123456.789, "123456.789"),
        ] {
            assert_eq!(dump_canonical(&serde_json::json!(x)), s, "{x}");
        }
    }

    #[test]
    fn strings_like_nlohmann() {
        let v = serde_json::json!({"b": "x\u{1}\u{7f}/é\"\\\n", "a": [1, -2, true, null]});
        assert_eq!(
            dump_canonical(&v),
            "{\"a\":[1,-2,true,null],\"b\":\"x\\u0001\u{7f}/é\\\"\\\\\\n\"}"
        );
    }
}
