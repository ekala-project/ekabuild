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
/// bytewise, strings escaped as nlohmann does, numbers formatted as
/// nlohmann does. Used for `__json` of attributes without a verbatim form.
pub fn dump_canonical(v: &Value) -> String {
    let mut out = String::new();
    dump_value(&mut out, v);
    out
}

fn dump_canonical_object(m: &Map<String, Value>) -> String {
    let mut out = String::new();
    dump_object(&mut out, m);
    out
}

fn dump_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                dump_float(out, n.as_f64().unwrap_or(f64::NAN));
            }
        }
        Value::String(s) => dump_string(out, s),
        Value::Array(a) => {
            out.push('[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                dump_value(out, e);
            }
            out.push(']');
        }
        Value::Object(m) => dump_object(out, m),
    }
}

fn dump_object(out: &mut String, m: &Map<String, Value>) {
    // Sort explicitly: serde_json's map order depends on crate features.
    let mut entries: Vec<_> = m.iter().collect();
    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    out.push('{');
    for (i, (k, v)) in entries.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        dump_string(out, k);
        out.push(':');
        dump_value(out, v);
    }
    out.push('}');
}

/// `serializer::dump_escaped` with `ensure_ascii = false`.
fn dump_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) <= 0x1f => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `serializer::dump_float`: grisu2 shortest digits laid out by
/// `format_buffer(…, kMinExp = -4, kMaxExp = 15)`.
fn dump_float(out: &mut String, x: f64) {
    if !x.is_finite() {
        out.push_str("null");
        return;
    }
    if x == 0.0 {
        out.push_str(if x.is_sign_negative() { "-0.0" } else { "0.0" });
        return;
    }
    if x.is_sign_negative() {
        out.push('-');
    }
    // Rust's `{:e}` gives the shortest round-trip digits: `d[.ddd]e<exp>`.
    let sci = format!("{:e}", x.abs());
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let exp: i32 = exp.parse().unwrap_or(0);
    let k = digits.len() as i32;
    // Value = 0.<digits> * 10^n.
    let n = exp + 1;
    const MIN_EXP: i32 = -4;
    const MAX_EXP: i32 = 15;
    if k <= n && n <= MAX_EXP {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', (n - k) as usize));
        out.push_str(".0");
    } else if 0 < n && n <= MAX_EXP {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if MIN_EXP < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-n) as usize));
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let e = n - 1;
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        let e = e.unsigned_abs();
        if e < 10 {
            out.push('0');
        }
        out.push_str(&e.to_string());
    }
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
            let mut out = String::new();
            dump_float(&mut out, x);
            assert_eq!(out, s, "{x}");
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
