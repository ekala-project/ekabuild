//! Pre-2.37 ("hash modulo") realisation encodings.
//!
//! Before Nix 2.37 keyed realisations by `(drvPath, outputName)`, a
//! `DrvOutput` was the derivation's hash modulo plus an output name, sent
//! as the string `sha256:<base16>!<output>`, and a `Realisation` was sent
//! as one string holding its JSON. Upstream still ships golden vectors for
//! these (`{common,worker,serve}-protocol/{drv-output,realisation,
//! realisation-with-deps}.bin`, last exercised by the common-protocol tests
//! before commit `faca7db63`), and the compatibility `builtOutputs` map
//! sent to old clients uses the same key and JSON shapes.
//!
//! The encodings here are protocol-independent strings, as they were in
//! upstream's `CommonProto`.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{Read, Write};

use ekabuild_core::hash::HashFormat;
use ekabuild_core::signature::base64_decode_lenient;
use ekabuild_core::{Hash, Signature, StorePath};
use serde_json::Value;

use crate::codec::{WireContext, WireDecode, WireEncode};
use crate::error::{Result, WireError};
use crate::primitives::write_string;

/// A derivation output keyed by the derivation's hash modulo
/// (pre-2.37 `DrvOutput`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LegacyDrvOutput {
    pub drv_hash: Hash,
    pub output_name: String,
}

impl LegacyDrvOutput {
    /// Parse `<algo>:<hash>!<output>` (old `DrvOutput::parse`: split at the
    /// first `!`, hash in any prefixed form).
    pub fn parse(s: &str) -> Result<Self> {
        let (hash, output) = s.split_once('!').ok_or_else(|| {
            WireError::invalid("derivation output id", format!("missing '!' in {s}"))
        })?;
        Ok(Self {
            drv_hash: Hash::parse_any_prefixed(hash)?,
            output_name: output.to_owned(),
        })
    }
}

/// `sha256:<base16>!<output>`.
impl fmt::Display for LegacyDrvOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}!{}",
            self.drv_hash.to_string_as(HashFormat::Base16, true),
            self.output_name
        )
    }
}

impl WireEncode for LegacyDrvOutput {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_string(w, &self.to_string())
    }
}

impl WireDecode for LegacyDrvOutput {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        Self::parse(&ctx.read_string(r)?)
    }
}

/// A pre-2.37 realisation, sent as a JSON string.
///
/// `dependentRealisations` is accepted and ignored on read, and written as
/// `{}`, like the last upstream version that had these tests.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LegacyRealisation {
    pub id: LegacyDrvOutput,
    pub out_path: StorePath,
    pub signatures: BTreeSet<Signature>,
}

fn json_str(s: &str) -> Value {
    Value::from(s)
}

impl LegacyRealisation {
    /// Compact JSON with sorted keys, as `nlohmann::json::dump()`.
    /// Signatures are `{"keyName": .., "sig": <base64>}` objects.
    pub fn to_json(&self) -> String {
        let sigs: Vec<String> = self
            .signatures
            .iter()
            .map(|s| {
                let b64 = s.to_string();
                let data = b64.split_once(':').map_or("", |(_, d)| d);
                format!(
                    "{{\"keyName\":{},\"sig\":{}}}",
                    json_str(&s.key_name),
                    json_str(data)
                )
            })
            .collect();
        format!(
            "{{\"dependentRealisations\":{{}},\"id\":{},\"outPath\":{},\"signatures\":[{}]}}",
            json_str(&self.id.to_string()),
            json_str(self.out_path.base_name()),
            sigs.join(",")
        )
    }

    /// Parse the JSON form. Signatures may be `<key>:<base64>` strings
    /// (older) or `{"keyName", "sig"}` objects (newer).
    pub fn from_json(s: &str) -> Result<Self> {
        let bad = |msg: &str| WireError::invalid("realisation JSON", msg.to_owned());
        let v: Value = serde_json::from_str(s).map_err(|e| bad(&e.to_string()))?;
        let obj = v.as_object().ok_or_else(|| bad("not an object"))?;
        let get_str = |k: &str| {
            obj.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| bad(&format!("missing string '{k}'")))
        };
        let id = LegacyDrvOutput::parse(get_str("id")?)?;
        let out_path = StorePath::from_base_name(get_str("outPath")?)?;
        let mut signatures = BTreeSet::new();
        if let Some(sigs) = obj.get("signatures") {
            let sigs = sigs
                .as_array()
                .ok_or_else(|| bad("'signatures' is not an array"))?;
            for sig in sigs {
                let parsed = match sig {
                    Value::String(s) => Signature::parse(s)?,
                    Value::Object(o) => {
                        let key_name = o
                            .get("keyName")
                            .and_then(Value::as_str)
                            .ok_or_else(|| bad("signature without 'keyName'"))?;
                        let data = o
                            .get("sig")
                            .and_then(Value::as_str)
                            .ok_or_else(|| bad("signature without 'sig'"))?;
                        Signature {
                            key_name: key_name.to_owned(),
                            sig: base64_decode_lenient(data)?,
                        }
                    }
                    _ => return Err(bad("signature is neither a string nor an object")),
                };
                signatures.insert(parsed);
            }
        }
        Ok(Self {
            id,
            out_path,
            signatures,
        })
    }
}

impl WireEncode for LegacyRealisation {
    fn encode<W: Write + ?Sized>(&self, _: &WireContext, w: &mut W) -> Result<()> {
        write_string(w, &self.to_json())
    }
}

impl WireDecode for LegacyRealisation {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        Self::from_json(&ctx.read_string(r)?)
    }
}
