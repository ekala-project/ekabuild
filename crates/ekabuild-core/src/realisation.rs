//! Realisations ("build trace" entries) of derivation outputs.
//!
//! Mirrors upstream `nix:src/libstore/realisation.cc` (2.37, after the
//! switch from hash-modulo keys to `(drvPath, outputName)` keys).

use std::collections::BTreeSet;
use std::fmt;

use data_encoding::BASE64;

use crate::signature::Signature;
use crate::store_path::{StoreDir, StorePath};

/// Identifies one output of one derivation (`DrvOutput`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DrvOutput {
    pub drv_path: StorePath,
    pub output_name: String,
}

impl DrvOutput {
    /// `<store>/<drvBaseName>^<output>` (`DrvOutput::render`).
    pub fn render(&self, store_dir: &StoreDir) -> String {
        format!("{}^{}", store_dir.display(&self.drv_path), self.output_name)
    }
}

/// `<drvBaseName>^<output>` (`DrvOutput::to_string`).
impl fmt::Display for DrvOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}^{}", self.drv_path, self.output_name)
    }
}

/// The value of a realisation: where an output ended up, with signatures
/// (`UnkeyedRealisation`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnkeyedRealisation {
    pub out_path: StorePath,
    pub signatures: BTreeSet<Signature>,
}

impl UnkeyedRealisation {
    /// An unsigned realisation.
    pub fn new(out_path: StorePath) -> Self {
        Self {
            out_path,
            signatures: BTreeSet::new(),
        }
    }

    /// `UnkeyedRealisation::fingerprint`: the keyed realisation's JSON
    /// without signatures, as nlohmann's `dump()` prints it (keys sorted,
    /// compact).
    pub fn fingerprint(&self, key: &DrvOutput) -> String {
        format!(
            "{{\"key\":{{\"drvPath\":{},\"outputName\":{}}},\"value\":{{\"outPath\":{}}}}}",
            json_string(key.drv_path.base_name()),
            json_string(&key.output_name),
            json_string(self.out_path.base_name()),
        )
    }

    /// Parse the JSON of an unkeyed realisation, as a binary cache stores it
    /// under `build-trace-v2/<drv>/<output>.doi`
    /// (`adl_serializer<UnkeyedRealisation>::from_json`): `outPath` is a
    /// store path base name; `signatures` is optional, each either an
    /// object `{keyName, sig}` or a `<name>:<base64>` string.
    pub fn from_json(text: &str) -> Result<Self, RealisationJsonError> {
        let v: serde_json::Value =
            serde_json::from_str(text).map_err(|e| RealisationJsonError(e.to_string()))?;
        let obj = v
            .as_object()
            .ok_or_else(|| RealisationJsonError("expected a JSON object".into()))?;
        let out = obj
            .get("outPath")
            .ok_or_else(|| RealisationJsonError("missing field 'outPath'".into()))?
            .as_str()
            .ok_or_else(|| RealisationJsonError("'outPath' is not a string".into()))?;
        let out_path =
            StorePath::from_base_name(out).map_err(|e| RealisationJsonError(e.to_string()))?;
        let mut signatures = BTreeSet::new();
        match obj.get("signatures") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Array(sigs)) => {
                for s in sigs {
                    signatures.insert(signature_from_json(s)?);
                }
            }
            Some(_) => return Err(RealisationJsonError("'signatures' is not an array".into())),
        }
        Ok(Self {
            out_path,
            signatures,
        })
    }

    /// The JSON nlohmann's `dump()` prints for this value
    /// (`adl_serializer<UnkeyedRealisation>::to_json`).
    pub fn to_json(&self) -> String {
        let sigs: Vec<String> = self
            .signatures
            .iter()
            .map(|s| {
                format!(
                    "{{\"keyName\":{},\"sig\":{}}}",
                    json_string(&s.key_name),
                    json_string(&BASE64.encode(&s.sig))
                )
            })
            .collect();
        format!(
            "{{\"outPath\":{},\"signatures\":[{}]}}",
            json_string(self.out_path.base_name()),
            sigs.join(",")
        )
    }
}

/// A malformed realisation JSON document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RealisationJsonError(pub String);

fn signature_from_json(v: &serde_json::Value) -> Result<Signature, RealisationJsonError> {
    let err = |e: crate::signature::SignatureError| RealisationJsonError(e.to_string());
    match v {
        serde_json::Value::String(s) => Signature::parse(s).map_err(err),
        serde_json::Value::Object(o) => {
            let field = |k: &str| {
                o.get(k)
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| RealisationJsonError(format!("signature lacks '{k}'")))
            };
            Ok(Signature {
                key_name: field("keyName")?.to_owned(),
                sig: crate::signature::base64_decode_lenient(field("sig")?).map_err(err)?,
            })
        }
        _ => Err(RealisationJsonError(
            "a signature is neither a string nor an object".into(),
        )),
    }
}

/// A JSON string as nlohmann prints it (store path names and output names
/// never need more than these escapes).
fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A realisation keyed by the output it realises (`Realisation`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Realisation {
    pub id: DrvOutput,
    pub value: UnkeyedRealisation,
}
