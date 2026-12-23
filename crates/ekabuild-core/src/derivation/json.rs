//! The JSON derivation format, version 4 (`nix derivation show`).
//!
//! Mirrors `nix:src/libstore/derivation/json.cc` and the JSON parts of
//! `nix:src/libstore/derivation/options.cc` and
//! `nix:src/libstore/downstream-placeholder.cc` (`DrvRef`). Store paths are
//! base names; hashes are SRI. Env, args, builder and platform must be
//! UTF-8 to be printed.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::content_address::{ContentAddress, ContentAddressMethod};
use crate::derived_path::SingleDerivedPath;
use crate::hash::{Hash, HashAlgo, HashFormat};
use crate::store_path::StorePath;

use super::bytes::ByteString;
use super::inputs::{DerivationInputs, InputNode, MaskedInputs, require_derivation};
use super::options::{
    DerivationOptions, DrvRef, OutputChecks, OutputChecksSpec, get_array, get_bool, get_object,
    get_string, get_string_list, get_string_set,
};
use super::output::DerivationOutput;
use super::structured_attrs::{StructuredAttrs, dump_canonical};
use super::xp::{ExperimentalFeature, ExperimentalFeatures};
use super::{Derivation, DerivationError};

/// `expectedJsonVersionDerivation`.
pub const VERSION: u64 = 4;

fn invalid<T>(msg: impl Into<String>) -> Result<T, DerivationError> {
    Err(DerivationError::Invalid(msg.into()))
}

/// `valueAt`.
fn value_at<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a Value, DerivationError> {
    obj.get(key).ok_or_else(|| {
        DerivationError::Invalid(format!(
            "Expected JSON object to contain key '{key}' but it doesn't: {}",
            dump_canonical(&Value::Object(obj.clone()))
        ))
    })
}

fn utf8(b: &ByteString, what: &str) -> Result<String, DerivationError> {
    b.to_str()
        .map(str::to_owned)
        .ok_or_else(|| DerivationError::Invalid(format!("{what} is not valid UTF-8")))
}

fn store_path_from_json(v: &Value) -> Result<StorePath, DerivationError> {
    Ok(StorePath::from_base_name(get_string(v)?)?)
}

/// `ContentAddressMethod::render`: `text`, `flat`, `nar`, `git`.
pub fn render_method(m: ContentAddressMethod) -> &'static str {
    match m {
        ContentAddressMethod::Text => "text",
        ContentAddressMethod::Flat => "flat",
        ContentAddressMethod::NixArchive => "nar",
        ContentAddressMethod::Git => "git",
    }
}

/// `ContentAddressMethod::parse`.
pub fn parse_method(s: &str) -> Result<ContentAddressMethod, DerivationError> {
    Ok(match s {
        "text" => ContentAddressMethod::Text,
        "flat" => ContentAddressMethod::Flat,
        "nar" => ContentAddressMethod::NixArchive,
        "git" => ContentAddressMethod::Git,
        _ => {
            return invalid(format!(
                "Unknown file ingestion method '{s}', expect `flat`, `nar`, or `git`"
            ));
        }
    })
}

fn parse_sri(s: &str) -> Result<Hash, DerivationError> {
    if !s.contains('-') {
        return invalid(format!("hash '{s}' is not SRI"));
    }
    Ok(Hash::parse_any_prefixed(s)?)
}

/// An output as JSON.
pub fn output_to_json(o: &DerivationOutput) -> Value {
    match o {
        DerivationOutput::InputAddressed { path } => json!({ "path": path.base_name() }),
        DerivationOutput::CaFixed { ca } => json!({
            "method": render_method(ca.method),
            "hash": ca.hash.to_string_as(HashFormat::Sri, true),
        }),
        DerivationOutput::CaFloating { method, algo } => {
            json!({ "method": render_method(*method), "hashAlgo": algo.name() })
        }
        DerivationOutput::Deferred => json!({}),
        DerivationOutput::Impure { method, algo } => {
            json!({ "method": render_method(*method), "hashAlgo": algo.name(), "impure": true })
        }
    }
}

fn method_algo(
    obj: &Map<String, Value>,
    xp: ExperimentalFeatures,
) -> Result<(ContentAddressMethod, HashAlgo), DerivationError> {
    let method = parse_method(get_string(value_at(obj, "method")?)?)?;
    if method == ContentAddressMethod::Text {
        xp.require(
            ExperimentalFeature::DynamicDerivations,
            Some("text-hashed derivation output in JSON"),
        )?;
    }
    Ok((method, get_string(value_at(obj, "hashAlgo")?)?.parse()?))
}

/// An output from JSON; the keys decide the kind.
pub fn output_from_json(
    v: &Value,
    xp: ExperimentalFeatures,
) -> Result<DerivationOutput, DerivationError> {
    let obj = get_object(v)?;
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let is = |k: &[&str]| keys == k.iter().copied().collect();
    if is(&["path"]) {
        Ok(DerivationOutput::InputAddressed {
            path: store_path_from_json(value_at(obj, "path")?)?,
        })
    } else if is(&["method", "hash"]) {
        let ca = ContentAddress {
            method: parse_method(get_string(value_at(obj, "method")?)?)?,
            hash: parse_sri(get_string(value_at(obj, "hash")?)?)?,
        };
        if ca.method == ContentAddressMethod::Text {
            xp.require(
                ExperimentalFeature::DynamicDerivations,
                Some("text-hashed derivation output in JSON"),
            )?;
        }
        Ok(DerivationOutput::CaFixed { ca })
    } else if is(&["method", "hashAlgo"]) {
        xp.require(ExperimentalFeature::CaDerivations, None)?;
        let (method, algo) = method_algo(obj, xp)?;
        Ok(DerivationOutput::CaFloating { method, algo })
    } else if keys.is_empty() {
        Ok(DerivationOutput::Deferred)
    } else if is(&["method", "hashAlgo", "impure"]) {
        xp.require(ExperimentalFeature::ImpureDerivations, None)?;
        let (method, algo) = method_algo(obj, xp)?;
        Ok(DerivationOutput::Impure { method, algo })
    } else {
        invalid("invalid JSON for derivation output")
    }
}

/// `SingleDerivedPath` as JSON: a base name, or `{drvPath, output}`.
pub fn single_derived_path_to_json(p: &SingleDerivedPath) -> Value {
    match p {
        SingleDerivedPath::Opaque(p) => Value::String(p.base_name().to_owned()),
        SingleDerivedPath::Built { drv_path, output } => json!({
            "drvPath": single_derived_path_to_json(drv_path),
            "output": output,
        }),
    }
}

/// The inverse of [`single_derived_path_to_json`].
pub fn single_derived_path_from_json(v: &Value) -> Result<SingleDerivedPath, DerivationError> {
    match v {
        Value::Object(o) => Ok(SingleDerivedPath::Built {
            drv_path: Box::new(single_derived_path_from_json(value_at(o, "drvPath")?)?),
            output: get_string(value_at(o, "output")?)?.to_owned(),
        }),
        _ => Ok(SingleDerivedPath::Opaque(store_path_from_json(v)?)),
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::DerivationInputs {}
    impl Sealed for super::MaskedInputs {}
    impl Sealed for std::collections::BTreeSet<crate::store_path::StorePath> {}
}

/// Inputs with a JSON rendering.
pub trait JsonInputs: sealed::Sealed + Sized {
    #[doc(hidden)]
    fn to_json(&self) -> Value;
    #[doc(hidden)]
    fn from_json(v: &Value, xp: ExperimentalFeatures) -> Result<Self, DerivationError>;
}

fn srcs_to_json(srcs: &BTreeSet<StorePath>) -> Value {
    srcs.iter()
        .map(|p| Value::String(p.base_name().to_owned()))
        .collect()
}

fn srcs_from_json(v: &Value) -> Result<BTreeSet<StorePath>, DerivationError> {
    get_array(v)?.iter().map(store_path_from_json).collect()
}

fn node_to_json(n: &InputNode) -> Value {
    let dynamic: Map<String, Value> = n
        .dynamic_outputs
        .iter()
        .map(|(k, c)| (k.clone(), node_to_json(c)))
        .collect();
    json!({ "outputs": n.outputs, "dynamicOutputs": dynamic })
}

fn node_from_json(
    v: &Value,
    xp: ExperimentalFeatures,
    depth: usize,
) -> Result<InputNode, DerivationError> {
    if depth > crate::derived_path::MAX_NESTING {
        return invalid("inputDrvs entry is nested too deeply");
    }
    let obj = get_object(v)?;
    let mut node = InputNode {
        outputs: get_string_set(value_at(obj, "outputs")?)?,
        dynamic_outputs: BTreeMap::new(),
    };
    for (k, c) in get_object(value_at(obj, "dynamicOutputs")?)? {
        xp.require(
            ExperimentalFeature::DynamicDerivations,
            Some(&format!("dynamic output '{k}' in JSON")),
        )?;
        node.dynamic_outputs
            .insert(k.clone(), node_from_json(c, xp, depth + 1)?);
    }
    Ok(node)
}

impl JsonInputs for DerivationInputs {
    fn to_json(&self) -> Value {
        let drvs: Map<String, Value> = self
            .drvs
            .iter()
            .map(|(p, n)| (p.base_name().to_owned(), node_to_json(n)))
            .collect();
        json!({ "srcs": srcs_to_json(&self.srcs), "drvs": drvs })
    }

    fn from_json(v: &Value, xp: ExperimentalFeatures) -> Result<Self, DerivationError> {
        let obj = get_object(v)?;
        let mut res = Self {
            srcs: srcs_from_json(value_at(obj, "srcs")?)?,
            drvs: BTreeMap::new(),
        };
        for (p, n) in get_object(value_at(obj, "drvs")?)? {
            let node = node_from_json(n, xp, 0)?;
            if node.is_empty() {
                return Err(DerivationError::Format(format!(
                    "inputDrvs entry for '{p}' specifies no outputs"
                )));
            }
            let p = StorePath::from_base_name(p)?;
            require_derivation(&p)?;
            res.drvs.insert(p, node);
        }
        Ok(res)
    }
}

impl JsonInputs for BTreeSet<StorePath> {
    fn to_json(&self) -> Value {
        srcs_to_json(self)
    }

    fn from_json(v: &Value, _: ExperimentalFeatures) -> Result<Self, DerivationError> {
        srcs_from_json(v)
    }
}

impl JsonInputs for MaskedInputs {
    fn to_json(&self) -> Value {
        let drvs: Map<String, Value> = self
            .drvs
            .iter()
            .map(|(h, o)| (h.to_string_as(HashFormat::Base16, false), json!(o)))
            .collect();
        json!({ "srcs": srcs_to_json(&self.srcs), "drvs": drvs })
    }

    fn from_json(v: &Value, _: ExperimentalFeatures) -> Result<Self, DerivationError> {
        let obj = get_object(v)?;
        let mut res = Self {
            srcs: srcs_from_json(value_at(obj, "srcs")?)?,
            drvs: BTreeMap::new(),
        };
        for (h, o) in get_object(value_at(obj, "drvs")?)? {
            let hash = Hash::parse_non_sri_unprefixed(h, HashAlgo::Sha256)?;
            if hash.to_string_as(HashFormat::Base16, false) != *h {
                return Err(DerivationError::Format(format!(
                    "input derivation hash '{h}' is not in lower-case base-16"
                )));
            }
            let outputs = get_string_set(o)?;
            if outputs.is_empty() {
                return Err(DerivationError::Format(format!(
                    "inputDrvs entry for '{h}' specifies no outputs"
                )));
            }
            res.drvs.insert(hash, outputs);
        }
        Ok(res)
    }
}

/// A derivation as JSON.
pub fn to_json<I: JsonInputs>(d: &Derivation<I>) -> Result<Value, DerivationError> {
    let outputs: Map<String, Value> = d
        .outputs
        .iter()
        .map(|(n, o)| (n.clone(), output_to_json(o)))
        .collect();
    let env = d
        .env
        .iter()
        .map(|(k, v)| Ok((utf8(k, "env name")?, Value::String(utf8(v, "env value")?))))
        .collect::<Result<Map<String, Value>, DerivationError>>()?;
    let args = d
        .args
        .iter()
        .map(|a| utf8(a, "argument").map(Value::String))
        .collect::<Result<Vec<_>, _>>()?;
    let mut res = json!({
        "name": d.name,
        "version": VERSION,
        "outputs": outputs,
        "inputs": d.inputs.to_json(),
        "system": utf8(&d.platform, "system")?,
        "builder": utf8(&d.builder, "builder")?,
        "args": args,
        "env": env,
    });
    if let (Some(sa), Value::Object(o)) = (&d.structured_attrs, &mut res) {
        o.insert("structuredAttrs".into(), Value::Object(sa.attrs.clone()));
    }
    Ok(res)
}

/// A derivation from JSON. Output paths are not filled in or checked
/// (upstream `parseJsonAndValidate` does that with a store).
pub fn from_json<I: JsonInputs>(
    v: &Value,
    xp: ExperimentalFeatures,
) -> Result<Derivation<I>, DerivationError> {
    let obj = get_object(v)?;
    let version = value_at(obj, "version")?;
    match version.as_u64() {
        Some(VERSION) => {}
        Some(other) => {
            return invalid(format!(
                "Unsupported derivation JSON format version {other}, only format version {VERSION} is currently supported."
            ));
        }
        None => {
            return invalid(format!(
                "Expected JSON value to be of type 'unsigned integer' but it is not: {}",
                dump_canonical(version)
            ));
        }
    }
    let mut outputs = BTreeMap::new();
    for (n, o) in get_object(value_at(obj, "outputs")?)? {
        outputs.insert(n.clone(), output_from_json(o, xp)?);
    }
    let env = get_object(value_at(obj, "env")?)?
        .iter()
        .map(|(k, v)| {
            Ok((
                ByteString::from(k.as_str()),
                ByteString::from(get_string(v)?),
            ))
        })
        .collect::<Result<_, DerivationError>>()?;
    let structured_attrs = match obj.get("structuredAttrs") {
        Some(sa) => Some(StructuredAttrs::new(get_object(sa)?.clone())),
        None => None,
    };
    Ok(Derivation {
        outputs,
        inputs: I::from_json(value_at(obj, "inputs")?, xp)?,
        platform: get_string(value_at(obj, "system")?)?.into(),
        builder: get_string(value_at(obj, "builder")?)?.into(),
        args: get_string_list(value_at(obj, "args")?)?
            .into_iter()
            .map(ByteString::from)
            .collect(),
        env,
        structured_attrs,
        name: get_string(value_at(obj, "name")?)?.to_owned(),
    })
}

/// Inputs of [`DerivationOptions`] with a JSON rendering.
pub trait JsonOptionInput: Sized {
    fn to_json(&self) -> Value;
    fn from_json(v: &Value) -> Result<Self, DerivationError>;
}

impl JsonOptionInput for StorePath {
    fn to_json(&self) -> Value {
        Value::String(self.base_name().to_owned())
    }
    fn from_json(v: &Value) -> Result<Self, DerivationError> {
        store_path_from_json(v)
    }
}

impl JsonOptionInput for SingleDerivedPath {
    fn to_json(&self) -> Value {
        single_derived_path_to_json(self)
    }
    fn from_json(v: &Value) -> Result<Self, DerivationError> {
        single_derived_path_from_json(v)
    }
}

/// `DrvRef` as JSON: `{"drvPath": "self", "output": …}` for an output name.
pub fn drv_ref_to_json<I: JsonOptionInput>(r: &DrvRef<I>) -> Value {
    match r {
        DrvRef::OutputName(n) => json!({ "drvPath": "self", "output": n }),
        DrvRef::Input(i) => i.to_json(),
    }
}

pub fn drv_ref_from_json<I: JsonOptionInput>(v: &Value) -> Result<DrvRef<I>, DerivationError> {
    if let Value::Object(o) = v
        && o.get("drvPath").and_then(Value::as_str) == Some("self")
    {
        return Ok(DrvRef::OutputName(
            get_string(value_at(o, "output")?)?.to_owned(),
        ));
    }
    I::from_json(v).map(DrvRef::Input)
}

fn ref_set_to_json<I: JsonOptionInput>(s: &BTreeSet<DrvRef<I>>) -> Value {
    s.iter().map(drv_ref_to_json).collect()
}

fn output_checks_to_json<I: JsonOptionInput>(c: &OutputChecks<I>) -> Value {
    json!({
        "ignoreSelfRefs": c.ignore_self_refs,
        "maxSize": c.max_size,
        "maxClosureSize": c.max_closure_size,
        "allowedReferences": c.allowed_references.as_ref().map(ref_set_to_json),
        "disallowedReferences": ref_set_to_json(&c.disallowed_references),
        "allowedRequisites": c.allowed_requisites.as_ref().map(ref_set_to_json),
        "disallowedRequisites": ref_set_to_json(&c.disallowed_requisites),
    })
}

/// [`DerivationOptions`] as JSON.
pub fn options_to_json<I: JsonOptionInput + Ord>(o: &DerivationOptions<I>) -> Value {
    let output_checks = match &o.output_checks {
        OutputChecksSpec::ForAllOutputs(c) => json!({ "forAllOutputs": output_checks_to_json(c) }),
        OutputChecksSpec::PerOutput(m) => {
            let m: Map<String, Value> = m
                .iter()
                .map(|(k, c)| (k.clone(), output_checks_to_json(c)))
                .collect();
            json!({ "perOutput": m })
        }
    };
    let erg: Map<String, Value> = o
        .export_references_graph
        .iter()
        .map(|(k, ps)| (k.clone(), ps.iter().map(JsonOptionInput::to_json).collect()))
        .collect();
    json!({
        "outputChecks": output_checks,
        "unsafeDiscardReferences": o.unsafe_discard_references,
        "passAsFile": o.pass_as_file,
        "exportReferencesGraph": erg,
        "additionalSandboxProfile": o.additional_sandbox_profile,
        "noChroot": o.no_chroot,
        "impureHostDeps": o.impure_host_deps,
        "impureEnvVars": o.impure_env_vars,
        "allowLocalNetworking": o.allow_local_networking,
        "requiredSystemFeatures": o.required_system_features,
        "preferLocalBuild": o.prefer_local_build,
        "allowSubstitutes": o.allow_substitutes,
    })
}

fn ref_set_from_json<I: JsonOptionInput + Ord>(
    v: &Value,
) -> Result<BTreeSet<DrvRef<I>>, DerivationError> {
    get_array(v)?.iter().map(drv_ref_from_json).collect()
}

fn nullable<T>(
    v: &Value,
    f: impl FnOnce(&Value) -> Result<T, DerivationError>,
) -> Result<Option<T>, DerivationError> {
    if v.is_null() {
        Ok(None)
    } else {
        f(v).map(Some)
    }
}

fn output_checks_from_json<I: JsonOptionInput + Ord>(
    v: &Value,
) -> Result<OutputChecks<I>, DerivationError> {
    let o = get_object(v)?;
    let u64_of = |v: &Value| {
        v.as_u64()
            .ok_or_else(|| DerivationError::Invalid(format!("expected an unsigned integer: {v}")))
    };
    Ok(OutputChecks {
        ignore_self_refs: get_bool(value_at(o, "ignoreSelfRefs")?)?,
        max_size: nullable(value_at(o, "maxSize")?, u64_of)?,
        max_closure_size: nullable(value_at(o, "maxClosureSize")?, u64_of)?,
        allowed_references: nullable(value_at(o, "allowedReferences")?, ref_set_from_json)?,
        disallowed_references: ref_set_from_json(value_at(o, "disallowedReferences")?)?,
        allowed_requisites: nullable(value_at(o, "allowedRequisites")?, ref_set_from_json)?,
        disallowed_requisites: ref_set_from_json(value_at(o, "disallowedRequisites")?)?,
    })
}

/// [`DerivationOptions`] from JSON.
pub fn options_from_json<I: JsonOptionInput + Ord>(
    v: &Value,
) -> Result<DerivationOptions<I>, DerivationError> {
    let o = get_object(v)?;
    let oc = get_object(value_at(o, "outputChecks")?)?;
    let output_checks = match (oc.get("forAllOutputs"), oc.get("perOutput")) {
        (Some(c), None) => OutputChecksSpec::ForAllOutputs(output_checks_from_json(c)?),
        (None, Some(m)) => OutputChecksSpec::PerOutput(
            get_object(m)?
                .iter()
                .map(|(k, c)| Ok((k.clone(), output_checks_from_json(c)?)))
                .collect::<Result<_, DerivationError>>()?,
        ),
        _ => return invalid("Exactly one of 'perOutput' or 'forAllOutputs' is required"),
    };
    let unsafe_discard_references = get_object(value_at(o, "unsafeDiscardReferences")?)?
        .iter()
        .map(|(k, b)| Ok((k.clone(), get_bool(b)?)))
        .collect::<Result<_, DerivationError>>()?;
    let export_references_graph = get_object(value_at(o, "exportReferencesGraph")?)?
        .iter()
        .map(|(k, ps)| {
            Ok((
                k.clone(),
                get_array(ps)?
                    .iter()
                    .map(I::from_json)
                    .collect::<Result<BTreeSet<_>, _>>()?,
            ))
        })
        .collect::<Result<_, DerivationError>>()?;
    Ok(DerivationOptions {
        output_checks,
        unsafe_discard_references,
        pass_as_file: get_string_set(value_at(o, "passAsFile")?)?,
        export_references_graph,
        additional_sandbox_profile: get_string(value_at(o, "additionalSandboxProfile")?)?
            .to_owned(),
        no_chroot: get_bool(value_at(o, "noChroot")?)?,
        impure_host_deps: get_string_set(value_at(o, "impureHostDeps")?)?,
        impure_env_vars: get_string_set(value_at(o, "impureEnvVars")?)?,
        allow_local_networking: get_bool(value_at(o, "allowLocalNetworking")?)?,
        required_system_features: get_string_set(value_at(o, "requiredSystemFeatures")?)?,
        prefer_local_build: get_bool(value_at(o, "preferLocalBuild")?)?,
        allow_substitutes: get_bool(value_at(o, "allowSubstitutes")?)?,
    })
}
