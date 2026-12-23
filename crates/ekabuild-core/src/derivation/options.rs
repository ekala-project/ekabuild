//! Derivation options: the special attributes in the env or structured
//! attrs (`DerivationOptions`).
//!
//! Mirrors `nix:src/libstore/derivation/options.cc:155-353` (parsing),
//! `:355-390` (system features) and `:392-510` (resolution). Option
//! strings are converted to UTF-8 lossily; upstream keeps bytes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::derived_path::SingleDerivedPath;
use crate::store_path::{StoreDir, StorePath};

use super::DerivationError;
use super::bytes::ByteString;
use super::output::DerivationType;
use super::placeholder::DownstreamPlaceholder;
use super::structured_attrs::{StructuredAttrs, dump_canonical, json_type_name};
use super::xp::ExperimentalFeatures;

/// A reference in an output check: another output of this derivation, by
/// name, or an input (`DrvRef`). Output names sort first, as upstream.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DrvRef<I> {
    OutputName(String),
    Input(I),
}

/// Checks on an output (`OutputChecks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChecks<I> {
    /// Legacy (non-structured) checks ignore self-references.
    pub ignore_self_refs: bool,
    pub max_size: Option<u64>,
    pub max_closure_size: Option<u64>,
    /// `None`: no check.
    pub allowed_references: Option<BTreeSet<DrvRef<I>>>,
    pub disallowed_references: BTreeSet<DrvRef<I>>,
    /// `None`: no check.
    pub allowed_requisites: Option<BTreeSet<DrvRef<I>>>,
    pub disallowed_requisites: BTreeSet<DrvRef<I>>,
}

impl<I> Default for OutputChecks<I> {
    fn default() -> Self {
        Self {
            ignore_self_refs: false,
            max_size: None,
            max_closure_size: None,
            allowed_references: None,
            disallowed_references: BTreeSet::new(),
            allowed_requisites: None,
            disallowed_requisites: BTreeSet::new(),
        }
    }
}

/// One set of checks for all outputs (env form), or per output
/// (structured attrs `outputChecks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputChecksSpec<I> {
    ForAllOutputs(OutputChecks<I>),
    PerOutput(BTreeMap<String, OutputChecks<I>>),
}

/// The special options of a derivation (`DerivationOptions<Input>`). `I`
/// is [`SingleDerivedPath`] before resolution and [`StorePath`] after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivationOptions<I> {
    pub output_checks: OutputChecksSpec<I>,
    /// Per output: skip reference scanning.
    pub unsafe_discard_references: BTreeMap<String, bool>,
    /// Env vars passed as files (not in structured mode).
    pub pass_as_file: BTreeSet<String>,
    /// File name (or structured attr) → paths whose closure is exported.
    pub export_references_graph: BTreeMap<String, BTreeSet<I>>,
    /// `__sandboxProfile` (Darwin).
    pub additional_sandbox_profile: String,
    /// `__noChroot`.
    pub no_chroot: bool,
    /// `__impureHostDeps`.
    pub impure_host_deps: BTreeSet<String>,
    /// `impureEnvVars`.
    pub impure_env_vars: BTreeSet<String>,
    /// `__darwinAllowLocalNetworking`.
    pub allow_local_networking: bool,
    /// `requiredSystemFeatures`.
    pub required_system_features: BTreeSet<String>,
    pub prefer_local_build: bool,
    pub allow_substitutes: bool,
}

impl<I> Default for DerivationOptions<I> {
    fn default() -> Self {
        Self {
            output_checks: OutputChecksSpec::ForAllOutputs(OutputChecks::default()),
            unsafe_discard_references: BTreeMap::new(),
            pass_as_file: BTreeSet::new(),
            export_references_graph: BTreeMap::new(),
            additional_sandbox_profile: String::new(),
            no_chroot: false,
            impure_host_deps: BTreeSet::new(),
            impure_env_vars: BTreeSet::new(),
            allow_local_networking: false,
            required_system_features: BTreeSet::new(),
            prefer_local_build: false,
            allow_substitutes: true,
        }
    }
}

impl<I> DerivationOptions<I> {
    /// `getRequiredSystemFeatures`: plus `ca-derivations` when the output
    /// paths are not known statically.
    pub fn get_required_system_features(&self, drv_type: DerivationType) -> BTreeSet<String> {
        let mut res = self.required_system_features.clone();
        if !drv_type.has_known_output_paths() {
            res.insert("ca-derivations".to_owned());
        }
        res
    }

    /// `substitutesAllowed`, given the `always-allow-substitutes` setting.
    pub fn substitutes_allowed(&self, always_allow_substitutes: bool) -> bool {
        always_allow_substitutes || self.allow_substitutes
    }

    /// `useUidRange`.
    pub fn use_uid_range(&self, drv_type: DerivationType) -> bool {
        self.get_required_system_features(drv_type)
            .contains("uid-range")
    }
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, DerivationError> {
    Err(DerivationError::Invalid(msg.into()))
}

/// `ensureType` (`nix:src/libutil/json-utils.cc`).
fn type_error<T>(expected: &str, v: &Value) -> Result<T, DerivationError> {
    invalid(format!(
        "Expected JSON value to be of type '{expected}' but it is of type '{}': {}",
        json_type_name(v),
        dump_canonical(v)
    ))
}

pub(crate) fn get_string(v: &Value) -> Result<&str, DerivationError> {
    match v {
        Value::String(s) => Ok(s),
        _ => type_error("string", v),
    }
}

pub(crate) fn get_bool(v: &Value) -> Result<bool, DerivationError> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => type_error("boolean", v),
    }
}

pub(crate) fn get_array(v: &Value) -> Result<&Vec<Value>, DerivationError> {
    match v {
        Value::Array(a) => Ok(a),
        _ => type_error("array", v),
    }
}

pub(crate) fn get_object(v: &Value) -> Result<&Map<String, Value>, DerivationError> {
    match v {
        Value::Object(o) => Ok(o),
        _ => type_error("object", v),
    }
}

pub(crate) fn get_string_list(v: &Value) -> Result<Vec<String>, DerivationError> {
    get_array(v)?
        .iter()
        .map(|e| get_string(e).map(str::to_owned))
        .collect()
}

pub(crate) fn get_string_set(v: &Value) -> Result<BTreeSet<String>, DerivationError> {
    get_array(v)?
        .iter()
        .map(|e| get_string(e).map(str::to_owned))
        .collect()
}

/// nlohmann's conversion to `uint64_t` (`ptrToOwned<uint64_t>`).
fn get_u64(v: &Value) -> Result<u64, DerivationError> {
    match v {
        Value::Number(n) => Ok(n
            .as_u64()
            .or_else(|| n.as_i64().map(|i| i as u64))
            .or_else(|| n.as_f64().map(|f| f as u64))
            .unwrap_or(0)),
        _ => invalid(format!(
            "[json.exception.type_error.302] type must be number, but is {}",
            json_type_name(v)
        )),
    }
}

/// `tokenizeString` with the default separators.
pub(crate) fn tokenize(s: &str) -> impl Iterator<Item = &str> {
    s.split([' ', '\t', '\n', '\r']).filter(|t| !t.is_empty())
}

/// Lexical `canonPath` (no symlink resolution); `None` if not absolute.
fn canon_path(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// `StoreDirConfig::parseStorePath`.
fn parse_store_path(store_dir: &StoreDir, path: &str) -> Result<StorePath, DerivationError> {
    if path.is_empty() {
        return invalid("empty path is not a valid store path");
    }
    let p = canon_path(path)
        .ok_or_else(|| DerivationError::Invalid(format!("not an absolute path: '{path}'")))?;
    let (parent, file) = p.rsplit_once('/').unwrap_or(("", &p));
    let parent = if parent.is_empty() { "/" } else { parent };
    if parent != store_dir.as_str() {
        return invalid(format!("path '{p}' is not in the Nix store"));
    }
    Ok(StorePath::from_base_name(file)?)
}

/// `isInDir(path, storeDir)`, lexically.
fn is_in_store(store_dir: &StoreDir, path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let comps = |s: &str| -> Vec<String> {
        s.split('/')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let (p, d) = (comps(path), comps(store_dir.as_str()));
    p.len() > d.len() && p[..d.len()] == d[..] && p[d.len()] != "." && p[d.len()] != ".."
}

/// `StoreDirConfig::toStorePath(…).first`.
fn to_store_path(store_dir: &StoreDir, path: &str) -> Result<StorePath, DerivationError> {
    if !is_in_store(store_dir, path) {
        return invalid(format!("path '{path}' is not in the Nix store"));
    }
    let from = store_dir.as_str().len() + 1;
    match path.get(from..).and_then(|r| r.find('/')) {
        None => parse_store_path(store_dir, path),
        Some(i) => parse_store_path(store_dir, &path[..from + i]),
    }
}

fn add_trace(e: DerivationError, _trace: &str) -> DerivationError {
    // Upstream adds a trace line; the message itself is unchanged.
    e
}

struct Ctx<'a> {
    store_dir: &'a StoreDir,
    placeholders: BTreeMap<String, SingleDerivedPath>,
}

impl Ctx<'_> {
    fn find_placeholder(&self, path: &str) -> Option<&SingleDerivedPath> {
        let key = match path.get(1..).and_then(|r| r.find('/')) {
            Some(i) => &path[..i + 1],
            None => path,
        };
        self.placeholders.get(key)
    }

    fn parse_single_derived_path(&self, s: &str) -> Result<SingleDerivedPath, DerivationError> {
        match self.find_placeholder(s) {
            Some(b) => Ok(b.clone()),
            None => Ok(SingleDerivedPath::Opaque(to_store_path(self.store_dir, s)?)),
        }
    }

    fn parse_ref(&self, s: &str) -> Result<DrvRef<SingleDerivedPath>, DerivationError> {
        if let Some(b) = self.find_placeholder(s) {
            return Ok(DrvRef::Input(b.clone()));
        }
        if parse_store_path(self.store_dir, s).is_ok() {
            Ok(DrvRef::Input(SingleDerivedPath::Opaque(to_store_path(
                self.store_dir,
                s,
            )?)))
        } else {
            Ok(DrvRef::OutputName(s.to_owned()))
        }
    }
}

fn env_get<'a>(
    env: &'a BTreeMap<ByteString, ByteString>,
    name: &str,
) -> Option<std::borrow::Cow<'a, str>> {
    env.get(name.as_bytes()).map(|v| v.to_str_lossy())
}

fn get_string_attr(
    env: &BTreeMap<ByteString, ByteString>,
    parsed: Option<&StructuredAttrs>,
    name: &str,
) -> Result<Option<String>, DerivationError> {
    match parsed {
        Some(p) => p
            .attrs
            .get(name)
            .map(|v| get_string(v).map(str::to_owned))
            .transpose()
            .map_err(|e| add_trace(e, name)),
        None => Ok(env_get(env, name).map(|v| v.into_owned())),
    }
}

fn get_bool_attr(
    env: &BTreeMap<ByteString, ByteString>,
    parsed: Option<&StructuredAttrs>,
    name: &str,
    def: bool,
) -> Result<bool, DerivationError> {
    match parsed {
        Some(p) => match p.attrs.get(name) {
            Some(v) => get_bool(v).map_err(|e| add_trace(e, name)),
            None => Ok(def),
        },
        None => Ok(env.get(name.as_bytes()).map_or(def, |v| *v == "1")),
    }
}

fn get_string_set_attr(
    env: &BTreeMap<ByteString, ByteString>,
    parsed: Option<&StructuredAttrs>,
    name: &str,
) -> Result<Option<BTreeSet<String>>, DerivationError> {
    match parsed {
        Some(p) => p
            .attrs
            .get(name)
            .map(get_string_set)
            .transpose()
            .map_err(|e| add_trace(e, name)),
        None => Ok(env_get(env, name).map(|v| tokenize(&v).map(str::to_owned).collect())),
    }
}

fn flatten(v: &Value, res: &mut BTreeSet<String>) -> Result<(), DerivationError> {
    match v {
        Value::Array(a) => a.iter().try_for_each(|e| flatten(e, res)),
        Value::String(s) => {
            res.insert(s.clone());
            Ok(())
        }
        _ => invalid("'exportReferencesGraph' value is not an array or a string"),
    }
}

fn valid_export_file_name(s: &str) -> bool {
    let mut cs = s.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && cs.all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

const DEPRECATED_TOP_LEVEL: [&str; 6] = [
    "allowedReferences",
    "allowedRequisites",
    "disallowedRequisites",
    "disallowedReferences",
    "maxSize",
    "maxClosureSize",
];

/// `optionsFromStructuredAttrs` for a full derivation: parse the options
/// from `env` or, if present, the structured attrs. Placeholders of
/// `inputs` (with `ca-derivations`) are recognised as those inputs. Returns
/// the options and upstream's warnings (`shouldWarn`).
pub fn options_from_env(
    store_dir: &StoreDir,
    inputs: &BTreeSet<SingleDerivedPath>,
    env: &BTreeMap<ByteString, ByteString>,
    parsed: Option<&StructuredAttrs>,
    xp: ExperimentalFeatures,
) -> Result<(DerivationOptions<SingleDerivedPath>, Vec<String>), DerivationError> {
    let mut placeholders = BTreeMap::new();
    if xp.ca_derivations {
        for input in inputs {
            if let SingleDerivedPath::Built { drv_path, output } = input {
                placeholders.insert(
                    DownstreamPlaceholder::from_built(drv_path, output, xp)?.render(),
                    input.clone(),
                );
            }
        }
    }
    let ctx = Ctx {
        store_dir,
        placeholders,
    };
    let mut warnings = Vec::new();
    if let Some(p) = parsed {
        for attr in DEPRECATED_TOP_LEVEL {
            if p.attrs.contains_key(attr) {
                warnings.push(format!(
                    "'structuredAttrs' disables the effect of the top-level attribute '{attr}'; use 'outputChecks' instead"
                ));
            }
        }
    }

    let output_checks = match parsed {
        Some(p) => {
            let mut res = BTreeMap::new();
            if let Some(oc) = p.attrs.get("outputChecks") {
                for (output_name, output) in get_object(oc)? {
                    let output = get_object(output)?;
                    let get = |name: &str| -> Result<
                        Option<BTreeSet<DrvRef<SingleDerivedPath>>>,
                        DerivationError,
                    > {
                        output
                            .get(name)
                            .map(|v| {
                                get_string_list(v)?
                                    .iter()
                                    .map(|s| ctx.parse_ref(s))
                                    .collect::<Result<BTreeSet<_>, _>>()
                            })
                            .transpose()
                    };
                    res.insert(
                        output_name.clone(),
                        OutputChecks {
                            ignore_self_refs: false,
                            max_size: output.get("maxSize").map(get_u64).transpose()?,
                            max_closure_size: output
                                .get("maxClosureSize")
                                .map(get_u64)
                                .transpose()?,
                            allowed_references: get("allowedReferences")?,
                            disallowed_references: get("disallowedReferences")?.unwrap_or_default(),
                            allowed_requisites: get("allowedRequisites")?,
                            disallowed_requisites: get("disallowedRequisites")?.unwrap_or_default(),
                        },
                    );
                }
            }
            OutputChecksSpec::PerOutput(res)
        }
        None => {
            let ref_set = |name: &str| -> Result<
                Option<BTreeSet<DrvRef<SingleDerivedPath>>>,
                DerivationError,
            > {
                get_string_set_attr(env, None, name)?
                    .map(|set| set.iter().map(|s| ctx.parse_ref(s)).collect())
                    .transpose()
            };
            OutputChecksSpec::ForAllOutputs(OutputChecks {
                ignore_self_refs: true,
                max_size: None,
                max_closure_size: None,
                allowed_references: ref_set("allowedReferences")?,
                disallowed_references: ref_set("disallowedReferences")?.unwrap_or_default(),
                allowed_requisites: ref_set("allowedRequisites")?,
                disallowed_requisites: ref_set("disallowedRequisites")?.unwrap_or_default(),
            })
        }
    };

    let mut unsafe_discard_references = BTreeMap::new();
    if let Some(udr) = parsed.and_then(|p| p.attrs.get("unsafeDiscardReferences")) {
        for (name, v) in get_object(udr)? {
            unsafe_discard_references.insert(name.clone(), get_bool(v)?);
        }
    }

    let mut pass_as_file = BTreeSet::new();
    if let Some(v) = env_get(env, "passAsFile") {
        if parsed.is_some() {
            warnings.push("'structuredAttrs' disables the effect of the top-level attribute 'passAsFile'; because all JSON is always passed via file".to_owned());
        } else {
            pass_as_file = tokenize(&v).map(str::to_owned).collect();
        }
    }

    let mut export_references_graph = BTreeMap::new();
    match parsed {
        Some(p) => match p.attrs.get("exportReferencesGraph") {
            None => {}
            Some(Value::Object(o)) => {
                for (key, paths) in o {
                    let mut ss = BTreeSet::new();
                    flatten(paths, &mut ss)?;
                    let paths = ss
                        .iter()
                        .map(|s| ctx.parse_single_derived_path(s))
                        .collect::<Result<BTreeSet<_>, _>>()?;
                    export_references_graph.insert(key.clone(), paths);
                }
            }
            Some(_) => warnings.push(
                "'exportReferencesGraph' in structured attrs is not a JSON object, ignoring"
                    .to_owned(),
            ),
        },
        None => {
            let s = env_get(env, "exportReferencesGraph").unwrap_or_default();
            let ss: Vec<&str> = tokenize(&s).collect();
            if !ss.len().is_multiple_of(2) {
                return invalid(format!(
                    "odd number of tokens in 'exportReferencesGraph': '{s}'"
                ));
            }
            for pair in ss.chunks(2) {
                let (file_name, path) = (pair[0], pair[1]);
                if !valid_export_file_name(file_name) {
                    return invalid(format!(
                        "invalid file name '{file_name}' in 'exportReferencesGraph'"
                    ));
                }
                export_references_graph.insert(
                    file_name.to_owned(),
                    BTreeSet::from([ctx.parse_single_derived_path(path)?]),
                );
            }
        }
    }

    let d = DerivationOptions::<SingleDerivedPath>::default();
    let opts = DerivationOptions {
        output_checks,
        unsafe_discard_references,
        pass_as_file,
        export_references_graph,
        additional_sandbox_profile: get_string_attr(env, parsed, "__sandboxProfile")?
            .unwrap_or(d.additional_sandbox_profile),
        no_chroot: get_bool_attr(env, parsed, "__noChroot", d.no_chroot)?,
        impure_host_deps: get_string_set_attr(env, parsed, "__impureHostDeps")?
            .unwrap_or(d.impure_host_deps),
        impure_env_vars: get_string_set_attr(env, parsed, "impureEnvVars")?
            .unwrap_or(d.impure_env_vars),
        allow_local_networking: get_bool_attr(
            env,
            parsed,
            "__darwinAllowLocalNetworking",
            d.allow_local_networking,
        )?,
        required_system_features: get_string_set_attr(env, parsed, "requiredSystemFeatures")?
            .unwrap_or(d.required_system_features),
        prefer_local_build: get_bool_attr(env, parsed, "preferLocalBuild", d.prefer_local_build)?,
        allow_substitutes: get_bool_attr(env, parsed, "allowSubstitutes", d.allow_substitutes)?,
    };
    Ok((opts, warnings))
}

/// `optionsFromStructuredAttrs` for a resolved derivation (no inputs to
/// make placeholders of).
pub fn options_from_env_basic(
    store_dir: &StoreDir,
    env: &BTreeMap<ByteString, ByteString>,
    parsed: Option<&StructuredAttrs>,
    xp: ExperimentalFeatures,
) -> Result<(DerivationOptions<StorePath>, Vec<String>), DerivationError> {
    let (opts, warnings) = options_from_env(store_dir, &BTreeSet::new(), env, parsed, xp)?;
    let resolved = try_resolve(&opts, |_, _| None).ok_or_else(|| {
        DerivationError::Invalid("unresolvable option in a resolved derivation".into())
    })?;
    Ok((resolved, warnings))
}

/// `tryResolve` for options: replace every built path with what
/// `query(drv_path, output)` returns; `None` if any is unknown.
pub fn try_resolve(
    opts: &DerivationOptions<SingleDerivedPath>,
    mut query: impl FnMut(&SingleDerivedPath, &str) -> Option<StorePath>,
) -> Option<DerivationOptions<StorePath>> {
    let mut path = |p: &SingleDerivedPath| -> Option<StorePath> {
        match p {
            SingleDerivedPath::Opaque(p) => Some(p.clone()),
            SingleDerivedPath::Built { drv_path, output } => query(drv_path, output),
        }
    };
    let mut ref_set =
        |s: &BTreeSet<DrvRef<SingleDerivedPath>>| -> Option<BTreeSet<DrvRef<StorePath>>> {
            s.iter()
                .map(|r| match r {
                    DrvRef::OutputName(n) => Some(DrvRef::OutputName(n.clone())),
                    DrvRef::Input(p) => path(p).map(DrvRef::Input),
                })
                .collect()
        };
    let mut checks = |c: &OutputChecks<SingleDerivedPath>| -> Option<OutputChecks<StorePath>> {
        let allowed_references = match &c.allowed_references {
            Some(s) => Some(ref_set(s)?),
            None => None,
        };
        let allowed_requisites = match &c.allowed_requisites {
            Some(s) => Some(ref_set(s)?),
            None => None,
        };
        Some(OutputChecks {
            ignore_self_refs: c.ignore_self_refs,
            max_size: c.max_size,
            max_closure_size: c.max_closure_size,
            allowed_references,
            disallowed_references: ref_set(&c.disallowed_references)?,
            allowed_requisites,
            disallowed_requisites: ref_set(&c.disallowed_requisites)?,
        })
    };
    let output_checks = match &opts.output_checks {
        OutputChecksSpec::ForAllOutputs(c) => OutputChecksSpec::ForAllOutputs(checks(c)?),
        OutputChecksSpec::PerOutput(m) => OutputChecksSpec::PerOutput(
            m.iter()
                .map(|(k, c)| Some((k.clone(), checks(c)?)))
                .collect::<Option<_>>()?,
        ),
    };
    let mut path = |p: &SingleDerivedPath| -> Option<StorePath> {
        match p {
            SingleDerivedPath::Opaque(p) => Some(p.clone()),
            SingleDerivedPath::Built { drv_path, output } => query(drv_path, output),
        }
    };
    let export_references_graph = opts
        .export_references_graph
        .iter()
        .map(|(k, ps)| Some((k.clone(), ps.iter().map(&mut path).collect::<Option<_>>()?)))
        .collect::<Option<_>>()?;
    Some(DerivationOptions {
        output_checks,
        unsafe_discard_references: opts.unsafe_discard_references.clone(),
        pass_as_file: opts.pass_as_file.clone(),
        export_references_graph,
        additional_sandbox_profile: opts.additional_sandbox_profile.clone(),
        no_chroot: opts.no_chroot,
        impure_host_deps: opts.impure_host_deps.clone(),
        impure_env_vars: opts.impure_env_vars.clone(),
        allow_local_networking: opts.allow_local_networking,
        required_system_features: opts.required_system_features.clone(),
        prefer_local_build: opts.prefer_local_build,
        allow_substitutes: opts.allow_substitutes,
    })
}
