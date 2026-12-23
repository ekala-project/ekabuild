//! Derivations: the `.drv` model, upstream-exact.
//!
//! Mirrors `nix:src/libstore/derivations.cc` and
//! `nix:src/libstore/derivation/*.cc` (2.37). Pure: no I/O. Where a
//! computation needs input derivations, it asks a [`ReadDerivation`].
//!
//! # API
//!
//! **Types**
//! - [`Derivation<I>`]: name, `outputs`, `inputs`, `platform`, `builder`,
//!   `args`, `env`, `structured_attrs`. `I` is [`DerivationInputs`] (the
//!   default: a full derivation, sources plus input derivations with their
//!   outputs) or `BTreeSet<StorePath>` ([`BasicDerivation`], a resolved
//!   derivation as sent by `BuildDerivation`).
//! - [`DerivationOutput`]: `InputAddressed{path}`, `CaFixed{ca}`,
//!   `CaFloating{method, algo}`, `Deferred`, `Impure{method, algo}`;
//!   [`RawOutput`] is the three-field ATerm/wire form.
//! - [`DerivationType`] (from [`Derivation::drv_type`]) with `is_ca`,
//!   `is_fixed`, `is_sandboxed`, `is_impure`, `has_known_output_paths`.
//! - [`ByteString`]: env, args, builder and platform are bytes upstream.
//! - [`StructuredAttrs`]: parsed `__json` plus its verbatim text.
//! - [`ExperimentalFeatures`]: `ca-`, `dynamic-` and `impure-derivations`.
//!
//! **Formats**
//! - ATerm: [`Derivation::parse_aterm`] / [`Derivation::to_aterm`]
//!   (byte-exact; [`aterm`] for the Windows-store-dir variant).
//! - JSON (format version 4): [`json`].
//!
//! **Hashing and paths** ([`masked`])
//! - [`Masker`] (store dir + [`ReadDerivation`] + [`MaskedHashCache`]):
//!   `hash_input` (upstream's `hashDerivationModulo`, giving
//!   [`MaskedHash`]), `fully_mask`, `input_mask`, `fill_in_output_paths`,
//!   `check_invariants`; [`masked::hash_derivation`].
//! - [`Derivation::store_path`] (the `.drv` path), [`output_path_name`],
//!   [`make_output_path`], [`Derivation::outputs_and_opt_paths`].
//! - For a [`BasicDerivation`]: [`masked::fill_in_output_paths_basic`],
//!   [`masked::check_invariants_basic`].
//!
//! **Placeholders**: [`hash_placeholder`], [`DownstreamPlaceholder`].
//!
//! **Options** ([`options`]): [`DerivationOptions`] parsed from env or
//! structured attrs ([`options::options_from_env`]), [`OutputChecks`],
//! [`DrvRef`], `required_system_features`, `use_uid_range`, resolution.
//!
//! **Resolution** ([`resolution`]): `should_resolve`, `try_resolve`,
//! `unresolve`, [`Derivation::apply_rewrites`].

pub mod aterm;
mod bytes;
mod inputs;
pub mod json;
pub mod masked;
pub mod options;
mod output;
mod placeholder;
pub mod resolution;
mod structured_attrs;
mod xp;

use std::collections::{BTreeMap, BTreeSet};

use crate::content_address::ContentAddressMethod;
use crate::hash::{Hash, HashAlgo};
use crate::store_path::{MakeStorePathError, StoreDir, StorePath, StorePathError};

pub use bytes::ByteString;
pub use inputs::{DerivationInputs, InputNode, MaskedInputs};
pub use masked::{MaskedHash, MaskedHashCache, Masker, ReadDerivation};
pub use options::{DerivationOptions, DrvRef, OutputChecks, OutputChecksSpec};
pub use output::{
    DerivationOutput, DerivationType, RawOutput, ca_fixed_path, make_output_path, output_path_name,
};
pub use placeholder::{DownstreamPlaceholder, hash_placeholder};
pub use structured_attrs::{StructuredAttrs, dump_canonical};
pub use xp::{ExperimentalFeature, ExperimentalFeatures};

/// The `.drv` extension.
pub const DRV_EXTENSION: &str = ".drv";

/// The `requiredSystemFeatures` entry enabling `builder-rpc-v0`.
pub const DRV_FEATURE_BUILDER_RPC_V0: &str = "builder-rpc-v0";

/// Error from parsing, printing or checking a derivation. Messages are
/// upstream's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DerivationError {
    /// Upstream `FormatError`: malformed ATerm/JSON.
    #[error("{0}")]
    Format(String),
    /// Upstream `Error`: an invalid derivation or option.
    #[error("{0}")]
    Invalid(String),
    #[error(
        "experimental Nix feature '{feature}' is disabled{reason}; add '--extra-experimental-features {feature}' to enable it"
    )]
    MissingFeature {
        feature: &'static str,
        /// `" (<reason>)"` or empty.
        reason: String,
    },
    #[error(transparent)]
    StorePath(#[from] StorePathError),
    #[error(transparent)]
    MakeStorePath(#[from] MakeStorePathError),
    #[error(transparent)]
    Hash(#[from] crate::hash::HashError),
    /// [`ReadDerivation`] failed.
    #[error("{0}")]
    Read(String),
}

/// A derivation. `I` is [`DerivationInputs`] for a full derivation (what
/// `.drv` files hold), `BTreeSet<StorePath>` for a [`BasicDerivation`], or
/// [`MaskedInputs`] for the masked intermediate forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derivation<I = DerivationInputs> {
    /// The name: the `.drv` store path name without `.drv`.
    pub name: String,
    pub outputs: BTreeMap<String, DerivationOutput>,
    pub inputs: I,
    /// `system`.
    pub platform: ByteString,
    pub builder: ByteString,
    pub args: Vec<ByteString>,
    /// Never contains `__json`; that lives in `structured_attrs`.
    pub env: BTreeMap<ByteString, ByteString>,
    pub structured_attrs: Option<StructuredAttrs>,
}

/// A derivation whose inputs are all store paths (`BasicDerivation`).
pub type BasicDerivation = Derivation<BTreeSet<StorePath>>;

/// A masked intermediate form (`masked::Drv`).
pub type MaskedDerivation = Derivation<MaskedInputs>;

impl<I> Derivation<I> {
    /// `type`: the derivation type the outputs agree on.
    pub fn drv_type(&self) -> Result<DerivationType, DerivationError> {
        output::derivation_type(&self.outputs)
    }

    /// `isBuiltin`: the builder starts with `builtin:`.
    pub fn is_builtin(&self) -> bool {
        self.builder.starts_with(b"builtin:")
    }

    pub fn output_names(&self) -> BTreeSet<String> {
        self.outputs.keys().cloned().collect()
    }

    /// `outputsAndOptPaths`: each output with its statically known path.
    pub fn outputs_and_opt_paths(
        &self,
        store_dir: &StoreDir,
    ) -> Result<BTreeMap<String, (DerivationOutput, Option<StorePath>)>, MakeStorePathError> {
        self.outputs
            .iter()
            .map(|(n, o)| Ok((n.clone(), (o.clone(), o.path(store_dir, &self.name, n)?))))
            .collect()
    }

    /// An environment variable by (UTF-8) name.
    pub fn env_var(&self, name: &str) -> Option<&ByteString> {
        self.env.get(name.as_bytes())
    }

    /// `applyRewrites`: replace strings in the builder, args, env (names
    /// and values) and structured attrs. Each rewrite is applied in map
    /// order over the whole string, as upstream `rewriteStrings`.
    pub fn apply_rewrites(
        &mut self,
        rewrites: &BTreeMap<String, String>,
    ) -> Result<(), DerivationError> {
        if rewrites.is_empty() {
            return Ok(());
        }
        self.builder = rewrite_strings(&self.builder, rewrites).into();
        for a in &mut self.args {
            *a = rewrite_strings(a, rewrites).into();
        }
        let env = std::mem::take(&mut self.env);
        for (k, v) in env {
            // `emplace`: the first of two colliding names wins.
            self.env
                .entry(rewrite_strings(&k, rewrites).into())
                .or_insert_with(|| rewrite_strings(&v, rewrites).into());
        }
        if let Some(sa) = &self.structured_attrs {
            let s = rewrite_strings(sa.unparse().as_bytes(), rewrites);
            self.structured_attrs = Some(StructuredAttrs::parse(&s)?);
        }
        Ok(())
    }

    /// Replace the inputs (`mapInputs`).
    pub fn map_inputs<J>(self, f: impl FnOnce(I) -> J) -> Derivation<J> {
        Derivation {
            name: self.name,
            outputs: self.outputs,
            inputs: f(self.inputs),
            platform: self.platform,
            builder: self.builder,
            args: self.args,
            env: self.env,
            structured_attrs: self.structured_attrs,
        }
    }
}

impl Derivation {
    /// Parse a `.drv` file (Unix store directory). `name` is the derivation
    /// name, e.g. from [`name_from_path`].
    pub fn parse_aterm(
        store_dir: &StoreDir,
        s: &[u8],
        name: &str,
        xp: ExperimentalFeatures,
    ) -> Result<Self, DerivationError> {
        aterm::parse(store_dir, s, name, xp, false)
    }

    /// Print as a `.drv` file (Unix store directory).
    pub fn to_aterm(&self, store_dir: &StoreDir) -> Result<Vec<u8>, DerivationError> {
        aterm::unparse(self, store_dir, false)
    }

    /// The store path this derivation is written to (`computeStorePath`):
    /// a text path over the ATerm, referencing the sources and input
    /// derivations.
    pub fn store_path(&self, store_dir: &StoreDir) -> Result<StorePath, DerivationError> {
        let contents = self.to_aterm(store_dir)?;
        let hash = Hash::compute(HashAlgo::Sha256, &contents);
        Ok(store_dir.make_text_path(
            &format!("{}{DRV_EXTENSION}", self.name),
            &hash,
            &self.inputs.references(),
            false,
        )?)
    }

    /// `hasDynamicDrvDep`.
    pub fn has_dynamic_drv_dep(&self) -> bool {
        self.inputs.has_dynamic_drv_dep()
    }

    /// The derivation's options (`optionsFromStructuredAttrs`), with
    /// upstream's warnings.
    pub fn options(
        &self,
        store_dir: &StoreDir,
        xp: ExperimentalFeatures,
    ) -> Result<
        (
            DerivationOptions<crate::derived_path::SingleDerivedPath>,
            Vec<String>,
        ),
        DerivationError,
    > {
        options::options_from_env(
            store_dir,
            &self.inputs.to_set(),
            &self.env,
            self.structured_attrs.as_ref(),
            xp,
        )
    }
}

impl BasicDerivation {
    /// The resolved derivation's options, with upstream's warnings.
    pub fn options(
        &self,
        store_dir: &StoreDir,
        xp: ExperimentalFeatures,
    ) -> Result<(DerivationOptions<StorePath>, Vec<String>), DerivationError> {
        options::options_from_env_basic(store_dir, &self.env, self.structured_attrs.as_ref(), xp)
    }
}

/// `Derivation::nameFromPath`: the name of the derivation at `drv_path`.
pub fn name_from_path(drv_path: &StorePath) -> Result<&str, DerivationError> {
    inputs::require_derivation(drv_path)?;
    let n = drv_path.name();
    Ok(&n[..n.len() - DRV_EXTENSION.len()])
}

/// Upstream `rewriteStrings` over bytes.
pub fn rewrite_strings(s: &[u8], rewrites: &BTreeMap<String, String>) -> Vec<u8> {
    let mut s = s.to_vec();
    for (from, to) in rewrites {
        let (from, to) = (from.as_bytes(), to.as_bytes());
        if from == to || from.is_empty() {
            continue;
        }
        // Upstream resumes the search at the replacement's start; it would
        // loop forever if the replacement contained the pattern, so resume
        // after it in that case.
        let resume_after = memfind(to, from).is_some();
        let mut j = 0;
        while let Some(off) = memfind(&s[j..], from) {
            let at = j + off;
            s.splice(at..at + from.len(), to.iter().copied());
            j = if resume_after { at + to.len() } else { at };
        }
    }
    s
}

fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

/// Render a method and algorithm as in the ATerm `hashAlgo` field, e.g.
/// `r:sha256`.
pub fn render_method_algo(method: ContentAddressMethod, algo: HashAlgo) -> String {
    format!("{}{algo}", method.legacy_prefix())
}
