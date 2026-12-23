//! Builder environment and options (WP2, `docs/m3-design.md` §2.2).
//!
//! Turns a resolved derivation into exactly what upstream's builder gets:
//! the environment (in `std::map` order), `argv`, and the extra files in
//! the build directory (`.attrs.json`, `.attrs.sh`, `passAsFile` files,
//! `exportReferencesGraph` files), with output placeholders and redirected
//! hashes rewritten to scratch paths.
//!
//! # Pipeline
//!
//! 1. [`ScratchOutputs::new`]: the scratch path of each output and the
//!    `inputRewrites` (placeholder → scratch path; final → scratch hash for
//!    redirected outputs), including [`make_fallback_path_for_output`] for
//!    floating CA outputs.
//! 2. [`DesugaredEnv::create`]: structured attrs, `passAsFile` and
//!    `exportReferencesGraph` become plain variables plus files.
//! 3. [`BuilderEnv::new`]: `initEnv` over a [`BuildDirLayout`]
//!    (sandboxed: files in `<top>/build`, seen as `/build`; unsandboxed:
//!    the host path), then the rewriting of args, `name=value` strings and
//!    file contents that `runChild` does.
//!
//! The renderers ([`render_attrs_json`], [`write_shell`]) are byte-exact
//! with nlohmann/json 3.12 and upstream: [`json`] ports nlohmann's Grisu2
//! float printer, since Rust's shortest-digits printer differs for about
//! 0.3 % of doubles.

mod attrs;
mod builder;
mod desugar;
/// nlohmann `json::dump()`, shared with the derivation model.
pub use ekabuild_core::json;
mod scratch;

#[cfg(test)]
mod tests;

pub use attrs::{
    compute_fs_closure, escape_shell_arg_always, export_references, path_info_to_json,
    prepare_structured_attrs, render_attrs_json, write_shell,
};
pub use builder::{BuildDirLayout, BuilderEnv, EnvParams, HOME_DIR, base_name_of, init_env};
pub use desugar::{DesugaredEnv, EnvEntry, make_validity_registration, pass_as_file_name};
pub use scratch::{
    KnownOutput, PathStatus, ScratchOutputs, make_fallback_path, make_fallback_path_for_output,
};

use ekabuild_core::derivation::{Derivation, DerivationError};
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};

/// The store queries the environment needs (for
/// `exportReferencesGraph`).
pub trait EnvStore {
    fn store_dir(&self) -> &StoreDir;
    /// `queryPathInfo`; an invalid path is an error.
    fn query_path_info(&self, path: &StorePath) -> Result<UnkeyedValidPathInfo, EnvError>;
    /// `derivationFromPath`.
    fn read_derivation(&self, drv_path: &StorePath) -> Result<Derivation, EnvError>;
}

/// Error while preparing the builder environment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvError {
    /// `BuildError(InputRejected, …)`: an `exportReferencesGraph` path
    /// outside the input closure.
    #[error("{0}")]
    InputRejected(String),
    /// `UnimplementedError`.
    #[error("{0}")]
    Unimplemented(String),
    /// Any other upstream `Error`.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Derivation(#[from] DerivationError),
    /// From the [`EnvStore`].
    #[error("{0}")]
    Store(String),
}
