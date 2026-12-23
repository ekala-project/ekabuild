//! `DesugaredEnv`: the derivation's env with structured attrs,
//! `passAsFile` and `exportReferencesGraph` turned into plain variables
//! and files in the build directory.
//!
//! Mirrors `nix:src/libstore/build/derivation-env-desugar.cc`.

use std::collections::{BTreeMap, BTreeSet};

use ekabuild_core::derivation::{BasicDerivation, ByteString, DerivationOptions};
use ekabuild_core::hash::{Hash, HashAlgo, HashFormat};
use ekabuild_core::store_path::StorePath;

use super::attrs::{export_references, prepare_structured_attrs, render_attrs_json, write_shell};
use super::{EnvError, EnvStore};

/// One variable (`DesugaredEnv::EnvEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvEntry {
    /// Prefix `value` with the build directory as the builder sees it
    /// (`tmpDirInSandbox() / value`): the variable names an extra file.
    pub prepend_build_directory: bool,
    pub value: ByteString,
}

/// The desugared environment (`DesugaredEnv`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesugaredEnv {
    /// The variables, in upstream's `std::map` order.
    pub variables: BTreeMap<ByteString, EnvEntry>,
    /// Files to create in the build directory: name → contents, before
    /// `inputRewrites` (applied by [`super::BuilderEnv::new`]).
    pub extra_files: BTreeMap<String, Vec<u8>>,
}

impl DesugaredEnv {
    /// `atFileEnvPair`: `name` points at file `file_name`, whose contents
    /// the caller fills in.
    fn at_file_env_pair(&mut self, name: ByteString, file_name: String) -> &mut Vec<u8> {
        self.variables.insert(
            name,
            EnvEntry {
                prepend_build_directory: true,
                value: file_name.clone().into(),
            },
        );
        self.extra_files.entry(file_name).or_default()
    }

    /// `DesugaredEnv::create`, for a resolved derivation, its options and
    /// the closure of its inputs.
    pub fn create(
        store: &dyn EnvStore,
        drv: &BasicDerivation,
        options: &DerivationOptions<StorePath>,
        input_paths: &BTreeSet<StorePath>,
    ) -> Result<Self, EnvError> {
        let mut res = Self::default();
        if let Some(sa) = &drv.structured_attrs {
            let json = prepare_structured_attrs(sa, store, options, input_paths, &drv.outputs)?;
            *res.at_file_env_pair("NIX_ATTRS_SH_FILE".into(), ".attrs.sh".into()) =
                write_shell(&json).into_bytes();
            *res.at_file_env_pair("NIX_ATTRS_JSON_FILE".into(), ".attrs.json".into()) =
                render_attrs_json(&json).into_bytes();
        } else {
            for (name, value) in &drv.env {
                // `passAsFile` names are compared as strings upstream; ours
                // are lossy UTF-8 (concern 43), so a non-UTF-8 name never
                // matches.
                let pass = name
                    .to_str()
                    .is_some_and(|n| options.pass_as_file.contains(n));
                if !pass {
                    res.variables.insert(
                        name.clone(),
                        EnvEntry {
                            prepend_build_directory: false,
                            value: value.clone(),
                        },
                    );
                } else {
                    *res.at_file_env_pair(pass_as_file_var(name), pass_as_file_name(name)) =
                        value.to_vec();
                }
            }
            for (file_name, paths) in &options.export_references_graph {
                let refs = export_references(store, paths, input_paths)?;
                res.extra_files
                    .insert(file_name.clone(), make_validity_registration(store, &refs)?);
            }
        }
        Ok(res)
    }
}

/// `<name>Path`.
fn pass_as_file_var(name: &[u8]) -> ByteString {
    let mut v = name.to_vec();
    v.extend_from_slice(b"Path");
    v.into()
}

/// `.attr-<nix32(sha256(name))>`.
pub fn pass_as_file_name(name: &[u8]) -> String {
    format!(
        ".attr-{}",
        Hash::compute(HashAlgo::Sha256, name).to_string_as(HashFormat::Nix32, false)
    )
}

/// `Store::makeValidityRegistration(paths, showDerivers = false,
/// showHash = false)` (`nix:src/libstore/store-api.cc:830-854`): per path,
/// the path, an empty deriver line, the reference count and the
/// references.
pub fn make_validity_registration(
    store: &dyn EnvStore,
    paths: &BTreeSet<StorePath>,
) -> Result<Vec<u8>, EnvError> {
    let dir = store.store_dir();
    let mut s = String::new();
    for p in paths {
        let info = store.query_path_info(p)?;
        s.push_str(&dir.display(p));
        s.push_str("\n\n");
        s.push_str(&format!("{}\n", info.references.len()));
        for r in &info.references {
            s.push_str(&dir.display(r));
            s.push('\n');
        }
    }
    Ok(s.into_bytes())
}
