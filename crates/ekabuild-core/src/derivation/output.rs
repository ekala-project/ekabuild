//! Derivation outputs and derivation types.
//!
//! Mirrors `nix:src/libstore/include/nix/store/derivation/output.hh`,
//! `nix:src/libstore/derivation/output.cc` and the `Type` part of
//! `nix:src/libstore/derivations.cc:26-83,166-226`.

use std::collections::BTreeMap;

use crate::content_address::{ContentAddress, ContentAddressMethod};
use crate::hash::{Hash, HashAlgo, HashFormat};
use crate::store_path::{MakeStorePathError, StoreDir, StorePath};

use super::DerivationError;
use super::xp::{ExperimentalFeature, ExperimentalFeatures};

/// One output of a derivation (`derivation::Output`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DerivationOutput {
    /// The traditional output whose path is computed from the derivation.
    InputAddressed { path: StorePath },
    /// A fixed-output derivation's output, content-addressed by `ca`.
    CaFixed { ca: ContentAddress },
    /// A content-addressed output whose hash is only known after the build.
    CaFloating {
        method: ContentAddressMethod,
        algo: HashAlgo,
    },
    /// An input-addressed output whose path is not known yet, because the
    /// derivation depends (transitively) on a floating CA derivation.
    Deferred,
    /// An impure output, moved to a content-addressed path but never
    /// registered as a realisation.
    Impure {
        method: ContentAddressMethod,
        algo: HashAlgo,
    },
}

/// The three ATerm/wire fields of an output: path, `<method><algo>`, hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawOutput {
    pub path: String,
    pub hash_algo: String,
    pub hash: String,
}

/// `outputPathName`: `<drvName>` for `out`, `<drvName>-<output>` otherwise
/// (`nix:src/libstore/derivations.cc`).
pub fn output_path_name(drv_name: &str, output_name: &str) -> String {
    if output_name == "out" {
        drv_name.to_owned()
    } else {
        format!("{drv_name}-{output_name}")
    }
}

/// `StoreDirConfig::makeOutputPath`: the input-addressed path of output
/// `output_name` given the derivation's masked hash.
pub fn make_output_path(
    store_dir: &StoreDir,
    output_name: &str,
    hash: &Hash,
    drv_name: &str,
) -> Result<StorePath, crate::store_path::StorePathError> {
    store_dir.make_store_path(
        &format!("output:{output_name}"),
        hash,
        &output_path_name(drv_name, output_name),
    )
}

/// `Output::CAFixed::path`: `makeFixedOutputPathFromCA` without references.
pub fn ca_fixed_path(
    store_dir: &StoreDir,
    ca: &ContentAddress,
    drv_name: &str,
    output_name: &str,
) -> Result<StorePath, MakeStorePathError> {
    store_dir.make_fixed_output_path(
        &output_path_name(drv_name, output_name),
        ca.method,
        &ca.hash,
        &Default::default(),
        false,
    )
}

impl DerivationOutput {
    /// The output's store path, if known statically (`Output::path`).
    pub fn path(
        &self,
        store_dir: &StoreDir,
        drv_name: &str,
        output_name: &str,
    ) -> Result<Option<StorePath>, MakeStorePathError> {
        Ok(match self {
            Self::InputAddressed { path } => Some(path.clone()),
            Self::CaFixed { ca } => Some(ca_fixed_path(store_dir, ca, drv_name, output_name)?),
            Self::CaFloating { .. } | Self::Deferred | Self::Impure { .. } => None,
        })
    }

    /// The fields as written in ATerm and on the wire
    /// (`ATermSerializer<Output>::unparse`). The `CaFixed` path is
    /// recomputed from the content address.
    pub fn to_raw(
        &self,
        store_dir: &StoreDir,
        drv_name: &str,
        output_name: &str,
    ) -> Result<RawOutput, MakeStorePathError> {
        Ok(match self {
            Self::InputAddressed { path } => RawOutput {
                path: store_dir.display(path),
                ..Default::default()
            },
            Self::CaFixed { ca } => RawOutput {
                path: store_dir.display(&ca_fixed_path(store_dir, ca, drv_name, output_name)?),
                hash_algo: ca.method_algo(),
                hash: ca.hash.to_string_as(HashFormat::Base16, false),
            },
            Self::CaFloating { method, algo } => RawOutput {
                hash_algo: format!("{}{algo}", method.legacy_prefix()),
                ..Default::default()
            },
            Self::Deferred => RawOutput::default(),
            Self::Impure { method, algo } => RawOutput {
                hash_algo: format!("{}{algo}", method.legacy_prefix()),
                hash: "impure".to_owned(),
                ..Default::default()
            },
        })
    }

    /// Decode the three fields (`ATermSerializer<Output>::parse`), as read
    /// from ATerm or from the wire (`BasicDerivation`). `path` is the full
    /// printed path or empty.
    pub fn from_raw(
        store_dir: &StoreDir,
        drv_name: &str,
        output_name: &str,
        path: &str,
        hash_algo: &str,
        hash: &str,
        xp: ExperimentalFeatures,
    ) -> Result<Self, DerivationError> {
        let fmt = |s: &str| Err(DerivationError::Format(s.to_owned()));
        if hash_algo.is_empty() && !hash.is_empty() {
            return fmt("hash specified without hash algorithm");
        }
        if !hash_algo.is_empty() {
            let (method, algo) = parse_ca_method_algo(hash_algo, xp)?;
            if hash == "impure" {
                xp.require(ExperimentalFeature::ImpureDerivations, None)?;
                if !path.is_empty() {
                    return fmt("impure derivation output should not specify output path");
                }
                Ok(Self::Impure { method, algo })
            } else if !hash.is_empty() {
                let parsed_path = parse_store_path_canonical(store_dir, path)?;
                let ca = ContentAddress {
                    method,
                    hash: Hash::parse_non_sri_unprefixed(hash, algo)?,
                };
                if parsed_path != ca_fixed_path(store_dir, &ca, drv_name, output_name)? {
                    return Err(DerivationError::Format(format!(
                        "derivation output '{output_name}' has path '{path}', which does not match its content address"
                    )));
                }
                Ok(Self::CaFixed { ca })
            } else {
                xp.require(ExperimentalFeature::CaDerivations, None)?;
                if !path.is_empty() {
                    return fmt(
                        "content-addressing derivation output should not specify output path",
                    );
                }
                Ok(Self::CaFloating { method, algo })
            }
        } else if path.is_empty() {
            Ok(Self::Deferred)
        } else {
            Ok(Self::InputAddressed {
                path: parse_store_path_canonical(store_dir, path)?,
            })
        }
    }
}

/// `parseCaMethodAlgo` (`nix:src/libstore/derivation/aterm.cc`).
fn parse_ca_method_algo(
    s: &str,
    xp: ExperimentalFeatures,
) -> Result<(ContentAddressMethod, HashAlgo), DerivationError> {
    let (method, rest) = ContentAddressMethod::parse_legacy_prefix(s);
    if method == ContentAddressMethod::Text {
        xp.require(
            ExperimentalFeature::DynamicDerivations,
            Some("text-hashed derivation output"),
        )?;
    }
    Ok((method, rest.parse()?))
}

/// `StoreDirConfig::parseStorePathCanonical`.
pub(crate) fn parse_store_path_canonical(
    store_dir: &StoreDir,
    path: &str,
) -> Result<StorePath, DerivationError> {
    let rest = path
        .strip_prefix(store_dir.as_str())
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| {
            DerivationError::Invalid(format!("path '{path}' is not in the Nix store"))
        })?;
    Ok(StorePath::from_base_name(rest)?)
}

/// What kind of derivation this is, decided by its outputs
/// (`derivation::Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DerivationType {
    /// `deferred`: the output paths cannot be computed yet.
    InputAddressed {
        deferred: bool,
    },
    ContentAddressed {
        sandboxed: bool,
        fixed: bool,
    },
    Impure,
}

impl DerivationType {
    /// Outputs have content-addressed paths.
    pub fn is_ca(self) -> bool {
        !matches!(self, Self::InputAddressed { .. })
    }

    /// Fixed-output derivation.
    pub fn is_fixed(self) -> bool {
        matches!(self, Self::ContentAddressed { fixed: true, .. })
    }

    /// Fully sandboxed (no network). False for FODs and impure derivations.
    pub fn is_sandboxed(self) -> bool {
        match self {
            Self::InputAddressed { .. } => true,
            Self::ContentAddressed { sandboxed, .. } => sandboxed,
            Self::Impure => false,
        }
    }

    /// `__impure = true`: rebuilt every time.
    pub fn is_impure(self) -> bool {
        matches!(self, Self::Impure)
    }

    /// The derivation knows its own output paths.
    pub fn has_known_output_paths(self) -> bool {
        match self {
            Self::InputAddressed { deferred } => !deferred,
            Self::ContentAddressed { fixed, .. } => fixed,
            Self::Impure => false,
        }
    }
}

/// `derivation::type`: the type the outputs agree on, or the error upstream
/// gives for an inconsistent set.
pub(crate) fn derivation_type(
    outputs: &BTreeMap<String, DerivationOutput>,
) -> Result<DerivationType, DerivationError> {
    let mut floating_algo: Option<HashAlgo> = None;
    let mut ty: Option<DerivationType> = None;
    let invalid = |s: &str| Err(DerivationError::Invalid(s.to_owned()));
    for (name, output) in outputs {
        let new_ty = match output {
            DerivationOutput::InputAddressed { .. } => {
                DerivationType::InputAddressed { deferred: false }
            }
            DerivationOutput::CaFixed { .. } => DerivationType::ContentAddressed {
                sandboxed: false,
                fixed: true,
            },
            DerivationOutput::CaFloating { .. } => DerivationType::ContentAddressed {
                sandboxed: true,
                fixed: false,
            },
            DerivationOutput::Deferred => DerivationType::InputAddressed { deferred: true },
            DerivationOutput::Impure { .. } => DerivationType::Impure,
        };
        match ty {
            None => ty = Some(new_ty),
            Some(t) if t != new_ty => return invalid("can't mix derivation output types"),
            Some(t) if t.is_fixed() => return invalid("only one fixed output is allowed for now"),
            Some(_) => {}
        }
        match output {
            DerivationOutput::CaFixed { .. } if name != "out" => {
                return invalid("single fixed output must be named \"out\"");
            }
            DerivationOutput::CaFloating { algo, .. } => match floating_algo {
                None => floating_algo = Some(*algo),
                Some(a) if a != *algo => {
                    return invalid("all floating outputs must use the same hash algorithm");
                }
                Some(_) => {}
            },
            _ => {}
        }
    }
    ty.ok_or_else(|| DerivationError::Invalid("must have at least one output".to_owned()))
}
