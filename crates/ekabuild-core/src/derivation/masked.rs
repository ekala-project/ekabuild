//! Masked hashing (upstream's renamed `hashDerivationModulo`) and output
//! paths.
//!
//! Mirrors `nix:src/libstore/derivation/masked.cc` and
//! `processDerivationOutputPaths`, `fillInOutputPaths` and
//! `checkInvariants` in `nix:src/libstore/derivations.cc`.
//!
//! Upstream recurses through input derivations; here the recursion is an
//! explicit stack, so deep graphs cannot overflow the stack. Results are
//! memoised in a [`MaskedHashCache`] (upstream: a process-global map).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use crate::hash::{Hash, HashAlgo, HashFormat};
use crate::store_path::{StoreDir, StorePath};

use super::inputs::MaskedInputs;
use super::options::{self, DerivationOptions};
use super::output::{DerivationOutput, DerivationType, make_output_path};
use super::xp::ExperimentalFeatures;
use super::{
    BasicDerivation, DRV_FEATURE_BUILDER_RPC_V0, Derivation, DerivationError, MaskedDerivation,
    aterm,
};

/// How to get an input derivation from its path (`ReadDerivation`). Called
/// only for input derivations whose masked hash is not cached yet.
pub trait ReadDerivation {
    fn read_derivation(&self, drv_path: &StorePath) -> Result<Derivation, DerivationError>;
}

impl<F> ReadDerivation for F
where
    F: Fn(&StorePath) -> Result<Derivation, DerivationError>,
{
    fn read_derivation(&self, drv_path: &StorePath) -> Result<Derivation, DerivationError> {
        self(drv_path)
    }
}

/// The masked hash of a derivation (`MaskedHash`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MaskedHash {
    /// An input-addressed derivation not depending on floating CA ones.
    DrvHash(Hash),
    /// A fixed-output derivation: a hash per output, a function of the
    /// fixed content address and path only.
    CaOutputHashes(BTreeMap<String, Hash>),
    /// Floating CA, impure, or (transitively) depending on one of those or
    /// on a dynamic derivation: no input address yet.
    Deferred,
}

/// Memoised masked hashes of input derivations, by `.drv` path. Share one
/// per store directory; entries never go stale (derivations are
/// immutable).
#[derive(Debug, Default)]
pub struct MaskedHashCache(Mutex<HashMap<StorePath, MaskedHash>>);

impl MaskedHashCache {
    pub fn get(&self, p: &StorePath) -> Option<MaskedHash> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(p)
            .cloned()
    }

    pub fn insert(&self, p: StorePath, h: MaskedHash) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(p, h);
    }

    pub fn len(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A computation that may need the masked hash of an input derivation
/// first.
enum Step<T> {
    Done(T),
    Need(StorePath),
}

/// The masked-hash context: store dir, how to read input derivations,
/// the memo, and the experimental features (for options parsing).
#[derive(Clone, Copy)]
pub struct Masker<'a> {
    pub store_dir: &'a StoreDir,
    pub read: &'a dyn ReadDerivation,
    pub cache: &'a MaskedHashCache,
    pub xp: ExperimentalFeatures,
}

impl std::fmt::Debug for Masker<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Masker")
            .field("store_dir", &self.store_dir)
            .field("xp", &self.xp)
            .finish_non_exhaustive()
    }
}

/// `hashDerivation`: SHA-256 of the masked derivation's ATerm.
pub fn hash_derivation(
    store_dir: &StoreDir,
    drv: &MaskedDerivation,
) -> Result<Hash, DerivationError> {
    Ok(Hash::compute(
        HashAlgo::Sha256,
        &aterm::unparse(drv, store_dir, false)?,
    ))
}

/// `maskOutputs`: outputs become `Deferred`, env vars named after them are
/// blanked. Only for input-addressed (possibly deferred) derivations.
fn mask_outputs<I: Clone>(drv: &Derivation<I>) -> Result<Derivation<I>, DerivationError> {
    let mut masked = drv.clone();
    for (name, o) in &mut masked.outputs {
        match o {
            DerivationOutput::InputAddressed { .. } | DerivationOutput::Deferred => {
                *o = DerivationOutput::Deferred;
            }
            _ => {
                return Err(DerivationError::Invalid(format!(
                    "fullyMaskDerivation: unexpected output type for output '{name}', these derivation types are not input addressed"
                )));
            }
        }
        if let Some(v) = masked.env.get_mut(name.as_bytes()) {
            *v = Default::default();
        }
    }
    Ok(masked)
}

/// `fullyMaskDerivation` for a resolved derivation (cannot be deferred).
pub fn fully_mask_basic(drv: &BasicDerivation) -> Result<MaskedDerivation, DerivationError> {
    Ok(mask_outputs(drv)?.map_inputs(|srcs| MaskedInputs {
        srcs,
        drvs: BTreeMap::new(),
    }))
}

impl Masker<'_> {
    /// `maskInputDrvs`: input derivations replaced by their masked hashes;
    /// `None` if any is deferred or dynamic.
    fn try_mask_inputs(
        &self,
        drv: &Derivation,
    ) -> Result<Step<Option<MaskedInputs>>, DerivationError> {
        let mut res = MaskedInputs {
            srcs: drv.inputs.srcs.clone(),
            drvs: BTreeMap::new(),
        };
        for (drv_path, node) in &drv.inputs.drvs {
            if !node.dynamic_outputs.is_empty() {
                return Ok(Step::Done(None));
            }
            let Some(h) = self.cache.get(drv_path) else {
                return Ok(Step::Need(drv_path.clone()));
            };
            match h {
                MaskedHash::Deferred => return Ok(Step::Done(None)),
                MaskedHash::DrvHash(h) => {
                    res.drvs
                        .entry(h)
                        .or_default()
                        .extend(node.outputs.iter().cloned());
                }
                MaskedHash::CaOutputHashes(hashes) => {
                    for o in &node.outputs {
                        let h = hashes.get(o).ok_or_else(|| {
                            DerivationError::Invalid(format!(
                                "no hash for output '{o}' of derivation '{}'",
                                drv.name
                            ))
                        })?;
                        res.drvs.entry(h.clone()).or_default().insert("out".into());
                    }
                }
            }
        }
        Ok(Step::Done(Some(res)))
    }

    fn try_hash_input(&self, drv: &Derivation) -> Result<Step<MaskedHash>, DerivationError> {
        if drv.drv_type()?.is_fixed() {
            let mut hashes = BTreeMap::new();
            for (name, o) in &drv.outputs {
                let DerivationOutput::CaFixed { ca } = o else {
                    return Err(DerivationError::Invalid(
                        "fixed-output derivation with a non-fixed output".into(),
                    ));
                };
                let path = super::output::ca_fixed_path(self.store_dir, ca, &drv.name, name)?;
                let pre = format!(
                    "fixed:out:{}:{}:{}",
                    ca.method_algo(),
                    ca.hash.to_string_as(HashFormat::Base16, false),
                    self.store_dir.display(&path)
                );
                hashes.insert(
                    name.clone(),
                    Hash::compute(HashAlgo::Sha256, pre.as_bytes()),
                );
            }
            return Ok(Step::Done(MaskedHash::CaOutputHashes(hashes)));
        }
        if drv
            .outputs
            .values()
            .any(|o| !matches!(o, DerivationOutput::InputAddressed { .. }))
        {
            return Ok(Step::Done(MaskedHash::Deferred));
        }
        Ok(match self.try_mask_inputs(drv)? {
            Step::Need(p) => Step::Need(p),
            Step::Done(None) => Step::Done(MaskedHash::Deferred),
            Step::Done(Some(inputs)) => {
                let masked = drv.clone().map_inputs(|_| inputs);
                Step::Done(MaskedHash::DrvHash(hash_derivation(
                    self.store_dir,
                    &masked,
                )?))
            }
        })
    }

    /// Compute and cache the masked hash of `root` and everything it needs.
    fn ensure(&self, root: &StorePath) -> Result<MaskedHash, DerivationError> {
        if let Some(h) = self.cache.get(root) {
            return Ok(h);
        }
        let mut stack: Vec<(StorePath, Derivation)> =
            vec![(root.clone(), self.read.read_derivation(root)?)];
        while let Some((path, drv)) = stack.last() {
            match self.try_hash_input(drv)? {
                Step::Done(h) => {
                    self.cache.insert(path.clone(), h.clone());
                    stack.pop();
                    if stack.is_empty() {
                        return Ok(h);
                    }
                }
                Step::Need(dep) => {
                    if stack.iter().any(|(p, _)| *p == dep) {
                        return Err(DerivationError::Invalid(format!(
                            "cycle in input derivations at '{dep}'"
                        )));
                    }
                    let d = self.read.read_derivation(&dep)?;
                    stack.push((dep, d));
                }
            }
        }
        Err(DerivationError::Invalid("empty derivation stack".into()))
    }

    fn drive<T>(
        &self,
        mut f: impl FnMut() -> Result<Step<T>, DerivationError>,
    ) -> Result<T, DerivationError> {
        loop {
            match f()? {
                Step::Done(t) => return Ok(t),
                Step::Need(p) => {
                    self.ensure(&p)?;
                }
            }
        }
    }

    /// `hashInput`: the masked hash of `drv` as an input of others.
    pub fn hash_input(&self, drv: &Derivation) -> Result<MaskedHash, DerivationError> {
        self.drive(|| self.try_hash_input(drv))
    }

    /// The masked hash of the derivation at `drv_path` (memoised).
    pub fn path_masked_hash(&self, drv_path: &StorePath) -> Result<MaskedHash, DerivationError> {
        self.ensure(drv_path)
    }

    /// `fullyMaskDerivation`: the preimage of the derivation's own input
    /// address. `None` if an input's outputs are not known yet.
    pub fn fully_mask(
        &self,
        drv: &Derivation,
    ) -> Result<Option<MaskedDerivation>, DerivationError> {
        let masked = mask_outputs(drv)?;
        self.drive(|| {
            Ok(match self.try_mask_inputs(&masked)? {
                Step::Need(p) => Step::Need(p),
                Step::Done(inputs) => Step::Done(inputs.map(|i| masked.clone().map_inputs(|_| i))),
            })
        })
    }

    /// `inputMaskDerivation`: input derivations masked, own outputs kept.
    pub fn input_mask(
        &self,
        drv: &Derivation,
    ) -> Result<Option<MaskedDerivation>, DerivationError> {
        self.drive(|| {
            Ok(match self.try_mask_inputs(drv)? {
                Step::Need(p) => Step::Need(p),
                Step::Done(inputs) => Step::Done(inputs.map(|i| drv.clone().map_inputs(|_| i))),
            })
        })
    }

    /// The masked hash of `drv` itself, from its fully masked form: the
    /// hash its input-addressed output paths are made from. `None` if
    /// deferred.
    pub fn own_masked_hash(&self, drv: &Derivation) -> Result<Option<Hash>, DerivationError> {
        self.fully_mask(drv)?
            .map(|m| hash_derivation(self.store_dir, &m))
            .transpose()
    }

    /// `fillInOutputPaths`: compute deferred input-addressed outputs and
    /// fill in (or check) the env vars named after outputs. Returns
    /// upstream's warnings.
    pub fn fill_in_output_paths(
        &self,
        drv: &mut Derivation,
    ) -> Result<Vec<String>, DerivationError> {
        let opts = options::options_from_env(
            self.store_dir,
            &drv.inputs.to_set(),
            &drv.env,
            drv.structured_attrs.as_ref(),
            self.xp,
        )?
        .0;
        let rpc = rpc_outputs(&opts);
        process_output_paths(self.store_dir, drv, rpc, true, |d| self.own_masked_hash(d))
    }

    /// `checkInvariants`: the output paths and their env vars are right.
    /// Returns upstream's warnings.
    pub fn check_invariants(&self, drv: &Derivation) -> Result<Vec<String>, DerivationError> {
        let opts = options::options_from_env(
            self.store_dir,
            &drv.inputs.to_set(),
            &drv.env,
            drv.structured_attrs.as_ref(),
            self.xp,
        )?
        .0;
        let rpc = rpc_outputs(&opts);
        let mut copy = drv.clone();
        process_output_paths(self.store_dir, &mut copy, rpc, false, |d| {
            self.own_masked_hash(d)
        })
    }

    /// `checkInvariants` with the derivation's path: also checks the name.
    pub fn check_invariants_at(
        &self,
        drv: &Derivation,
        drv_path: &StorePath,
    ) -> Result<Vec<String>, DerivationError> {
        check_name(drv, drv_path, self.store_dir)?;
        self.check_invariants(drv)
    }
}

fn check_name<I>(
    drv: &Derivation<I>,
    drv_path: &StorePath,
    store_dir: &StoreDir,
) -> Result<(), DerivationError> {
    let name = super::name_from_path(drv_path)?;
    if name != drv.name {
        return Err(DerivationError::Invalid(format!(
            "derivation '{}' has name '{}' which does not match its path",
            store_dir.display(drv_path),
            drv.name
        )));
    }
    Ok(())
}

fn rpc_outputs<I: Ord>(opts: &DerivationOptions<I>) -> bool {
    opts.required_system_features
        .contains(DRV_FEATURE_BUILDER_RPC_V0)
}

/// `fillInOutputPaths` for a resolved derivation.
pub fn fill_in_output_paths_basic(
    store_dir: &StoreDir,
    drv: &mut BasicDerivation,
    xp: ExperimentalFeatures,
) -> Result<Vec<String>, DerivationError> {
    let opts =
        options::options_from_env_basic(store_dir, &drv.env, drv.structured_attrs.as_ref(), xp)?.0;
    let rpc = rpc_outputs(&opts);
    process_output_paths(store_dir, drv, rpc, true, |d| {
        Ok(Some(hash_derivation(store_dir, &fully_mask_basic(d)?)?))
    })
}

/// `checkInvariants` for a resolved derivation.
pub fn check_invariants_basic(
    store_dir: &StoreDir,
    drv: &BasicDerivation,
    xp: ExperimentalFeatures,
) -> Result<Vec<String>, DerivationError> {
    let opts =
        options::options_from_env_basic(store_dir, &drv.env, drv.structured_attrs.as_ref(), xp)?.0;
    let rpc = rpc_outputs(&opts);
    let mut copy = drv.clone();
    process_output_paths(store_dir, &mut copy, rpc, false, |d| {
        Ok(Some(hash_derivation(store_dir, &fully_mask_basic(d)?)?))
    })
}

/// `processDerivationOutputPaths<fillIn>`.
fn process_output_paths<I>(
    store_dir: &StoreDir,
    drv: &mut Derivation<I>,
    rpc_outputs: bool,
    fill_in: bool,
    masked_hash: impl FnOnce(&Derivation<I>) -> Result<Option<Hash>, DerivationError>,
) -> Result<Vec<String>, DerivationError> {
    let mut warnings = Vec::new();
    let drv_type = drv.drv_type()?;
    if rpc_outputs && matches!(drv_type, DerivationType::InputAddressed { .. }) {
        return Err(DerivationError::Invalid(format!(
            "derivation uses the '{DRV_FEATURE_BUILDER_RPC_V0}' feature, which may only be used with content-addressing derivations"
        )));
    }
    // Upstream computes this lazily at the first input-addressed or
    // deferred output; outputs cannot mix types, so computing it first is
    // equivalent.
    let needs_hash = drv.outputs.values().any(|o| {
        matches!(
            o,
            DerivationOutput::InputAddressed { .. } | DerivationOutput::Deferred
        )
    });
    let hash = if needs_hash { masked_hash(drv)? } else { None };

    let names: Vec<String> = drv.outputs.keys().cloned().collect();
    for name in names {
        let output = drv.outputs[&name].clone();
        let expected: Option<(StorePath, bool)> = match &output {
            DerivationOutput::InputAddressed { path } => match &hash {
                Some(h) => {
                    let out_path = make_output_path(store_dir, &name, h, &drv.name)?;
                    if *path != out_path {
                        return Err(DerivationError::Invalid(format!(
                            "derivation has incorrect output '{}', should be '{}'",
                            store_dir.display(path),
                            store_dir.display(&out_path)
                        )));
                    }
                    Some((out_path, false))
                }
                None => {
                    return Err(DerivationError::Invalid(format!(
                        "derivation has incorrect output '{}', should be deferred",
                        store_dir.display(path)
                    )));
                }
            },
            DerivationOutput::Deferred => match &hash {
                Some(h) => {
                    let out_path = make_output_path(store_dir, &name, h, &drv.name)?;
                    if fill_in {
                        drv.outputs.insert(
                            name.clone(),
                            DerivationOutput::InputAddressed {
                                path: out_path.clone(),
                            },
                        );
                        Some((out_path, true))
                    } else {
                        warnings.push(format!(
                            "derivation has incorrect deferred output, should be '{}'.\nThis will be an error in future versions of Nix; compatibility of CA derivations will be broken.",
                            store_dir.display(&out_path)
                        ));
                        None
                    }
                }
                None => None,
            },
            DerivationOutput::CaFixed { ca } => Some((
                super::output::ca_fixed_path(store_dir, ca, &drv.name, &name)?,
                false,
            )),
            DerivationOutput::CaFloating { .. } | DerivationOutput::Impure { .. } => None,
        };
        let Some((actual, is_deferred)) = expected else {
            continue;
        };
        if rpc_outputs {
            continue;
        }
        let actual_s = store_dir.display(&actual);
        if fill_in {
            let v = drv.env.entry(name.as_str().into()).or_default();
            if v.is_empty() {
                *v = actual_s.as_str().into();
            }
        }
        let Some(v) = drv.env.get_mut(name.as_bytes()) else {
            return Err(DerivationError::Invalid(format!(
                "derivation has missing environment variable '{name}', should be '{actual_s}' but is not present"
            )));
        };
        if *v != *actual_s {
            if is_deferred {
                warnings.push(format!(
                    "derivation has incorrect environment variable '{name}', should be '{actual_s}' but is actually '{v}'\nThis will be an error in future versions of Nix; compatibility of CA derivations will be broken."
                ));
                if fill_in {
                    *v = actual_s.as_str().into();
                }
            } else {
                return Err(DerivationError::Invalid(format!(
                    "derivation has incorrect environment variable '{name}', should be '{actual_s}' but is actually '{v}'"
                )));
            }
        }
    }
    Ok(warnings)
}

/// `checkInvariants` for a resolved derivation at a path (name check too).
pub fn check_invariants_basic_at(
    store_dir: &StoreDir,
    drv: &BasicDerivation,
    drv_path: &StorePath,
    xp: ExperimentalFeatures,
) -> Result<Vec<String>, DerivationError> {
    check_name(drv, drv_path, store_dir)?;
    check_invariants_basic(store_dir, drv, xp)
}
