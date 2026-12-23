//! Output checks (`nix:src/libstore/build/derivation-check.cc`):
//! `checkCAOutput` and `checkOutputs`, with upstream's exact messages.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::derivation::{
    DerivationOutput, DrvRef, OutputChecks, OutputChecksSpec, output_path_name,
};
use ekabuild_core::hash::HashFormat;
use ekabuild_core::store_path::StoreDir;
use ekabuild_core::{BuildFailureStatus, StorePath, ValidPathInfo};

use super::error::{BuildError, RegisterError, magenta};

/// `ContentAddressMethod::render`: `text`, `flat`, `nar` or `git`.
pub fn render_method(m: ContentAddressMethod) -> &'static str {
    match m {
        ContentAddressMethod::Text => "text",
        ContentAddressMethod::Flat => "flat",
        ContentAddressMethod::NixArchive => "nar",
        ContentAddressMethod::Git => "git",
    }
}

/// `checkCAOutput`.
pub fn check_ca_output(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    spec: &DerivationOutput,
    info: &ValidPathInfo,
    output_name: &str,
) -> Result<(), BuildError> {
    let pdrv = store_dir.display(drv_path);
    match spec {
        DerivationOutput::CaFixed { ca } => {
            let got = info.info.ca.as_ref().map(|c| &c.hash);
            if got != Some(&ca.hash) {
                let got = got.map_or_else(String::new, |h| h.to_string_as(HashFormat::Sri, true));
                return Err(BuildError::new(
                    BuildFailureStatus::HashMismatch,
                    format!(
                        "hash mismatch in fixed-output derivation '{}':\n  specified: {}\n     got:    {}",
                        magenta(&pdrv),
                        magenta(ca.hash.to_string_as(HashFormat::Sri, true)),
                        magenta(got)
                    ),
                ));
            }
            if let Some(first) = info.info.references.iter().next() {
                return Err(BuildError::new(
                    BuildFailureStatus::HashMismatch,
                    format!(
                        "fixed-output derivations must not reference store paths: '{}' references {} distinct paths, e.g. '{}'",
                        magenta(&pdrv),
                        magenta(info.info.references.len()),
                        magenta(store_dir.display(first))
                    ),
                ));
            }
        }
        DerivationOutput::CaFloating { method, algo } => {
            let ppath = store_dir.display(&info.path);
            let Some(ca) = &info.info.ca else {
                return Err(BuildError::rejected(format!(
                    "floating content-addressing derivation '{}' output '{}' (at '{}') was not content-addressed",
                    magenta(&pdrv),
                    magenta(output_name),
                    magenta(&ppath)
                )));
            };
            if ca.method != *method {
                return Err(BuildError::rejected(format!(
                    "content-addressing derivation '{}' output '{}' (at '{}') was hashed with method '{}', expected '{}'",
                    magenta(&pdrv),
                    magenta(output_name),
                    magenta(&ppath),
                    magenta(render_method(ca.method)),
                    magenta(render_method(*method))
                )));
            }
            if ca.hash.algo() != *algo {
                return Err(BuildError::rejected(format!(
                    "content-addressing derivation '{}' output '{}' (at '{}') was hashed with algorithm '{}', expected '{}'",
                    magenta(&pdrv),
                    magenta(output_name),
                    magenta(&ppath),
                    magenta(ca.hash.algo()),
                    magenta(algo)
                )));
            }
        }
        DerivationOutput::Deferred
        | DerivationOutput::Impure { .. }
        | DerivationOutput::InputAddressed { .. } => {}
    }
    Ok(())
}

/// The size and references of a registered path (`queryPathInfo`), or
/// `None` if it is not valid.
pub type QueryInfo<'a> =
    dyn Fn(&StorePath) -> Result<Option<(u64, BTreeSet<StorePath>)>, RegisterError> + 'a;

/// `checkOutputs`: per output, in name order, the name checks,
/// [`check_ca_output`], then `maxSize`, `maxClosureSize`,
/// `allowedReferences`, `allowedRequisites`, `disallowedReferences` and
/// `disallowedRequisites`. `outputs` are the infos of this build (not yet
/// registered); other paths are looked up with `query`.
#[allow(clippy::too_many_arguments)]
pub fn check_outputs(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    drv_name: &str,
    drv_outputs: &BTreeMap<String, DerivationOutput>,
    checks: &OutputChecksSpec<StorePath>,
    outputs: &BTreeMap<String, ValidPathInfo>,
    query: &QueryInfo<'_>,
) -> Result<(), RegisterError> {
    let by_path: BTreeMap<&StorePath, &ValidPathInfo> =
        outputs.values().map(|i| (&i.path, i)).collect();
    let pdrv = store_dir.display(drv_path);
    let valid_outputs = || outputs.keys().cloned().collect::<Vec<_>>().join(", ");

    for (output_name, info) in outputs {
        let Some(spec) = drv_outputs.get(output_name) else {
            return Err(BuildError::rejected(format!(
                "builder for '{}' submitted unknown output '{}' (Valid outputs are [{}])",
                magenta(&pdrv),
                magenta(output_name),
                magenta(valid_outputs())
            ))
            .into());
        };
        let want_name = output_path_name(drv_name, output_name);
        if want_name != info.path.name() {
            return Err(BuildError::rejected(format!(
                "derivation '{}' output '{}' (at '{}') was named '{}', expected '{}'",
                magenta(&pdrv),
                magenta(output_name),
                magenta(store_dir.display(&info.path)),
                magenta(info.path.name()),
                magenta(&want_name)
            ))
            .into());
        }
        check_ca_output(store_dir, drv_path, spec, info, output_name)?;

        // The closure and closure size of a path; some of its references
        // (other outputs) are not valid yet.
        let closure = |start: &StorePath| -> Result<(BTreeSet<StorePath>, u64), RegisterError> {
            let mut size = 0u64;
            let mut done = BTreeSet::new();
            let mut left = VecDeque::from([start.clone()]);
            while let Some(p) = left.pop_front() {
                if !done.insert(p.clone()) {
                    continue;
                }
                if let Some(i) = by_path.get(&p) {
                    size += i.info.nar_size;
                    left.extend(i.info.references.iter().cloned());
                } else {
                    let Some((n, refs)) = query(&p)? else {
                        return Err(RegisterError::Other(format!(
                            "path '{}' is not valid",
                            magenta(store_dir.display(&p))
                        )));
                    };
                    size += n;
                    left.extend(refs);
                }
            }
            Ok((done, size))
        };

        let apply = |checks: &OutputChecks<StorePath>| -> Result<(), RegisterError> {
            let ppath = store_dir.display(&info.path);
            if let Some(max) = checks.max_size
                && info.info.nar_size > max
            {
                return Err(BuildError::rejected(format!(
                    "path '{}' is too large at {} bytes; limit is {} bytes",
                    magenta(&ppath),
                    magenta(info.info.nar_size),
                    magenta(max)
                ))
                .into());
            }
            if let Some(max) = checks.max_closure_size {
                let size = closure(&info.path)?.1;
                if size > max {
                    return Err(BuildError::rejected(format!(
                        "closure of path '{}' is too large at {} bytes; limit is {} bytes",
                        magenta(&ppath),
                        magenta(size),
                        magenta(max)
                    ))
                    .into());
                }
            }
            let check_refs = |value: &BTreeSet<DrvRef<StorePath>>,
                              allowed: bool,
                              recursive: bool|
             -> Result<(), RegisterError> {
                let mut spec = BTreeSet::new();
                for r in value {
                    match r {
                        DrvRef::Input(p) => {
                            spec.insert(p.clone());
                        }
                        DrvRef::OutputName(o) => match outputs.get(o) {
                            Some(i) => {
                                spec.insert(i.path.clone());
                            }
                            None => {
                                return Err(BuildError::rejected(format!(
                                    "derivation '{}' output check for '{}' contains output name '{}', but this is not a valid output of this derivation. (Valid outputs are [{}].)",
                                    magenta(&pdrv),
                                    magenta(output_name),
                                    magenta(o),
                                    magenta(valid_outputs())
                                ))
                                .into());
                            }
                        },
                    }
                }
                let mut used = if recursive {
                    closure(&info.path)?.0
                } else {
                    info.info.references.clone()
                };
                if recursive && checks.ignore_self_refs {
                    used.remove(&info.path);
                }
                let bad: BTreeSet<&StorePath> = used
                    .iter()
                    .filter(|p| spec.contains(*p) != allowed)
                    .collect();
                if !bad.is_empty() {
                    let mut s = String::new();
                    for p in bad {
                        s.push_str("\n  ");
                        s.push_str(&store_dir.display(p));
                    }
                    return Err(BuildError::rejected(format!(
                        "output '{}' is not allowed to refer to the following paths:{}",
                        magenta(&ppath),
                        magenta(s)
                    ))
                    .into());
                }
                Ok(())
            };
            if let Some(refs) = &checks.allowed_references {
                check_refs(refs, true, false)?;
            }
            if let Some(refs) = &checks.allowed_requisites {
                check_refs(refs, true, true)?;
            }
            if !checks.disallowed_references.is_empty() {
                check_refs(&checks.disallowed_references, false, false)?;
            }
            if !checks.disallowed_requisites.is_empty() {
                check_refs(&checks.disallowed_requisites, false, true)?;
            }
            Ok(())
        };

        match checks {
            OutputChecksSpec::ForAllOutputs(c) => apply(c)?,
            OutputChecksSpec::PerOutput(m) => {
                if let Some(c) = m.get(output_name) {
                    apply(c)?;
                }
            }
        }
    }
    Ok(())
}
