//! Trust in a manifest (`docs/m4-design.md` §2.5, §8).
//!
//! **Commit trust never depends on `CASSig`.** A manifest's statement is
//! the narinfo's: its `Sig`s cover the stock `1;` fingerprint, and it is
//! trusted exactly as a narinfo would be (`pathInfoIsUntrusted`): a `Sig`
//! by a key in `trusted-public-keys`, a `trusted` cache, `require-sigs =
//! false`, or a content address that yields the path. The path becomes
//! valid only if the NAR rendered from the fetched tree has the statement's
//! narHash and narSize.
//!
//! `CASSig` (over the `ekacas-1;` fingerprint, with the same keys) only
//! decides **how early** bad data is caught:
//!
//! | Level | Condition | Objects |
//! |---|---|---|
//! | A ([`TrustLevel::Bound`]) | a `CASSig` valid under `trusted-public-keys` | from any CAS source holding them; planned bytes ≤ 1.1 × narSize |
//! | B ([`TrustLevel::Hint`]) | otherwise | only from the manifest's cache; planned bytes ≤ narSize |

use ekabuild_core::{
    ContentAddress, ContentAddressMethod, Hash, HashAlgo, Signature, StoreDir, StorePath,
    UnkeyedValidPathInfo, ValidPathInfo,
};
use ekacas::PathManifest;

use super::CasError;
use crate::signing::{TrustPolicy, fingerprint};
use crate::sink::CasPathInfo;

/// How strongly the tree of a manifest is bound to its statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    /// Level A: a trusted `CASSig` covers the root.
    Bound,
    /// Level B: the tree is only checked by rendering the NAR at commit.
    Hint,
}

/// A manifest whose statement may be committed (subject to the rendered
/// narHash).
#[derive(Debug, Clone)]
pub struct Assessed {
    /// What is registered.
    pub path: CasPathInfo,
    pub level: TrustLevel,
    /// Whether a `nar:sha256` content address equals the narHash, so the
    /// narHash check also verifies the CA.
    pub ca_verified: bool,
}

/// The statement of `m` as path info (`registration_time` 0, `ultimate`
/// false), with its `Sig`s.
pub fn statement_info(store_dir: &StoreDir, m: &PathManifest) -> Result<ValidPathInfo, CasError> {
    let st = &m.statement;
    let bad = |reason: String| CasError::BadStatement {
        path: st.store_path.clone(),
        reason,
    };
    let parse = |p: &str| -> Result<StorePath, CasError> {
        store_dir.parse_path(p).map_err(|e| bad(e.to_string()))
    };
    let nar_hash = Hash::from_digest(HashAlgo::Sha256, &st.nar_hash)
        .ok_or_else(|| bad("bad narHash".into()))?;
    let mut info = UnkeyedValidPathInfo::new(nar_hash);
    info.nar_size = st.nar_size;
    info.references = st
        .references
        .iter()
        .map(|r| parse(r))
        .collect::<Result<_, _>>()?;
    info.deriver = st.deriver.as_deref().map(parse).transpose()?;
    info.ca = st
        .ca
        .as_deref()
        .map(|c| ContentAddress::parse(c).map_err(|e| bad(format!("bad CA '{c}': {e}"))))
        .transpose()?;
    info.sigs = m
        .sigs
        .iter()
        .map(|s| Signature::parse(&s.to_string()).map_err(|e| bad(e.to_string())))
        .collect::<Result<_, _>>()?;
    Ok(ValidPathInfo {
        path: parse(&st.store_path)?,
        info,
    })
}

/// Whether `info`'s content address is `nar:sha256` with the narHash as
/// its hash (and no self-reference), so a matching rendered narHash
/// verifies it.
fn nar_ca_matches(info: &ValidPathInfo) -> bool {
    info.info.ca.as_ref().is_some_and(|ca| {
        ca.method == ContentAddressMethod::NixArchive
            && ca.hash.algo() == HashAlgo::Sha256
            && ca.hash == info.info.nar_hash
            && !info.info.references.contains(&info.path)
    })
}

/// Decide whether the manifest of a path from a cache (`cache_trusted`:
/// its `trusted` parameter) may be used, and at which level.
pub fn assess(
    store_dir: &StoreDir,
    policy: &TrustPolicy,
    cache_trusted: bool,
    m: &PathManifest,
) -> Result<Assessed, CasError> {
    let info = statement_info(store_dir, m)?;
    let shown = store_dir.display(&info.path);
    if !cache_trusted && policy.is_untrusted(store_dir, &info) {
        return Err(CasError::Untrusted(shown));
    }
    let ca_verified = nar_ca_matches(&info);
    // Trusted only through the content address: the NAR pipeline checks
    // the CA against the content; here only a `nar:sha256` CA equal to the
    // narHash is checked (by the rendered narHash).
    if !cache_trusted && policy.require_sigs && !ca_verified {
        let signed = fingerprint(store_dir, &info).is_ok_and(|fp| {
            info.info
                .sigs
                .iter()
                .any(|s| policy.keys.verify_detached(fp.as_bytes(), s))
        });
        if !signed {
            return Err(CasError::CaNotVerifiable(shown));
        }
    }
    let bound = m
        .statement
        .count_valid_cas_sigs(&m.cas_sigs, |name| policy.keys.get(name))
        > 0;
    Ok(Assessed {
        path: CasPathInfo {
            info,
            root: m.statement.root.clone(),
            cas_sigs: m.cas_sigs.iter().map(ToString::to_string).collect(),
        },
        level: if bound {
            TrustLevel::Bound
        } else {
            TrustLevel::Hint
        },
        ca_verified,
    })
}

/// Whether two manifests describe the same content (statement and root),
/// so objects of one can be fetched through the other's layout.
pub fn same_tree(a: &PathManifest, b: &PathManifest) -> bool {
    a.statement.nar_hash == b.statement.nar_hash
        && a.statement.nar_size == b.statement.nar_size
        && a.statement.root == b.statement.root
}
