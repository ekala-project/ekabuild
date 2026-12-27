//! Grants and countersigned path infos (`docs/m6-design.md` §4.2, M6
//! WP5): what lets one peer fetch an intermediate directly from another
//! without the bytes passing home, while Decision 33's import rule still
//! holds on the receiver.
//!
//! 1. **Home checks the output first** ([`Granter::countersign`]): its
//!    import rule (signature by a key trusted for the holder, a content
//!    address, or `verified` agreement) on the holder's path info, without
//!    the bytes (the narHash binds the content).
//! 2. **Home countersigns** the `1;` fingerprint with its upload key
//!    (`remote-upload-secret-key-file`), which the fleet's peers trust, so
//!    the receiver imports it under its own `trusted-public-keys`.
//! 3. **Home signs a grant** ([`sign_grant`]) with its node key: subject,
//!    source, paths, expiry ≤ 1 h, nonce. The source honours it only if
//!    home has `orchestrate` there ([`verify_grant`] checks the signature
//!    and the time; the daemon checks the rest).
//!
//! The daemon implements [`Granter`] (it holds the import gate and the
//! keys); executors reach it through [`Relays`](super::Relays).

use std::collections::BTreeSet;
use std::time::Duration;

use ::iroh::{EndpointId, PublicKey, SecretKey, Signature as NodeSignature};
use ekabuild_core::{Signature, StorePath, ValidPathInfo};
use ekabuild_sched::executor::{ExecutorId, TrustClass};
use ekabuild_wire::peer::{GRANT_MAX_TTL, Grant, SignedGrant};

/// How long the grants home issues live (§4.2: at most an hour).
pub const GRANT_TTL: Duration = GRANT_MAX_TTL;

/// What home does for direct fetches and relays of intermediates (the
/// daemon's import gate and keys).
pub trait Granter: Send + Sync {
    /// Home's import rule on `infos`, held by `source` of class `class`
    /// (Decision 33, as if they were imported home), then each info with
    /// home's countersignature added (unchanged if home has no upload
    /// key). `Err`: the refusal message of the first path refused.
    fn countersign(
        &self,
        source: &ExecutorId,
        class: TrustClass,
        infos: Vec<ValidPathInfo>,
    ) -> Result<Vec<ValidPathInfo>, String>;

    /// `infos` of home's own paths, staged from its store, with home's
    /// upload signature added (`remote-upload-secret-key-file`,
    /// `docs/m5-design.md` §4.1): a peer is never a trusted user
    /// (`docs/m6-design.md` §8.2), so it imports them only signed by a key
    /// in its `trusted-public-keys` (or content-addressed). Unchanged
    /// without an upload key.
    fn sign_uploads(&self, infos: Vec<ValidPathInfo>) -> Vec<ValidPathInfo>;

    /// A grant for `subject` to read `paths` from `source`, signed with
    /// home's node key; `Err` if home has none.
    fn grant(
        &self,
        subject: EndpointId,
        source: EndpointId,
        paths: Vec<StorePath>,
    ) -> Result<SignedGrant, String>;

    /// `manifest` (an encoded `ekm.v1`) with `sigs` added to its stock
    /// signatures, for relaying a countersigned path by CAS.
    fn add_signatures(
        &self,
        manifest: &[u8],
        sigs: &BTreeSet<Signature>,
    ) -> Result<Vec<u8>, String>;
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A fresh grant from `key`'s node, valid for `ttl` (capped at an hour),
/// signed.
pub fn sign_grant(
    key: &SecretKey,
    subject: EndpointId,
    source: EndpointId,
    paths: Vec<StorePath>,
    ttl: Duration,
) -> SignedGrant {
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&SecretKey::generate().to_bytes()[..16]);
    let grant = Grant {
        issuer: *key.public().as_bytes(),
        subject: *subject.as_bytes(),
        source: *source.as_bytes(),
        paths,
        expiry: unix_now() + ttl.min(GRANT_MAX_TTL).as_secs(),
        nonce,
    };
    let signature = key.sign(&grant.message()).to_bytes();
    SignedGrant { grant, signature }
}

/// Whether `g` carries a valid signature by its issuer and is within its
/// time at `now` (unix seconds; `None`: the clock). Who may issue, present
/// and serve it is the daemon's check.
pub fn verify_grant(g: &SignedGrant, now: Option<u64>) -> Result<(), String> {
    let issuer = PublicKey::from_bytes(&g.grant.issuer)
        .map_err(|e| format!("the grant's issuer is not a node id: {e}"))?;
    issuer
        .verify(&g.grant.message(), &NodeSignature::from_bytes(&g.signature))
        .map_err(|_| "the grant's signature does not verify".to_owned())?;
    g.grant.check_time(now.unwrap_or_else(unix_now))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(n: &str) -> StorePath {
        StorePath::from_base_name(&format!("{}-{n}", "b".repeat(32))).unwrap()
    }

    #[test]
    fn grants_verify_and_expire() {
        let home = SecretKey::generate();
        let (a, b) = (SecretKey::generate(), SecretKey::generate());
        let g = sign_grant(
            &home,
            a.public(),
            b.public(),
            vec![p("x")],
            Duration::from_secs(600),
        );
        assert_eq!(g.grant.issuer, *home.public().as_bytes());
        assert_eq!(g.grant.subject, *a.public().as_bytes());
        assert_eq!(g.grant.source, *b.public().as_bytes());
        verify_grant(&g, None).unwrap();
        // Two grants never share a nonce.
        let g2 = sign_grant(&home, a.public(), b.public(), vec![p("x")], GRANT_TTL);
        assert_ne!(g.grant.nonce, g2.grant.nonce);
        // An hour is the cap.
        let long = sign_grant(
            &home,
            a.public(),
            b.public(),
            vec![],
            Duration::from_secs(86400),
        );
        assert!(long.grant.expiry <= unix_now() + 3600);

        // Expired (beyond the 5 min skew).
        let later = g.grant.expiry + 301;
        assert!(
            verify_grant(&g, Some(later))
                .unwrap_err()
                .contains("expired"),
            "{:?}",
            verify_grant(&g, Some(later))
        );
        assert!(verify_grant(&g, Some(g.grant.expiry + 299)).is_ok());

        // Any change breaks the signature: another subject, more paths,
        // a later expiry, or a signature by someone else.
        let mut t = g.clone();
        t.grant.subject = *b.public().as_bytes();
        assert!(verify_grant(&t, None).unwrap_err().contains("signature"));
        let mut t = g.clone();
        t.grant.paths.push(p("y"));
        assert!(verify_grant(&t, None).is_err());
        let mut t = g.clone();
        t.grant.expiry += 1;
        assert!(verify_grant(&t, None).is_err());
        let mut t = g.clone();
        t.grant.issuer = *a.public().as_bytes();
        assert!(verify_grant(&t, None).is_err());
        // Round trip through the wire form keeps it valid.
        let back = SignedGrant::decode(&g.encode()).unwrap();
        verify_grant(&back, None).unwrap();
    }
}
