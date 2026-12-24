//! `CASRoot` text, the `ekacas-1;` fingerprint, and `CASSig` signing.
//!
//! ```text
//! CASRoot:      dir:<hex>:<count> | file:<hex>:<size>:<0|1> | symlink:<hex of target bytes>
//! fingerprint:  ekacas-1;<storePath>;sha256:<nix32 narHash>;<narSize>;<refs, comma-joined>;<CASRoot>
//! CASSig:       <keyname>:<base64 ed25519(fingerprint)>
//! ```
//!
//! `CASSig` uses the same Ed25519 keys and `trusted-public-keys` as the
//! stock `Sig`; the `ekacas-1;` prefix keeps the two fingerprints apart (a
//! stock fingerprint starts with `1;/`). The stock fingerprint is
//! `nix:src/libstore/path-info.cc` `ValidPathInfo::fingerprint`.
//!
//! A `CASSig` never decides whether a path becomes valid: that still needs
//! the rendered NAR to match a `narHash` trusted as today. It only lets a
//! client authenticate the tree before fetching objects.

use std::fmt::Write as _;

use crate::digest::{BlobDigest, Digest, DirectoryDigest};
use crate::keys::{PublicKey, SecretKey, Signature};
use crate::manifest::Statement;
use crate::name::SymlinkTarget;
use crate::node::Node;
use crate::store_path::nix32_encode;

/// Prefix of the `CASSig` fingerprint.
pub const CAS_FINGERPRINT_PREFIX: &str = "ekacas-1;";

/// Why a `CASRoot` string was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid CASRoot '{0}'")]
pub struct CasRootError(pub String);

fn hex(b: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(b)
}

/// The `CASRoot` text of a root node.
pub fn cas_root(node: &Node) -> String {
    match node {
        Node::Directory { digest, size } => format!("dir:{}:{size}", digest.digest().to_hex()),
        Node::File {
            digest,
            size,
            executable,
        } => format!(
            "file:{}:{size}:{}",
            digest.digest().to_hex(),
            u8::from(*executable)
        ),
        Node::Symlink { target } => format!("symlink:{}", hex(target.as_bytes())),
    }
}

/// Strictly parses `CASRoot` text: lowercase hex, decimal without sign or
/// leading zeros, an executable flag of `0` or `1`, and a valid symlink
/// target. Exactly one string parses to each node.
pub fn parse_cas_root(s: &str) -> Result<Node, CasRootError> {
    let bad = || CasRootError(s.to_owned());
    let lower_hex = |h: &str| -> Option<Vec<u8>> {
        if h.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        data_encoding::HEXLOWER.decode(h.as_bytes()).ok()
    };
    let digest = |h: &str| -> Option<Digest> { Digest::try_from(lower_hex(h)?.as_slice()).ok() };
    let dec = |n: &str| -> Option<u64> {
        if n.is_empty()
            || (n.len() > 1 && n.starts_with('0'))
            || !n.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        n.parse().ok()
    };
    let parts: Vec<&str> = s.split(':').collect();
    let node = match parts.as_slice() {
        ["dir", h, n] => Node::Directory {
            digest: DirectoryDigest::new(digest(h).ok_or_else(bad)?),
            size: dec(n).ok_or_else(bad)?,
        },
        ["file", h, n, x] => Node::File {
            digest: BlobDigest::new(digest(h).ok_or_else(bad)?),
            size: dec(n).ok_or_else(bad)?,
            executable: match *x {
                "0" => false,
                "1" => true,
                _ => return Err(bad()),
            },
        },
        ["symlink", h] => Node::Symlink {
            target: SymlinkTarget::new(lower_hex(h).ok_or_else(bad)?).map_err(|_| bad())?,
        },
        _ => return Err(bad()),
    };
    Ok(node)
}

fn nar_hash_text(nar_hash: &[u8; 32]) -> String {
    format!("sha256:{}", nix32_encode(nar_hash))
}

fn refs_text(st: &Statement) -> String {
    st.references
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

impl Statement {
    /// The `CASSig` fingerprint:
    /// `ekacas-1;<path>;sha256:<nix32>;<narSize>;<refs>;<CASRoot>`.
    pub fn cas_fingerprint(&self) -> String {
        let mut s = String::from(CAS_FINGERPRINT_PREFIX);
        let _ = write!(
            s,
            "{};{};{};{};{}",
            self.store_path,
            nar_hash_text(&self.nar_hash),
            self.nar_size,
            refs_text(self),
            cas_root(&self.root)
        );
        s
    }

    /// The stock `Sig` fingerprint (`ValidPathInfo::fingerprint`):
    /// `1;<path>;sha256:<nix32>;<narSize>;<refs>`.
    pub fn nix_fingerprint(&self) -> String {
        format!(
            "1;{};{};{};{}",
            self.store_path,
            nar_hash_text(&self.nar_hash),
            self.nar_size,
            refs_text(self)
        )
    }

    /// A `CASSig` over this statement.
    pub fn sign_cas(&self, key: &SecretKey) -> Signature {
        key.sign(self.cas_fingerprint().as_bytes())
    }

    /// Whether `sig` is a valid `CASSig` of this statement by `key`.
    pub fn verify_cas(&self, sig: &Signature, key: &PublicKey) -> bool {
        key.verify(self.cas_fingerprint().as_bytes(), sig)
    }

    /// Number of `sigs` that are valid `CASSig`s by a key `lookup` returns
    /// for the signature's key name (the trusted key set).
    pub fn count_valid_cas_sigs<'k>(
        &self,
        sigs: impl IntoIterator<Item = &'k Signature>,
        lookup: impl Fn(&str) -> Option<&'k PublicKey>,
    ) -> usize {
        let fp = self.cas_fingerprint();
        sigs.into_iter()
            .filter(|s| lookup(&s.key_name).is_some_and(|k| k.verify_anon(fp.as_bytes(), &s.sig)))
            .count()
    }

    /// Number of `sigs` that are valid stock `Sig`s by a key `lookup`
    /// returns (`ValidPathInfo::checkSignatures`, without the CA rule).
    pub fn count_valid_nix_sigs<'k>(
        &self,
        sigs: impl IntoIterator<Item = &'k Signature>,
        lookup: impl Fn(&str) -> Option<&'k PublicKey>,
    ) -> usize {
        let fp = self.nix_fingerprint();
        sigs.into_iter()
            .filter(|s| lookup(&s.key_name).is_some_and(|k| k.verify_anon(fp.as_bytes(), &s.sig)))
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cas_root_round_trip_and_rejects() {
        let d = Digest::of(b"x");
        let nodes = [
            Node::Directory {
                digest: DirectoryDigest::new(d),
                size: 0,
            },
            Node::File {
                digest: BlobDigest::new(d),
                size: 123,
                executable: true,
            },
            Node::Symlink {
                target: SymlinkTarget::new(b"../a".to_vec()).unwrap(),
            },
        ];
        for n in &nodes {
            assert_eq!(parse_cas_root(&cas_root(n)).unwrap(), *n);
        }
        let h = d.to_hex();
        for bad in [
            format!("dir:{h}:01"),
            format!("dir:{h}:+1"),
            format!("dir:{h}:"),
            format!("dir:{}:1", h.to_uppercase()),
            format!("dir:{}:1", &h[..62]),
            format!("file:{h}:1:2"),
            format!("file:{h}:1"),
            format!("dir:{h}:1:"),
            "symlink:".into(),
            "symlink:2f00".into(),
            "symlink:2F".into(),
            "symlink:2".into(),
            "other:00".into(),
        ] {
            assert!(parse_cas_root(&bad).is_err(), "{bad}");
        }
    }
}
