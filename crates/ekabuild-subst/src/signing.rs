//! Ed25519 keys, path-info fingerprints, and the `require-sigs` policy.
//!
//! Mirrors upstream:
//! - `nix:src/libutil/signature/local-keys.cc`: `<name>:<base64>` keys, a
//!   64-byte secret key (seed ‖ public key, libsodium layout) and a 32-byte
//!   public key; verification only succeeds for a signature whose key name
//!   is in the key set;
//! - `nix:src/libstore/path-info.cc`: `fingerprint`, `isContentAddressed`,
//!   `checkSignatures` (content-addressed paths count as "infinitely"
//!   signed);
//! - `nix:src/libstore/keys.cc`: trusted keys are `trusted-public-keys` plus
//!   the public halves of `secret-key-files` (unreadable files skipped);
//! - `nix:src/libstore/local-store.cc` `pathInfoIsUntrusted`:
//!   `require-sigs && checkSignatures() == 0`.

use std::collections::BTreeMap;
use std::path::Path;

use ekabuild_core::{
    ContentAddressMethod, DrvOutput, HashFormat, Signature, StoreDir, UnkeyedRealisation,
    ValidPathInfo,
};
pub use ekacas::keys::{KeyError, PublicKey, SecretKey};
use tracing::{error, warn};

/// Error handling keys or fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigningError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("cannot calculate fingerprint of path '{0}' because its size is not known")]
    UnknownSize(String),
}

/// `signDetached` with `key`, as an [`ekabuild_core::Signature`]. The key
/// types live in [`ekacas::keys`] (shared with `CASSig` signing, which
/// `ekacas` must do without depending on ekabuild crates).
pub fn sign_detached(key: &SecretKey, data: &[u8]) -> Signature {
    let s = key.sign(data);
    Signature {
        key_name: s.key_name,
        sig: s.sig,
    }
}

/// `verifyDetached`: `sig` names `key` and verifies over `data`.
pub fn verify_detached(key: &PublicKey, data: &[u8], sig: &Signature) -> bool {
    sig.key_name == key.name && key.verify_anon(data, &sig.sig)
}

/// Trusted public keys by name (`PublicKeys`). The first key inserted
/// under a name wins, as upstream's `emplace`.
#[derive(Debug, Clone, Default)]
pub struct PublicKeys(BTreeMap<String, PublicKey>);

impl PublicKeys {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert unless a key of that name exists.
    pub fn insert(&mut self, key: PublicKey) {
        self.0.entry(key.name.clone()).or_insert(key);
    }

    pub fn get(&self, name: &str) -> Option<&PublicKey> {
        self.0.get(name)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `getDefaultPublicKeys`: `trusted-public-keys` (invalid ones warned
    /// about and skipped) plus the public halves of `secret-key-files`
    /// (unreadable files silently skipped, invalid ones warned about).
    pub fn from_settings<P: AsRef<Path>>(trusted: &[String], secret_key_files: &[P]) -> Self {
        let mut keys = Self::new();
        for s in trusted {
            match PublicKey::parse(s) {
                Ok(k) => keys.insert(k),
                Err(_) => {
                    let name = s.split(':').next().unwrap_or_default();
                    warn!("ignoring unsupported or invalid trusted public key '{name}'");
                }
            }
        }
        for f in secret_key_files {
            let f = f.as_ref();
            let Ok(contents) = std::fs::read_to_string(f) else {
                continue;
            };
            match SecretKey::parse(&contents).and_then(|k| k.to_public_key()) {
                Ok(k) => keys.insert(k),
                Err(_) => warn!(
                    "ignoring unsupported or invalid secret key file '{}'",
                    f.display()
                ),
            }
        }
        keys
    }

    /// `verifyDetached` against the set: the key named by the signature
    /// must exist and verify it.
    pub fn verify_detached(&self, data: &[u8], sig: &Signature) -> bool {
        self.get(&sig.key_name)
            .is_some_and(|k| k.verify_anon(data, &sig.sig))
    }
}

/// `ValidPathInfo::fingerprint`:
/// `1;<path>;<narHash nix32 with algo>;<narSize>;<refs as full paths, comma-separated>`.
pub fn fingerprint(store_dir: &StoreDir, info: &ValidPathInfo) -> Result<String, SigningError> {
    if info.info.nar_size == 0 {
        return Err(SigningError::UnknownSize(store_dir.display(&info.path)));
    }
    let refs: Vec<String> = info
        .info
        .references
        .iter()
        .map(|r| store_dir.display(r))
        .collect();
    Ok(format!(
        "1;{};{};{};{}",
        store_dir.display(&info.path),
        info.info.nar_hash.to_string_as(HashFormat::Nix32, true),
        info.info.nar_size,
        refs.join(",")
    ))
}

/// `ValidPathInfo::isContentAddressed`: the path has a CA whose path
/// (with the info's references) is the path itself.
pub fn is_content_addressed(store_dir: &StoreDir, info: &ValidPathInfo) -> bool {
    let Some(ca) = &info.info.ca else {
        return false;
    };
    let name = info.path.name();
    let res = if ca.method == ContentAddressMethod::Text {
        // Upstream asserts that a text path has no self-reference.
        !info.info.references.contains(&info.path)
            && store_dir
                .make_text_path(name, &ca.hash, &info.info.references, false)
                .is_ok_and(|p| p == info.path)
    } else {
        let mut others = info.info.references.clone();
        let self_ref = others.remove(&info.path);
        store_dir
            .make_fixed_output_path(name, ca.method, &ca.hash, &others, self_ref)
            .is_ok_and(|p| p == info.path)
    };
    if !res {
        // `printError`: a plain line at `lvlError` for the client being
        // served (`nix_verbosity`, see `ekabuild_gc::clientlog`).
        error!(
            nix_verbosity = 0u64,
            "warning: path '{}' claims to be content-addressed but isn't",
            store_dir.display(&info.path)
        );
    }
    res
}

/// `ValidPathInfo::checkSignatures`: the number of signatures by trusted
/// keys, or `usize::MAX` (`maxSigs`) for a content-addressed path.
pub fn check_signatures(store_dir: &StoreDir, info: &ValidPathInfo, keys: &PublicKeys) -> usize {
    if is_content_addressed(store_dir, info) {
        return usize::MAX;
    }
    let Ok(fp) = fingerprint(store_dir, info) else {
        return 0;
    };
    info.info
        .sigs
        .iter()
        .filter(|s| keys.verify_detached(fp.as_bytes(), s))
        .count()
}

/// `UnkeyedRealisation::checkSignatures`: the number of valid signatures
/// by trusted keys.
pub fn check_realisation_signatures(
    id: &DrvOutput,
    r: &UnkeyedRealisation,
    keys: &PublicKeys,
) -> usize {
    let fp = r.fingerprint(id);
    r.signatures
        .iter()
        .filter(|s| keys.verify_detached(fp.as_bytes(), s))
        .count()
}

/// `UnkeyedRealisation::sign`: add a signature by `key`.
pub fn sign_realisation(id: &DrvOutput, r: &mut UnkeyedRealisation, key: &SecretKey) {
    let fp = r.fingerprint(id);
    r.signatures.insert(sign_detached(key, fp.as_bytes()));
}

/// `ValidPathInfo::sign`: add a signature by `key`.
pub fn sign(
    store_dir: &StoreDir,
    info: &mut ValidPathInfo,
    key: &SecretKey,
) -> Result<(), SigningError> {
    let fp = fingerprint(store_dir, info)?;
    info.info.sigs.insert(sign_detached(key, fp.as_bytes()));
    Ok(())
}

/// The signature policy for imported paths.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    /// `require-sigs`.
    pub require_sigs: bool,
    /// `trusted-public-keys` ∪ public halves of `secret-key-files`.
    pub keys: PublicKeys,
}

impl TrustPolicy {
    /// `pathInfoIsUntrusted`.
    pub fn is_untrusted(&self, store_dir: &StoreDir, info: &ValidPathInfo) -> bool {
        self.require_sigs && check_signatures(store_dir, info, &self.keys) == 0
    }

    /// `realisationIsUntrusted`: `require-sigs` and no signature by a
    /// trusted key over the realisation's fingerprint
    /// (`nix:src/libstore/local-store.cc:1079-1082`).
    pub fn realisation_is_untrusted(&self, id: &DrvOutput, r: &UnkeyedRealisation) -> bool {
        self.require_sigs && check_realisation_signatures(id, r, &self.keys) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ekabuild_core::{ContentAddress, Hash, HashAlgo, StorePath, UnkeyedValidPathInfo};
    use std::collections::BTreeSet;

    fn key() -> SecretKey {
        SecretKey::from_seed("cache.example.org-1", &[7u8; 32])
    }

    fn info() -> ValidPathInfo {
        let mut i = UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, b"nar"));
        i.nar_size = 123;
        i.references = [
            StorePath::from_base_name("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar").unwrap(),
            StorePath::from_base_name("n5wkd9frr45pa74if5gpz9j7mifg27fh-foo").unwrap(),
        ]
        .into();
        ValidPathInfo {
            path: StorePath::from_base_name("n5wkd9frr45pa74if5gpz9j7mifg27fh-foo").unwrap(),
            info: i,
        }
    }

    #[test]
    fn fingerprint_format() {
        let d = StoreDir::default();
        let i = info();
        let h = i.info.nar_hash.to_string_as(HashFormat::Nix32, false);
        assert_eq!(
            fingerprint(&d, &i).unwrap(),
            format!(
                "1;/nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo;sha256:{h};123;\
                 /nix/store/g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar,\
                 /nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo"
            )
        );
        let mut j = i.clone();
        j.info.references.clear();
        assert!(fingerprint(&d, &j).unwrap().ends_with(";123;"));
        j.info.nar_size = 0;
        assert!(matches!(
            fingerprint(&d, &j),
            Err(SigningError::UnknownSize(_))
        ));
    }

    #[test]
    fn detached_wrappers() {
        let sk = key();
        let pk = sk.to_public_key().unwrap();
        let sig = sign_detached(&sk, b"data");
        assert_eq!(sig.key_name, "cache.example.org-1");
        assert!(verify_detached(&pk, b"data", &sig));
        assert!(!verify_detached(&pk, b"other", &sig));
        let renamed = Signature {
            key_name: "x".into(),
            ..sig
        };
        assert!(!verify_detached(&pk, b"data", &renamed));
        assert_eq!(PublicKey::parse("k:AAAA"), Err(KeyError::BadPublicKey));
    }

    #[test]
    fn sign_and_check() {
        let d = StoreDir::default();
        let sk = key();
        let mut keys = PublicKeys::new();
        keys.insert(sk.to_public_key().unwrap());
        let mut i = info();
        assert_eq!(check_signatures(&d, &i, &keys), 0);
        sign(&d, &mut i, &sk).unwrap();
        assert_eq!(check_signatures(&d, &i, &keys), 1);
        let policy = TrustPolicy {
            require_sigs: true,
            keys: keys.clone(),
        };
        assert!(!policy.is_untrusted(&d, &i));

        // Any change to the fingerprinted fields breaks it.
        let mut j = i.clone();
        j.info.nar_size += 1;
        assert_eq!(check_signatures(&d, &j, &keys), 0);
        assert!(policy.is_untrusted(&d, &j));
        let mut j = i.clone();
        j.info.references.clear();
        assert_eq!(check_signatures(&d, &j, &keys), 0);
        // Fields outside the fingerprint don't matter.
        let mut j = i.clone();
        j.info.deriver =
            Some(StorePath::from_base_name("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-x.drv").unwrap());
        assert_eq!(check_signatures(&d, &j, &keys), 1);

        // A signature by an unknown key, or a renamed one, doesn't count.
        let other = SecretKey::from_seed("other-1", &[9; 32]);
        let mut j = info();
        sign(&d, &mut j, &other).unwrap();
        assert_eq!(check_signatures(&d, &j, &keys), 0);
        let mut j = i.clone();
        let s = j.info.sigs.pop_first().unwrap();
        j.info.sigs.insert(Signature {
            key_name: "x".into(),
            ..s
        });
        assert_eq!(check_signatures(&d, &j, &keys), 0);
        // Truncated signature.
        let mut j = i.clone();
        let mut s = j.info.sigs.pop_first().unwrap();
        s.sig.truncate(10);
        j.info.sigs.insert(s);
        assert_eq!(check_signatures(&d, &j, &keys), 0);

        // require-sigs = false trusts anything.
        let lax = TrustPolicy {
            require_sigs: false,
            keys: PublicKeys::new(),
        };
        assert!(!lax.is_untrusted(&d, &info()));
    }

    #[test]
    fn content_addressed_needs_no_signature() {
        let d = StoreDir::default();
        let nar_hash = Hash::compute(HashAlgo::Sha256, b"some nar");
        let vpi = ValidPathInfo::make_from_ca(
            &d,
            "src",
            ContentAddressMethod::NixArchive,
            nar_hash.clone(),
            BTreeSet::new(),
            false,
            nar_hash,
        )
        .unwrap();
        let mut vpi = vpi;
        vpi.info.nar_size = 8;
        assert!(is_content_addressed(&d, &vpi));
        assert_eq!(check_signatures(&d, &vpi, &PublicKeys::new()), usize::MAX);
        // A CA claim that doesn't match the path is not CA.
        let mut bad = vpi.clone();
        bad.info.ca = Some(ContentAddress {
            method: ContentAddressMethod::NixArchive,
            hash: Hash::compute(HashAlgo::Sha256, b"other"),
        });
        assert!(!is_content_addressed(&d, &bad));
        assert_eq!(check_signatures(&d, &bad, &PublicKeys::new()), 0);
    }

    #[test]
    fn first_key_wins_and_secret_key_files() {
        let a = SecretKey::from_seed("k", &[1; 32]);
        let b = SecretKey::from_seed("k", &[2; 32]);
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sk");
        std::fs::write(&f, b.to_string_repr()).unwrap();
        let missing = dir.path().join("missing");
        let keys = PublicKeys::from_settings(
            &[a.to_public_key().unwrap().to_string_repr(), "bad".into()],
            &[f.clone(), missing],
        );
        assert_eq!(keys.len(), 1);
        assert_eq!(keys.get("k").unwrap(), &a.to_public_key().unwrap());
        let keys = PublicKeys::from_settings::<&Path>(&[], &[&f]);
        assert_eq!(keys.get("k").unwrap(), &b.to_public_key().unwrap());
    }
}
