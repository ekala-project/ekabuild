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

use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use ekabuild_core::signature::base64_decode_lenient;
use ekabuild_core::{
    ContentAddressMethod, DrvOutput, HashFormat, Signature, StoreDir, UnkeyedRealisation,
    ValidPathInfo,
};
use tracing::{error, warn};

/// `crypto_sign_SEEDBYTES`.
const SEED_BYTES: usize = 32;
/// `crypto_sign_PUBLICKEYBYTES`.
const PUBLIC_KEY_BYTES: usize = 32;
/// `crypto_sign_SECRETKEYBYTES`: seed followed by the public key.
const SECRET_KEY_BYTES: usize = SEED_BYTES + PUBLIC_KEY_BYTES;
/// `crypto_sign_BYTES`.
const SIGNATURE_BYTES: usize = 64;

/// Error handling keys or fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigningError {
    #[error("key is corrupt")]
    CorruptKey,
    #[error("public key is not valid")]
    BadPublicKey,
    #[error("secret key is not valid")]
    BadSecretKey,
    #[error("cannot calculate fingerprint of path '{0}' because its size is not known")]
    UnknownSize(String),
}

/// `parseColonBase64`: a non-empty name, `:`, non-empty Base64 data.
fn parse_colon_base64(s: &str) -> Result<(String, Vec<u8>), SigningError> {
    let (name, data) = s.split_once(':').ok_or(SigningError::CorruptKey)?;
    if name.is_empty() {
        return Err(SigningError::CorruptKey);
    }
    let bytes = base64_decode_lenient(data).map_err(|_| SigningError::CorruptKey)?;
    if data.is_empty() || bytes.is_empty() {
        return Err(SigningError::CorruptKey);
    }
    Ok((name.to_owned(), bytes))
}

fn base64(bytes: &[u8]) -> String {
    data_encoding::BASE64.encode(bytes)
}

/// An Ed25519 public key with its name (`PublicKey`).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub name: String,
    key: VerifyingKey,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.to_string_repr())
    }
}

impl PublicKey {
    /// Parse `<name>:<base64 of 32 bytes>`.
    pub fn parse(s: &str) -> Result<Self, SigningError> {
        let (name, bytes) = parse_colon_base64(s)?;
        let arr: [u8; PUBLIC_KEY_BYTES] =
            bytes.try_into().map_err(|_| SigningError::BadPublicKey)?;
        let key = VerifyingKey::from_bytes(&arr).map_err(|_| SigningError::BadPublicKey)?;
        Ok(Self { name, key })
    }

    /// The raw 32 key bytes.
    pub fn bytes(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.key.to_bytes()
    }

    /// `<name>:<base64>`.
    pub fn to_string_repr(&self) -> String {
        format!("{}:{}", self.name, base64(&self.key.to_bytes()))
    }

    /// `verifyDetached`: false if the key names differ.
    pub fn verify_detached(&self, data: &[u8], sig: &Signature) -> bool {
        sig.key_name == self.name && self.verify_detached_anon(data, sig)
    }

    /// `verifyDetachedAnon`. Upstream throws on a signature that is not 64
    /// bytes; here it simply does not verify.
    pub fn verify_detached_anon(&self, data: &[u8], sig: &Signature) -> bool {
        let Ok(arr) = <[u8; SIGNATURE_BYTES]>::try_from(sig.sig.as_slice()) else {
            return false;
        };
        let sig = ed25519_dalek::Signature::from_bytes(&arr);
        self.key.verify(data, &sig).is_ok()
    }
}

/// An Ed25519 secret key with its name (`SecretKey`).
#[derive(Clone)]
pub struct SecretKey {
    pub name: String,
    signing: SigningKey,
    /// The public half as stored in the key (upstream does not check that
    /// it matches the seed).
    public: [u8; PUBLIC_KEY_BYTES],
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey({}:<redacted>)", self.name)
    }
}

impl SecretKey {
    /// Parse `<name>:<base64 of seed ‖ public key>` (64 bytes).
    pub fn parse(s: &str) -> Result<Self, SigningError> {
        let (name, bytes) = parse_colon_base64(s)?;
        if bytes.len() != SECRET_KEY_BYTES {
            return Err(SigningError::BadSecretKey);
        }
        let mut seed = [0u8; SEED_BYTES];
        seed.copy_from_slice(&bytes[..SEED_BYTES]);
        let mut public = [0u8; PUBLIC_KEY_BYTES];
        public.copy_from_slice(&bytes[SEED_BYTES..]);
        Ok(Self {
            name,
            signing: SigningKey::from_bytes(&seed),
            public,
        })
    }

    /// A key from a 32-byte seed (what `nix key generate-secret` draws at
    /// random); the public half is derived.
    pub fn from_seed(name: &str, seed: &[u8; SEED_BYTES]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let public = signing.verifying_key().to_bytes();
        Self {
            name: name.to_owned(),
            signing,
            public,
        }
    }

    /// `<name>:<base64>` as written to a key file.
    pub fn to_string_repr(&self) -> String {
        let mut b = self.signing.to_bytes().to_vec();
        b.extend_from_slice(&self.public);
        format!("{}:{}", self.name, base64(&b))
    }

    /// `toPublicKey`: the stored public half.
    pub fn to_public_key(&self) -> Result<PublicKey, SigningError> {
        PublicKey::parse(&format!("{}:{}", self.name, base64(&self.public)))
    }

    /// `signDetached`.
    pub fn sign_detached(&self, data: &[u8]) -> Signature {
        Signature {
            key_name: self.name.clone(),
            sig: self.signing.sign(data).to_bytes().to_vec(),
        }
    }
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
            .is_some_and(|k| k.verify_detached_anon(data, sig))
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
        error!(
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
    r.signatures.insert(key.sign_detached(fp.as_bytes()));
}

/// `ValidPathInfo::sign`: add a signature by `key`.
pub fn sign(
    store_dir: &StoreDir,
    info: &mut ValidPathInfo,
    key: &SecretKey,
) -> Result<(), SigningError> {
    let fp = fingerprint(store_dir, info)?;
    info.info.sigs.insert(key.sign_detached(fp.as_bytes()));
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

    /// RFC 8032 §7.1 test 3, the vector upstream's `local_keys` test uses.
    #[test]
    fn rfc8032_vector() {
        let hex = data_encoding::HEXLOWER;
        let seed = hex
            .decode(b"833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42")
            .unwrap();
        let pk = hex
            .decode(b"ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
            .unwrap();
        let msg = hex
            .decode(
                b"ddaf35a193617abacc417349ae204131\
            12e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd\
            454d4423643ce80e2a9ac94fa54ca49f",
            )
            .unwrap();
        let expected = hex
            .decode(
                b"dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589\
                09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            )
            .unwrap();
        let mut sk_bytes = seed.clone();
        sk_bytes.extend_from_slice(&pk);
        let sk = SecretKey::parse(&format!("test:{}", base64(&sk_bytes))).unwrap();
        let sig = sk.sign_detached(&msg);
        assert_eq!(sig.key_name, "test");
        assert_eq!(sig.sig, expected);
        let pubk = sk.to_public_key().unwrap();
        assert_eq!(pubk.bytes().to_vec(), pk);
        assert!(pubk.verify_detached(&msg, &sig));
        // Round trip of the textual forms.
        assert_eq!(
            SecretKey::parse(&sk.to_string_repr())
                .unwrap()
                .to_string_repr(),
            sk.to_string_repr()
        );
        assert_eq!(PublicKey::parse(&pubk.to_string_repr()).unwrap(), pubk);
    }

    #[test]
    fn key_parse_errors() {
        assert!(PublicKey::parse("nocolon").is_err());
        assert!(PublicKey::parse(":AAAA").is_err());
        assert!(PublicKey::parse("k:").is_err());
        assert_eq!(PublicKey::parse("k:AAAA"), Err(SigningError::BadPublicKey));
        assert_eq!(
            SecretKey::parse(&format!("k:{}", base64(&[0; 32]))).err(),
            Some(SigningError::BadSecretKey)
        );
        assert!(
            PublicKey::parse("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")
                .is_ok()
        );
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
