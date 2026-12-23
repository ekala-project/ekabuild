//! Signature checks: `trusted-public-keys` and ed25519 verification of
//! path-info and realisation fingerprints.
//!
//! Upstream: `nix:src/libutil/signature/local-keys.cc` (`verifyDetached`,
//! `PublicKey`), `nix:src/libstore/path-info.cc` (`fingerprint`,
//! `checkSignatures`, `isContentAddressed`), `nix:src/libstore/realisation.cc`.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::signature::base64_decode_lenient;
use ekabuild_core::{
    DrvOutput, HashFormat, Signature, StoreDir, UnkeyedRealisation, ValidPathInfo,
};

/// Parsed `trusted-public-keys`: key name to key. Malformed entries are
/// skipped (upstream throws when the setting is used; skipping only ever
/// makes fewer signatures valid).
#[derive(Debug, Clone, Default)]
pub(crate) struct PublicKeys(BTreeMap<String, VerifyingKey>);

impl PublicKeys {
    pub(crate) fn parse(entries: &[String]) -> Self {
        let mut keys = BTreeMap::new();
        for e in entries {
            let Some((name, data)) = e.split_once(':') else {
                continue;
            };
            let Ok(raw) = base64_decode_lenient(data) else {
                continue;
            };
            let Ok(bytes) = <[u8; 32]>::try_from(raw.as_slice()) else {
                continue;
            };
            if let Ok(k) = VerifyingKey::from_bytes(&bytes) {
                keys.insert(name.to_owned(), k);
            }
        }
        Self(keys)
    }

    /// `verifyDetached`: the signature's key is trusted and the signature
    /// over `data` is valid.
    pub(crate) fn verify(&self, data: &str, sig: &Signature) -> bool {
        let Some(key) = self.0.get(&sig.key_name) else {
            return false;
        };
        let Ok(bytes) = <[u8; 64]>::try_from(sig.sig.as_slice()) else {
            return false;
        };
        key.verify(data.as_bytes(), &EdSignature::from_bytes(&bytes))
            .is_ok()
    }
}

/// `ValidPathInfo::fingerprint`: `1;<path>;<narHash nix32>;<narSize>;<refs>`.
pub(crate) fn fingerprint(store_dir: &StoreDir, info: &ValidPathInfo) -> String {
    let refs: Vec<String> = info
        .info
        .references
        .iter()
        .map(|r| store_dir.display(r))
        .collect();
    format!(
        "1;{};{};{};{}",
        store_dir.display(&info.path),
        info.info.nar_hash.to_string_as(HashFormat::Nix32, true),
        info.info.nar_size,
        refs.join(",")
    )
}

/// `ValidPathInfo::isContentAddressed`: the path is what its content
/// address (with its references) says.
pub(crate) fn is_content_addressed(store_dir: &StoreDir, info: &ValidPathInfo) -> bool {
    let Some(ca) = &info.info.ca else {
        return false;
    };
    let self_ref =
        ca.method != ContentAddressMethod::Text && info.info.references.contains(&info.path);
    let mut others = info.info.references.clone();
    others.remove(&info.path);
    store_dir
        .make_fixed_output_path(info.path.name(), ca.method, &ca.hash, &others, self_ref)
        .is_ok_and(|p| p == info.path)
}

/// `checkSignatures(...) >= 1`, as `pathInfoIsUntrusted` uses it: a
/// content-addressed path needs no signature.
pub(crate) fn path_info_is_trusted(
    store_dir: &StoreDir,
    keys: &PublicKeys,
    info: &ValidPathInfo,
) -> bool {
    if is_content_addressed(store_dir, info) {
        return true;
    }
    if info.info.nar_size == 0 {
        return false;
    }
    let fp = fingerprint(store_dir, info);
    info.info.sigs.iter().any(|s| keys.verify(&fp, s))
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `UnkeyedRealisation::fingerprint`: the realisation's JSON without
/// signatures, keys sorted (nlohmann's default `dump()`).
pub(crate) fn realisation_fingerprint(id: &DrvOutput, r: &UnkeyedRealisation) -> String {
    format!(
        "{{\"key\":{{\"drvPath\":{},\"outputName\":{}}},\"value\":{{\"outPath\":{}}}}}",
        json_string(id.drv_path.base_name()),
        json_string(&id.output_name),
        json_string(r.out_path.base_name()),
    )
}

/// `checkSignatures(...) >= 1` for a realisation.
pub(crate) fn realisation_is_trusted(
    keys: &PublicKeys,
    id: &DrvOutput,
    r: &UnkeyedRealisation,
) -> bool {
    let fp = realisation_fingerprint(id, r);
    r.signatures.iter().any(|s| keys.verify(&fp, s))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ekabuild_core::{Hash, HashAlgo, StorePath, UnkeyedValidPathInfo};

    #[test]
    fn verifies_path_signatures() {
        let dir = StoreDir::new("/nix/store");
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = data_encoding::BASE64.encode(sk.verifying_key().as_bytes());
        let keys = PublicKeys::parse(&[format!("test-1:{pk}"), "garbage".into()]);
        let mut info = ValidPathInfo {
            path: StorePath::from_base_name("00000000000000000000000000000000-foo").unwrap(),
            info: UnkeyedValidPathInfo::new(Hash::compute(HashAlgo::Sha256, b"x")),
        };
        info.info.nar_size = 120;
        assert!(!path_info_is_trusted(&dir, &keys, &info));
        let fp = fingerprint(&dir, &info);
        assert!(fp.starts_with("1;/nix/store/00000000000000000000000000000000-foo;sha256:"));
        assert!(fp.ends_with(";120;"));
        let sig = sk.sign(fp.as_bytes());
        info.info.sigs.insert(Signature {
            key_name: "test-1".into(),
            sig: sig.to_bytes().to_vec(),
        });
        assert!(path_info_is_trusted(&dir, &keys, &info));
        info.info.sigs = [Signature {
            key_name: "other".into(),
            sig: sig.to_bytes().to_vec(),
        }]
        .into();
        assert!(!path_info_is_trusted(&dir, &keys, &info));
    }

    #[test]
    fn realisation_fingerprint_matches_upstream_json() {
        let id = DrvOutput {
            drv_path: StorePath::from_base_name("00000000000000000000000000000000-foo.drv")
                .unwrap(),
            output_name: "out".into(),
        };
        let r = UnkeyedRealisation::new(
            StorePath::from_base_name("11111111111111111111111111111111-foo").unwrap(),
        );
        assert_eq!(
            realisation_fingerprint(&id, &r),
            r#"{"key":{"drvPath":"00000000000000000000000000000000-foo.drv","outputName":"out"},"value":{"outPath":"11111111111111111111111111111111-foo"}}"#
        );
    }
}
