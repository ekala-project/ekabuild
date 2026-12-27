//! The static HTTP layout of an ekacas cache v1: path functions, fixed
//! file contents and header values. Everything is a plain or `Range` GET
//! from any static host, S3/R2 or `file://`.
//!
//! ```text
//! nix-cache-info                  stock + "CASLayout: v1"
//! <hashpart>.narinfo              stock + CASRoot / CASManifest / CASSig
//! cas/v1/config.json              CONFIG_JSON
//! cas/v1/m/<hashpart>.ekm         manifest; Cache-Control: max-age=300
//! cas/v1/m2/<hashpart>.ekm        ekm.v2 manifest, complete (M7c)
//! cas/v1/m2/<hashpart>-<base hashpart>.ekm   ekm.v2 relative to a base
//! cas/v1/p/<blake3 hex>.ekbp      pack; immutable
//! cas/v1/r/<hashpart>.ekc         closure listing
//! ```
//!
//! Publication order: packs, then manifest, then NAR, then narinfo, then
//! listing, so a visible narinfo or manifest implies complete objects.

use crate::chunking::{CHUNK_AVG, CHUNK_MAX, CHUNK_MIN, CHUNK_THRESHOLD};
use crate::digest::Digest;
use crate::store_path::{StorePathError, is_hash_part};

/// The stock cache info file.
pub const NIX_CACHE_INFO: &str = "nix-cache-info";
/// `nix-cache-info` key advertising the CAS layout.
pub const CAS_LAYOUT_KEY: &str = "CASLayout";
/// The layout version this crate implements.
pub const CAS_LAYOUT_V1: &str = "v1";
/// narinfo key: the `CASRoot` text ([`crate::fingerprint::cas_root`]).
pub const NARINFO_CAS_ROOT: &str = "CASRoot";
/// narinfo key: the manifest path relative to the cache root.
pub const NARINFO_CAS_MANIFEST: &str = "CASManifest";
/// narinfo key: one `CASSig` (repeatable).
pub const NARINFO_CAS_SIG: &str = "CASSig";
/// narinfo key: the complete `ekm.v2` manifest's path (M7c).
pub const NARINFO_CAS_MANIFEST_V2: &str = "CASManifestV2";
/// `nix-cache-info` key listing the manifest versions every path of the
/// cache has (`v1 v2`, M7c). Absent: `v1` only.
pub const CAS_MANIFESTS_KEY: &str = "CASManifests";
/// The [`CAS_MANIFESTS_KEY`] value of a cache that publishes both.
pub const CAS_MANIFESTS_V1_V2: &str = "v1 v2";

/// Prefix of every ekacas v1 file.
pub const CAS_V1_PREFIX: &str = "cas/v1/";
/// The cache configuration file.
pub const CONFIG_PATH: &str = "cas/v1/config.json";
/// File extension of manifests.
pub const MANIFEST_EXT: &str = ".ekm";
/// File extension of published packs.
pub const PACK_EXT: &str = ".ekbp";
/// File extension of closure listings.
pub const LISTING_EXT: &str = ".ekc";

/// `Cache-Control` for manifests (they can be rewritten with new layouts).
pub const MANIFEST_CACHE_CONTROL: &str = "max-age=300";
/// `Cache-Control` for packs (content-named, immutable).
pub const PACK_CACHE_CONTROL: &str = "max-age=31536000, immutable";
/// Largest pack a client accepts as a full `200` reply to a `Range` GET.
pub const MAX_UNRANGED_PACK: u64 = 8 << 20;
/// Largest byte range a client requests in one GET.
pub const MAX_RANGE_RUN: u64 = 8 << 20;

/// The `cas/v1/config.json` of a cache written with this crate's chunker.
/// Byte-exact: publishers write exactly this.
pub fn config_json() -> String {
    format!(
        concat!(
            r#"{{"format":"ekacas-cache-v1","digest":"blake3","directory":"directory.v1","#,
            r#""blob_index":"blob.v1","pack":"EKBPACK1","#,
            r#""chunker":{{"algo":"fastcdc-v2020","min":{},"avg":{},"max":{},"threshold":{}}}}}"#,
            "\n"
        ),
        CHUNK_MIN, CHUNK_AVG, CHUNK_MAX, CHUNK_THRESHOLD
    )
}

fn check(hash_part: &str) -> Result<(), StorePathError> {
    if is_hash_part(hash_part) {
        Ok(())
    } else {
        Err(StorePathError::BadHashPart(hash_part.to_owned()))
    }
}

/// `<hashpart>.narinfo`.
pub fn narinfo_path(hash_part: &str) -> Result<String, StorePathError> {
    check(hash_part)?;
    Ok(format!("{hash_part}.narinfo"))
}

/// `cas/v1/m/<hashpart>.ekm`.
pub fn manifest_path(hash_part: &str) -> Result<String, StorePathError> {
    check(hash_part)?;
    Ok(format!("{CAS_V1_PREFIX}m/{hash_part}{MANIFEST_EXT}"))
}

/// `cas/v1/m2/<hashpart>.ekm`: the complete `ekm.v2` manifest.
pub fn manifest_v2_path(hash_part: &str) -> Result<String, StorePathError> {
    check(hash_part)?;
    Ok(format!("{CAS_V1_PREFIX}m2/{hash_part}{MANIFEST_EXT}"))
}

/// `cas/v1/m2/<hashpart>-<base hashpart>.ekm`: the `ekm.v2` manifest of
/// `hash_part` relative to base path `base`.
pub fn manifest_v2_based_path(hash_part: &str, base: &str) -> Result<String, StorePathError> {
    check(hash_part)?;
    check(base)?;
    Ok(format!(
        "{CAS_V1_PREFIX}m2/{hash_part}-{base}{MANIFEST_EXT}"
    ))
}

/// The hash part and (for a based one) the base hash part of an `ekm.v2`
/// manifest path, if `path` is exactly one.
pub fn parse_manifest_v2_path(path: &str) -> Option<(&str, Option<&str>)> {
    let s = strip(path, "m2/", MANIFEST_EXT)?;
    match s.split_once('-') {
        None => is_hash_part(s).then_some((s, None)),
        Some((h, b)) => (is_hash_part(h) && is_hash_part(b)).then_some((h, Some(b))),
    }
}

/// Whether a `nix-cache-info` [`CAS_MANIFESTS_KEY`] value lists `v2`.
pub fn lists_manifest_v2(value: &str) -> bool {
    value.split_ascii_whitespace().any(|v| v == "v2")
}

/// `cas/v1/r/<hashpart>.ekc`.
pub fn listing_path(hash_part: &str) -> Result<String, StorePathError> {
    check(hash_part)?;
    Ok(format!("{CAS_V1_PREFIX}r/{hash_part}{LISTING_EXT}"))
}

/// `cas/v1/p/<lowercase hex>.ekbp` for a pack named `name`.
pub fn pack_path(name: &Digest) -> String {
    format!("{CAS_V1_PREFIX}p/{}{PACK_EXT}", name.to_hex())
}

/// The name of a published pack: BLAKE3 of its bytes.
pub fn pack_name(pack: &[u8]) -> Digest {
    Digest::of(pack)
}

fn strip<'a>(path: &'a str, dir: &str, ext: &str) -> Option<&'a str> {
    path.strip_prefix(CAS_V1_PREFIX)?
        .strip_prefix(dir)?
        .strip_suffix(ext)
}

/// The hash part of a manifest path, if `path` is exactly one.
pub fn parse_manifest_path(path: &str) -> Option<&str> {
    strip(path, "m/", MANIFEST_EXT).filter(|h| is_hash_part(h))
}

/// The hash part of a listing path, if `path` is exactly one.
pub fn parse_listing_path(path: &str) -> Option<&str> {
    strip(path, "r/", LISTING_EXT).filter(|h| is_hash_part(h))
}

/// The hash part of a narinfo path, if `path` is exactly one.
pub fn parse_narinfo_path(path: &str) -> Option<&str> {
    path.strip_suffix(".narinfo").filter(|h| is_hash_part(h))
}

/// The pack name of a pack path, if `path` is exactly one (lowercase hex).
pub fn parse_pack_path(path: &str) -> Option<Digest> {
    let hex = strip(path, "p/", PACK_EXT)?;
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Digest::from_hex(hex).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "n5wkd9frr45pa74if5gpz9j7mifg27fh";

    #[test]
    fn paths_round_trip() {
        assert_eq!(manifest_path(H).unwrap(), format!("cas/v1/m/{H}.ekm"));
        assert_eq!(listing_path(H).unwrap(), format!("cas/v1/r/{H}.ekc"));
        assert_eq!(narinfo_path(H).unwrap(), format!("{H}.narinfo"));
        assert_eq!(parse_manifest_path(&manifest_path(H).unwrap()), Some(H));
        assert_eq!(parse_listing_path(&listing_path(H).unwrap()), Some(H));
        assert_eq!(parse_narinfo_path(&narinfo_path(H).unwrap()), Some(H));
        let d = Digest::of(b"pack");
        assert_eq!(parse_pack_path(&pack_path(&d)), Some(d));
        assert!(manifest_path("e5wkd9frr45pa74if5gpz9j7mifg27fh").is_err());
        assert!(manifest_path("short").is_err());
        assert_eq!(parse_manifest_path(&format!("cas/v1/m/{H}.ekc")), None);
        assert_eq!(parse_manifest_path(&format!("/cas/v1/m/{H}.ekm")), None);
        const B: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q";
        assert_eq!(manifest_v2_path(H).unwrap(), format!("cas/v1/m2/{H}.ekm"));
        assert_eq!(
            manifest_v2_based_path(H, B).unwrap(),
            format!("cas/v1/m2/{H}-{B}.ekm")
        );
        assert_eq!(
            parse_manifest_v2_path(&manifest_v2_path(H).unwrap()),
            Some((H, None))
        );
        assert_eq!(
            parse_manifest_v2_path(&manifest_v2_based_path(H, B).unwrap()),
            Some((H, Some(B)))
        );
        assert_eq!(
            parse_manifest_v2_path(&format!("cas/v1/m2/{H}-x.ekm")),
            None
        );
        assert!(lists_manifest_v2("v1 v2") && !lists_manifest_v2("v1"));
        let upper = pack_path(&d).replace('a', "A");
        assert_eq!(parse_pack_path(&upper), None);
    }
}
