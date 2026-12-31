//! `.narinfo` files: parsing and serialisation.
//!
//! Mirrors upstream `nix:src/libstore/nar-info.cc` (`NarInfo::NarInfo`,
//! `NarInfo::to_string`) and the format notes in
//! `nix:doc/manual/source/protocols/binary-cache/narinfo.md`.
//!
//! Parsing quirks kept from upstream:
//! - a line is `<name>` up to the first `:`, then **one skipped byte**
//!   (normally a space), then the value up to `\n`; the last line needs a
//!   `\n` too;
//! - unknown field names are ignored (kept in [`NarInfo::extra`] here, for
//!   extensions such as the CAS fields of `research/substitution-protocol.md`,
//!   but never serialised);
//! - a missing or empty `Compression` means `bzip2`;
//! - `Deriver: unknown-deriver` means no deriver;
//! - `StorePath`, `NarHash`, `URL` and a non-zero `NarSize` are required.
//!
//! Determinate Nix adds a `Provenance: <json>` line (`det:src/libstore/nar-info.cc:94,143`;
//! [`NarInfo::provenance`]): parsed and written here, never part of the
//! signed fingerprint. Upstream ignores it as an unknown field.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use ekabuild_core::content_address::ContentAddressError;
use ekabuild_core::signature::SignatureError;
use ekabuild_core::store_path::StorePathError;
use ekabuild_core::{
    ContentAddress, Hash, HashFormat, Signature, StoreDir, StorePath, UnkeyedValidPathInfo,
    ValidPathInfo,
};

use crate::compression::Compression;

/// File name of the narinfo for `path` in a binary cache (`narInfoFileFor`).
pub fn narinfo_file_for(path: &StorePath) -> String {
    format!("{}.narinfo", path.hash_part())
}

/// A parsed `.narinfo`: path metadata plus where and how the NAR is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarInfo {
    pub path: StorePath,
    /// Location of the (compressed) NAR, relative to the cache root (or an
    /// absolute URL).
    pub url: String,
    pub compression: Compression,
    /// Hash of the file at `url` (`FileHash`).
    pub file_hash: Option<Hash>,
    /// Size of the file at `url` (`FileSize`); 0 means unknown.
    pub file_size: u64,
    pub nar_hash: Hash,
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    pub deriver: Option<StorePath>,
    pub sigs: BTreeSet<Signature>,
    pub ca: Option<ContentAddress>,
    /// Determinate Nix's `Provenance` (unsigned JSON,
    /// `ekabuild_core::provenance`); written after `CA`. A value that is
    /// not JSON is ignored, as metadata never makes a narinfo unusable.
    pub provenance: Option<String>,
    /// Fields upstream ignores, in file order. Not serialised.
    pub extra: Vec<(String, String)>,
}

/// Error parsing a narinfo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NarInfoError {
    /// Upstream's `NAR info file '%1%' is corrupt: %2%`; `reason` already
    /// carries the ` at line N` suffix where upstream adds it.
    #[error("NAR info file '{whence}' is corrupt: {reason}")]
    Corrupt { whence: String, reason: String },
    #[error("NAR info file '{whence}': {source}")]
    StorePath {
        whence: String,
        #[source]
        source: StorePathError,
    },
    #[error("NAR info file '{whence}': {source}")]
    Signature {
        whence: String,
        #[source]
        source: SignatureError,
    },
    #[error("NAR info file '{whence}': {source}")]
    ContentAddress {
        whence: String,
        #[source]
        source: ContentAddressError,
    },
}

/// `string2Int<uint64_t>`: digits with an optional `+`, nothing else.
fn parse_u64(s: &str) -> Option<u64> {
    if s.starts_with('-') {
        return None;
    }
    s.parse().ok()
}

impl NarInfo {
    /// Parse a narinfo. `whence` names the file in error messages.
    pub fn parse(store_dir: &StoreDir, s: &str, whence: &str) -> Result<Self, NarInfoError> {
        let corrupt = |reason: &str, line: usize| NarInfoError::Corrupt {
            whence: whence.to_owned(),
            reason: if line > 0 {
                format!("{reason} at line {line}")
            } else {
                reason.to_owned()
            },
        };
        let sp = |source| NarInfoError::StorePath {
            whence: whence.to_owned(),
            source,
        };

        let mut path = None;
        let mut url = String::new();
        let mut compression = None;
        let mut file_hash = None;
        let mut file_size = 0;
        let mut nar_hash = None;
        let mut nar_size = 0;
        let mut references = BTreeSet::new();
        let mut deriver = None;
        let mut sigs = BTreeSet::new();
        let mut ca: Option<ContentAddress> = None;
        let mut provenance = None;
        let mut extra = Vec::new();

        let bytes = s.as_bytes();
        let mut pos = 0;
        let mut line = 1;
        while pos < bytes.len() {
            let colon = memchr(b':', &bytes[pos..])
                .map(|i| pos + i)
                .ok_or_else(|| corrupt("expecting ':'", line))?;
            let name = &s[pos..colon];
            // Upstream searches from `colon + 2` and takes the value from
            // there, without looking at the byte in between.
            let vstart = colon + 2;
            let eol = bytes
                .get(vstart..)
                .and_then(|rest| memchr(b'\n', rest))
                .map(|i| vstart + i)
                .ok_or_else(|| corrupt("expecting '\\n'", line))?;
            let value = s
                .get(vstart..eol)
                .ok_or_else(|| corrupt("expecting '\\n'", line))?;

            match name {
                "StorePath" => path = Some(store_dir.parse_path(value).map_err(sp)?),
                "URL" => url = value.to_owned(),
                "Compression" => {
                    compression = Some(if value.is_empty() {
                        Compression::Bzip2
                    } else {
                        Compression::parse(value)
                            .map_err(|_| corrupt("invalid Compression", line))?
                    })
                }
                "FileHash" => {
                    file_hash = Some(
                        Hash::parse_any_prefixed(value).map_err(|_| corrupt("bad hash", line))?,
                    )
                }
                "FileSize" => {
                    file_size = parse_u64(value).ok_or_else(|| corrupt("invalid FileSize", line))?
                }
                "NarHash" => {
                    nar_hash = Some(
                        Hash::parse_any_prefixed(value).map_err(|_| corrupt("bad hash", line))?,
                    )
                }
                "NarSize" => {
                    nar_size = parse_u64(value).ok_or_else(|| corrupt("invalid NarSize", line))?
                }
                "References" => {
                    if !references.is_empty() {
                        return Err(corrupt("extra References", line));
                    }
                    for r in value.split(' ').filter(|r| !r.is_empty()) {
                        references.insert(StorePath::from_base_name(r).map_err(sp)?);
                    }
                }
                "Deriver" => {
                    if value != "unknown-deriver" {
                        deriver = Some(StorePath::from_base_name(value).map_err(sp)?);
                    }
                }
                "Sig" => {
                    sigs.insert(Signature::parse(value).map_err(|source| {
                        NarInfoError::Signature {
                            whence: whence.to_owned(),
                            source,
                        }
                    })?);
                }
                "CA" => {
                    if ca.is_some() {
                        return Err(corrupt("extra CA", line));
                    }
                    ca = ContentAddress::parse_opt(value).map_err(|source| {
                        NarInfoError::ContentAddress {
                            whence: whence.to_owned(),
                            source,
                        }
                    })?;
                }
                "Provenance" => {
                    provenance = ekabuild_core::provenance::parse_wire(value).ok().flatten();
                }
                _ => extra.push((name.to_owned(), value.to_owned())),
            }

            pos = eol + 1;
            line += 1;
        }

        let (Some(path), Some(nar_hash)) = (path.clone(), nar_hash.clone()) else {
            return Err(corrupt(
                if path.is_none() {
                    "StorePath missing"
                } else {
                    "NarHash missing"
                },
                0,
            ));
        };
        if url.is_empty() {
            return Err(corrupt("URL missing", 0));
        }
        if nar_size == 0 {
            return Err(corrupt("NarSize missing or zero", 0));
        }

        Ok(Self {
            path,
            url,
            compression: compression.unwrap_or(Compression::Bzip2),
            file_hash,
            file_size,
            nar_hash,
            nar_size,
            references,
            deriver,
            sigs,
            ca,
            provenance,
            extra,
        })
    }

    /// Serialise as upstream `NarInfo::to_string`. Hashes are printed in
    /// nix32 with their algorithm (upstream asserts SHA-256).
    pub fn to_string(&self, store_dir: &StoreDir) -> String {
        let mut res = String::new();
        // Writing to a String cannot fail.
        let _ = writeln!(res, "StorePath: {}", store_dir.display(&self.path));
        let _ = writeln!(res, "URL: {}", self.url);
        let _ = writeln!(res, "Compression: {}", self.compression);
        if let Some(h) = &self.file_hash {
            let _ = writeln!(res, "FileHash: {}", h.to_string_as(HashFormat::Nix32, true));
        }
        if self.file_size != 0 {
            let _ = writeln!(res, "FileSize: {}", self.file_size);
        }
        let _ = writeln!(
            res,
            "NarHash: {}",
            self.nar_hash.to_string_as(HashFormat::Nix32, true)
        );
        let _ = writeln!(res, "NarSize: {}", self.nar_size);
        let refs: Vec<&str> = self.references.iter().map(StorePath::base_name).collect();
        let _ = writeln!(res, "References: {}", refs.join(" "));
        if let Some(d) = &self.deriver {
            let _ = writeln!(res, "Deriver: {}", d.base_name());
        }
        for sig in &self.sigs {
            let _ = writeln!(res, "Sig: {sig}");
        }
        if let Some(ca) = &self.ca {
            let _ = writeln!(res, "CA: {ca}");
        }
        // A provenance with a newline would end the line early; JSON
        // written by `serde_json` (or `nlohmann::json::dump`) has none.
        if let Some(p) = self.provenance.as_deref().filter(|p| !p.contains('\n')) {
            let _ = writeln!(res, "Provenance: {p}");
        }
        res
    }

    /// The path metadata (`ValidPathInfo`) this narinfo describes.
    /// `registration_time` is 0 and `ultimate` false, as for any copy.
    pub fn to_path_info(&self) -> ValidPathInfo {
        let mut info = UnkeyedValidPathInfo::new(self.nar_hash.clone());
        info.nar_size = self.nar_size;
        info.references = self.references.clone();
        info.deriver = self.deriver.clone();
        info.sigs = self.sigs.clone();
        info.ca = self.ca.clone();
        info.provenance = self.provenance.clone();
        ValidPathInfo {
            path: self.path.clone(),
            info,
        }
    }

    /// A narinfo for `info` stored at `url` (e.g. to publish a path).
    pub fn from_path_info(info: &ValidPathInfo, url: String, compression: Compression) -> Self {
        Self {
            path: info.path.clone(),
            url,
            compression,
            file_hash: None,
            file_size: 0,
            nar_hash: info.info.nar_hash.clone(),
            nar_size: info.info.nar_size,
            references: info.info.references.clone(),
            deriver: info.info.deriver.clone(),
            sigs: info.info.sigs.clone(),
            ca: info.info.ca.clone(),
            provenance: info.info.provenance.clone(),
            extra: Vec::new(),
        }
    }
}

fn memchr(needle: u8, hay: &[u8]) -> Option<usize> {
    hay.iter().position(|&b| b == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "StorePath: /nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo
URL: nar/1w1fff338fvdw53sqgamddn1b2xgds473pv6y13gizdbqjv4i5p3.nar.xz
Compression: xz
FileHash: sha256:09ymwqf5i9q7d4dm7x4pjjcqqj0qrcp5lnznbh42gfsci5hcbqqm
FileSize: 4029176
NarHash: sha256:09ymwqf5i9q7d4dm7x4pjjcqqj0qrcp5lnznbh42gfsci5hcbqqm
NarSize: 34878
References: g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar n5wkd9frr45pa74if5gpz9j7mifg27fh-foo
Deriver: g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-bar.drv
Sig: asdf:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
Sig: qwer:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
CA: fixed:r:sha256:1lr187v6dck1rjh2j6svpikcfz53wyl3qrlcbb405zlh13x0khhh
";

    fn dir() -> StoreDir {
        StoreDir::default()
    }

    fn parse(s: &str) -> Result<NarInfo, NarInfoError> {
        NarInfo::parse(&dir(), s, "x.narinfo")
    }

    fn reason(s: &str) -> String {
        match parse(s) {
            Err(NarInfoError::Corrupt { reason, .. }) => reason,
            other => panic!("expected corrupt, got {other:?}"),
        }
    }

    #[test]
    fn round_trip() {
        let ni = parse(EXAMPLE).unwrap();
        assert_eq!(ni.compression, Compression::Xz);
        assert_eq!(ni.file_size, 4029176);
        assert_eq!(ni.nar_size, 34878);
        assert_eq!(ni.references.len(), 2);
        assert_eq!(ni.sigs.len(), 2);
        assert!(ni.ca.is_some());
        assert_eq!(ni.to_string(&dir()), EXAMPLE);
    }

    /// Determinate's `Provenance` line: parsed, written after `CA`, not
    /// JSON is ignored, and it is not one of the `extra` fields.
    #[test]
    fn provenance_line() {
        let p = r#"{"from":"https://c","next":null,"type":"copied"}"#;
        let s = format!("{EXAMPLE}Provenance: {p}\n");
        let ni = parse(&s).unwrap();
        assert_eq!(ni.provenance.as_deref(), Some(p));
        assert!(ni.extra.is_empty());
        assert_eq!(ni.to_string(&dir()), s);
        assert_eq!(ni.to_path_info().info.provenance.as_deref(), Some(p));
        let bad = parse(&format!("{EXAMPLE}Provenance: {{nope\n")).unwrap();
        assert_eq!(bad.provenance, None);
        assert_eq!(bad.to_string(&dir()), EXAMPLE);
    }

    #[test]
    fn defaults_and_unknown_fields() {
        let s = "StorePath: /nix/store/n5wkd9frr45pa74if5gpz9j7mifg27fh-foo
URL: nar/x.nar
NarHash: sha256:09ymwqf5i9q7d4dm7x4pjjcqqj0qrcp5lnznbh42gfsci5hcbqqm
NarSize: 1
References:\x20
Deriver: unknown-deriver
CASRoot: blake3-abc
System: x86_64-linux
";
        let ni = parse(s).unwrap();
        assert_eq!(ni.compression, Compression::Bzip2);
        assert!(ni.deriver.is_none() && ni.references.is_empty() && ni.file_hash.is_none());
        assert_eq!(ni.extra.len(), 2);
        assert_eq!(ni.extra[0], ("CASRoot".into(), "blake3-abc".into()));
        let out = ni.to_string(&dir());
        assert!(out.contains("Compression: bzip2\n") && !out.contains("CASRoot"));
        // Empty Compression is bzip2 as well.
        let s2 = s.replace("URL: nar/x.nar\n", "URL: nar/x.nar\nCompression: \n");
        assert_eq!(parse(&s2).unwrap().compression, Compression::Bzip2);
    }

    #[test]
    fn errors() {
        let base = EXAMPLE;
        assert_eq!(reason("garbage"), "expecting ':' at line 1");
        assert_eq!(reason("StorePath: x"), "expecting '\\n' at line 1");
        assert_eq!(reason("A:"), "expecting '\\n' at line 1");
        assert_eq!(
            reason(&base.replace("Compression: xz", "Compression: lzx")),
            "invalid Compression at line 3"
        );
        assert_eq!(
            reason(&base.replace("FileSize: 4029176", "FileSize: -1")),
            "invalid FileSize at line 5"
        );
        assert_eq!(
            reason(&base.replace("NarSize: 34878", "NarSize: 1 ")),
            "invalid NarSize at line 7"
        );
        assert_eq!(
            reason(&base.replace("NarHash: sha256:09", "NarHash: sha256:0")),
            "bad hash at line 6"
        );
        assert_eq!(
            reason(&format!("{base}References: \n")),
            "extra References at line 13"
        );
        assert_eq!(reason(&format!("{base}CA: \n")), "extra CA at line 13");
        let drop = |field: &str| -> String {
            base.lines()
                .filter(|l| !l.starts_with(field))
                .map(|l| format!("{l}\n"))
                .collect()
        };
        assert_eq!(reason(&drop("StorePath")), "StorePath missing");
        assert_eq!(reason(&drop("NarHash")), "NarHash missing");
        assert_eq!(reason(&drop("URL")), "URL missing");
        assert_eq!(reason(&drop("NarSize")), "NarSize missing or zero");
        assert_eq!(
            reason(&base.replace("NarSize: 34878", "NarSize: 0")),
            "NarSize missing or zero"
        );
        assert!(matches!(
            parse(&base.replace("/nix/store/n5", "/gnu/store/n5")),
            Err(NarInfoError::StorePath { .. })
        ));
        assert!(matches!(
            parse(&base.replace("Sig: asdf:", "Sig: asdf")),
            Err(NarInfoError::Signature { .. })
        ));
        assert!(matches!(
            parse(&base.replace("CA: fixed:r:", "CA: fixed:q:")),
            Err(NarInfoError::ContentAddress { .. })
        ));
        assert!(matches!(
            parse(&base.replace("References: g1w7", "References: g1w")),
            Err(NarInfoError::StorePath { .. })
        ));
    }

    #[test]
    fn value_starts_two_bytes_after_colon() {
        // Upstream skips exactly one byte after ':' whatever it is.
        let s = EXAMPLE.replace("URL: nar/", "URL:Xnar/");
        assert!(parse(&s).unwrap().url.starts_with("nar/"));
        // An empty file is missing everything.
        assert_eq!(reason(""), "StorePath missing");
    }

    #[test]
    fn plus_sign_sizes_are_accepted_like_lexical_cast() {
        let s = EXAMPLE.replace("NarSize: 34878", "NarSize: +34878");
        assert_eq!(parse(&s).unwrap().nar_size, 34878);
    }
}
