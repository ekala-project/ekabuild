//! Delta packs pushed to the HTTP cache endpoint (`cache_http.rs`, M7c
//! WP10, concern 160 (a)): `PUT cas/v1/push/delta-pack` with a published
//! delta pack (`crates/ekacas/FORMATS.md` §7: pack id 0, `delta.v1`
//! records only), as `ekabuild push --delta-base` writes for a directory
//! cache.
//!
//! The local store never holds a delta (they are kind 4, which every
//! store reader rejects), so delta packs are kept as files beside it,
//! `<state dir>/delta-packs/<blake3 hex>.ekbp`, written atomically after
//! every record verified. An in-memory index (rebuilt from the directory
//! at start) maps each target blob to its deltas; the endpoint lists them
//! in the manifests it serves (`LayoutSource::with_deltas`) and serves the
//! packs at `cas/v1/d/<hex>.ekbp`, by `Range` of whole records only.
//!
//! Deltas are hints, like manifests' layouts: a client verifies each
//! output against the target digest. Pushing needs the push token. Delta
//! packs are not garbage-collected with the paths they serve (concern
//! log).

use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use ekabuild_subst::cas::local::{DeltaSource, PathPack};
use ekacas::{BlobDigest, Digest, Location};

/// URL prefix of served delta packs.
pub(crate) const DELTA_PACK_PREFIX: &str = "cas/v1/d/";

const EXT: &str = ".ekbp";

#[derive(Debug, Default)]
struct Index {
    by_target: HashMap<BlobDigest, Vec<(BlobDigest, Location)>>,
    /// Pack name (hex) → its records as `(offset, len)`, sorted.
    packs: HashMap<String, Arc<[(u64, u64)]>>,
}

impl Index {
    fn add(&mut self, hex: &str, deltas: &[(ekacas::Delta, u64, u32)]) {
        let url: Arc<str> = Arc::from(format!("{DELTA_PACK_PREFIX}{hex}{EXT}"));
        let mut recs = Vec::with_capacity(deltas.len());
        for (d, off, len) in deltas {
            recs.push((*off, u64::from(*len)));
            let v = self.by_target.entry(d.target()).or_default();
            v.retain(|(b, _)| *b != d.base());
            v.push((
                d.base(),
                Location {
                    pack: url.clone(),
                    offset: *off,
                    record_len: *len,
                },
            ));
        }
        recs.sort_unstable();
        self.packs.insert(hex.to_owned(), Arc::from(recs));
    }
}

/// The delta packs of one served store.
#[derive(Debug)]
pub(crate) struct DeltaPacks {
    dir: PathBuf,
    index: RwLock<Index>,
}

impl DeltaPacks {
    /// Opens (creating) `dir` and indexes the packs in it; invalid files
    /// are skipped with a warning.
    pub(crate) fn open(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut index = Index::default();
        for e in std::fs::read_dir(dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(hex) = name.strip_suffix(EXT).filter(|h| is_hex(h)) else {
                continue;
            };
            let bytes = std::fs::read(e.path())?;
            match ekacas::delta::parse_delta_pack(&bytes) {
                Ok(d) if Digest::of(&bytes).to_hex() == hex => index.add(hex, &d),
                Ok(_) => tracing::warn!("delta pack '{}' is not named by its digest", name),
                Err(e) => tracing::warn!("delta pack '{name}': {e}"),
            }
        }
        Ok(Self {
            dir: dir.to_owned(),
            index: RwLock::new(index),
        })
    }

    /// Verifies and keeps one pushed delta pack; returns its URL.
    pub(crate) fn ingest(&self, body: &[u8]) -> Result<String, String> {
        let deltas = ekacas::delta::parse_delta_pack(body).map_err(|e| e.to_string())?;
        if deltas.is_empty() {
            return Err("the delta pack is empty".into());
        }
        let hex = Digest::of(body).to_hex();
        let file = self.dir.join(format!("{hex}{EXT}"));
        if !file.exists() {
            let tmp = self.dir.join(format!(".{hex}.tmp"));
            let write = || -> io::Result<()> {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(body)?;
                f.sync_all()?;
                std::fs::rename(&tmp, &file)?;
                std::fs::File::open(&self.dir)?.sync_all()
            };
            write().map_err(|e| format!("storing the delta pack: {e}"))?;
        }
        self.index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .add(&hex, &deltas);
        Ok(format!("{DELTA_PACK_PREFIX}{hex}{EXT}"))
    }

    /// The pack served at `rel` (`cas/v1/d/<hex>.ekbp`), if known.
    pub(crate) fn pack(&self, rel: &str) -> Option<PathPack> {
        let hex = rel.strip_prefix(DELTA_PACK_PREFIX)?.strip_suffix(EXT)?;
        let records = self
            .index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .packs
            .get(hex)?
            .clone();
        Some(PathPack {
            file: self.dir.join(format!("{hex}{EXT}")),
            records,
        })
    }
}

impl DeltaSource for DeltaPacks {
    fn deltas_for(&self, targets: &[BlobDigest]) -> Vec<(BlobDigest, BlobDigest, Location)> {
        let index = self.index.read().unwrap_or_else(PoisonError::into_inner);
        targets
            .iter()
            .filter_map(|t| index.by_target.get(t).map(|v| (t, v)))
            .flat_map(|(t, v)| v.iter().map(|(b, l)| (*t, *b, l.clone())))
            .collect()
    }
}

fn is_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ekacas::pack::PackBuilder;

    #[test]
    fn ingest_index_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let base: Vec<u8> = (0..20_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let mut target = base.clone();
        target[100] ^= 1;
        let d = ekacas::Delta::compute(&base, &target, 3).unwrap();
        let mut b = PackBuilder::published();
        let off = b.push_bytes(&d.record().bytes);
        let pack = b.finish();
        let packs = DeltaPacks::open(dir.path()).unwrap();
        // Not a delta pack: an object pack header with another id, junk.
        assert!(packs.ingest(&pack[..20]).is_err());
        let url = packs.ingest(&pack).unwrap();
        let got = packs.deltas_for(&[d.target(), BlobDigest::of(b"x")]);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (d.target(), d.base()));
        assert_eq!(&*got[0].2.pack, url.as_str());
        assert_eq!(got[0].2.offset, off);
        let p = packs.pack(&url).unwrap();
        assert_eq!(p.records.len(), 1);
        assert!(packs.pack("cas/v1/d/00.ekbp").is_none());
        // Rebuilt from the directory.
        let again = DeltaPacks::open(dir.path()).unwrap();
        assert_eq!(again.deltas_for(&[d.target()]), got);
    }
}
