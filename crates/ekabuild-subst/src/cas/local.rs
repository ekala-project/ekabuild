//! An ekabuild store served as an ekacas cache v1 (`docs/m4-design.md`
//! §5.5): the static layout of §2.4 synthesised on request from the
//! store's DB and packs.
//!
//! [`LayoutSource`] is shared by two users:
//! - ekabuildd's opt-in HTTP endpoint (`ekabuildd/src/cache_http.rs`), over
//!   the daemon's own [`Store`](ekabuild_store::Store);
//! - the `ekacas+file:///<state dir>` substituter ([`BinaryCache`] with a
//!   local backend), over another instance's state dir opened read-only
//!   ([`ReadOnlyStore`]), e.g. a second instance or a chroot store on the
//!   same host. It is a binary cache like any other: its signatures are
//!   checked unless the URI says `?trusted=1`.
//!
//! What is served, for **valid** paths only:
//!
//! | File | Content |
//! |---|---|
//! | `nix-cache-info` | `StoreDir`, `WantMassQuery: 1`, `Priority`, `CASLayout: v1` |
//! | `cas/v1/config.json` | [`layout::config_json`] |
//! | `<hashpart>.narinfo` | the path's info; `URL: nar/<hashpart>.nar`, `Compression: none`; `CASRoot`/`CASManifest`/`CASSig` when its content is in the CAS |
//! | `cas/v1/m/<hashpart>.ekm` | [`path_manifest_in`] plus a layout pointing into the store's own packs |
//! | `cas/v1/local/pack-NNNNNNNNNN.ekp` | the store's pack files as they are (the wire pack format is the local one, D2), for `Range` reads |
//! | `nar/<hashpart>.nar` | the NAR, rendered from the CAS (or dumped from the store dir when the path has no CAS content and the store dir is known) |
//!
//! Signatures: the stored `Sig`s and `CASSig`s are passed through; with
//! signing keys, a `Sig` (if none by that key) and a `CASSig` are added on
//! serve.
//!
//! Local packs are **not** content-named and not immutable: the active
//! pack grows, and compaction deletes packs (a manifest naming a deleted
//! pack gets a 404, and the client re-fetches the manifest once). Every
//! record is verified by the reader. Records reachable by a `Range` read
//! include objects that no valid path references (retained objects of
//! deleted paths, pending ingests): serving a store exposes its packs,
//! not only its valid paths (concern log).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_core::{StoreDir, StorePath, ValidPathInfo};
use ekabuild_db::PathState;
use ekabuild_store::manifest::{object_keys, path_manifest_in, render_manifest};
use ekabuild_store::objects::ObjectKey;
use ekabuild_store::{
    ReadOnlyStore, StoreError, StoreRead, locate_records, pack_file, parse_pack_file_name,
};
use ekacas::fingerprint::cas_root;
use ekacas::layout::{self, NARINFO_CAS_MANIFEST, NARINFO_CAS_ROOT, NARINFO_CAS_SIG};
use ekacas::{Layout, Location, PathManifest, SecretKey};

use crate::compression::Compression;
use crate::narinfo::NarInfo;
use crate::signing;

/// The URL prefix of the store's own packs.
pub const LOCAL_PACK_PREFIX: &str = "cas/v1/local/";

/// The priority a served store advertises (as `nix-serve`).
pub const DEFAULT_PRIORITY: i32 = 30;

/// One file of the synthesised layout.
#[derive(Debug)]
pub enum Item {
    /// A small file generated in memory.
    Bytes {
        /// Its content.
        data: Vec<u8>,
        /// Its `Content-Type`.
        content_type: &'static str,
        /// Its `Cache-Control`, if any.
        cache_control: Option<&'static str>,
    },
    /// A pack file of the store, served as it is (ranges allowed).
    Pack {
        /// The file.
        file: PathBuf,
    },
    /// A NAR, rendered on demand ([`LayoutSource::write_nar`]).
    Nar {
        /// The path.
        path: StorePath,
        /// Its narSize.
        size: u64,
    },
}

/// A store served as an ekacas cache v1. Every method blocks (SQLite and
/// file reads): call from a blocking context.
#[derive(Debug)]
pub struct LayoutSource {
    store: Arc<dyn StoreRead>,
    store_dir: StoreDir,
    /// Where the store's paths are on disk, for NARs of paths without CAS
    /// content (`None`: they are not served).
    real_store_dir: Option<PathBuf>,
    keys: Vec<SecretKey>,
    priority: i32,
}

impl LayoutSource {
    /// Serves `store`, whose paths are in `store_dir` (physically in
    /// `real_store_dir`, if given), signing with `keys`.
    pub fn new(
        store: Arc<dyn StoreRead>,
        store_dir: StoreDir,
        real_store_dir: Option<PathBuf>,
        keys: Vec<SecretKey>,
    ) -> Self {
        Self {
            store,
            store_dir,
            real_store_dir,
            keys,
            priority: DEFAULT_PRIORITY,
        }
    }

    /// Opens another instance's state dir read-only (the
    /// `ekacas+file://` substituter), for paths of `store_dir`.
    pub fn open_read_only(state_dir: &Path, store_dir: StoreDir) -> Result<Self, StoreError> {
        let store = ReadOnlyStore::open(state_dir)?;
        Ok(Self::new(Arc::new(store), store_dir, None, Vec::new()))
    }

    /// The store dir of the served paths.
    pub fn store_dir(&self) -> &StoreDir {
        &self.store_dir
    }

    /// The file at `rel` (relative to the cache root, no leading `/`), or
    /// `None` if there is none.
    pub fn get(&self, rel: &str) -> Result<Option<Item>, StoreError> {
        let bytes = |data: Vec<u8>, content_type, cache_control| {
            Ok(Some(Item::Bytes {
                data,
                content_type,
                cache_control,
            }))
        };
        if rel == layout::NIX_CACHE_INFO {
            let text = format!(
                "StoreDir: {}\nWantMassQuery: 1\nPriority: {}\n{}: {}\n",
                self.store_dir.as_str(),
                self.priority,
                layout::CAS_LAYOUT_KEY,
                layout::CAS_LAYOUT_V1
            );
            return bytes(text.into_bytes(), "text/x-nix-cache-info", None);
        }
        if rel == layout::CONFIG_PATH {
            return bytes(
                layout::config_json().into_bytes(),
                "application/json",
                Some(layout::MANIFEST_CACHE_CONTROL),
            );
        }
        if let Some(hp) = layout::parse_narinfo_path(rel) {
            return match self.narinfo(hp)? {
                Some(t) => bytes(t.into_bytes(), "text/x-nix-narinfo", None),
                None => Ok(None),
            };
        }
        if let Some(hp) = layout::parse_manifest_path(rel) {
            return match self.manifest(hp)? {
                Some(m) => bytes(
                    m,
                    "application/octet-stream",
                    Some(layout::MANIFEST_CACHE_CONTROL),
                ),
                None => Ok(None),
            };
        }
        if let Some(name) = rel.strip_prefix(LOCAL_PACK_PREFIX) {
            let Some(id) = parse_pack_file_name(name) else {
                return Ok(None);
            };
            let file = pack_file(self.store.objects(), id);
            return Ok(file.is_file().then_some(Item::Pack { file }));
        }
        if let Some(hp) = rel
            .strip_prefix("nar/")
            .and_then(|n| n.strip_suffix(".nar"))
        {
            let Some((path, info)) = self.valid(hp)? else {
                return Ok(None);
            };
            return Ok(self.can_render(&path)?.then_some(Item::Nar {
                path,
                size: info.info.nar_size,
            }));
        }
        Ok(None)
    }

    /// The valid path whose hash part is `hp`, with its info and whether
    /// its content is in the CAS (its root node).
    fn valid_record(
        &self,
        hp: &str,
    ) -> Result<Option<(StorePath, ValidPathInfo, bool)>, StoreError> {
        if !ekacas::store_path::is_hash_part(hp) {
            return Ok(None);
        }
        let db = self.store.db();
        let Some(path) = db.read(|r| r.query_path_from_hash_part(hp))? else {
            return Ok(None);
        };
        match db.path_info(&path)? {
            Some(rec) if rec.state == PathState::Materialised => {
                Ok(Some((path, rec.info, rec.root.is_some())))
            }
            _ => Ok(None),
        }
    }

    fn valid(&self, hp: &str) -> Result<Option<(StorePath, ValidPathInfo)>, StoreError> {
        Ok(self.valid_record(hp)?.map(|(p, i, _)| (p, i)))
    }

    fn can_render(&self, path: &StorePath) -> Result<bool, StoreError> {
        let has_root = self
            .store
            .db()
            .path_info(path)?
            .is_some_and(|r| r.root.is_some());
        Ok(has_root || self.real_store_dir.is_some())
    }

    /// The narinfo of the valid path with hash part `hp`.
    pub fn narinfo(&self, hp: &str) -> Result<Option<String>, StoreError> {
        let Some((path, mut info, has_root)) = self.valid_record(hp)? else {
            return Ok(None);
        };
        if !has_root && self.real_store_dir.is_none() {
            // No NAR to serve.
            return Ok(None);
        }
        for k in &self.keys {
            if !info.info.sigs.iter().any(|s| s.key_name == k.name) {
                signing::sign(&self.store_dir, &mut info, k)
                    .map_err(|e| StoreError::Other(format!("signing '{path}': {e}")))?;
            }
        }
        let ni = NarInfo::from_path_info(&info, format!("nar/{hp}.nar"), Compression::None);
        let mut text = ni.to_string(&self.store_dir);
        if has_root {
            // The statement (and its CASSigs) as the manifest has them.
            match self.signed_manifest(&path) {
                Ok(m) => {
                    text.push_str(&format!(
                        "{NARINFO_CAS_ROOT}: {}\n{NARINFO_CAS_MANIFEST}: {}\n",
                        cas_root(&m.statement.root),
                        layout::manifest_path(hp).map_err(|e| StoreError::Other(e.to_string()))?
                    ));
                    for s in &m.cas_sigs {
                        text.push_str(&format!("{NARINFO_CAS_SIG}: {s}\n"));
                    }
                }
                Err(e) => tracing::debug!("serving '{path}' without its manifest: {e}"),
            }
        }
        Ok(Some(text))
    }

    /// The manifest of `path` (no layout) with the signatures added on
    /// serve.
    fn signed_manifest(&self, path: &StorePath) -> Result<PathManifest, StoreError> {
        let mut m = path_manifest_in(self.store.db(), self.store.objects(), &self.store_dir, path)?;
        for k in &self.keys {
            if !m.sigs.iter().any(|s| s.key_name == k.name) {
                m.sigs
                    .insert(k.sign(m.statement.nix_fingerprint().as_bytes()));
            }
            m.cas_sigs.insert(m.statement.sign_cas(k));
        }
        Ok(m)
    }

    /// The encoded manifest of the valid path with hash part `hp`, its
    /// layout pointing into the store's packs.
    pub fn manifest(&self, hp: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let Some((path, _, true)) = self.valid_record(hp)? else {
            return Ok(None);
        };
        let mut m = self.signed_manifest(&path)?;
        let keys: Vec<ObjectKey> = object_keys(&m.tree, &m.statement.root)?;
        let locs = locate_records(self.store.objects(), &keys)?;
        let mut urls: BTreeMap<u32, Arc<str>> = BTreeMap::new();
        let mut layout = Layout::new();
        for (k, loc) in keys.iter().zip(locs) {
            let loc = loc.ok_or_else(|| {
                StoreError::Other(format!(
                    "{} {} of '{path}' is not indexed",
                    k.kind, k.digest
                ))
            })?;
            let url = urls.entry(loc.pack).or_insert_with(|| {
                Arc::from(format!(
                    "{LOCAL_PACK_PREFIX}{}",
                    ekabuild_store::objects::pack_file_name(loc.pack)
                ))
            });
            layout
                .insert(
                    k.kind,
                    k.digest,
                    Location {
                        pack: Arc::clone(url),
                        offset: loc.offset,
                        record_len: loc.record_len,
                    },
                )
                .map_err(|e| StoreError::Other(format!("manifest of '{path}': {e}")))?;
        }
        m.layout = layout;
        let bytes = m
            .encode()
            .map_err(|e| StoreError::Other(format!("manifest of '{path}': {e}")))?;
        Ok(Some(bytes))
    }

    /// Writes the NAR of the valid path `path` to `w`: rendered from the
    /// CAS, or dumped from the store dir if it has no CAS content.
    pub fn write_nar<W: Write>(&self, path: &StorePath, w: W) -> Result<W, StoreError> {
        match path_manifest_in(self.store.db(), self.store.objects(), &self.store_dir, path) {
            Ok(m) => render_manifest(self.store.objects(), &m, w),
            Err(StoreError::NoContent(_)) if self.real_store_dir.is_some() => {
                let dir = self.real_store_dir.as_deref().unwrap_or(Path::new("/"));
                Ok(ekabuild_nar::dump_path(&dir.join(path.base_name()), w)?)
            }
            Err(e) => Err(e),
        }
    }
}

/// `len` bytes of `file` from `start` (short at the end of the file).
pub fn read_range(file: &Path, start: u64, len: u64) -> io::Result<Vec<u8>> {
    let f = File::open(file)?;
    let size = f.metadata()?.len();
    let end = start.saturating_add(len).min(size);
    let n = usize::try_from(end.saturating_sub(start))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut buf = vec![0u8; n];
    f.read_exact_at(&mut buf, start)?;
    Ok(buf)
}
