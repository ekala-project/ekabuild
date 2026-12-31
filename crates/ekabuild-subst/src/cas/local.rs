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
//! | `cas/v1/local/pack-NNNNNNNNNN.ekp` | [`PackScope::Raw`]: the store's pack files as they are (the wire pack format is the local one, D2), for `Range` reads |
//! | `cas/v1/local/<epoch>/<hashpart>/pack-NNNNNNNNNN.ekp` | [`PackScope::PerPath`]: the records of one valid path in one pack ([`LayoutSource::path_pack`]) |
//! | `nar/<hashpart>.nar` | the NAR, rendered from the CAS (or dumped from the store dir when the path has no CAS content and the store dir is known) |
//!
//! Signatures: the stored `Sig`s and `CASSig`s are passed through; with
//! signing keys, a `Sig` (if none by that key) and a `CASSig` are added on
//! serve.
//!
//! Local packs are **not** content-named: the active pack grows, and
//! compaction deletes packs (a manifest naming a deleted pack gets a 404,
//! and the client re-fetches the manifest once). Every record is verified
//! by the reader.
//!
//! The packs also hold objects of no valid path (retained objects of
//! deleted paths, pending ingests). [`PackScope::Raw`] exposes them, which
//! is fine for the `ekacas+file://` source (its reader can read the packs
//! anyway). The HTTP endpoint uses [`PackScope::PerPath`]: a manifest names
//! its path's packs under URLs scoped to the path and to the serving
//! process (`epoch`), and a range of such a URL is served only if it starts
//! and ends on records of that path, which must still be valid, with every
//! other byte of the range zeroed (the gaps of coalesced runs). So only
//! content of valid paths is served, as by `nix-serve`; and a URL never
//! names other bytes, even after a restart reuses a pack id (the epoch
//! changes, so the old URLs get a 404).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use ekabuild_core::{StoreDir, StorePath, ValidPathInfo};
use ekabuild_db::{PathRecord, PathState, RootNode};
use ekabuild_store::manifest::{object_keys, path_manifest_in, render_manifest};
use ekabuild_store::objects::ObjectKey;
use ekabuild_store::{
    ReadOnlyStore, RecordLocation, StoreError, StoreRead, locate_records, pack_file,
    parse_pack_file_name,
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

/// Published byte deltas a served store can list in its manifests (M7c
/// WP10: delta packs pushed to ekabuildd's HTTP endpoint).
pub trait DeltaSource: Send + Sync + std::fmt::Debug {
    /// The deltas whose target is one of `targets`: `(target, base,
    /// location)`.
    fn deltas_for(
        &self,
        targets: &[ekacas::BlobDigest],
    ) -> Vec<(ekacas::BlobDigest, ekacas::BlobDigest, Location)>;
}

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

/// How served manifests name the store's packs, and what a pack URL
/// serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackScope {
    /// `cas/v1/local/pack-NNNNNNNNNN.ekp`: whole pack files, any byte
    /// (the `ekacas+file://` source, whose reader can read them anyway).
    Raw,
    /// `cas/v1/local/<epoch>/<hashpart>/pack-NNNNNNNNNN.ekp`: only the
    /// records of that valid path in that pack ([`LayoutSource::path_pack`];
    /// the HTTP endpoint). `epoch` names the serving process, so that a
    /// pack id reused after a restart never answers an old URL.
    PerPath {
        /// A value that differs between runs (e.g. the start time).
        epoch: u64,
    },
}

/// The records of one valid path in one of the store's packs
/// ([`LayoutSource::path_pack`]).
#[derive(Debug, Clone)]
pub struct PathPack {
    /// The pack file.
    pub file: PathBuf,
    /// The path's records in it as `(offset, len)`: sorted, disjoint.
    pub records: Arc<[(u64, u64)]>,
}

impl PathPack {
    /// Whether `start..start + len` starts and ends on records of the
    /// path: the indices of its first and last record, else `None`.
    pub fn covers(&self, start: u64, len: u64) -> Option<(usize, usize)> {
        let end = start.checked_add(len)?;
        let first = self.records.binary_search_by_key(&start, |r| r.0).ok()?;
        let mut i = first;
        loop {
            let (o, l) = *self.records.get(i)?;
            match (o + l).cmp(&end) {
                std::cmp::Ordering::Equal => return Some((first, i)),
                std::cmp::Ordering::Greater => return None,
                std::cmp::Ordering::Less => i += 1,
            }
        }
    }

    /// Zeroes the bytes of `buf` (pack bytes from offset `at`) that are not
    /// in one of the path's records.
    pub fn redact(&self, at: u64, buf: &mut [u8]) {
        let end = at + buf.len() as u64;
        // The first record ending after `at`.
        let mut i = self.records.partition_point(|&(o, l)| o + l <= at);
        let mut pos = at;
        while pos < end {
            let (keep_from, keep_to) = match self.records.get(i) {
                Some(&(o, l)) if o < end => (o.max(pos), (o + l).min(end)),
                _ => (end, end),
            };
            if keep_from > pos {
                buf[(pos - at) as usize..(keep_from - at) as usize].fill(0);
            }
            pos = keep_to.max(pos);
            i += 1;
        }
    }
}

/// Recently located records of paths, by hash part; bounded by the total
/// number of records.
#[derive(Debug, Default)]
struct RecordCache {
    map: HashMap<String, (RootNode, Arc<PackRecords>)>,
    order: VecDeque<String>,
    records: usize,
}

/// A path's records, by pack id.
type PackRecords = BTreeMap<u32, Arc<[(u64, u64)]>>;

/// At most this many records are cached (about 16 bytes each).
const MAX_CACHED_RECORDS: usize = 4 << 20;

impl RecordCache {
    fn get(&self, hp: &str, root: &RootNode) -> Option<Arc<PackRecords>> {
        self.map
            .get(hp)
            .filter(|(r, _)| r == root)
            .map(|(_, p)| Arc::clone(p))
    }

    fn insert(&mut self, hp: &str, root: RootNode, recs: Arc<PackRecords>) {
        let n = |p: &PackRecords| p.values().map(|v| v.len()).sum::<usize>();
        if let Some((_, old)) = self.map.remove(hp) {
            self.records -= n(&old);
            self.order.retain(|h| h != hp);
        }
        self.records += n(&recs);
        self.map.insert(hp.to_owned(), (root, recs));
        self.order.push_back(hp.to_owned());
        while self.records > MAX_CACHED_RECORDS && self.order.len() > 1 {
            if let Some(h) = self.order.pop_front()
                && let Some((_, old)) = self.map.remove(&h)
            {
                self.records -= n(&old);
            }
        }
    }
}

/// Groups record locations by pack: sorted, disjoint `(offset, len)`.
fn group_records(locs: impl IntoIterator<Item = RecordLocation>) -> PackRecords {
    let mut by_pack: BTreeMap<u32, Vec<(u64, u64)>> = BTreeMap::new();
    for l in locs {
        by_pack
            .entry(l.pack)
            .or_default()
            .push((l.offset, u64::from(l.record_len)));
    }
    by_pack
        .into_iter()
        .map(|(p, mut v)| {
            v.sort_unstable();
            v.dedup();
            (p, Arc::from(v))
        })
        .collect()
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
    scope: PackScope,
    cache: Mutex<RecordCache>,
    deltas: Option<Arc<dyn DeltaSource>>,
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
            scope: PackScope::Raw,
            cache: Mutex::default(),
            deltas: None,
        }
    }

    /// Lists the deltas of `deltas` in served manifests.
    #[must_use]
    pub fn with_deltas(mut self, deltas: Arc<dyn DeltaSource>) -> Self {
        self.deltas = Some(deltas);
        self
    }

    /// Serves packs as `scope` says (default [`PackScope::Raw`]).
    #[must_use]
    pub fn with_pack_scope(mut self, scope: PackScope) -> Self {
        self.scope = scope;
        self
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
            // Per-path packs: `path_pack` only.
            let (PackScope::Raw, Some(id)) = (self.scope, parse_pack_file_name(name)) else {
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

    /// The valid path with hash part `hp` and its root node, if its
    /// content is in the CAS.
    fn valid_root(&self, hp: &str) -> Result<Option<(StorePath, RootNode)>, StoreError> {
        if !ekacas::store_path::is_hash_part(hp) {
            return Ok(None);
        }
        let db = self.store.db();
        let Some(path) = db.read(|r| r.query_path_from_hash_part(hp))? else {
            return Ok(None);
        };
        Ok(match db.path_info(&path)? {
            Some(PathRecord {
                state: PathState::Materialised,
                root: Some(root),
                ..
            }) => Some((path, root)),
            _ => None,
        })
    }

    /// The pack records of the valid path `hp` (cached by its root).
    fn path_records(&self, hp: &str) -> Result<Option<Arc<PackRecords>>, StoreError> {
        let Some((path, root)) = self.valid_root(hp)? else {
            return Ok(None);
        };
        let cache = || self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = cache().get(hp, &root) {
            return Ok(Some(r));
        }
        let m = path_manifest_in(
            self.store.db(),
            self.store.objects(),
            &self.store_dir,
            &path,
        )?;
        let keys = object_keys(&m.tree, &m.statement.root)?;
        let locs = locate_records(self.store.objects(), &keys)?;
        let recs = Arc::new(group_records(locs.into_iter().flatten()));
        cache().insert(hp, root, Arc::clone(&recs));
        Ok(Some(recs))
    }

    /// Under [`PackScope::PerPath`], the pack URL `rel`
    /// (`cas/v1/local/<epoch>/<hashpart>/pack-NNNNNNNNNN.ekp`) of this
    /// process: the file and the records in it of that path, which is
    /// valid. `None` for anything else (another epoch, an invalid path, a
    /// pack without its records, a deleted pack).
    pub fn path_pack(&self, rel: &str) -> Result<Option<PathPack>, StoreError> {
        let PackScope::PerPath { epoch } = self.scope else {
            return Ok(None);
        };
        let Some(rest) = rel.strip_prefix(LOCAL_PACK_PREFIX) else {
            return Ok(None);
        };
        let mut parts = rest.split('/');
        let (Some(e), Some(hp), Some(name), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Ok(None);
        };
        let Some(id) = parse_pack_file_name(name) else {
            return Ok(None);
        };
        if e != format!("{epoch:016x}") {
            return Ok(None);
        }
        let Some(recs) = self.path_records(hp)? else {
            return Ok(None);
        };
        let Some(records) = recs.get(&id) else {
            return Ok(None);
        };
        let file = pack_file(self.store.objects(), id);
        Ok(file.is_file().then(|| PathPack {
            file,
            records: Arc::clone(records),
        }))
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
        // Determinate's `Provenance` line, if one was recorded (best
        // effort: a read-only store may predate the table).
        info.info.provenance =
            ekabuild_store::provenance::path_provenance_in(self.store.db(), &path)
                .ok()
                .flatten();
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
        let Some((path, root)) = self.valid_root(hp)? else {
            return Ok(None);
        };
        let mut m = self.signed_manifest(&path)?;
        let keys: Vec<ObjectKey> = object_keys(&m.tree, &m.statement.root)?;
        let locs = locate_records(self.store.objects(), &keys)?;
        let mut urls: BTreeMap<u32, Arc<str>> = BTreeMap::new();
        let mut layout = Layout::new();
        let dir = match self.scope {
            PackScope::Raw => String::new(),
            PackScope::PerPath { epoch } => format!("{epoch:016x}/{hp}/"),
        };
        if let PackScope::PerPath { .. } = self.scope {
            // The ranges a client asks next are checked against these.
            let recs = Arc::new(group_records(locs.iter().flatten().copied()));
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(hp, root, recs);
        }
        for (k, loc) in keys.iter().zip(locs) {
            let loc = loc.ok_or_else(|| {
                StoreError::Other(format!(
                    "{} {} of '{path}' is not indexed",
                    k.kind, k.digest
                ))
            })?;
            let url = urls.entry(loc.pack).or_insert_with(|| {
                Arc::from(format!(
                    "{LOCAL_PACK_PREFIX}{dir}{}",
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
        if let Some(ds) = &self.deltas {
            let mut targets: Vec<ekacas::BlobDigest> =
                ekacas::delta_base::tree_files(&m.tree, &m.statement.root)
                    .into_iter()
                    .map(|(_, d, _)| d)
                    .collect();
            targets.sort_unstable();
            targets.dedup();
            for (t, b, loc) in ds.deltas_for(&targets) {
                if t != b {
                    layout
                        .insert_delta(t, b, loc)
                        .map_err(|e| StoreError::Other(format!("manifest of '{path}': {e}")))?;
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(records: &[(u64, u64)]) -> PathPack {
        PathPack {
            file: PathBuf::new(),
            records: Arc::from(records.to_vec()),
        }
    }

    #[test]
    fn covers_whole_records_only() {
        let p = pack(&[(16, 10), (26, 4), (40, 10)]);
        assert_eq!(p.covers(16, 10), Some((0, 0)));
        assert_eq!(p.covers(16, 34), Some((0, 2)));
        assert_eq!(p.covers(26, 24), Some((1, 2)));
        assert_eq!(p.covers(16, 9), None);
        assert_eq!(p.covers(17, 9), None);
        assert_eq!(p.covers(16, 20), None);
        assert_eq!(p.covers(0, 26), None);
        assert_eq!(p.covers(40, 11), None);
        assert_eq!(p.covers(40, 0), None);
        assert_eq!(p.covers(u64::MAX, 2), None);
    }

    #[test]
    fn redacts_everything_else() {
        let p = pack(&[(16, 4), (24, 2), (30, 4)]);
        let mut buf = vec![1u8; 40];
        p.redact(0, &mut buf);
        let kept: Vec<usize> = (0..40).filter(|&i| buf[i] == 1).collect();
        let want: Vec<usize> = (16..20).chain(24..26).chain(30..34).collect();
        assert_eq!(kept, want);
        // A window starting inside a record and ending inside another.
        let mut buf = vec![1u8; 8];
        p.redact(18, &mut buf);
        assert_eq!(buf, [1, 1, 0, 0, 0, 0, 1, 1]);
        // A window with no record.
        let mut buf = vec![1u8; 3];
        p.redact(35, &mut buf);
        assert_eq!(buf, [0, 0, 0]);
    }
}
