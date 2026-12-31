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
//! output against the target digest. Pushing needs the push token.
//!
//! # Collection (concern 199)
//!
//! - **Dead blobs.** Each CAS compaction run (`gc::run_compaction`) is
//!   given every base and target blob of the indexed packs
//!   ([`DeltaPacks::watch`]) and reports those it neither marked live nor
//!   retained ([`ekabuild_store::CompactReport::watched_dead`]). A pack
//!   goes once **every** delta in it has a dead base or a dead target
//!   ([`DeltaPacks::collect_dead`]): its target can no longer be served,
//!   or its base generation has left the cache (beyond the retention
//!   window), as the cold tier's rows go with their objects. Packs pushed
//!   after the run took its snapshot are left for the next run.
//! - **Size cap.** With `cas-serve-delta-max-size` set, the least recently
//!   served packs go until the rest fit ([`DeltaPacks::enforce_cap`]),
//!   after each push and each compaction. The last serve time is kept in
//!   memory and, at most hourly per pack, as the file's mtime, so a
//!   restart keeps the order approximately; a push counts as a serve.
//! - **Concurrent serves.** A serve holds a [`Serving`] guard from the
//!   index lookup until its last byte; a pack with a guard out is never
//!   removed (it waits for the next pass), so a response is never cut.
//! - **Crashes.** A pack leaves the index first, then its file is
//!   unlinked; the index is rebuilt from the directory at start. A kill in
//!   between leaves a file that is reindexed and collected by the next
//!   pass; a half-written push (`.<hex>.tmp`) is removed at start.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ekabuild_subst::cas::local::{DeltaSource, PathPack};
use ekacas::{BlobDigest, Digest, Location};

/// URL prefix of served delta packs.
pub(crate) const DELTA_PACK_PREFIX: &str = "cas/v1/d/";

const EXT: &str = ".ekbp";

/// How stale a pack's mtime (its persisted last serve) may get.
const PERSIST_SERVED_EVERY: i64 = 3600;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn url_of(hex: &str) -> String {
    format!("{DELTA_PACK_PREFIX}{hex}{EXT}")
}

/// One indexed pack.
#[derive(Debug)]
struct PackEntry {
    /// Its deltas: `(target, base, offset, record length)`.
    deltas: Vec<(BlobDigest, BlobDigest, u64, u32)>,
    /// Its records as `(offset, len)`, sorted.
    records: Arc<[(u64, u64)]>,
    /// File size.
    size: u64,
    /// Index generation at which it was (last) added.
    seq: u64,
    /// Last serve (or push), unix seconds.
    last_served: AtomicI64,
    /// The last serve time written to the file's mtime.
    persisted: AtomicI64,
    /// One clone per serve in flight ([`Serving`]).
    serving: Arc<()>,
}

impl PackEntry {
    fn in_use(&self) -> bool {
        Arc::strong_count(&self.serving) > 1
    }
}

#[derive(Debug, Default)]
struct Index {
    by_target: HashMap<BlobDigest, Vec<(BlobDigest, Location)>>,
    /// Pack name (hex) → entry.
    packs: HashMap<String, PackEntry>,
    /// Generation counter ([`PackEntry::seq`]).
    seq: u64,
    /// Sum of the packs' sizes.
    bytes: u64,
}

impl Index {
    fn add(&mut self, hex: &str, deltas: &[(ekacas::Delta, u64, u32)], size: u64, served: i64) {
        self.seq += 1;
        let mut recs: Vec<(u64, u64)> = deltas
            .iter()
            .map(|(_, off, len)| (*off, u64::from(*len)))
            .collect();
        recs.sort_unstable();
        let entry = PackEntry {
            deltas: deltas
                .iter()
                .map(|(d, off, len)| (d.target(), d.base(), *off, *len))
                .collect(),
            records: Arc::from(recs),
            size,
            seq: self.seq,
            last_served: AtomicI64::new(served),
            persisted: AtomicI64::new(served),
            serving: Arc::new(()),
        };
        self.list(hex, &entry);
        match self.packs.get_mut(hex) {
            // A re-push: fresh again, any serves in flight keep their guard.
            Some(old) => {
                old.seq = entry.seq;
                old.last_served.fetch_max(served, Ordering::Relaxed);
            }
            None => {
                self.bytes += size;
                self.packs.insert(hex.to_owned(), entry);
            }
        }
    }

    /// Lists `entry`'s deltas; a later pack's delta for the same `(target,
    /// base)` replaces an earlier one.
    fn list(&mut self, hex: &str, entry: &PackEntry) {
        let url: Arc<str> = Arc::from(url_of(hex));
        for (target, base, off, len) in &entry.deltas {
            let v = self.by_target.entry(*target).or_default();
            v.retain(|(b, _)| b != base);
            v.push((
                *base,
                Location {
                    pack: url.clone(),
                    offset: *off,
                    record_len: *len,
                },
            ));
        }
    }

    /// Removes `hexes` and re-lists the remaining packs, oldest first (so
    /// a delta another pack shadowed is listed again).
    fn remove(&mut self, hexes: &[String]) {
        for h in hexes {
            if let Some(e) = self.packs.remove(h) {
                self.bytes = self.bytes.saturating_sub(e.size);
            }
        }
        self.by_target.clear();
        let mut order: Vec<(u64, String)> =
            self.packs.iter().map(|(h, e)| (e.seq, h.clone())).collect();
        order.sort_unstable();
        let packs = std::mem::take(&mut self.packs);
        for (_, h) in &order {
            if let Some(e) = packs.get(h) {
                self.list(h, e);
            }
        }
        self.packs = packs;
    }
}

/// Held while a pack is served: the pack is not removed meanwhile.
#[derive(Debug)]
pub(crate) struct Serving(#[allow(dead_code)] Arc<()>);

/// What a collection pass removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Collected {
    /// Packs removed.
    pub(crate) packs: usize,
    /// Their bytes.
    pub(crate) bytes: u64,
    /// Packs that would have gone but were being served.
    pub(crate) deferred: usize,
}

/// The delta packs of one served store.
#[derive(Debug)]
pub(crate) struct DeltaPacks {
    dir: PathBuf,
    /// `cas-serve-delta-max-size`: 0 for no cap.
    max_bytes: u64,
    index: RwLock<Index>,
    /// Serialises pushes and removals (file and index together).
    files: Mutex<()>,
}

impl DeltaPacks {
    /// Opens (creating) `dir` and indexes the packs in it; invalid files
    /// are skipped with a warning, leftovers of interrupted pushes removed.
    /// `max_bytes` caps the packs' total size (0: no cap).
    pub(crate) fn open(dir: &Path, max_bytes: u64) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut found = Vec::new();
        for e in std::fs::read_dir(dir)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') && name.ends_with(".tmp") {
                if let Err(err) = std::fs::remove_file(e.path()) {
                    tracing::warn!("removing '{}': {err}", e.path().display());
                }
                continue;
            }
            let Some(hex) = name.strip_suffix(EXT).filter(|h| is_hex(h)) else {
                continue;
            };
            let served = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            found.push((served, hex.to_owned(), e.path()));
        }
        // Oldest first, so that the newest pack's delta of a pair wins.
        found.sort();
        let mut index = Index::default();
        for (served, hex, path) in found {
            let bytes = std::fs::read(&path)?;
            match ekacas::delta::parse_delta_pack(&bytes) {
                Ok(d) if Digest::of(&bytes).to_hex() == hex => {
                    index.add(&hex, &d, bytes.len() as u64, served);
                }
                Ok(_) => tracing::warn!("delta pack '{hex}{EXT}' is not named by its digest"),
                Err(e) => tracing::warn!("delta pack '{hex}{EXT}': {e}"),
            }
        }
        Ok(Self {
            dir: dir.to_owned(),
            max_bytes,
            index: RwLock::new(index),
            files: Mutex::new(()),
        })
    }

    fn file(&self, hex: &str) -> PathBuf {
        self.dir.join(format!("{hex}{EXT}"))
    }

    /// Verifies and keeps one pushed delta pack; returns its URL.
    pub(crate) fn ingest(&self, body: &[u8]) -> Result<String, String> {
        let deltas = ekacas::delta::parse_delta_pack(body).map_err(|e| e.to_string())?;
        if deltas.is_empty() {
            return Err("the delta pack is empty".into());
        }
        let hex = Digest::of(body).to_hex();
        let file = self.file(&hex);
        let now = unix_now();
        {
            let _files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            if file.exists() {
                // A re-push counts as a serve (the cap's LRU order).
                touch(&file, now);
            } else {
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
                .add(&hex, &deltas, body.len() as u64, now);
        }
        let c = self.enforce_cap(Some(&hex));
        if c.packs > 0 {
            tracing::info!(
                "cache endpoint: {} delta packs ({} bytes) evicted (cas-serve-delta-max-size)",
                c.packs,
                c.bytes
            );
        }
        Ok(url_of(&hex))
    }

    /// The pack served at `rel` (`cas/v1/d/<hex>.ekbp`), if known, and a
    /// guard that keeps it until the response is done. Records the serve.
    pub(crate) fn pack(&self, rel: &str) -> Option<(PathPack, Serving)> {
        let hex = rel.strip_prefix(DELTA_PACK_PREFIX)?.strip_suffix(EXT)?;
        let now = unix_now();
        let (records, guard, persist) = {
            let index = self.index.read().unwrap_or_else(PoisonError::into_inner);
            let e = index.packs.get(hex)?;
            e.last_served.fetch_max(now, Ordering::Relaxed);
            let persist = now - e.persisted.load(Ordering::Relaxed) >= PERSIST_SERVED_EVERY;
            if persist {
                e.persisted.store(now, Ordering::Relaxed);
            }
            (e.records.clone(), Serving(e.serving.clone()), persist)
        };
        let file = self.file(hex);
        if persist {
            touch(&file, now);
        }
        Some((PathPack { file, records }, guard))
    }

    /// Every base and target blob of the indexed packs, and the index
    /// generation they cover (for [`DeltaPacks::collect_dead`]).
    pub(crate) fn watch(&self) -> (Vec<BlobDigest>, u64) {
        let index = self.index.read().unwrap_or_else(PoisonError::into_inner);
        let mut set = HashSet::new();
        for e in index.packs.values() {
            for (t, b, _, _) in &e.deltas {
                set.insert(*t);
                set.insert(*b);
            }
        }
        (set.into_iter().collect(), index.seq)
    }

    /// Removes the packs added at or before generation `upto` in which
    /// every delta has a base or target in `dead`, unless being served.
    pub(crate) fn collect_dead(&self, dead: &[BlobDigest], upto: u64) -> Collected {
        if dead.is_empty() {
            return Collected::default();
        }
        let dead: HashSet<BlobDigest> = dead.iter().copied().collect();
        self.remove_where(|_, e| {
            e.seq <= upto
                && e.deltas
                    .iter()
                    .all(|(t, b, _, _)| dead.contains(t) || dead.contains(b))
        })
    }

    /// Removes the least recently served packs (never `keep`, nor one
    /// being served) until the rest fit `cas-serve-delta-max-size`.
    pub(crate) fn enforce_cap(&self, keep: Option<&str>) -> Collected {
        if self.max_bytes == 0 {
            return Collected::default();
        }
        let _files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let victims = {
            let index = self.index.read().unwrap_or_else(PoisonError::into_inner);
            if index.bytes <= self.max_bytes {
                return Collected::default();
            }
            let mut order: Vec<(i64, u64, &String, &PackEntry)> = index
                .packs
                .iter()
                .filter(|(h, _)| Some(h.as_str()) != keep)
                .map(|(h, e)| (e.last_served.load(Ordering::Relaxed), e.seq, h, e))
                .collect();
            order.sort_unstable_by_key(|(t, s, _, _)| (*t, *s));
            let mut over = index.bytes - self.max_bytes;
            let mut victims = HashSet::new();
            for (_, _, h, e) in order {
                if over == 0 {
                    break;
                }
                if e.in_use() {
                    continue;
                }
                over = over.saturating_sub(e.size);
                victims.insert(h.clone());
            }
            victims
        };
        self.remove_locked(|h, _| victims.contains(h))
    }

    fn remove_where(&self, pick: impl Fn(&str, &PackEntry) -> bool) -> Collected {
        let _files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        self.remove_locked(pick)
    }

    /// With `files` held: drops the picked packs that are not being served
    /// from the index, then unlinks their files.
    fn remove_locked(&self, pick: impl Fn(&str, &PackEntry) -> bool) -> Collected {
        let mut out = Collected::default();
        let gone: Vec<String> = {
            let mut index = self.index.write().unwrap_or_else(PoisonError::into_inner);
            let mut gone = Vec::new();
            for (h, e) in &index.packs {
                if !pick(h, e) {
                    continue;
                }
                // New guards are only handed out under the read lock, so
                // none can appear while this one is held.
                if e.in_use() {
                    out.deferred += 1;
                    continue;
                }
                out.bytes += e.size;
                gone.push(h.clone());
            }
            if !gone.is_empty() {
                index.remove(&gone);
            }
            gone
        };
        for h in &gone {
            let f = self.file(h);
            match std::fs::remove_file(&f) {
                Ok(()) => out.packs += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => out.packs += 1,
                Err(e) => tracing::warn!("removing delta pack '{}': {e}", f.display()),
            }
        }
        if !gone.is_empty()
            && let Err(e) = std::fs::File::open(&self.dir).and_then(|d| d.sync_all())
        {
            tracing::warn!("syncing '{}': {e}", self.dir.display());
        }
        out
    }
}

/// Sets `file`'s mtime to `secs` (the persisted last serve); best effort.
fn touch(file: &Path, secs: i64) {
    let t = UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or_default());
    if let Err(e) = std::fs::File::open(file).and_then(|f| f.set_modified(t)) {
        tracing::debug!("recording the last serve of '{}': {e}", file.display());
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

    /// A delta pack of one delta from a 80 kB base with byte `seed` flipped.
    fn pack_of(seed: u8) -> (Vec<u8>, ekacas::Delta, u64) {
        let base: Vec<u8> = (0..20_000u32)
            .flat_map(|i| (i ^ u32::from(seed) << 8).to_le_bytes())
            .collect();
        let mut target = base.clone();
        target[100 + usize::from(seed)] ^= 1;
        let d = ekacas::Delta::compute(&base, &target, 3).unwrap();
        let mut b = PackBuilder::published();
        let off = b.push_bytes(&d.record().bytes);
        (b.finish(), d, off)
    }

    /// Through the daemon's compaction run: the pack whose base path was
    /// collected goes, the live one stays, and so after a restart.
    #[test]
    fn compaction_collects_packs_of_dead_paths() {
        use crate::peer_delta::tests::{add, binary, info, nar};
        use std::collections::BTreeMap;
        use std::sync::atomic::AtomicBool;
        let dir = tempfile::tempdir().unwrap();
        let mut paths = ekabuild_config::NixPaths::from_vars(|_| None).unwrap();
        paths
            .relocate(&dir.path().join("home"), &BTreeMap::new())
            .unwrap();
        for d in [
            paths.real_store_dir.clone().unwrap(),
            paths.ekabuild_state_dir.join("tmp"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        let store = ekabuild_store::Store::open(
            &paths.ekabuild_state_dir,
            ekabuild_store::StoreConfig::isolated(),
        )
        .unwrap();
        // No retention: a deleted path's blobs are dead at the next run.
        let settings = ekabuild_config::DaemonSettings {
            substituters: Vec::new(),
            cas_retention_period: 0,
            ..ekabuild_config::DaemonSettings::default()
        };
        let subst = crate::subst::SubstPool::new(&settings, paths.store_dir.clone());
        let tmp = paths.ekabuild_state_dir.join("tmp");
        let d = Arc::new(crate::state::Daemon::new(
            store, paths, settings, tmp, subst,
        ));
        let infos: Vec<_> = (0..3u64)
            .map(|r| {
                let n = nar(r);
                let i = info(char::from(b'a' + r as u8), &n);
                add(&d, &i, &n);
                i
            })
            .collect();
        let delta_pack = |from: u64, to: u64| {
            let dl = ekacas::Delta::compute(&binary(from), &binary(to), 3).unwrap();
            let mut b = PackBuilder::published();
            b.push_bytes(&dl.record().bytes);
            b.finish()
        };
        let pdir = d.store.state_dir().join("delta-packs");
        let packs = Arc::new(DeltaPacks::open(&pdir, 0).unwrap());
        d.delta_packs.set(packs.clone()).unwrap();
        let stale = packs.ingest(&delta_pack(0, 1)).unwrap();
        let live = packs.ingest(&delta_pack(1, 2)).unwrap();
        // Nothing dead yet.
        crate::gc::run_compaction(&d, &Arc::new(AtomicBool::new(false)));
        assert!(packs.pack(&stale).is_some() && packs.pack(&live).is_some());
        // The base of `stale` goes with its path.
        d.store
            .db()
            .delete_paths(
                vec![infos[0].path.clone()],
                ekabuild_db::Durability::Relaxed,
            )
            .unwrap();
        crate::gc::run_compaction(&d, &Arc::new(AtomicBool::new(false)));
        assert!(packs.pack(&stale).is_none());
        assert!(packs.pack(&live).is_some());
        let line =
            std::fs::read_to_string(d.store.state_dir().join("cas/last-compaction")).unwrap();
        assert!(line.contains("delta packs: 1 of dead blobs"), "{line}");
        let again = DeltaPacks::open(&pdir, 0).unwrap();
        assert!(again.pack(&stale).is_none() && again.pack(&live).is_some());
    }

    #[test]
    fn ingest_index_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let (pack, d, off) = pack_of(0);
        let packs = DeltaPacks::open(dir.path(), 0).unwrap();
        // Not a delta pack: an object pack header with another id, junk.
        assert!(packs.ingest(&pack[..20]).is_err());
        let url = packs.ingest(&pack).unwrap();
        let got = packs.deltas_for(&[d.target(), BlobDigest::of(b"x")]);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (d.target(), d.base()));
        assert_eq!(&*got[0].2.pack, url.as_str());
        assert_eq!(got[0].2.offset, off);
        let (p, _guard) = packs.pack(&url).unwrap();
        assert_eq!(p.records.len(), 1);
        assert!(packs.pack("cas/v1/d/00.ekbp").is_none());
        // Rebuilt from the directory.
        let again = DeltaPacks::open(dir.path(), 0).unwrap();
        assert_eq!(again.deltas_for(&[d.target()]), got);
    }

    #[test]
    fn dead_packs_go_live_and_served_stay_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let packs = DeltaPacks::open(dir.path(), 0).unwrap();
        let (p1, d1, _) = pack_of(1);
        let (p2, d2, _) = pack_of(2);
        let (p3, d3, _) = pack_of(3);
        let u1 = packs.ingest(&p1).unwrap();
        let u2 = packs.ingest(&p2).unwrap();
        let u3 = packs.ingest(&p3).unwrap();
        let (watch, upto) = packs.watch();
        assert_eq!(watch.len(), 6);
        // A pack pushed after the snapshot is not collected by that run.
        let (p4, d4, _) = pack_of(4);
        let u4 = packs.ingest(&p4).unwrap();
        // 1: dead target; 2: live; 3: dead base, but being served; 4: new.
        let serving = packs.pack(&u3).unwrap();
        let dead = [d1.target(), d3.base(), d4.target()];
        let c = packs.collect_dead(&dead, upto);
        assert_eq!((c.packs, c.deferred), (1, 1));
        assert!(packs.pack(&u1).is_none() && packs.deltas_for(&[d1.target()]).is_empty());
        assert!(!dir.path().join(&u1[DELTA_PACK_PREFIX.len()..]).exists());
        assert!(packs.pack(&u2).is_some() && packs.pack(&u4).is_some());
        // The served pack's file is still there for the response.
        assert!(std::fs::read(&serving.0.file).unwrap() == p3);
        drop(serving);
        let c = packs.collect_dead(&dead, upto);
        assert_eq!((c.packs, c.deferred), (1, 0));
        assert!(packs.pack(&u3).is_none());
        // A crash between index and unlink, and a half-written push: the
        // file is reindexed, the leftover removed.
        std::fs::write(dir.path().join(&u1[DELTA_PACK_PREFIX.len()..]), &p1).unwrap();
        std::fs::write(dir.path().join(".abc.tmp"), b"half").unwrap();
        let again = DeltaPacks::open(dir.path(), 0).unwrap();
        assert!(!dir.path().join(".abc.tmp").exists());
        for (u, d) in [(&u1, &d1), (&u2, &d2), (&u4, &d4)] {
            assert!(again.pack(u).is_some());
            assert_eq!(again.deltas_for(&[d.target()]).len(), 1);
        }
        assert!(again.pack(&u3).is_none() && again.deltas_for(&[d3.target()]).is_empty());
        let (_, upto) = again.watch();
        assert_eq!(again.collect_dead(&[d1.base()], upto).packs, 1);
        assert!(DeltaPacks::open(dir.path(), 0).unwrap().pack(&u1).is_none());
    }

    #[test]
    fn shadowed_delta_is_listed_again() {
        let dir = tempfile::tempdir().unwrap();
        let packs = DeltaPacks::open(dir.path(), 0).unwrap();
        let (p1, d, _) = pack_of(5);
        // The same delta in a second pack (another offset).
        let mut b = PackBuilder::published();
        b.push_bytes(&pack_of(6).1.record().bytes);
        b.push_bytes(&d.record().bytes);
        let p2 = b.finish();
        let u1 = packs.ingest(&p1).unwrap();
        let u2 = packs.ingest(&p2).unwrap();
        assert_eq!(&*packs.deltas_for(&[d.target()])[0].2.pack, u2.as_str());
        let (_, upto) = packs.watch();
        let c = packs.collect_dead(&[pack_of(6).1.target()], upto);
        // p2 still has a live delta: kept.
        assert_eq!(c.packs, 0);
        packs.remove_where(|h, _| u2.contains(h));
        assert_eq!(&*packs.deltas_for(&[d.target()])[0].2.pack, u1.as_str());
    }

    #[test]
    fn size_cap_evicts_least_recently_served() {
        let dir = tempfile::tempdir().unwrap();
        let (p1, _, _) = pack_of(7);
        let size = p1.len() as u64;
        let packs = DeltaPacks::open(dir.path(), size * 2 + size / 2).unwrap();
        let u1 = packs.ingest(&p1).unwrap();
        let u2 = packs.ingest(&pack_of(8).0).unwrap();
        // u1 served after u2 was pushed: u2 is the least recently served.
        {
            let index = packs.index.read().unwrap();
            index.packs[&u2[DELTA_PACK_PREFIX.len()..u2.len() - EXT.len()]]
                .last_served
                .store(1, Ordering::Relaxed);
        }
        let _ = packs.pack(&u1).unwrap();
        let u3 = packs.ingest(&pack_of(9).0).unwrap();
        assert!(packs.pack(&u2).is_none());
        assert!(packs.pack(&u1).is_some() && packs.pack(&u3).is_some());
        // A pack being served is skipped; the newly pushed one is kept.
        let held = packs.pack(&u1).unwrap();
        {
            let index = packs.index.read().unwrap();
            for e in index.packs.values() {
                e.last_served.store(1, Ordering::Relaxed);
            }
        }
        let u4 = packs.ingest(&pack_of(10).0).unwrap();
        assert!(packs.pack(&u3).is_none());
        assert!(packs.pack(&u4).is_some());
        drop(held);
        assert!(packs.pack(&u1).is_some());
    }
}
