//! `ekabuild push` (`docs/m4-design.md` §4, Decision 30 D7–D9).
//!
//! Architecture (D7, option c): a standalone client. Path metadata comes
//! from the daemon over the ordinary worker protocol (`QueryPathInfo`), so
//! it works against ekabuildd and a stock `nix-daemon`, and signing keys
//! stay in this process. Contents are read from the store directory and
//! decomposed here with the store's own object code
//! ([`ekabuild_store::objects::ObjectStore`] over an in-memory index in a
//! scratch directory), so no daemon state is read and no new worker op is
//! needed. Every path is checked twice before anything names it: the NAR
//! dumped from disk and the NAR rendered back from its objects
//! ([`render_manifest`]) must both match the daemon's `narHash`/`narSize`
//! (§2.7 item 5).
//!
//! Upload order (§2.4): packs, manifests, NARs, narinfos (references
//! first), listings.
//!
//! Manifests (M7c WP9): with `--manifest-version 2` (the default) a
//! directory target gets each path's `ekm.v1` manifest and its `ekm.v2`
//! forms ([`ekacas::manifest_v2`]): complete, and relative to the same
//! package in each `--delta-base` generation (whose `ekm.v1` manifest the
//! cache already has). `nix-cache-info` says `CASManifests: v1 v2` once
//! the push is done. A manifest or narinfo is the commit point, so a
//! killed push leaves only unreferenced packs, which the journal (static
//! targets) or `push/missing` (HTTP targets) lets a rerun reuse.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_core::{Hash, HashAlgo, ValidPathInfo};
use ekabuild_store::manifest::{object_keys, render_manifest, tree_of};
use ekabuild_store::objects::{MemoryIndex, ObjectKey, ObjectStore};
use ekabuild_subst::{Compression, NarInfo};
use ekacas::fingerprint::cas_root;
use ekacas::layout::{
    CAS_MANIFESTS_KEY, CAS_MANIFESTS_V1_V2, CONFIG_PATH, NARINFO_CAS_MANIFEST,
    NARINFO_CAS_MANIFEST_V2, NARINFO_CAS_ROOT, NARINFO_CAS_SIG, NIX_CACHE_INFO, config_json,
    listing_path, manifest_path, manifest_v2_based_path, manifest_v2_path, narinfo_path, pack_name,
    pack_path,
};
use ekacas::pack::{ObjectKind, PackBuilder};
use ekacas::store_path::nix32_encode;
use ekacas::{
    BaseContent, BlobDigest, Directory, DirectoryDigest, Layout, Listing, Location, ManifestV2,
    Node, PathManifest, SecretKey, Signature, Statement, Tree,
};
use sha2::{Digest as _, Sha256};

use crate::decompose::{CompressedNar, decompose};
use crate::error::{Error, Result};
use crate::journal::{self, Journal};
use crate::source::{Source, Spec, follow_links, on_disk, parse_installable};
use crate::target::{DirTarget, HttpTarget};

/// Default size at which a pack is sealed and uploaded (§4.2: 16–64 MiB).
pub(crate) const DEFAULT_PACK_SIZE: u64 = 32 << 20;

/// Test hook: after this many packs are uploaded and journaled, report on
/// stderr and wait to be killed (`tests/push.rs` resume test).
const PAUSE_AFTER_PACKS_ENV: &str = "EKABUILD_TEST_PAUSE_AFTER_PACKS";

/// What to push, and where.
#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) to: String,
    pub(crate) keys: Vec<PathBuf>,
    pub(crate) nar: bool,
    pub(crate) listing: bool,
    /// The store to read paths from (`--store`, `--store-root`; see
    /// [`crate::source`]).
    pub(crate) store: Spec,
    /// How many paths are decomposed, and packs uploaded to an HTTP
    /// target, at once (`-j`).
    pub(crate) jobs: usize,
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) pack_size: u64,
    /// zstd level of published records and manifests ([`PUBLISH_ZSTD_LEVEL`]
    /// by default; [`ekacas::pack::ZSTD_LEVEL`] copies the records as the
    /// scratch store wrote them).
    pub(crate) zstd_level: i32,
    /// The generations to publish deltas from, each by its roots
    /// (`--delta-base`; [`crate::deltas`]). Empty: no deltas.
    pub(crate) delta_bases: Vec<Vec<String>>,
    /// Publish a delta only below this share of the bytes it replaces.
    pub(crate) delta_margin: f64,
    /// `--manifest-version`: 1 writes `ekm.v1` only, 2 also `ekm.v2`.
    pub(crate) manifest_version: u8,
    /// Installables: store paths, symlinks to them, `DRV^OUTPUTS`.
    pub(crate) paths: Vec<String>,
}

/// What a push did.
#[derive(Debug, Default)]
pub(crate) struct Report {
    /// Paths in the closure.
    pub(crate) closure: usize,
    /// Paths published by this run.
    pub(crate) pushed: usize,
    /// Packs uploaded.
    pub(crate) packs: usize,
    /// Objects uploaded.
    pub(crate) objects: usize,
    /// Bytes of packs uploaded.
    pub(crate) pack_bytes: u64,
    /// Delta computation, when `--delta-base` was given.
    pub(crate) deltas: Option<crate::deltas::Stats>,
    /// `ekm.v2` manifests written (complete and based).
    pub(crate) manifests_v2: usize,
}

enum Target {
    Dir(DirTarget),
    Http(HttpTarget),
}

/// A path of the closure that this run publishes.
struct NewPath {
    path: StorePath,
    statement: Statement,
    sigs: BTreeSet<ekabuild_core::Signature>,
    tree: Tree,
    nar: Option<CompressedNar>,
}

fn parse_target(to: &str, token: Option<String>) -> Result<Target> {
    if let Some(dir) = to.strip_prefix("file://") {
        if dir.contains('?') {
            return Err(Error::new(
                "parameters on file:// targets are not supported",
            ));
        }
        return Ok(Target::Dir(DirTarget::new(PathBuf::from(dir))?));
    }
    if to.starts_with("http://") || to.starts_with("https://") {
        return Ok(Target::Http(HttpTarget::new(to, token)?));
    }
    if to.contains("://") {
        return Err(Error::new(format!(
            "unsupported target '{to}': push to a directory and mirror it \
             (e.g. `aws s3 sync DIR s3://bucket`)"
        )));
    }
    Ok(Target::Dir(DirTarget::new(PathBuf::from(to))?))
}

/// The closure of `roots` with each path's info.
async fn closure(
    source: &mut Source,
    store_dir: &StoreDir,
    roots: &[StorePath],
) -> Result<BTreeMap<StorePath, UnkeyedValidPathInfo>> {
    let mut infos = BTreeMap::new();
    let mut todo: Vec<StorePath> = roots.to_vec();
    while let Some(p) = todo.pop() {
        if infos.contains_key(&p) {
            continue;
        }
        let info = source
            .query_path_info(&p)
            .await?
            .ok_or_else(|| Error::new(format!("path '{}' is not valid", store_dir.display(&p))))?;
        todo.extend(info.references.iter().cloned());
        infos.insert(p, info);
    }
    Ok(infos)
}

/// Paths in dependency order: every path after its references.
fn topo_order(infos: &BTreeMap<StorePath, UnkeyedValidPathInfo>) -> Vec<StorePath> {
    let mut out = Vec::with_capacity(infos.len());
    let mut done: HashSet<&StorePath> = HashSet::new();
    for start in infos.keys() {
        // Iterative post-order DFS.
        let mut stack: Vec<(&StorePath, bool)> = vec![(start, false)];
        while let Some((p, expanded)) = stack.pop() {
            if expanded {
                if done.insert(p) {
                    out.push(p.clone());
                }
                continue;
            }
            if done.contains(p) {
                continue;
            }
            stack.push((p, true));
            if let Some(i) = infos.get(p) {
                for r in i.references.iter().rev() {
                    if r != p && !done.contains(r) {
                        stack.push((r, false));
                    }
                }
            }
        }
    }
    out
}

/// The objects of a tree in upload order: a depth-first pre-order walk,
/// each directory before its entries, each blob index before its chunks,
/// so that a client's range reads of one path are mostly contiguous.
fn tree_order(tree: &Tree, root: &Node, seen: &mut HashSet<ObjectKey>, out: &mut Vec<ObjectKey>) {
    let dirs: HashMap<DirectoryDigest, &Directory> =
        tree.directories().iter().map(|d| (d.digest(), d)).collect();
    let mut stack: Vec<&Node> = vec![root];
    let mut push = |kind, digest, out: &mut Vec<ObjectKey>| {
        let key = ObjectKey { kind, digest };
        let new = seen.insert(key);
        if new {
            out.push(key);
        }
        new
    };
    while let Some(node) = stack.pop() {
        match node {
            Node::Symlink { .. } => {}
            Node::File { digest, .. } => match tree.blob_indexes().get(digest) {
                Some(index) => {
                    if push(ObjectKind::BlobIndex, digest.digest(), out) {
                        for c in index.chunks() {
                            push(ObjectKind::Chunk, c.digest.digest(), out);
                        }
                    }
                }
                None => {
                    push(ObjectKind::Chunk, digest.digest(), out);
                }
            },
            Node::Directory { digest, .. } => {
                if push(ObjectKind::Directory, digest.digest(), out)
                    && let Some(d) = dirs.get(digest)
                {
                    let children: Vec<&Node> = d.iter().map(|(_, n)| n).collect();
                    stack.extend(children.into_iter().rev());
                }
            }
        }
    }
}

/// SHA-256 and length of what is written.
#[derive(Default)]
struct HashSink {
    sha: Sha256,
    size: u64,
}

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.sha.update(buf);
        self.size += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn to_core_sig(s: &Signature) -> ekabuild_core::Signature {
    ekabuild_core::Signature {
        key_name: s.key_name.clone(),
        sig: s.sig.clone(),
    }
}

/// `sig` in the canonical form a manifest requires, if it is in it.
fn canonical_sig(sig: &ekabuild_core::Signature) -> Option<Signature> {
    let text = sig.to_string();
    let s = Signature::parse(&text).ok()?;
    (s.to_string() == text).then_some(s)
}

/// Decomposes and verifies one path, and signs its statement.
fn prepare(
    objects: &ObjectStore,
    store_dir: &StoreDir,
    real_store_dir: Option<&Path>,
    path: &StorePath,
    info: &UnkeyedValidPathInfo,
    keys: &[SecretKey],
    nar_dir: Option<&Path>,
) -> Result<NewPath> {
    let full = store_dir.display(path);
    if info.nar_hash.algo() != HashAlgo::Sha256 {
        return Err(Error::new(format!("'{full}': narHash is not SHA-256")));
    }
    // `realStoreDir` (`DIR/nix/store` for `local?root=DIR`, whatever the
    // logical store dir; `nix:src/libstore/include/nix/store/local-fs-store.hh`).
    let d = decompose(objects, &on_disk(store_dir, real_store_dir, path), nar_dir)?;
    if d.nar_hash != info.nar_hash.digest() || d.nar_size != info.nar_size {
        return Err(Error::new(format!(
            "'{full}' does not match its narHash/narSize (was it modified?)"
        )));
    }
    let tree = tree_of(objects, &d.root)?;
    let mut nar_hash = [0u8; 32];
    nar_hash.copy_from_slice(info.nar_hash.digest());
    let statement = Statement {
        store_path: full.clone(),
        nar_hash,
        nar_size: info.nar_size,
        references: info
            .references
            .iter()
            .map(|r| store_dir.display(r))
            .collect(),
        deriver: info.deriver.as_ref().map(|r| store_dir.display(r)),
        ca: info.ca.as_ref().map(|c| c.to_string()),
        root: d.root,
    };
    // Sig: copy the existing ones; add one per key that has none.
    let mut sigs = info.sigs.clone();
    for k in keys {
        if !sigs.iter().any(|s| s.key_name == k.name) {
            sigs.insert(to_core_sig(&k.sign(statement.nix_fingerprint().as_bytes())));
        }
    }
    let np = NewPath {
        path: path.clone(),
        statement,
        sigs,
        tree,
        nar: d.nar,
    };
    // Render the NAR back from the objects: what a client will rebuild.
    let m = np.manifest(keys, Layout::new())?;
    let rendered = render_manifest(objects, &m, HashSink::default())?;
    if rendered.sha.finalize().as_slice() != nar_hash || rendered.size != info.nar_size {
        return Err(Error::new(format!(
            "'{full}': the NAR rendered from its objects does not match its narHash"
        )));
    }
    Ok(np)
}

impl NewPath {
    fn manifest(&self, keys: &[SecretKey], layout: Layout) -> Result<PathManifest> {
        Ok(PathManifest {
            statement: self.statement.clone(),
            sigs: self.sigs.iter().filter_map(canonical_sig).collect(),
            cas_sigs: keys.iter().map(|k| self.statement.sign_cas(k)).collect(),
            tree: self.tree.clone(),
            layout,
        })
    }

    fn hash_part(&self) -> &str {
        self.path.hash_part()
    }
}

/// Collects records into packs of about `target` bytes.
struct Packer {
    target: u64,
    builder: PackBuilder,
    rows: Vec<(ObjectKey, u64, u32)>,
}

/// A sealed pack: its bytes and its records (key, offset, length).
struct Sealed {
    bytes: Vec<u8>,
    rows: Vec<(ObjectKey, u64, u32)>,
}

impl Packer {
    fn new(target: u64) -> Self {
        Self {
            target,
            builder: PackBuilder::published(),
            rows: Vec::new(),
        }
    }

    /// Adds a record; returns the previous pack if this one would overflow it.
    fn add(&mut self, key: ObjectKey, record: &[u8]) -> Result<Option<Sealed>> {
        let sealed =
            if !self.builder.is_empty() && self.builder.len() + record.len() as u64 > self.target {
                self.seal()
            } else {
                None
            };
        let len = u32::try_from(record.len()).map_err(|_| Error::new("record too large"))?;
        let off = self.builder.push_bytes(record);
        self.rows.push((key, off, len));
        Ok(sealed)
    }

    fn seal(&mut self) -> Option<Sealed> {
        if self.builder.is_empty() {
            return None;
        }
        let builder = std::mem::replace(&mut self.builder, PackBuilder::published());
        Some(Sealed {
            bytes: builder.finish(),
            rows: std::mem::take(&mut self.rows),
        })
    }
}

/// The zstd level `ekabuild push` publishes at. The local store writes
/// records at [`ekacas::pack::ZSTD_LEVEL`] (3) for ingest speed; a
/// publisher compresses once for every client, and on the update-delta
/// benchmark level 19 makes published packs ~9% and manifests ~20%
/// smaller (research/experiments/dedup-results.md, "M4a transfer").
/// Decompression speed does not depend on the level, and clients append
/// the records verbatim.
pub(crate) const PUBLISH_ZSTD_LEVEL: i32 = 19;

/// How many records are recompressed in parallel at a time.
const RECOMPRESS_BATCH: usize = 4096;

/// The records of `keys` from the scratch store, recompressed at `level`
/// (in parallel; verbatim at the store's own level). Each is the same
/// object: the record is decoded and verified, then encoded again.
fn publish_records(objects: &ObjectStore, keys: &[ObjectKey], level: i32) -> Result<Vec<Vec<u8>>> {
    use rayon::prelude::*;
    keys.par_iter()
        .map(|key| -> Result<Vec<u8>> {
            let rec = objects.read_record(key.digest, key.kind)?;
            if level == ekacas::pack::ZSTD_LEVEL {
                return Ok(rec);
            }
            let (h, _, raw) = ekacas::pack::parse_record_raw(&rec)
                .map_err(|e| Error::new(format!("{} {}: {e}", key.kind, key.digest)))?;
            let re = ekacas::pack::prepare_record_level(h.kind, h.digest, &raw, level)
                .map_err(|e| Error::new(format!("{} {}: {e}", key.kind, key.digest)))?;
            // Never publish a larger record than the store already has.
            Ok(if re.bytes.len() < rec.len() {
                re.bytes
            } else {
                rec
            })
        })
        .collect()
}

fn load_keys(files: &[PathBuf]) -> Result<Vec<SecretKey>> {
    files
        .iter()
        .map(|f| {
            let text = std::fs::read_to_string(f)
                .map_err(|e| Error::new(format!("reading key '{}': {e}", f.display())))?;
            SecretKey::parse(text.trim())
                .map_err(|e| Error::new(format!("key '{}': {e}", f.display())))
        })
        .collect()
}

/// A thread pool of `jobs` threads for `-j`.
fn pool(jobs: usize) -> Result<rayon::ThreadPool> {
    rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .thread_name(|i| format!("ekabuild-push-{i}"))
        .build()
        .map_err(|e| Error::new(format!("thread pool: {e}")))
}

fn pause_hook(packs: usize) {
    let Some(n) = std::env::var(PAUSE_AFTER_PACKS_ENV)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    else {
        return;
    };
    if packs >= n {
        eprintln!("ekabuild: paused after {packs} packs");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    }
}

/// Runs a push.
pub(crate) async fn push(opts: Options) -> Result<Report> {
    let keys = load_keys(&opts.keys)?;
    let token = match &opts.token_file {
        Some(f) => Some(
            std::fs::read_to_string(f)
                .map_err(|e| Error::new(format!("reading token '{}': {e}", f.display())))?
                .trim()
                .to_owned(),
        ),
        None => None,
    };
    let target = parse_target(&opts.to, token)?;
    let store_dir = &opts.store.store_dir;
    let real_store_dir = opts.store.real_store_dir.as_deref();
    let installables = opts
        .paths
        .iter()
        .map(|a| parse_installable(store_dir, a))
        .collect::<Result<Vec<_>>>()?;
    let mut source = opts.store.open().await?;
    let roots = source.resolve(&installables).await?;
    let infos = closure(&mut source, store_dir, &roots).await?;
    let bases = if opts.delta_bases.is_empty() {
        None
    } else {
        let mut gens = Vec::new();
        for g in &opts.delta_bases {
            let base_roots: Vec<StorePath> = g
                .iter()
                .map(|a| follow_links(store_dir, a))
                .collect::<Result<_>>()?;
            let base_infos = closure(&mut source, store_dir, &base_roots).await?;
            gens.push(base_infos.into_keys().collect());
        }
        Some(crate::deltas::Bases::new(gens))
    };
    let v2 = opts.manifest_version >= 2;
    drop(source);
    let order = topo_order(&infos);
    let mut report = Report {
        closure: order.len(),
        ..Report::default()
    };

    // Which paths the cache already has, and (static targets) the
    // locations of the objects their manifests name.
    let mut known: HashMap<ObjectKey, Location> = HashMap::new();
    let mut todo: Vec<&StorePath> = Vec::new();
    // Paths the cache has as ekm.v1 only (pushed before ekm.v2).
    let mut v1_only: Vec<PathManifest> = Vec::new();
    match &target {
        Target::Dir(t) => {
            init_dir(t, store_dir)?;
            for p in &order {
                let hp = p.hash_part();
                let m = t
                    .read(&manifest_path(hp)?)?
                    .and_then(|b| PathManifest::decode(&b).ok());
                let have_manifest = m.is_some();
                if let Some(m) = m {
                    harvest(&m, &mut known);
                    if v2 && !t.exists(&manifest_v2_path(hp)?) {
                        v1_only.push(m);
                    }
                }
                if !(have_manifest && (!opts.nar || t.exists(&narinfo_path(hp)?))) {
                    todo.push(p);
                }
            }
        }
        Target::Http(t) => {
            for p in &order {
                if !t.exists(&manifest_path(p.hash_part())?).await? {
                    todo.push(p);
                }
            }
        }
    }

    // Decompose and verify the new paths.
    let scratch = tempfile::Builder::new()
        .prefix("ekabuild-push-")
        .tempdir()?;
    let objects = ObjectStore::open(scratch.path(), Arc::new(MemoryIndex::new()))?;
    let nar_dir = match &target {
        Target::Dir(_) if opts.nar => Some(scratch.path()),
        _ => None,
    };
    let jobs = opts.jobs.max(1);
    let prep = |p: &StorePath| {
        prepare(
            &objects,
            store_dir,
            real_store_dir,
            p,
            &infos[p],
            &keys,
            nar_dir,
        )
    };
    let new_paths: Vec<NewPath> = if jobs == 1 {
        todo.iter().map(|p| prep(p)).collect::<Result<_>>()?
    } else {
        // Paths are independent: decompose them on `jobs` threads, one
        // path per task (as `ekabuild_store::import`), into the shared
        // scratch store. The result keeps `todo`'s order, so what is
        // published is the same as with `-j 1`.
        use rayon::prelude::*;
        pool(jobs)?.install(|| {
            todo.par_iter()
                .with_max_len(1)
                .map(|p| prep(p))
                .collect::<Result<_>>()
        })?
    };
    let mut upload_order = Vec::new();
    let mut seen = HashSet::new();
    for np in &new_paths {
        tree_order(&np.tree, &np.statement.root, &mut seen, &mut upload_order);
    }

    let jpath = journal::default_path(&opts.to)?;
    let mut journal = Journal::open(&jpath)?;
    match &target {
        Target::Dir(t) => {
            let mut pack_present: HashMap<Arc<str>, bool> = HashMap::new();
            let mut missing = Vec::new();
            for key in upload_order {
                if known.contains_key(&key) {
                    continue;
                }
                if let Some(loc) = journal.lookup(key.kind, &key.digest)? {
                    let present = *pack_present
                        .entry(Arc::clone(&loc.pack))
                        .or_insert_with(|| t.exists(&loc.pack));
                    if present {
                        known.insert(key, loc);
                        continue;
                    }
                }
                missing.push(key);
            }
            let mut packer = Packer::new(opts.pack_size);
            let mut upload = |sealed: Sealed, report: &mut Report| -> Result<()> {
                let rel = pack_path(&pack_name(&sealed.bytes));
                if !t.exists(&rel) {
                    t.write(&rel, &sealed.bytes)?;
                }
                report.packs += 1;
                report.objects += sealed.rows.len();
                report.pack_bytes += sealed.bytes.len() as u64;
                let pack: Arc<str> = Arc::from(rel);
                let rows: Vec<_> = sealed
                    .rows
                    .iter()
                    .map(|(k, offset, record_len)| {
                        let loc = Location {
                            pack: Arc::clone(&pack),
                            offset: *offset,
                            record_len: *record_len,
                        };
                        known.insert(*k, loc.clone());
                        (k.kind, k.digest, loc)
                    })
                    .collect();
                journal.record(&rows)?;
                pause_hook(report.packs);
                Ok(())
            };
            for batch in missing.chunks(RECOMPRESS_BATCH) {
                let recs = publish_records(&objects, batch, opts.zstd_level)?;
                for (key, rec) in batch.iter().zip(recs) {
                    if let Some(s) = packer.add(*key, &rec)? {
                        upload(s, &mut report)?;
                    }
                }
            }
            if let Some(s) = packer.seal() {
                upload(s, &mut report)?;
            }

            // Deltas (M4b): their own packs, per generation (M7c), before
            // the manifests naming them.
            let mut by_target: BTreeMap<BlobDigest, Vec<(BlobDigest, Location)>> = BTreeMap::new();
            if let Some(bases) = bases.as_ref().filter(|b| !b.is_empty()) {
                let exists = |u: &str| t.exists(u);
                let input = crate::deltas::Input {
                    store_dir,
                    real_store_dir,
                    paths: new_paths
                        .iter()
                        .map(|np| (&np.path, &np.tree, &np.statement.root))
                        .collect(),
                    known: &known,
                    margin: opts.delta_margin,
                    level: crate::deltas::LEVEL,
                    pack_exists: &exists,
                };
                let j = std::sync::Mutex::new(journal);
                let (records, mut published, stats) =
                    crate::deltas::compute(&input, bases, Some(&j))?;
                journal = j.into_inner().unwrap_or_else(|e| e.into_inner());
                let (new, packs, bytes) = crate::deltas::pack(records, opts.pack_size, |b| {
                    let rel = pack_path(&pack_name(&b));
                    if !t.exists(&rel) {
                        t.write(&rel, &b)?;
                    }
                    Ok(rel)
                })?;
                journal.deltas_published(&new)?;
                report.packs += packs;
                report.pack_bytes += bytes;
                published.extend(new);
                for (target, base, loc) in published {
                    by_target.entry(target).or_default().push((base, loc));
                }
                report.deltas = Some(stats);
            }

            // Manifests, then NARs, then narinfos, then listings.
            let mut base_content: HashMap<StorePath, Option<BaseContent>> = HashMap::new();
            for np in &new_paths {
                let mut layout = Layout::new();
                for key in object_keys(&np.tree, &np.statement.root)? {
                    let loc = known.get(&key).ok_or_else(|| {
                        Error::new(format!("{} {} has no location", key.kind, key.digest))
                    })?;
                    layout.insert(key.kind, key.digest, loc.clone())?;
                }
                for (target, (base, loc)) in
                    crate::deltas::for_tree(&np.tree, &np.statement.root, &by_target)
                {
                    layout.insert_delta(target, *base, loc.clone())?;
                }
                let m = np.manifest(&keys, layout)?;
                t.write(
                    &manifest_path(np.hash_part())?,
                    &m.encode_level(opts.zstd_level)?,
                )?;
                if v2 {
                    report.manifests_v2 += write_v2(
                        t,
                        &m,
                        np,
                        bases.as_ref(),
                        &mut base_content,
                        opts.zstd_level,
                    )?;
                }
            }
            for m in &v1_only {
                let hp = m.statement.hash_part()?;
                t.write(
                    &manifest_v2_path(hp)?,
                    &ManifestV2::full(m)?.encode_level(opts.zstd_level)?,
                )?;
                report.manifests_v2 += 1;
            }
            if opts.nar {
                let copy = |np: &NewPath| -> Result<()> {
                    if let Some(nar) = &np.nar {
                        let rel = nar_url(nar);
                        if !t.exists(&rel) {
                            t.copy_from(&rel, nar.file.path())?;
                        }
                    }
                    Ok(())
                };
                if jobs == 1 {
                    new_paths.iter().try_for_each(copy)?;
                } else {
                    use rayon::prelude::*;
                    pool(jobs)?
                        .install(|| new_paths.par_iter().with_max_len(1).try_for_each(copy))?;
                }
                for np in &new_paths {
                    let text = narinfo_text(np, &keys, store_dir, &infos[&np.path], v2)?;
                    t.write(&narinfo_path(np.hash_part())?, text.as_bytes())?;
                }
            }
            report.pushed = new_paths.len();
            if opts.listing {
                for r in &roots {
                    write_listing(t, r, &infos)?;
                }
            }
            if v2 {
                advertise_v2(t)?;
            }
        }
        Target::Http(t) => {
            let keys_wanted: Vec<_> = upload_order.iter().map(|k| (k.kind, k.digest)).collect();
            let missing = t.missing(&keys_wanted).await?;
            let mut packer = Packer::new(opts.pack_size);
            let mut sealed = Vec::new();
            let wanted: Vec<ObjectKey> = upload_order
                .iter()
                .filter(|k| missing.contains(&(k.kind, k.digest)))
                .copied()
                .collect();
            for batch in wanted.chunks(RECOMPRESS_BATCH) {
                let recs = publish_records(&objects, batch, opts.zstd_level)?;
                for (key, rec) in batch.iter().zip(recs) {
                    sealed.extend(packer.add(*key, &rec)?);
                }
            }
            sealed.extend(packer.seal());
            let mut known: HashMap<ObjectKey, Location> = HashMap::new();
            let uploaded: Arc<str> = Arc::from("uploaded");
            // Up to `jobs` pack uploads in flight; the manifests naming
            // their objects follow once all are done.
            let mut uploads = tokio::task::JoinSet::new();
            let mut done = 0;
            for s in sealed {
                for (k, offset, record_len) in &s.rows {
                    known.insert(
                        *k,
                        Location {
                            pack: uploaded.clone(),
                            offset: *offset,
                            record_len: *record_len,
                        },
                    );
                }
                report.objects += s.rows.len();
                report.pack_bytes += s.bytes.len() as u64;
                if uploads.len() >= jobs {
                    join_upload(&mut uploads, &mut done).await?;
                }
                let t = t.clone();
                uploads.spawn(async move { t.put_pack(s.bytes).await });
            }
            while !uploads.is_empty() {
                join_upload(&mut uploads, &mut done).await?;
            }
            report.packs += done;
            // Deltas (M7c WP10): uploaded to `push/delta-pack`; the server
            // lists them in the manifests it serves. The chunks the server
            // already had cost what the scratch store's records do.
            if let Some(bases) = bases.as_ref().filter(|b| !b.is_empty()) {
                for key in &upload_order {
                    if key.kind == ObjectKind::Chunk && !known.contains_key(key) {
                        let len = objects.read_record(key.digest, key.kind)?.len();
                        known.insert(
                            *key,
                            Location {
                                pack: uploaded.clone(),
                                offset: 0,
                                record_len: u32::try_from(len).unwrap_or(u32::MAX),
                            },
                        );
                    }
                }
                let no_packs = |_: &str| false;
                let input = crate::deltas::Input {
                    store_dir,
                    real_store_dir,
                    paths: new_paths
                        .iter()
                        .map(|np| (&np.path, &np.tree, &np.statement.root))
                        .collect(),
                    known: &known,
                    margin: opts.delta_margin,
                    level: crate::deltas::LEVEL,
                    pack_exists: &no_packs,
                };
                let j = std::sync::Mutex::new(journal);
                let (records, _, stats) = crate::deltas::compute(&input, bases, Some(&j))?;
                let mut packs = Vec::new();
                let (_, n, bytes) = crate::deltas::pack(records, opts.pack_size, |b| {
                    packs.push(b);
                    Ok(format!("pending/{}", packs.len()))
                })?;
                for b in packs {
                    t.put_delta_pack(b).await?;
                }
                report.packs += n;
                report.pack_bytes += bytes;
                report.deltas = Some(stats);
            }
            for np in &new_paths {
                let m = np.manifest(&keys, Layout::new())?;
                t.put_path(np.hash_part(), m.encode_level(opts.zstd_level)?)
                    .await?;
            }
            report.pushed = new_paths.len();
        }
    }
    Ok(report)
}

/// Waits for one pack upload of `set` to finish.
async fn join_upload(set: &mut tokio::task::JoinSet<Result<()>>, done: &mut usize) -> Result<()> {
    if let Some(r) = set.join_next().await {
        r.map_err(|e| Error::new(format!("internal error: {e}")))??;
        *done += 1;
        pause_hook(*done);
    }
    Ok(())
}

/// Every object location a present manifest names for its own tree.
fn harvest(m: &PathManifest, known: &mut HashMap<ObjectKey, Location>) {
    let Ok(keys) = object_keys(&m.tree, &m.statement.root) else {
        return;
    };
    for key in keys {
        if let Some(loc) = m.layout.get(key.kind, key.digest) {
            known.entry(key).or_insert_with(|| loc.clone());
        }
    }
}

/// Writes the `ekm.v2` manifests of `m` (pushed path `np`): complete, and
/// relative to each candidate base path whose `ekm.v1` manifest the cache
/// has. Returns how many were written.
fn write_v2(
    t: &DirTarget,
    m: &PathManifest,
    np: &NewPath,
    bases: Option<&crate::deltas::Bases>,
    content: &mut HashMap<StorePath, Option<BaseContent>>,
    level: i32,
) -> Result<usize> {
    let hp = np.hash_part();
    t.write(
        &manifest_v2_path(hp)?,
        &ManifestV2::full(m)?.encode_level(level)?,
    )?;
    let mut n = 1;
    for b in bases.map(|b| b.candidates(&np.path)).unwrap_or_default() {
        let c = match content.get(&b) {
            Some(c) => c,
            None => {
                let c = t
                    .read(&manifest_path(b.hash_part())?)?
                    .and_then(|bytes| PathManifest::decode(&bytes).ok())
                    .map(|bm| BaseContent::of(&bm.tree, &bm.statement.root));
                content.entry(b.clone()).or_insert(c)
            }
        };
        let Some(c) = c else { continue };
        let full_base = np
            .statement
            .store_path
            .rsplit_once('/')
            .map(|(dir, _)| format!("{dir}/{}", b.base_name()))
            .ok_or_else(|| Error::new("bad store path"))?;
        let v = ManifestV2::based(m, &full_base, c)?;
        t.write(
            &manifest_v2_based_path(hp, b.hash_part())?,
            &v.encode_level(level)?,
        )?;
        n += 1;
    }
    Ok(n)
}

/// Adds `CASManifests: v1 v2` to `nix-cache-info` (every path pushed with
/// `--manifest-version 2` has both).
fn advertise_v2(t: &DirTarget) -> Result<()> {
    let text = t
        .read(NIX_CACHE_INFO)?
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let mut out = String::new();
    for l in text.lines() {
        if l.split_once(':').map(|(k, _)| k.trim()) != Some(CAS_MANIFESTS_KEY) {
            out.push_str(l);
            out.push('\n');
        }
    }
    out.push_str(&format!("{CAS_MANIFESTS_KEY}: {CAS_MANIFESTS_V1_V2}\n"));
    if out != text {
        t.write(NIX_CACHE_INFO, out.as_bytes())?;
    }
    Ok(())
}

/// Writes `nix-cache-info` (with `CASLayout: v1`) and `cas/v1/config.json`
/// if absent, and checks an existing cache's store directory.
fn init_dir(t: &DirTarget, store_dir: &StoreDir) -> Result<()> {
    match t.read(NIX_CACHE_INFO)? {
        None => t.write(
            NIX_CACHE_INFO,
            format!("StoreDir: {}\nCASLayout: v1\n", store_dir.as_str()).as_bytes(),
        )?,
        Some(bytes) => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            let field = |name: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(name)?.strip_prefix(": "))
                    .map(str::trim)
            };
            if let Some(dir) = field("StoreDir")
                && dir != store_dir.as_str()
            {
                return Err(Error::new(format!(
                    "the cache at '{}' is for store '{dir}', not '{}'",
                    t.root().display(),
                    store_dir.as_str()
                )));
            }
            if field("CASLayout").is_none() {
                let mut text = text.clone();
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                }
                text.push_str("CASLayout: v1\n");
                t.write(NIX_CACHE_INFO, text.as_bytes())?;
            }
        }
    }
    let config = config_json();
    match t.read(CONFIG_PATH)? {
        None => t.write(CONFIG_PATH, config.as_bytes())?,
        Some(b) if b != config.as_bytes() => eprintln!(
            "warning: '{CONFIG_PATH}' of the cache differs from this chunker; \
             objects will dedup less"
        ),
        Some(_) => {}
    }
    Ok(())
}

/// `nar/<nix32 FileHash>.nar.zst`, as upstream names NARs.
fn nar_url(nar: &CompressedNar) -> String {
    format!("nar/{}.nar.zst", nix32_encode(&nar.file_hash))
}

/// The stock narinfo plus `CASRoot`, `CASManifest` and `CASSig`.
fn narinfo_text(
    np: &NewPath,
    keys: &[SecretKey],
    store_dir: &StoreDir,
    info: &UnkeyedValidPathInfo,
    v2: bool,
) -> Result<String> {
    let nar = np
        .nar
        .as_ref()
        .ok_or_else(|| Error::new("no NAR was written"))?;
    let mut info = info.clone();
    info.sigs = np.sigs.clone();
    let vpi = ValidPathInfo {
        path: np.path.clone(),
        info,
    };
    let mut ni = NarInfo::from_path_info(&vpi, nar_url(nar), Compression::Zstd);
    ni.file_hash = Hash::from_digest(HashAlgo::Sha256, &nar.file_hash);
    ni.file_size = nar.file_size;
    let mut text = ni.to_string(store_dir);
    text.push_str(&format!(
        "{NARINFO_CAS_ROOT}: {}\n{NARINFO_CAS_MANIFEST}: {}\n",
        cas_root(&np.statement.root),
        manifest_path(np.hash_part())?
    ));
    if v2 {
        text.push_str(&format!(
            "{NARINFO_CAS_MANIFEST_V2}: {}\n",
            manifest_v2_path(np.hash_part())?
        ));
    }
    for k in keys {
        text.push_str(&format!(
            "{NARINFO_CAS_SIG}: {}\n",
            np.statement.sign_cas(k)
        ));
    }
    Ok(text)
}

/// `cas/v1/r/<hashpart>.ekc` for `root`, unless already identical.
fn write_listing(
    t: &DirTarget,
    root: &StorePath,
    infos: &BTreeMap<StorePath, UnkeyedValidPathInfo>,
) -> Result<()> {
    let mut names = BTreeSet::new();
    let mut todo = vec![root];
    while let Some(p) = todo.pop() {
        if names.insert(p.base_name().to_owned())
            && let Some(i) = infos.get(p)
        {
            todo.extend(i.references.iter());
        }
    }
    let listing = Listing::new(names)?;
    let rel = listing_path(root.hash_part())?;
    if let Some(old) = t.read(&rel)?
        && Listing::decode(&old).ok().as_ref() == Some(&listing)
    {
        return Ok(());
    }
    t.write(&rel, &listing.encode()?)
}
