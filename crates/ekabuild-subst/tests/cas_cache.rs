//! Chunk-level substitution (ekacas cache v1) against an in-test HTTP
//! server serving a fixture cache built with `ekacas`'s `PackBuilder` and
//! manifest encoder, into an in-memory `CasSink` that renders the NAR from
//! the CAS objects it received.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use ekabuild_core::{StorePath, ValidPathInfo};
use ekabuild_subst::error::SinkError;
use ekabuild_subst::{
    CasConfig, CasPathInfo, CasSession, CasSink, Compression, NarIngest, NarSink, ObjectKey,
    RenderedNar, SubstError, SubstShared, SubstituteOutcome, Substituter, TreeAdopt, VerifiedNar,
    VerifiedRecord, VerifiedTree,
};
use ekacas::pack::{self, ObjectKind, PackBuilder};
use ekacas::{
    BaseContent, BlobDigest, BlobIndex, Digest, Directory, Layout, Location, ManifestV2, Name,
    Node, PathManifest, Statement, SymlinkTarget, Tree, layout,
};
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// --- the server ------------------------------------------------------------

#[derive(Default)]
struct ServerState {
    files: HashMap<String, Vec<u8>>,
    /// Paths answered with a full `200` even for a `Range` request.
    no_range: HashSet<String>,
    /// Paths whose `206` replies claim a range shifted by one byte (the
    /// body is the requested bytes).
    bad_content_range: HashSet<String>,
    hits: HashMap<String, usize>,
    /// (path, start, len) of every range served.
    ranges: Vec<(String, u64, u64)>,
    delay: Duration,
}

#[derive(Clone, Default)]
struct Server {
    st: Arc<Mutex<ServerState>>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
}

impl Server {
    fn put(&self, path: &str, body: Vec<u8>) {
        self.st.lock().files.insert(format!("/{path}"), body);
    }

    fn remove(&self, path: &str) {
        self.st.lock().files.remove(&format!("/{path}"));
    }

    fn get(&self, path: &str) -> Vec<u8> {
        self.st.lock().files[&format!("/{path}")].clone()
    }

    fn hits(&self, path: &str) -> usize {
        self.st
            .lock()
            .hits
            .get(&format!("/{path}"))
            .copied()
            .unwrap_or(0)
    }

    fn ranges(&self, path: &str) -> Vec<(u64, u64)> {
        let p = format!("/{path}");
        self.st
            .lock()
            .ranges
            .iter()
            .filter(|r| r.0 == p)
            .map(|r| (r.1, r.2))
            .collect()
    }

    async fn start(&self) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let this = this.clone();
                tokio::spawn(async move { this.handle(s).await });
            }
        });
        addr
    }

    async fn handle(&self, mut s: TcpStream) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        let mut lines = text.split("\r\n");
        let path = lines
            .next()
            .and_then(|l| l.split(' ').nth(1))
            .unwrap_or("/")
            .to_owned();
        let range = lines
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("range"))
            .and_then(|(_, v)| v.trim().strip_prefix("bytes=").map(str::to_owned))
            .and_then(|v| {
                let (a, b) = v.split_once('-')?;
                Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?))
            });
        let (body, no_range, bad_range, delay) = {
            let mut st = self.st.lock();
            *st.hits.entry(path.clone()).or_default() += 1;
            (
                st.files.get(&path).cloned(),
                st.no_range.contains(&path),
                st.bad_content_range.contains(&path),
                st.delay,
            )
        };
        let n = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_in_flight.fetch_max(n, Ordering::SeqCst);
        if range.is_some() && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let head = |status: &str, len: usize, extra: &str| {
            format!(
                "HTTP/1.1 {status}\r\nContent-Length: {len}\r\nConnection: close\r\n{extra}\r\n"
            )
            .into_bytes()
        };
        let out = match (body, range) {
            (None, _) => head("404 Not Found", 0, ""),
            (Some(b), Some((a, z))) if !no_range && a <= z && (z as usize) < b.len() => {
                self.st.lock().ranges.push((path.clone(), a, z - a + 1));
                let shift = u64::from(bad_range);
                let mut out = head(
                    "206 Partial Content",
                    (z - a + 1) as usize,
                    &format!(
                        "Content-Range: bytes {}-{}/{}\r\n",
                        a + shift,
                        z + shift,
                        b.len()
                    ),
                );
                out.extend_from_slice(&b[a as usize..=z as usize]);
                out
            }
            (Some(b), _) => {
                let mut out = head("200 OK", b.len(), "");
                out.extend(b);
                out
            }
        };
        // Done before the client can see the response: decrementing after
        // the write let a fast client start its next request first, so the
        // server briefly counted one more than the client had in flight.
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        let _ = s.write_all(&out).await;
        let _ = s.shutdown().await;
    }
}

// --- fixture trees -----------------------------------------------------------

#[derive(Clone)]
enum Spec {
    File(Vec<u8>, bool),
    Dir(Vec<(&'static str, Spec)>),
    Link(&'static str),
}

fn ser(out: &mut Vec<u8>, tok: &[u8]) {
    out.extend_from_slice(&(tok.len() as u64).to_le_bytes());
    out.extend_from_slice(tok);
    out.resize(out.len() + (8 - tok.len() % 8) % 8, 0);
}

fn spec_nar(s: &Spec, out: &mut Vec<u8>) {
    ser(out, b"(");
    ser(out, b"type");
    match s {
        Spec::File(c, x) => {
            ser(out, b"regular");
            if *x {
                ser(out, b"executable");
                ser(out, b"");
            }
            ser(out, b"contents");
            ser(out, c);
        }
        Spec::Link(t) => {
            ser(out, b"symlink");
            ser(out, b"target");
            ser(out, t.as_bytes());
        }
        Spec::Dir(entries) => {
            ser(out, b"directory");
            let mut e = entries.clone();
            e.sort_by_key(|(n, _)| *n);
            for (name, child) in &e {
                ser(out, b"entry");
                ser(out, b"(");
                ser(out, b"name");
                ser(out, name.as_bytes());
                ser(out, b"node");
                spec_nar(child, out);
                ser(out, b")");
            }
        }
    }
    ser(out, b")");
}

fn nar_of(s: &Spec) -> Vec<u8> {
    let mut v = Vec::new();
    ser(&mut v, b"nix-archive-1");
    spec_nar(s, &mut v);
    v
}

#[derive(Default)]
struct Objects {
    /// Chunks in first-seen order.
    chunks: Vec<(Digest, Vec<u8>)>,
    dirs: Vec<Directory>,
    blobs: Vec<(BlobDigest, BlobIndex)>,
}

fn decompose(s: &Spec, o: &mut Objects) -> Node {
    let chunk = |o: &mut Objects, c: &[u8]| {
        let d = Digest::of(c);
        if !o.chunks.iter().any(|(x, _)| *x == d) {
            o.chunks.push((d, c.to_vec()));
        }
    };
    match s {
        Spec::File(c, x) => {
            if let Some((bd, idx)) = BlobIndex::from_contents(c) {
                let mut off = 0usize;
                for ch in idx.chunks() {
                    chunk(o, &c[off..off + ch.len as usize]);
                    off += ch.len as usize;
                }
                o.blobs.push((bd, idx));
            } else {
                chunk(o, c);
            }
            Node::File {
                digest: BlobDigest::of(c),
                size: c.len() as u64,
                executable: *x,
            }
        }
        Spec::Link(t) => Node::Symlink {
            target: SymlinkTarget::new(t.as_bytes().to_vec()).unwrap(),
        },
        Spec::Dir(entries) => {
            let mut d = Directory::new();
            for (name, child) in entries {
                let n = decompose(child, o);
                d.insert(Name::new(name.as_bytes().to_vec()).unwrap(), n)
                    .unwrap();
            }
            o.dirs.push(d.clone());
            d.as_node()
        }
    }
}

/// Deterministic incompressible bytes.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn tree(seed: u64) -> Spec {
    Spec::Dir(vec![
        ("big", Spec::File(noise(seed, 300_000), false)),
        (
            "bin",
            Spec::Dir(vec![(
                "tool",
                Spec::File(format!("#!tool {seed}").into_bytes(), true),
            )]),
        ),
        ("empty", Spec::File(Vec::new(), false)),
        ("link", Spec::Link("bin/tool")),
        ("small", Spec::File(noise(seed + 1, 5000), false)),
    ])
}

// --- publishing --------------------------------------------------------------

struct PathSpec {
    path: StorePath,
    refs: Vec<StorePath>,
    spec: Spec,
    /// Serve this tree in the manifest instead (statement stays `spec`'s).
    lying_tree: Option<Spec>,
    sig: bool,
    cas_sig: bool,
}

impl PathSpec {
    fn new(path: StorePath, refs: &[&StorePath], spec: Spec) -> Self {
        Self {
            path,
            refs: refs.iter().map(|r| (*r).clone()).collect(),
            spec,
            lying_tree: None,
            sig: true,
            cas_sig: true,
        }
    }
}

struct Published {
    info: ValidPathInfo,
    nar: Vec<u8>,
    manifest: PathManifest,
    manifest_file: String,
    nar_file: String,
    pack_file: String,
}

const CAS_INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\nCASLayout: v1\n";

/// Publish `paths` on `srv` as an ekacas cache v1 (one pack, each object
/// once, in path and file order) plus stock narinfos and NARs.
fn publish(srv: &Server, paths: &[PathSpec]) -> Vec<Published> {
    srv.put("nix-cache-info", CAS_INFO.into());
    srv.put(layout::CONFIG_PATH, layout::config_json().into_bytes());
    let mut pb = PackBuilder::published();
    let mut at: BTreeMap<(ObjectKind, Digest), (u64, u32)> = BTreeMap::new();
    let mut trees = Vec::new();
    for ps in paths {
        let mut o = Objects::default();
        let root = decompose(ps.lying_tree.as_ref().unwrap_or(&ps.spec), &mut o);
        for (d, c) in &o.chunks {
            at.entry((ObjectKind::Chunk, *d)).or_insert_with(|| {
                let r = pack::prepare_record(ObjectKind::Chunk, *d, c).unwrap();
                (pb.push(&r), r.bytes.len() as u32)
            });
        }
        for (bd, idx) in &o.blobs {
            at.entry((ObjectKind::BlobIndex, bd.digest()))
                .or_insert_with(|| {
                    let r = pack::prepare_record(ObjectKind::BlobIndex, bd.digest(), &idx.encode())
                        .unwrap();
                    (pb.push(&r), r.bytes.len() as u32)
                });
        }
        trees.push((root, o));
    }
    let pack_bytes = pb.finish();
    let pack_file = layout::pack_path(&layout::pack_name(&pack_bytes));
    srv.put(&pack_file, pack_bytes);
    let url: Arc<str> = Arc::from(pack_file.as_str());

    let mut out = Vec::new();
    for (ps, (root, o)) in paths.iter().zip(trees) {
        let nar = nar_of(&ps.spec);
        let refs: Vec<&StorePath> = ps.refs.iter().collect();
        let info = info_for(&ps.path, &nar, &refs);
        let mut entry = Entry::new(info.clone(), nar.clone());
        entry.compression = Compression::None;
        let (ni, file) = render(&entry);
        srv.put(&ni.url, file);
        srv.put(
            &format!("{}.narinfo", ps.path.hash_part()),
            ni.to_string(&dir()).into_bytes(),
        );

        let statement = Statement {
            store_path: dir().display(&ps.path),
            nar_hash: sha256(&nar).digest().try_into().unwrap(),
            nar_size: nar.len() as u64,
            references: ps.refs.iter().map(|r| dir().display(r)).collect(),
            deriver: None,
            ca: None,
            root: root.clone(),
        };
        let mut sigs = BTreeSet::new();
        if ps.sig {
            sigs.insert(key().sign(statement.nix_fingerprint().as_bytes()));
        }
        let mut cas_sigs = BTreeSet::new();
        if ps.cas_sig {
            cas_sigs.insert(statement.sign_cas(&key()));
        }
        let mut lay = Layout::new();
        let blob_keys = o
            .blobs
            .iter()
            .map(|(b, _)| (ObjectKind::BlobIndex, b.digest()));
        for k in o
            .chunks
            .iter()
            .map(|(d, _)| (ObjectKind::Chunk, *d))
            .chain(blob_keys)
        {
            let (offset, record_len) = at[&k];
            lay.insert(
                k.0,
                k.1,
                Location {
                    pack: url.clone(),
                    offset,
                    record_len,
                },
            )
            .unwrap();
        }
        let manifest = PathManifest {
            tree: Tree::new(&root, o.dirs, o.blobs).unwrap(),
            statement,
            sigs,
            cas_sigs,
            layout: lay,
        };
        let manifest_file = layout::manifest_path(ps.path.hash_part()).unwrap();
        srv.put(&manifest_file, manifest.encode().unwrap());
        out.push(Published {
            info,
            nar,
            manifest,
            manifest_file,
            nar_file: ni.url.clone(),
            pack_file: pack_file.clone(),
        });
    }
    out
}

fn narinfo_file(p: &StorePath) -> String {
    format!("{}.narinfo", p.hash_part())
}

// --- the in-memory CAS sink --------------------------------------------------

#[derive(Debug, Default)]
struct CasState {
    objects: HashMap<ObjectKey, Vec<u8>>,
    valid: BTreeMap<StorePath, Vec<u8>>,
    /// (path, reason) of aborted adoptions and NAR ingests.
    aborted: Vec<(StorePath, String)>,
    /// Paths committed through the CAS / through a NAR.
    via_cas: Vec<StorePath>,
    via_nar: Vec<StorePath>,
    records_ingested: usize,
}

#[derive(Debug, Clone, Default)]
struct MemCas(Arc<Mutex<CasState>>);

impl MemCas {
    fn arc(&self) -> Arc<dyn NarSink> {
        Arc::new(self.clone())
    }

    fn put_chunk(&self, raw: &[u8]) {
        self.0
            .lock()
            .objects
            .insert((ObjectKind::Chunk, Digest::of(raw)), raw.to_vec());
    }

    fn mark_valid(&self, p: &StorePath, nar: &[u8]) {
        self.0.lock().valid.insert(p.clone(), nar.to_vec());
    }
}

struct MemNar {
    state: Arc<Mutex<CasState>>,
    info: ValidPathInfo,
    data: Vec<u8>,
}

impl NarIngest for MemNar {
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError> {
        self.data.extend_from_slice(data);
        Ok(())
    }

    fn commit(self: Box<Self>, v: &VerifiedNar) -> Result<(), SinkError> {
        assert_eq!(v.nar_hash, sha256(&self.data));
        let mut st = self.state.lock();
        for r in &self.info.info.references {
            assert!(*r == self.info.path || st.valid.contains_key(r));
        }
        st.via_nar.push(self.info.path.clone());
        st.valid.insert(self.info.path, self.data);
        Ok(())
    }

    fn abort(self: Box<Self>, reason: &SubstError) {
        self.state
            .lock()
            .aborted
            .push((self.info.path, reason.to_string()));
    }
}

impl NarSink for MemCas {
    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError> {
        Ok(self.0.lock().valid.contains_key(path))
    }

    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError> {
        if self.0.lock().valid.contains_key(&info.path) {
            return Ok(None);
        }
        Ok(Some(Box::new(MemNar {
            state: self.0.clone(),
            info: info.clone(),
            data: Vec::new(),
        })))
    }

    fn as_cas_sink(self: Arc<Self>) -> Option<Arc<dyn CasSink>> {
        Some(self)
    }
}

impl CasSink for MemCas {
    fn cas_session(&self) -> Result<Arc<dyn CasSession>, SinkError> {
        Ok(Arc::new(self.clone()))
    }

    fn local_paths(&self) -> Result<Vec<StorePath>, SinkError> {
        Ok(self.0.lock().valid.keys().cloned().collect())
    }
}

impl CasSession for MemCas {
    fn contains(&self, keys: &[ObjectKey]) -> Result<Vec<bool>, SinkError> {
        let st = self.0.lock();
        Ok(keys.iter().map(|k| st.objects.contains_key(k)).collect())
    }

    fn ingest_records(&self, records: &[VerifiedRecord]) -> Result<(), SinkError> {
        let mut st = self.0.lock();
        for r in records {
            // Re-verify, as the store does.
            let (h, n, raw) = pack::parse_record_raw(r.bytes()).unwrap();
            assert_eq!((n, (h.kind, h.digest)), (r.bytes().len(), r.key()));
            st.records_ingested += 1;
            st.objects.entry(r.key()).or_insert(raw);
        }
        Ok(())
    }

    fn read_blob(&self, digest: BlobDigest, max_len: u64) -> Result<Option<Vec<u8>>, SinkError> {
        let st = self.0.lock();
        let content = if let Some(c) = st.objects.get(&(ObjectKind::Chunk, digest.digest())) {
            c.clone()
        } else if let Some(i) = st.objects.get(&(ObjectKind::BlobIndex, digest.digest())) {
            let idx = BlobIndex::decode(i).unwrap();
            let mut c = Vec::new();
            for ch in idx.chunks() {
                match st.objects.get(&(ObjectKind::Chunk, ch.digest.digest())) {
                    Some(b) => c.extend_from_slice(b),
                    None => return Ok(None),
                }
            }
            c
        } else {
            return Ok(None);
        };
        Ok(
            (content.len() as u64 <= max_len && BlobDigest::of(&content) == digest)
                .then_some(content),
        )
    }

    fn begin_adopt(&self, path: &CasPathInfo) -> Result<Option<Box<dyn TreeAdopt>>, SinkError> {
        if self.0.lock().valid.contains_key(&path.info.path) {
            return Ok(None);
        }
        Ok(Some(Box::new(Adopt {
            state: self.0.clone(),
            path: path.clone(),
            rendered: None,
        })))
    }
}

struct Adopt {
    state: Arc<Mutex<CasState>>,
    path: CasPathInfo,
    rendered: Option<Vec<u8>>,
}

fn render_node(
    objs: &HashMap<ObjectKey, Vec<u8>>,
    n: &Node,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let get = |k: ObjectKey| objs.get(&k).ok_or(format!("missing {} {}", k.0, k.1));
    ser(out, b"(");
    ser(out, b"type");
    match n {
        Node::File {
            digest,
            size,
            executable,
        } => {
            ser(out, b"regular");
            if *executable {
                ser(out, b"executable");
                ser(out, b"");
            }
            ser(out, b"contents");
            let content = if *size <= ekacas::chunking::CHUNK_THRESHOLD {
                get((ObjectKind::Chunk, digest.digest()))?.clone()
            } else {
                let idx = BlobIndex::decode(get((ObjectKind::BlobIndex, digest.digest()))?)
                    .map_err(|e| e.to_string())?;
                let mut c = Vec::new();
                for ch in idx.chunks() {
                    c.extend_from_slice(get((ObjectKind::Chunk, ch.digest.digest()))?);
                }
                c
            };
            ser(out, &content);
        }
        Node::Symlink { target } => {
            ser(out, b"symlink");
            ser(out, b"target");
            ser(out, target.as_bytes());
        }
        Node::Directory { digest, .. } => {
            ser(out, b"directory");
            let d = Directory::decode(get((ObjectKind::Directory, digest.digest()))?)
                .map_err(|e| e.to_string())?;
            for (name, child) in &d {
                ser(out, b"entry");
                ser(out, b"(");
                ser(out, b"name");
                ser(out, name.as_bytes());
                ser(out, b"node");
                render_node(objs, child, out)?;
                ser(out, b")");
            }
        }
    }
    ser(out, b")");
    Ok(())
}

impl TreeAdopt for Adopt {
    fn prepare(&mut self) -> Result<RenderedNar, SinkError> {
        let mut nar = Vec::new();
        ser(&mut nar, b"nix-archive-1");
        render_node(&self.state.lock().objects, &self.path.root, &mut nar)?;
        let r = RenderedNar {
            nar_hash: sha256(&nar),
            nar_size: nar.len() as u64,
        };
        self.rendered = Some(nar);
        Ok(r)
    }

    fn commit(self: Box<Self>, v: &VerifiedTree) -> Result<(), SinkError> {
        let nar = self.rendered.ok_or("not prepared")?;
        // The store's own check (§2.7 step 4).
        if sha256(&nar) != self.path.info.info.nar_hash
            || v.nar_hash != self.path.info.info.nar_hash
        {
            return Err("narHash mismatch".into());
        }
        let mut st = self.state.lock();
        for r in &self.path.info.info.references {
            assert!(*r == self.path.info.path || st.valid.contains_key(r));
        }
        st.via_cas.push(self.path.info.path.clone());
        st.valid.insert(self.path.info.path, nar);
        Ok(())
    }

    fn abort(self: Box<Self>, reason: &SubstError) {
        self.state
            .lock()
            .aborted
            .push((self.path.info.path, reason.to_string()));
    }
}

// --- helpers -----------------------------------------------------------------

fn substituter(addr: SocketAddr, cas: CasConfig) -> Substituter {
    substituter_with(addr, cas, |_| {})
}

fn substituter_with(
    addr: SocketAddr,
    cas: CasConfig,
    f: impl FnOnce(&mut ekabuild_subst::SubstConfig),
) -> Substituter {
    let mut c = config(vec![format!("http://{addr}")]);
    f(&mut c);
    Substituter::new_shared(&c, &SubstShared::with_cas(&c, cas).unwrap())
}

async fn substitute(sub: &Substituter, p: &StorePath, sink: &MemCas) -> SubstituteOutcome {
    sub.substitute(p, sink.arc()).await.unwrap()
}

// --- tests -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn happy_path_one_coalesced_range() {
    let srv = Server::default();
    let p = path(1, "happy");
    let pubs = publish(&srv, &[PathSpec::new(p.clone(), &[], tree(1))]);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();

    let out = substitute(&sub, &p, &sink).await;
    let SubstituteOutcome::Substituted(s) = out else {
        panic!("{out:?}")
    };
    assert_eq!(s.verified.nar_hash, pubs[0].info.info.nar_hash);
    let st = sink.0.lock();
    assert_eq!(st.valid[&p], pubs[0].nar);
    assert_eq!(st.via_cas, std::slice::from_ref(&p));
    // The manifest replaces the narinfo; no NAR; one coalesced range.
    assert_eq!(srv.hits(&pubs[0].manifest_file), 1);
    assert_eq!(srv.hits(&narinfo_file(&p)), 0);
    assert_eq!(srv.hits(&pubs[0].nar_file), 0);
    assert_eq!(srv.ranges(&pubs[0].pack_file).len(), 1);
    let stats = sub.cas_stats();
    assert_eq!(stats.ranges, 1);
    assert_eq!(
        stats.records as usize,
        st.records_ingested - pubs[0].manifest.tree.directories().len() - 1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn server_ignoring_range_small_pack_is_accepted() {
    let srv = Server::default();
    let p = path(1, "norange");
    let pubs = publish(&srv, &[PathSpec::new(p.clone(), &[], tree(2))]);
    srv.st
        .lock()
        .no_range
        .insert(format!("/{}", pubs[0].pack_file));
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
    assert_eq!(srv.hits(&pubs[0].nar_file), 0);
    assert_eq!(srv.hits(&pubs[0].pack_file), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn server_ignoring_range_large_pack_falls_back_to_nar() {
    let srv = Server::default();
    let p = path(1, "norange-big");
    let q = path(2, "norange-later");
    let pubs = publish(
        &srv,
        &[
            PathSpec::new(p.clone(), &[], tree(3)),
            PathSpec::new(q.clone(), &[], tree(4)),
        ],
    );
    srv.st
        .lock()
        .no_range
        .insert(format!("/{}", pubs[0].pack_file));
    let addr = srv.start().await;
    let cas = CasConfig {
        max_unranged_pack: 1000,
        ..CasConfig::default()
    };
    let sub = substituter(addr, cas);
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().valid[&p], pubs[0].nar);
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&p));
    assert_eq!(srv.hits(&pubs[0].nar_file), 1);
    // The source is now known not to range: the next path goes straight
    // to the narinfo.
    substitute(&sub, &q, &sink).await;
    assert_eq!(srv.hits(&pubs[1].manifest_file), 0);
    assert_eq!(sink.0.lock().via_nar, [p, q]);
}

/// A `206` whose `Content-Range` is not the requested range is rejected
/// (its bytes are never ingested), and the path falls back to its NAR.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_content_range_falls_back_to_nar() {
    let srv = Server::default();
    let p = path(1, "badrange");
    let pubs = publish(&srv, &[PathSpec::new(p.clone(), &[], tree(2))]);
    srv.st
        .lock()
        .bad_content_range
        .insert(format!("/{}", pubs[0].pack_file));
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    let st = sink.0.lock();
    assert_eq!(st.valid[&p], pubs[0].nar);
    assert_eq!(st.via_nar, std::slice::from_ref(&p));
    assert!(st.via_cas.is_empty());
    assert!(!srv.ranges(&pubs[0].pack_file).is_empty());
    assert_eq!(srv.hits(&pubs[0].nar_file), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_manifest_falls_back_to_narinfo_and_nar() {
    let srv = Server::default();
    let p = path(1, "nomanifest");
    let pubs = publish(&srv, &[PathSpec::new(p.clone(), &[], tree(5))]);
    srv.remove(&pubs[0].manifest_file);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&p));
    assert_eq!(sink.0.lock().valid[&p], pubs[0].nar);
    assert_eq!(srv.hits(&pubs[0].manifest_file), 1);
    assert_eq!(srv.hits(&narinfo_file(&p)), 1);
    assert_eq!(srv.ranges(&pubs[0].pack_file).len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_manifest_pack_gone_refetches_then_falls_back() {
    let srv = Server::default();
    let p = path(1, "stale");
    let pubs = publish(&srv, &[PathSpec::new(p.clone(), &[], tree(6))]);
    srv.remove(&pubs[0].pack_file);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&p));
    // Fetched once, then once more because a pack was gone.
    assert_eq!(srv.hits(&pubs[0].manifest_file), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupt_object_falls_back_and_demotes() {
    let srv = Server::default();
    let paths: Vec<StorePath> = (1..=4).map(|i| path(i, "corrupt")).collect();
    let specs: Vec<PathSpec> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| PathSpec::new(p.clone(), &[], tree(10 + i as u64)))
        .collect();
    let pubs = publish(&srv, &specs);
    // Flip a byte inside every record's payload: the last byte of each
    // chunk record of the first path.
    let mut pack = srv.get(&pubs[0].pack_file);
    for loc in pubs
        .iter()
        .flat_map(|p| p.manifest.layout.locations().values())
    {
        let end = (loc.offset + u64::from(loc.record_len)) as usize;
        pack[end - 1] ^= 0x55;
    }
    srv.put(&pubs[0].pack_file, pack);
    let addr = srv.start().await;
    let sub = substituter(
        addr,
        CasConfig {
            demote_after: 3,
            ..CasConfig::default()
        },
    );
    let sink = MemCas::default();
    for (p, pb) in paths.iter().zip(&pubs).take(3) {
        substitute(&sub, p, &sink).await;
        assert_eq!(sink.0.lock().valid[p], pb.nar);
    }
    assert_eq!(sink.0.lock().via_nar.len(), 3);
    assert!(sink.0.lock().via_cas.is_empty());
    // Demoted after three bad objects: the fourth path skips the manifest.
    substitute(&sub, &paths[3], &sink).await;
    assert_eq!(srv.hits(&pubs[3].manifest_file), 0);
    assert_eq!(sink.0.lock().via_nar.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_nar_hash_is_never_committed() {
    let srv = Server::default();
    let p = path(1, "liar");
    let mut ps = PathSpec::new(p.clone(), &[], tree(20));
    // A signed statement (Sig valid, no CASSig: level B) with another tree.
    ps.lying_tree = Some(Spec::Dir(vec![("x", Spec::File(b"evil".to_vec(), false))]));
    ps.cas_sig = false;
    let pubs = publish(&srv, &[ps]);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    {
        let st = sink.0.lock();
        assert_eq!(st.valid[&p], pubs[0].nar, "the real content, from the NAR");
        assert_eq!(st.via_nar, std::slice::from_ref(&p));
        assert!(st.via_cas.is_empty());
        assert_eq!(st.aborted.len(), 1, "{:?}", st.aborted);
        assert!(
            st.aborted[0].1.contains("does not match"),
            "{:?}",
            st.aborted
        );
    }
    // The manifest is marked bad: a new attempt doesn't use it.
    sink.0.lock().valid.clear();
    substitute(&sub, &p, &sink).await;
    assert_eq!(srv.hits(&pubs[0].manifest_file), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn level_b_without_cas_sig_commits_after_narhash_check() {
    // Without a CASSig (level B) the tree is only checked at commit, by the
    // rendered narHash.
    let srv = Server::default();
    let p = path(1, "hint");
    let mut ps = PathSpec::new(p.clone(), &[], tree(21));
    ps.cas_sig = false;
    let pubs = publish(&srv, &[ps]);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
    assert_eq!(sink.0.lock().valid[&p], pubs[0].nar);
}

#[tokio::test(flavor = "multi_thread")]
async fn unsigned_manifest_under_require_sigs_uses_signed_nar() {
    let srv = Server::default();
    let p = path(1, "unsigned");
    let mut ps = PathSpec::new(p.clone(), &[], tree(22));
    ps.sig = false;
    ps.cas_sig = false;
    let pubs = publish(&srv, &[ps]);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&p));
    assert_eq!(srv.ranges(&pubs[0].pack_file).len(), 0);

    // A CASSig alone does not make a statement trusted.
    let srv = Server::default();
    let mut ps = PathSpec::new(p.clone(), &[], tree(22));
    ps.sig = false;
    let pubs = publish(&srv, &[ps]);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&p));
    assert_eq!(srv.ranges(&pubs[0].pack_file).len(), 0);

    // Without require-sigs the unsigned manifest is used.
    let sub = substituter_with(addr, CasConfig::default(), |c| c.require_sigs = false);
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_manifests_fall_back() {
    let srv = Server::default();
    let p = path(1, "huge-declared");
    let q = path(2, "huge-file");
    let pubs = publish(
        &srv,
        &[
            PathSpec::new(p.clone(), &[], tree(30)),
            PathSpec::new(q.clone(), &[], tree(31)),
        ],
    );
    // A zstd frame declaring 1 GiB of content (over the 512 MiB cap).
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0xe0];
    frame.extend_from_slice(&(1u64 << 30).to_le_bytes());
    frame.extend_from_slice(&[1, 0, 0]);
    srv.put(&pubs[0].manifest_file, frame);
    let addr = srv.start().await;
    let size = srv.get(&pubs[1].manifest_file).len() as u64;
    let sub = substituter(
        addr,
        CasConfig {
            max_manifest_size: size - 1,
            ..CasConfig::default()
        },
    );
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    substitute(&sub, &q, &sink).await;
    let st = sink.0.lock();
    assert_eq!(st.via_nar, [p.clone(), q.clone()]);
    assert_eq!(st.valid[&p], pubs[0].nar);
    assert_eq!(st.valid[&q], pubs[1].nar);
    assert!(st.via_cas.is_empty());
}

/// Two paths sharing a large file and a small one.
fn sharing(seed: u64, own: &str) -> Spec {
    Spec::Dir(vec![
        ("own", Spec::File(own.as_bytes().to_vec(), false)),
        ("shared-big", Spec::File(noise(seed, 400_000), false)),
        ("shared-small", Spec::File(noise(seed + 1, 3000), true)),
    ])
}

#[tokio::test(flavor = "multi_thread")]
async fn dedup_across_paths_and_job_limit() {
    let srv = Server::default();
    let a = path(1, "dep");
    let b = path(2, "top");
    let c = path(3, "other");
    let pubs = publish(
        &srv,
        &[
            PathSpec::new(a.clone(), &[], sharing(40, "a")),
            PathSpec::new(b.clone(), &[&a], sharing(40, "b")),
            PathSpec::new(c.clone(), &[], sharing(40, "c")),
        ],
    );
    let addr = srv.start().await;
    // One download slot daemon-wide: B and its reference A are fetched
    // concurrently with one slot without deadlock.
    let sub = substituter_with(addr, CasConfig::default(), |c| c.max_substitution_jobs = 1);
    let sink = MemCas::default();
    // B and C at once: A, B and C share most chunks.
    let (rb, rc) = tokio::join!(
        sub.substitute(&b, sink.arc()),
        sub.substitute(&c, sink.arc())
    );
    rb.unwrap();
    rc.unwrap();
    let st = sink.0.lock();
    for (p, pb) in [&a, &b, &c].into_iter().zip(&pubs) {
        assert_eq!(st.valid[p], pb.nar);
    }
    assert_eq!(st.via_cas.len(), 3);
    // Every distinct chunk was fetched once.
    let distinct: HashSet<Digest> = pubs
        .iter()
        .flat_map(|p| p.manifest.layout.locations().keys())
        .filter(|(k, _)| *k == ObjectKind::Chunk)
        .map(|(_, d)| *d)
        .collect();
    assert_eq!(sub.cas_stats().records as usize, distinct.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_paths_share_in_flight_fetches() {
    let srv = Server::default();
    let paths: Vec<StorePath> = (1..=4).map(|i| path(i, "concurrent")).collect();
    let own = ["p", "q", "r", "s"];
    let specs: Vec<PathSpec> = paths
        .iter()
        .zip(own)
        .map(|(p, o)| PathSpec::new(p.clone(), &[], sharing(45, o)))
        .collect();
    let pubs = publish(&srv, &specs);
    // Slow ranges, so every plan asks while the others are in flight.
    srv.st.lock().delay = Duration::from_millis(100);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    let results =
        futures::future::join_all(paths.iter().map(|p| sub.substitute(p, sink.arc()))).await;
    for r in results {
        r.unwrap();
    }
    assert_eq!(sink.0.lock().via_cas.len(), 4);
    let distinct: HashSet<Digest> = pubs
        .iter()
        .flat_map(|p| p.manifest.layout.locations().keys())
        .filter(|(k, _)| *k == ObjectKind::Chunk)
        .map(|(_, d)| *d)
        .collect();
    assert_eq!(sub.cas_stats().records as usize, distinct.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn local_objects_are_not_fetched() {
    let srv = Server::default();
    let a = path(1, "local-a");
    let pubs = publish(&srv, &[PathSpec::new(a.clone(), &[], sharing(50, "a"))]);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    // The local CAS already has the shared files' chunks (e.g. from a
    // previous generation).
    let big = noise(50, 400_000);
    let (_, idx) = BlobIndex::from_contents(&big).unwrap();
    let mut off = 0;
    for ch in idx.chunks() {
        sink.put_chunk(&big[off..off + ch.len as usize]);
        off += ch.len as usize;
    }
    sink.put_chunk(&noise(51, 3000));
    substitute(&sub, &a, &sink).await;
    assert_eq!(sink.0.lock().valid[&a], pubs[0].nar);
    // Only the "own" chunk was fetched.
    assert_eq!(sub.cas_stats().records, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrency_is_bounded_by_cas_fetch_connections() {
    let srv = Server::default();
    let p = path(1, "wide");
    // Many separate files; with max_run at one record, every chunk is its
    // own range request.
    let files: Vec<(&'static str, Spec)> =
        ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"]
            .into_iter()
            .enumerate()
            .map(|(i, n)| (n, Spec::File(noise(60 + i as u64, 20_000), false)))
            .collect();
    let pubs = publish(&srv, &[PathSpec::new(p.clone(), &[], Spec::Dir(files))]);
    srv.st.lock().delay = Duration::from_millis(40);
    let addr = srv.start().await;
    let sub = substituter(
        addr,
        CasConfig {
            fetch_connections: 3,
            max_gap: 0,
            max_run: 20_100,
            ..CasConfig::default()
        },
    );
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
    assert_eq!(srv.ranges(&pubs[0].pack_file).len(), 12);
    let stats = sub.cas_stats();
    assert_eq!(stats.ranges, 12);
    assert!(stats.max_in_flight <= 3, "{stats:?}");
    assert!(stats.max_in_flight >= 2, "no parallelism: {stats:?}");
    assert!(srv.max_in_flight.load(Ordering::SeqCst) <= 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn download_size_is_deduplicated() {
    let srv = Server::default();
    let a = path(1, "size-a");
    let b = path(2, "size-b");
    let pubs = publish(
        &srv,
        &[
            PathSpec::new(a.clone(), &[], sharing(70, "a")),
            PathSpec::new(b.clone(), &[], sharing(70, "b")),
        ],
    );
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    // The small shared file is local already.
    let small = noise(71, 3000);
    sink.put_chunk(&small);
    let infos = sub
        .query_path_infos_cas([a.clone(), b.clone()], sink.arc())
        .await
        .unwrap();
    let rec_len = |m: &PathManifest, d: Digest| {
        u64::from(m.layout.get(ObjectKind::Chunk, d).unwrap().record_len)
    };
    let chunk_bytes = |pb: &Published, skip: &HashSet<Digest>| -> u64 {
        pb.manifest
            .layout
            .locations()
            .keys()
            .filter(|(k, d)| *k == ObjectKind::Chunk && !skip.contains(d))
            .map(|(_, d)| rec_len(&pb.manifest, *d))
            .sum()
    };
    let local: HashSet<Digest> = [Digest::of(&small)].into();
    // A (first in path order) carries the shared chunks; B only its own.
    let (first, second) = if a < b { (&a, &b) } else { (&b, &a) };
    let (pf, ps) = if a < b {
        (&pubs[0], &pubs[1])
    } else {
        (&pubs[1], &pubs[0])
    };
    assert_eq!(infos[first].download_size, chunk_bytes(pf, &local));
    let mut skip: HashSet<Digest> = local.clone();
    skip.extend(
        pf.manifest
            .layout
            .locations()
            .keys()
            .filter(|(k, _)| *k == ObjectKind::Chunk)
            .map(|(_, d)| *d),
    );
    assert_eq!(infos[second].download_size, chunk_bytes(ps, &skip));
    assert!(infos[second].download_size < 100);
    assert_eq!(infos[first].nar_size, pf.info.info.nar_size);
    // A sink without CAS support gets stock FileSize.
    let plain = MemSink::default();
    let stock = sub
        .query_path_infos_cas([a.clone()], plain.arc())
        .await
        .unwrap();
    assert_eq!(stock[&a].download_size, pubs[0].nar.len() as u64);
    // Nothing was downloaded.
    assert_eq!(sub.cas_stats().ranges, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn closure_listing_prefetches_manifests() {
    let srv = Server::default();
    let a = path(1, "listed-a");
    let b = path(2, "listed-b");
    let pubs = publish(
        &srv,
        &[
            PathSpec::new(a.clone(), &[], tree(80)),
            PathSpec::new(b.clone(), &[&a], tree(81)),
        ],
    );
    let listing = ekacas::Listing::new([a.base_name(), b.base_name()]).unwrap();
    srv.put(
        &layout::listing_path(b.hash_part()).unwrap(),
        listing.encode().unwrap(),
    );
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &b, &sink).await;
    assert_eq!(srv.hits(&layout::listing_path(b.hash_part()).unwrap()), 1);
    // Each manifest once: the listing prefetched them, the lookups reused.
    assert_eq!(srv.hits(&pubs[0].manifest_file), 1);
    assert_eq!(srv.hits(&pubs[1].manifest_file), 1);
    let st = sink.0.lock();
    assert_eq!(st.via_cas.len(), 2);
    assert_eq!(st.valid[&a], pubs[0].nar);
}

#[tokio::test(flavor = "multi_thread")]
async fn already_valid_reference_and_disabled_cas() {
    let srv = Server::default();
    let a = path(1, "have");
    let b = path(2, "want");
    let pubs = publish(
        &srv,
        &[
            PathSpec::new(a.clone(), &[], tree(90)),
            PathSpec::new(b.clone(), &[&a], tree(91)),
        ],
    );
    let addr = srv.start().await;
    // cas-substitution = false: stock behaviour.
    let sub = substituter(
        addr,
        CasConfig {
            enabled: false,
            ..CasConfig::default()
        },
    );
    let sink = MemCas::default();
    sink.mark_valid(&a, &pubs[0].nar);
    substitute(&sub, &b, &sink).await;
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&b));
    assert_eq!(srv.hits(&pubs[1].manifest_file), 0);
}

/// Two caches with the same path; the first one's pack is corrupt.
async fn two_caches(cas_sig: bool) -> (MemCas, Server, Server, Vec<Published>, StorePath) {
    let p = path(1, "mirror");
    let spec = || {
        let mut ps = PathSpec::new(p.clone(), &[], tree(95));
        ps.cas_sig = cas_sig;
        ps
    };
    let (bad, good) = (Server::default(), Server::default());
    let pubs = publish(&bad, &[spec()]);
    publish(&good, &[spec()]);
    let mut pack = bad.get(&pubs[0].pack_file);
    for ((kind, _), loc) in pubs[0].manifest.layout.locations() {
        if *kind == ObjectKind::Chunk && loc.record_len > 46 {
            pack[(loc.offset + u64::from(loc.record_len)) as usize - 1] ^= 1;
        }
    }
    bad.put(&pubs[0].pack_file, pack);
    let (a1, a2) = (bad.start().await, good.start().await);
    let c = config(vec![format!("http://{a1}"), format!("http://{a2}")]);
    let sub = Substituter::new_shared(
        &c,
        &SubstShared::with_cas(&c, CasConfig::default()).unwrap(),
    );
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    (sink, bad, good, pubs, p)
}

#[tokio::test(flavor = "multi_thread")]
async fn bound_paths_fetch_objects_from_other_sources() {
    // Level A: a bad object from the first cache is fetched from the
    // second, which has the same signed statement.
    let (sink, bad, good, pubs, p) = two_caches(true).await;
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
    assert_eq!(sink.0.lock().valid[&p], pubs[0].nar);
    assert!(!good.ranges(&pubs[0].pack_file).is_empty());
    assert_eq!(bad.hits(&pubs[0].nar_file), 0);

    // Level B: objects only from the manifest's own cache, so its NAR.
    let (sink, bad, good, pubs, p) = two_caches(false).await;
    assert_eq!(sink.0.lock().via_nar, std::slice::from_ref(&p));
    assert!(good.ranges(&pubs[0].pack_file).is_empty());
    assert_eq!(bad.hits(&pubs[0].nar_file), 1);
}

// --- byte deltas (M4b) -----------------------------------------------------

/// `noise(seed)` with a few bytes changed, as a hash-only rebuild.
fn rebuilt(seed: u64, len: usize) -> Vec<u8> {
    let mut v = noise(seed, len);
    v[100..124].copy_from_slice(b"/nix/store/rebuilt-hash-");
    let n = v.len();
    v[n - 40..n - 8].copy_from_slice(&[7u8; 32]);
    v
}

/// Publishes a path whose `big` (300 kB) and `small` (5 kB) files are
/// rebuilt versions of `noise(seed)` and `noise(seed + 1)`, with deltas from
/// those in their own pack (the big one's from `delta_base`). Returns the
/// published path, the delta pack's file and the base contents.
fn publish_with_deltas(
    srv: &Server,
    p: &StorePath,
    seed: u64,
    delta_base: Option<Vec<u8>>,
) -> (Published, String, Vec<u8>, Vec<u8>) {
    let (big_base, small_base) = (noise(seed, 300_000), noise(seed + 1, 5000));
    let (big, small) = (rebuilt(seed, 300_000), rebuilt(seed + 1, 5000));
    let spec = Spec::Dir(vec![
        ("big", Spec::File(big.clone(), false)),
        ("small", Spec::File(small.clone(), false)),
        ("tool", Spec::File(b"#!tool".to_vec(), true)),
    ]);
    let mut pubs = publish(srv, &[PathSpec::new(p.clone(), &[], spec)]);
    let mut pb = PackBuilder::published();
    let mut deltas = Vec::new();
    for (base, target) in [
        (delta_base.unwrap_or_else(|| big_base.clone()), &big),
        (small_base.clone(), &small),
    ] {
        let d = ekacas::Delta::compute(&base, target, 3).unwrap();
        let rec = d.record();
        let off = pb.push(&rec);
        deltas.push((d.target(), d.base(), off, rec.bytes.len()));
    }
    let bytes = pb.finish();
    let file = layout::pack_path(&layout::pack_name(&bytes));
    srv.put(&file, bytes);
    let url: Arc<str> = Arc::from(file.as_str());
    let mut m = pubs[0].manifest.clone();
    for (target, base, offset, len) in deltas {
        m.layout
            .insert_delta(
                target,
                base,
                Location {
                    pack: url.clone(),
                    offset,
                    record_len: len as u32,
                },
            )
            .unwrap();
    }
    srv.put(&pubs[0].manifest_file, m.encode().unwrap());
    pubs[0].manifest = m;
    (pubs.remove(0), file, big_base, small_base)
}

/// Puts `content`'s objects (chunks and blob index) into the sink.
fn hold_blob(sink: &MemCas, content: &[u8]) {
    let mut st = sink.0.lock();
    match BlobIndex::from_contents(content) {
        Some((bd, idx)) => {
            let mut off = 0usize;
            for c in idx.chunks() {
                let raw = content[off..off + c.len as usize].to_vec();
                off += c.len as usize;
                st.objects
                    .insert((ObjectKind::Chunk, Digest::of(&raw)), raw);
            }
            st.objects
                .insert((ObjectKind::BlobIndex, bd.digest()), idx.encode());
        }
        None => {
            st.objects
                .insert((ObjectKind::Chunk, Digest::of(content)), content.to_vec());
        }
    }
}

/// Bytes of the object pack the substitution fetched.
fn pack_bytes_fetched(srv: &Server, file: &str) -> u64 {
    srv.ranges(file).iter().map(|r| r.1).sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn byte_deltas_replace_missing_chunks() {
    let srv = Server::default();
    let p = path(1, "rebuilt");
    let (pub0, delta_pack, big_base, small_base) = publish_with_deltas(&srv, &p, 300, None);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    hold_blob(&sink, &big_base);
    hold_blob(&sink, &small_base);

    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().valid[&p], pub0.nar);
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
    // Both files came from deltas (one coalesced range of the delta
    // pack); only the tool's chunk came from the object pack.
    assert_eq!(sub.cas_delta_stats().0, 2);
    assert_eq!(srv.ranges(&delta_pack).len(), 1);
    let fetched = pack_bytes_fetched(&srv, &pub0.pack_file);
    assert!(fetched < 200, "fetched {fetched} bytes of chunks");
}

#[tokio::test(flavor = "multi_thread")]
async fn byte_deltas_need_the_base_and_never_bypass_verification() {
    // No base held: chunks, as without deltas.
    let srv = Server::default();
    let p = path(1, "nobase");
    let (pub0, delta_pack, _, _) = publish_with_deltas(&srv, &p, 400, None);
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().valid[&p], pub0.nar);
    assert!(srv.ranges(&delta_pack).is_empty());
    assert_eq!(sub.cas_delta_stats(), (0, 0));

    // A delta whose base is held but whose output is not the target (the
    // manifest lies about it): rejected, the chunks are fetched instead.
    let srv = Server::default();
    let p = path(2, "lying");
    // A base close to the target (so the delta is small) that differs
    // from the held base where the target does: applied to the held base,
    // the output is not the target.
    let mut wrong = rebuilt(500, 300_000);
    wrong[5000..5100].fill(0xee);
    let (pub0, delta_pack, big_base, _) = publish_with_deltas(&srv, &p, 500, Some(wrong.clone()));
    // Relabel the big file's delta as being from `big_base`, which the
    // client holds: the delta is applied to the wrong base.
    let mut m = pub0.manifest.clone();
    let (key, loc) = m
        .layout
        .deltas()
        .iter()
        .find(|((_, b), _)| *b == BlobDigest::of(&wrong))
        .map(|(k, l)| (*k, l.clone()))
        .unwrap();
    let mut lay = Layout::new();
    for ((kind, d), l) in m.layout.locations() {
        lay.insert(*kind, *d, l.clone()).unwrap();
    }
    for ((t, b), l) in m.layout.deltas() {
        if (*t, *b) != key {
            lay.insert_delta(*t, *b, l.clone()).unwrap();
        }
    }
    lay.insert_delta(key.0, BlobDigest::of(&big_base), loc)
        .unwrap();
    m.layout = lay;
    srv.put(&pub0.manifest_file, m.encode().unwrap());
    let addr = srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    hold_blob(&sink, &big_base);
    substitute(&sub, &p, &sink).await;
    assert_eq!(sink.0.lock().valid[&p], pub0.nar);
    assert_eq!(sink.0.lock().via_cas, std::slice::from_ref(&p));
    assert_eq!(srv.ranges(&delta_pack).len(), 1);
    assert_eq!(sub.cas_delta_stats().0, 0);
    // The big file's missing chunks came from the object pack.
    assert!(pack_bytes_fetched(&srv, &pub0.pack_file) > 0);
}

// --- ekm.v2 manifests (M7c WP9) ---------------------------------------------

/// A package's tree: `big` (300 kB) and `small` (5 kB) from `big`/`small`,
/// an unchanged tool and an unchanged subdirectory.
fn package(big: Vec<u8>, small: Vec<u8>) -> Spec {
    Spec::Dir(vec![
        ("big", Spec::File(big, false)),
        (
            "share",
            Spec::Dir(vec![("doc", Spec::File(noise(9, 70_000), false))]),
        ),
        ("small", Spec::File(small, false)),
        ("tool", Spec::File(b"#!tool".to_vec(), true)),
    ])
}

struct V2Fixture {
    srv: Server,
    base: StorePath,
    target: StorePath,
    pubs: Vec<Published>,
    based_file: String,
    complete_file: String,
    delta_pack: String,
}

/// Publishes `pkg-1.0` twice (a base and a hash-only rebuild of it, with
/// deltas for `big` and `small`) with ekm.v1 and ekm.v2 manifests.
fn publish_v2(seed: u64) -> V2Fixture {
    let srv = Server::default();
    let base = path(1, "pkg-1.0");
    let target = path(2, "pkg-1.0");
    let (big0, small0) = (noise(seed, 300_000), noise(seed + 1, 5000));
    let (big1, small1) = (rebuilt(seed, 300_000), rebuilt(seed + 1, 5000));
    let mut pubs = publish(
        &srv,
        &[
            PathSpec::new(base.clone(), &[], package(big0.clone(), small0.clone())),
            PathSpec::new(target.clone(), &[], package(big1.clone(), small1.clone())),
        ],
    );
    let mut pb = PackBuilder::published();
    let mut deltas = Vec::new();
    for (b, t) in [(&big0, &big1), (&small0, &small1)] {
        let d = ekacas::Delta::compute(b, t, 3).unwrap();
        let rec = d.record();
        let off = pb.push(&rec);
        deltas.push((d.target(), d.base(), off, rec.bytes.len()));
    }
    let bytes = pb.finish();
    let delta_pack = layout::pack_path(&layout::pack_name(&bytes));
    srv.put(&delta_pack, bytes);
    let url: Arc<str> = Arc::from(delta_pack.as_str());
    let mut m = pubs[1].manifest.clone();
    for (t, b, offset, len) in deltas {
        m.layout
            .insert_delta(
                t,
                b,
                Location {
                    pack: url.clone(),
                    offset,
                    record_len: len as u32,
                },
            )
            .unwrap();
    }
    srv.put(&pubs[1].manifest_file, m.encode().unwrap());
    pubs[1].manifest = m;
    let mut complete_file = String::new();
    for (p, pb) in [&base, &target].into_iter().zip(&pubs) {
        complete_file = layout::manifest_v2_path(p.hash_part()).unwrap();
        srv.put(
            &complete_file,
            ManifestV2::full(&pb.manifest).unwrap().encode().unwrap(),
        );
    }
    let bm = &pubs[0].manifest;
    let v = ManifestV2::based(
        &pubs[1].manifest,
        &dir().display(&base),
        &BaseContent::of(&bm.tree, &bm.statement.root),
    )
    .unwrap();
    // Only the root directory and no blob index: both changed files come
    // from deltas.
    assert_eq!(v.directories.len(), 1);
    assert!(v.blob_indexes.is_empty());
    let based_file = layout::manifest_v2_based_path(target.hash_part(), base.hash_part()).unwrap();
    srv.put(&based_file, v.encode().unwrap());
    srv.put(
        "nix-cache-info",
        format!("{CAS_INFO}CASManifests: v1 v2\n").into_bytes(),
    );
    V2Fixture {
        srv,
        base,
        target,
        pubs,
        based_file,
        complete_file,
        delta_pack,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ekm_v2_relative_to_a_held_base() {
    let f = publish_v2(600);
    let addr = f.srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    // The client holds the base: a cold substitution (no local package
    // of that name) uses the complete ekm.v2 manifest.
    substitute(&sub, &f.base, &sink).await;
    let base_v2 = layout::manifest_v2_path(f.base.hash_part()).unwrap();
    assert_eq!(f.srv.hits(&base_v2), 1);
    assert_eq!(f.srv.hits(&f.pubs[0].manifest_file), 0);

    // The update: one based manifest, two deltas, nothing else.
    let before = pack_bytes_fetched(&f.srv, &f.pubs[0].pack_file);
    let infos = sub
        .query_path_infos_cas([f.target.clone()], sink.arc())
        .await
        .unwrap();
    // downloadSize counts the deltas (concern 160 (d)).
    let delta_bytes: u64 = f.pubs[1]
        .manifest
        .layout
        .deltas()
        .values()
        .map(|l| u64::from(l.record_len))
        .sum();
    assert_eq!(infos[&f.target].download_size, delta_bytes);
    substitute(&sub, &f.target, &sink).await;
    let st = sink.0.lock();
    assert_eq!(st.valid[&f.target], f.pubs[1].nar);
    assert!(st.via_cas.contains(&f.target));
    drop(st);
    assert_eq!(f.srv.hits(&f.based_file), 1);
    assert_eq!(f.srv.hits(&f.complete_file), 0);
    assert_eq!(f.srv.hits(&f.pubs[1].manifest_file), 0);
    assert_eq!(sub.cas_delta_stats().0, 2);
    assert_eq!(f.srv.ranges(&f.delta_pack).len(), 1);
    assert_eq!(pack_bytes_fetched(&f.srv, &f.pubs[0].pack_file), before);
    assert_eq!(sub.cas().manifest_stats(), (1, 1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn ekm_v2_falls_back_to_the_complete_manifest() {
    // The base's subdirectory is missing from the local CAS: the based
    // manifest cannot be completed; the complete one is used.
    let f = publish_v2(700);
    let addr = f.srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &f.base, &sink).await;
    let share = f.pubs[0].manifest.tree.directories()[1].digest();
    sink.0
        .lock()
        .objects
        .remove(&(ObjectKind::Directory, share.digest()));
    substitute(&sub, &f.target, &sink).await;
    assert_eq!(sink.0.lock().valid[&f.target], f.pubs[1].nar);
    assert!(sink.0.lock().via_cas.contains(&f.target));
    assert_eq!(f.srv.hits(&f.based_file), 1);
    assert_eq!(f.srv.hits(&f.complete_file), 1);

    // The deltas are gone (a 404): the elided blob indexes cannot be
    // produced; the complete manifest's chunks are fetched.
    let f = publish_v2(800);
    f.srv.remove(&f.delta_pack);
    let addr = f.srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &f.base, &sink).await;
    substitute(&sub, &f.target, &sink).await;
    assert_eq!(sink.0.lock().valid[&f.target], f.pubs[1].nar);
    assert!(sink.0.lock().via_cas.contains(&f.target));
    assert_eq!(f.srv.hits(&f.based_file), 1);
    assert_eq!(f.srv.hits(&f.complete_file), 1);
    assert_eq!(sub.cas_delta_stats().0, 0);

    // A cache without `CASManifests` is only asked for ekm.v1.
    let f = publish_v2(900);
    f.srv.put("nix-cache-info", CAS_INFO.into());
    let addr = f.srv.start().await;
    let sub = substituter(addr, CasConfig::default());
    let sink = MemCas::default();
    substitute(&sub, &f.base, &sink).await;
    substitute(&sub, &f.target, &sink).await;
    assert_eq!(sink.0.lock().valid[&f.target], f.pubs[1].nar);
    assert_eq!(f.srv.hits(&f.based_file), 0);
    assert_eq!(f.srv.hits(&f.complete_file), 0);
    assert_eq!(f.srv.hits(&f.pubs[1].manifest_file), 1);
}
