//! M4 WP4 through the daemon (`docs/m4-design.md` §5–6): chunk-level
//! substitution from an ekacas cache v1 written by the test (a `file://`
//! cache), `cas-prefer-chunked` (D10), deduplicated `QueryMissing` sizes
//! (D11), and the cold tier (D12) with its Decision 31 gate: a GC'd path is
//! restored with no download only for a client that substitutes from at
//! least one substituter; with `substituters = ""` nothing changes from
//! upstream.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use ekabuild_core::build_result::BuildOutcome;
use ekabuild_core::{BuildSuccessStatus, DerivedPath, StoreDir, StorePath, ValidPathInfo, nix32};
use ekabuild_store::objects::ObjectKind;
use ekabuild_store::testutil::TestDir;
use ekabuild_store::{AddNar, NarDigest, Store, StoreConfig};
use ekabuild_subst::signing::{SecretKey, sign};
use ekabuild_subst::{Compression, NarInfo};
use ekabuild_wire::daemon::{
    BuildPathsRequest, GcOptions, GcPaths, MissingInfo, Request, Response,
};
use ekabuild_wire::worker::{BuildMode, GcAction};
use ekacas::pack::PackBuilder;
use ekacas::{Layout, Location, layout};

fn key() -> SecretKey {
    SecretKey::from_seed("test-cas-1", &[9; 32])
}

fn public_key() -> String {
    key().to_public_key().unwrap().to_string_repr()
}

fn path(name: &str, n: u8) -> StorePath {
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&[n; 20]))).unwrap()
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

/// A directory NAR with a shared big file (chunked) and a file of its own.
fn tree_nar(shared: &[u8], own: &[u8]) -> Vec<u8> {
    use ekabuild_nar::NarWriter;
    let mut w = NarWriter::new(Vec::new()).unwrap();
    w.directory().unwrap();
    w.entry(b"big").unwrap();
    w.file(false, shared.len() as u64).unwrap();
    w.write_all(shared).unwrap();
    w.entry(b"own").unwrap();
    w.file(true, own.len() as u64).unwrap();
    w.write_all(own).unwrap();
    w.end_directory().unwrap();
    w.finish().unwrap()
}

fn info(p: &StorePath, nar: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = info_for(p.clone(), nar);
    i.info.references = refs.iter().map(|r| (*r).clone()).collect();
    i
}

/// A binary cache on disk: `CASLayout: v1` with manifests and one pack,
/// or a stock one; both with signed narinfos and uncompressed NARs.
struct Cache {
    dir: TestDir,
    /// Record bytes of each chunk published, by digest.
    chunks: BTreeMap<ekacas::Digest, u64>,
}

impl Cache {
    fn new() -> Self {
        let dir = TestDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("nar")).unwrap();
        Self {
            dir,
            chunks: BTreeMap::new(),
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn uri(&self) -> String {
        format!("file://{}", self.root().display())
    }

    fn nar_file(&self, p: &StorePath) -> PathBuf {
        self.root().join(format!("nar/{}.nar", p.hash_part()))
    }

    /// Stock narinfos and NARs for `paths`.
    fn publish_nars(
        &self,
        sd: &StoreDir,
        prio: u32,
        cas: bool,
        paths: &[(ValidPathInfo, Vec<u8>)],
    ) {
        let cas_line = if cas { "CASLayout: v1\n" } else { "" };
        std::fs::write(
            self.root().join("nix-cache-info"),
            format!(
                "StoreDir: {}\nWantMassQuery: 1\nPriority: {prio}\n{cas_line}",
                sd.as_str()
            ),
        )
        .unwrap();
        for (i, nar) in paths {
            let mut i = i.clone();
            sign(sd, &mut i, &key()).unwrap();
            let url = format!("nar/{}.nar", i.path.hash_part());
            std::fs::write(self.root().join(&url), nar).unwrap();
            let mut ni = NarInfo::from_path_info(&i, url, Compression::None);
            ni.file_hash = Some(i.info.nar_hash.clone());
            ni.file_size = nar.len() as u64;
            std::fs::write(
                self.root().join(format!("{}.narinfo", i.path.hash_part())),
                ni.to_string(sd),
            )
            .unwrap();
        }
    }

    /// An ekacas cache v1 for `paths` (in closure order): a publisher store
    /// ingests them; each gets a signed manifest (`Sig` and `CASSig`); every
    /// chunk and blob index goes once into one pack. Also the stock files.
    fn publish_cas(&mut self, sd: &StoreDir, prio: u32, paths: &[(ValidPathInfo, Vec<u8>)]) {
        self.publish_nars(sd, prio, true, paths);
        std::fs::write(
            self.root().join(layout::CONFIG_PATH).tap_mkdir(),
            layout::config_json(),
        )
        .unwrap();
        let tmp = TestDir::new().unwrap();
        let store = Store::open(tmp.path().join("state"), StoreConfig::isolated()).unwrap();
        let target = tmp.path().join("store");
        std::fs::create_dir_all(&target).unwrap();
        let mut pb = PackBuilder::published();
        let mut at: BTreeMap<(ObjectKind, ekacas::Digest), (u64, u32)> = BTreeMap::new();
        let mut manifests = Vec::new();
        for (i, nar) in paths {
            store
                .add_nar(
                    &nar[..],
                    &AddNar {
                        path: i.path.clone(),
                        expected: Some(NarDigest {
                            hash: i.info.nar_hash.clone(),
                            size: i.info.nar_size,
                        }),
                        info: Some(i.info.clone()),
                    },
                )
                .unwrap();
            let r = store
                .materialise(std::slice::from_ref(&i.path), &target)
                .unwrap();
            assert!(r.failed.is_empty(), "{:?}", r.failed);
            let mut m = store.path_manifest(sd, &i.path).unwrap();
            let root = m.statement.root.clone();
            for k in ekabuild_store::manifest::object_keys(&m.tree, &root).unwrap() {
                if k.kind == ObjectKind::Directory {
                    continue;
                }
                at.entry((k.kind, k.digest)).or_insert_with(|| {
                    let rec = store.objects().read_record(k.digest, k.kind).unwrap();
                    if k.kind == ObjectKind::Chunk {
                        self.chunks.insert(k.digest, rec.len() as u64);
                    }
                    (pb.push_bytes(&rec), rec.len() as u32)
                });
            }
            m.sigs = [key().sign(m.statement.nix_fingerprint().as_bytes())].into();
            m.cas_sigs = [m.statement.sign_cas(&key())].into();
            manifests.push((i.path.clone(), m, root));
        }
        let pack = pb.finish();
        let pack_file = layout::pack_path(&layout::pack_name(&pack));
        std::fs::write(self.root().join(&pack_file).tap_mkdir(), &pack).unwrap();
        let url: Arc<str> = Arc::from(pack_file.as_str());
        for (p, mut m, root) in manifests {
            let mut lay = Layout::new();
            for k in ekabuild_store::manifest::object_keys(&m.tree, &root).unwrap() {
                if let Some(&(offset, record_len)) = at.get(&(k.kind, k.digest)) {
                    let loc = Location {
                        pack: url.clone(),
                        offset,
                        record_len,
                    };
                    lay.insert(k.kind, k.digest, loc).unwrap();
                }
            }
            m.layout = lay;
            let file = layout::manifest_path(p.hash_part()).unwrap();
            std::fs::write(self.root().join(file).tap_mkdir(), m.encode().unwrap()).unwrap();
        }
    }
}

trait TapMkdir {
    fn tap_mkdir(self) -> Self;
}

impl TapMkdir for PathBuf {
    /// Creates the parent directory.
    fn tap_mkdir(self) -> Self {
        std::fs::create_dir_all(self.parent().unwrap()).unwrap();
        self
    }
}

fn use_caches(caches: &[&Cache], extra: &[(&str, &str)]) -> Request {
    let uris = caches.iter().map(|c| c.uri()).collect::<Vec<_>>().join(" ");
    let pk = public_key();
    let mut o: Vec<(&str, &str)> = vec![("substituters", &uris), ("trusted-public-keys", &pk)];
    o.extend_from_slice(extra);
    set_options(&o)
}

async fn missing(c: &mut Client, paths: &[&StorePath]) -> MissingInfo {
    let req = Request::QueryMissing(
        paths
            .iter()
            .map(|p| DerivedPath::Opaque((*p).clone()))
            .collect(),
    );
    match c.call(&req).await.unwrap() {
        Response::Missing(m) => m,
        r => panic!("{r:?}"),
    }
}

async fn add_nar(c: &mut Client, i: &ValidPathInfo, nar: &[u8]) {
    c.call_framed(&nar_req(i.clone()), nar).await.unwrap();
}

fn gc_dead() -> Request {
    Request::CollectGarbage(GcOptions {
        action: GcAction::DeleteDead,
        paths: GcPaths::WholeStore,
        ignore_liveness: false,
        max_freed: u64::MAX,
    })
}

async fn build_status(c: &mut Client, p: &StorePath) -> Result<BuildSuccessStatus, String> {
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::Opaque(p.clone())],
        mode: BuildMode::Normal,
    });
    match c.call(&req).await {
        Ok(Response::KeyedBuildResults(rs)) => match &rs[0].result.outcome {
            BuildOutcome::Success(s) => Ok(s.status),
            f => Err(format!("{f:?}")),
        },
        Ok(r) => panic!("{r:?}"),
        Err(e) => Err(e.msg),
    }
}

/// An HTTP "cache" that counts connections and answers 404: with it as
/// the only substituter, any network use shows.
struct CountingServer {
    uri: String,
    hits: Arc<AtomicUsize>,
}

impl CountingServer {
    fn start() -> Self {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("http://{}", l.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                h.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        Self { uri, hits }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn substitutes_a_closure_chunk_by_chunk_with_deduplicated_sizes() {
    let d = Daemon::start(&["--force-trusted"], "");
    let sd = d.store_dir.clone();
    let shared = noise(1, 400_000);
    let (q, p, r) = (path("lib", 1), path("app", 2), path("other", 3));
    let nq = tree_nar(&shared, b"lib");
    let np = tree_nar(&shared, b"app");
    let nr = tree_nar(&shared, &noise(2, 70_000));
    let (iq, ip, ir) = (info(&q, &nq, &[]), info(&p, &np, &[&q]), info(&r, &nr, &[]));
    let mut cache = Cache::new();
    cache.publish_cas(
        &sd,
        40,
        &[(iq, nq.clone()), (ip, np.clone()), (ir, nr.clone())],
    );
    // The NARs are gone: only the CAS route can work.
    for x in [&q, &p, &r] {
        std::fs::remove_file(cache.nar_file(x)).unwrap();
    }
    let mut c = d.connect().await;
    c.call(&use_caches(&[&cache], &[])).await.unwrap();

    // D11: the shared chunks count once for the whole closure.
    let total: u64 = cache.chunks.values().sum();
    let m = missing(&mut c, &[&p, &r]).await;
    assert_eq!(m.will_substitute, [p.clone(), q.clone(), r.clone()].into());
    assert_eq!(m.nar_size, (nq.len() + np.len() + nr.len()) as u64);
    assert_eq!(m.download_size, total, "{m:?}");
    assert!(m.download_size < m.nar_size / 2, "{m:?}");

    c.call(&Request::EnsurePath(p.clone())).await.unwrap();
    assert!(c.is_valid(&q).await && c.is_valid(&p).await);
    assert_eq!(c.nar_from_path(&p).await, np);
    assert_eq!(c.nar_from_path(&q).await, nq);
    let Response::PathInfo(Some(got)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(got.references, [q.clone()].into());
    assert_eq!(got.sigs.len(), 1);

    // Now the shared chunks are local: `r` only needs its own.
    let m = missing(&mut c, &[&r]).await;
    assert_eq!(m.will_substitute, [r.clone()].into());
    assert!(m.download_size > 0 && m.download_size < 80_000, "{m:?}");
    assert_eq!(
        build_status(&mut c, &r).await,
        Ok(BuildSuccessStatus::Substituted)
    );
    assert_eq!(c.nar_from_path(&r).await, nr);
    // The counters are recorded for `ekabuild-store-check stats`.
    let line = std::fs::read_to_string(d.root().join("var/nix/ekabuild/cas/substitution"))
        .or_else(|_| {
            // The state dir layout: find the file.
            find_file(&d.root().join("var/nix"), "substitution")
        })
        .unwrap();
    assert!(line.contains("substituted"), "{line}");
}

fn find_file(dir: &Path, name: &str) -> std::io::Result<String> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if p.is_dir() {
            if let Ok(s) = find_file(&p, name) {
                return Ok(s);
            }
        } else if p.file_name().is_some_and(|n| n == name) {
            return std::fs::read_to_string(p);
        }
    }
    Err(std::io::ErrorKind::NotFound.into())
}

/// D10: a lower-priority CAS cache serves a path whose narHash equals the
/// winning stock cache's; a different narHash keeps upstream's order; and
/// `cas-prefer-chunked = false` keeps upstream's order too.
#[tokio::test(flavor = "multi_thread")]
async fn prefers_a_cas_cache_with_the_same_nar_hash() {
    for prefer in [true, false] {
        let conf = format!("cas-prefer-chunked = {prefer}\n");
        let d = Daemon::start(&["--force-trusted"], &conf);
        let sd = d.store_dir.clone();
        let (same, diff) = (path("same", 1), path("diff", 2));
        let n_same = tree_nar(&noise(3, 200_000), b"same");
        let n_stock = tree_nar(&noise(4, 1000), b"stock");
        let n_cas = tree_nar(&noise(5, 1000), b"cas");
        let stock = Cache::new();
        stock.publish_nars(
            &sd,
            10,
            false,
            &[
                (info(&same, &n_same, &[]), n_same.clone()),
                (info(&diff, &n_stock, &[]), n_stock.clone()),
            ],
        );
        let mut cas = Cache::new();
        cas.publish_cas(
            &sd,
            40,
            &[
                (info(&same, &n_same, &[]), n_same.clone()),
                (info(&diff, &n_cas, &[]), n_cas.clone()),
            ],
        );
        // The stock cache's NAR of `same` is gone: taking it is a warning.
        std::fs::remove_file(stock.nar_file(&same)).unwrap();
        let mut c = d.connect().await;
        c.call(&use_caches(&[&stock, &cas], &[])).await.unwrap();
        let (log, r) = c.call_logged(&Request::EnsurePath(same.clone())).await;
        r.unwrap();
        assert_eq!(c.nar_from_path(&same).await, n_same);
        let tried_stock = log.contains("nar/") || log.contains(&stock.uri());
        assert_eq!(tried_stock, !prefer, "prefer={prefer}: {log}");
        // Different content: the stock cache wins, as upstream.
        c.call(&Request::EnsurePath(diff.clone())).await.unwrap();
        assert_eq!(c.nar_from_path(&diff).await, n_stock, "prefer={prefer}");
    }
}

/// Adds `q` and `p -> q` and collects them by liveness from another
/// session: both go to the cold tier.
async fn cold_closure(d: &Daemon) -> (StorePath, StorePath, Vec<u8>, Vec<u8>) {
    let (q, p) = (path("dep", 7), path("top", 8));
    let nq = tree_nar(&noise(10, 300_000), b"dep");
    let np = file_nar(b"top", true);
    {
        let mut c = d.connect().await;
        add_nar(&mut c, &info(&q, &nq, &[]), &nq).await;
        add_nar(&mut c, &info(&p, &np, &[&q]), &np).await;
        assert!(c.is_valid(&p).await);
    }
    let mut c = d.connect().await;
    let Response::Gc(r) = c.call(&gc_dead()).await.unwrap() else {
        panic!()
    };
    assert_eq!(r.paths.len(), 2, "{r:?}");
    assert!(!c.is_valid(&p).await && !c.is_valid(&q).await);
    (q, p, nq, np)
}

/// Decision 31: with a substituter configured (here one that would show
/// any network use), a GC'd closure comes back from the cold tier with no
/// download, and the queries report it with nothing to download.
#[tokio::test(flavor = "multi_thread")]
async fn cold_tier_restores_a_collected_closure_without_network() {
    let d = Daemon::start(&["--force-trusted"], "");
    let (q, p, nq, np) = cold_closure(&d).await;
    let srv = CountingServer::start();
    let pk = public_key();
    let mut c = d.connect().await;
    c.call(&set_options(&[
        ("substituters", &srv.uri),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();

    let m = missing(&mut c, &[&p]).await;
    assert_eq!(m.will_substitute, [p.clone(), q.clone()].into());
    assert_eq!(m.download_size, 0);
    assert_eq!(m.nar_size, (nq.len() + np.len()) as u64);
    let Response::PathSet(s) = c
        .call(&Request::QuerySubstitutablePaths([p.clone()].into()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(s, [p.clone()].into());

    assert_eq!(
        build_status(&mut c, &p).await,
        Ok(BuildSuccessStatus::Substituted)
    );
    assert!(c.is_valid(&q).await);
    assert_eq!(c.nar_from_path(&p).await, np);
    assert_eq!(c.nar_from_path(&q).await, nq);
    assert_eq!(srv.hits(), 0, "the cold tier used the network");
}

/// Decision 31: without substituters (`substituters = ""`, the default
/// here), with `substitute = false`, or with `cas-cold-tier = false`, a
/// GC'd path behaves exactly as upstream: not substitutable, so it must be
/// rebuilt (here: "no substituter that can build it").
#[tokio::test(flavor = "multi_thread")]
async fn cold_tier_is_unused_without_substitution() {
    let d = Daemon::start(&["--force-trusted"], "");
    let (q, p, _, _) = cold_closure(&d).await;
    let srv = CountingServer::start();
    let pk = public_key();
    let with_srv = |extra: &[(&'static str, &'static str)]| {
        let mut o: Vec<(String, String)> = vec![
            ("substituters".into(), srv.uri.clone()),
            ("trusted-public-keys".into(), pk.clone()),
        ];
        o.extend(
            extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        o
    };
    type Opts = Vec<(String, String)>;
    let sessions: Vec<(&str, Opts, bool)> = vec![
        ("no substituters", Vec::new(), true),
        (
            "cas-cold-tier = false",
            with_srv(&[("cas-cold-tier", "false")]),
            true,
        ),
        ("substitute = false", with_srv(&[]), false),
    ];
    for (what, opts, substitute) in sessions {
        let mut c = d.connect().await;
        let o: Vec<(&str, &str)> = opts.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let Request::SetOptions(mut so) = set_options(&o) else {
            unreachable!()
        };
        so.use_substitutes = substitute;
        c.call(&Request::SetOptions(so)).await.unwrap();
        let m = missing(&mut c, &[&p]).await;
        assert_eq!(m.unknown, [p.clone()].into(), "{what}: {m:?}");
        assert!(m.will_substitute.is_empty(), "{what}");
        let Response::SubstitutablePathInfos(i) = c
            .call(&Request::QuerySubstitutablePathInfos(
                [(p.clone(), None)].into(),
            ))
            .await
            .unwrap()
        else {
            panic!()
        };
        assert!(i.is_empty(), "{what}");
        let e = c.call(&Request::EnsurePath(p.clone())).await.unwrap_err();
        assert!(
            e.msg.contains("no substituter that can build it"),
            "{what}: {e:?}"
        );
        assert!(!c.is_valid(&p).await && !c.is_valid(&q).await, "{what}");
    }
    // The cold rows are still there for a client that substitutes.
    let mut c = d.connect().await;
    c.call(&set_options(&[
        ("substituters", &srv.uri),
        ("trusted-public-keys", &pk),
    ]))
    .await
    .unwrap();
    c.call(&Request::EnsurePath(p.clone())).await.unwrap();
    assert!(c.is_valid(&q).await);
}

/// `nix-store --delete` (`DeleteSpecific`) never feeds the cold tier, and
/// a GC with `cas-cold-tier = false` does not either.
#[tokio::test(flavor = "multi_thread")]
async fn only_gc_by_liveness_feeds_the_cold_tier() {
    let d = Daemon::start(&["--force-trusted"], "");
    let a = path("deleted", 20);
    let b = path("nocold", 21);
    let na = file_nar(b"deleted", false);
    let nb = file_nar(b"nocold", false);
    {
        let mut c = d.connect().await;
        add_nar(&mut c, &info(&a, &na, &[]), &na).await;
        add_nar(&mut c, &info(&b, &nb, &[]), &nb).await;
    }
    let mut c = d.connect().await;
    let req = Request::CollectGarbage(GcOptions {
        action: GcAction::DeleteSpecific,
        paths: GcPaths::Specific {
            paths: [a.clone()].into(),
            delete_referrers: false,
        },
        ignore_liveness: false,
        max_freed: u64::MAX,
    });
    c.call(&req).await.unwrap();
    c.call(&set_options(&[("cas-cold-tier", "false")]))
        .await
        .unwrap();
    c.call(&gc_dead()).await.unwrap();
    assert!(!c.is_valid(&b).await);
    let srv = CountingServer::start();
    let mut c = d.connect().await;
    c.call(&set_options(&[("substituters", &srv.uri)]))
        .await
        .unwrap();
    let m = missing(&mut c, &[&a, &b]).await;
    assert_eq!(m.unknown, BTreeSet::from([a.clone(), b.clone()]), "{m:?}");
}
