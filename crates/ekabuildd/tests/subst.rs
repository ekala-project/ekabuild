//! Substitution through the daemon, from a `file://` binary cache written
//! by the test: closures, the query ops, `QueryMissing` sizes, signature
//! enforcement, NAR hash mismatches and `git:` content addresses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;

use common::*;
use ekabuild_core::build_result::BuildOutcome;
use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{
    BuildSuccessStatus, ContentAddress, DerivedPath, Hash, HashAlgo, StoreDir, StorePath,
    ValidPathInfo, nix32,
};
use ekabuild_subst::signing::{SecretKey, sign};
use ekabuild_subst::{Compression, NarInfo};
use ekabuild_wire::daemon::{
    BuildPathsRequest, QueryValidPathsRequest, Request, Response, StderrMessage,
};
use ekabuild_wire::worker::BuildMode;

fn key() -> SecretKey {
    SecretKey::from_seed("test-cache-1", &[7; 32])
}

fn sha256(data: &[u8]) -> Hash {
    Hash::compute(HashAlgo::Sha256, data)
}

/// A binary cache on disk; its files are written once the daemon's store
/// dir is known.
struct Cache {
    dir: tempfile::TempDir,
}

impl Cache {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("nar")).unwrap();
        Self { dir }
    }

    fn uri(&self) -> String {
        format!("file://{}", self.dir.path().display())
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn init(&self, store_dir: &StoreDir) {
        std::fs::write(
            self.path().join("nix-cache-info"),
            format!(
                "StoreDir: {}\nWantMassQuery: 1\nPriority: 30\n",
                store_dir.as_str()
            ),
        )
        .unwrap();
    }

    /// Publishes `info` with `nar`; returns the narinfo written. With
    /// `claimed`, the narinfo states that NAR hash instead of the real one
    /// (and is signed for it).
    fn publish(
        &self,
        store_dir: &StoreDir,
        mut info: ValidPathInfo,
        nar: &[u8],
        signed: bool,
        c: Compression,
    ) -> NarInfo {
        if signed {
            sign(store_dir, &mut info, &key()).unwrap();
        }
        let file = match c {
            Compression::None => nar.to_vec(),
            Compression::Bzip2 => {
                let mut w = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
                w.write_all(nar).unwrap();
                w.finish().unwrap()
            }
            other => panic!("no encoder for {other}"),
        };
        let fh = sha256(&file);
        let ext = if c == Compression::Bzip2 { ".bz2" } else { "" };
        let url = format!("nar/{}.nar{ext}", nix32::encode(fh.digest()));
        std::fs::write(self.path().join(&url), &file).unwrap();
        let mut ni = NarInfo::from_path_info(&info, url, c);
        ni.file_hash = Some(fh);
        ni.file_size = file.len() as u64;
        std::fs::write(
            self.path()
                .join(format!("{}.narinfo", info.path.hash_part())),
            ni.to_string(store_dir),
        )
        .unwrap();
        ni
    }
}

fn public_key() -> String {
    key().to_public_key().unwrap().to_string_repr()
}

fn path(name: &str, n: u8) -> StorePath {
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&[n; 20]))).unwrap()
}

fn info(p: &StorePath, nar: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = info_for(p.clone(), nar);
    i.info.references = refs.iter().map(|r| (*r).clone()).collect();
    i
}

/// `SetOptions` selecting `cache`, as `--option substituters … ` does.
fn use_cache(cache: &Cache, extra: &[(&str, &str)]) -> Request {
    let uri = cache.uri();
    let pk = public_key();
    let mut o: Vec<(&str, &str)> = vec![("substituters", &uri), ("trusted-public-keys", &pk)];
    o.extend_from_slice(extra);
    set_options(&o)
}

/// The Git hash of a single-file NAR's contents (`git hash-object`).
fn git_blob(contents: &[u8]) -> Hash {
    use sha1::Digest as _;
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {}\0", contents.len()).as_bytes());
    h.update(contents);
    Hash::from_digest(HashAlgo::Sha1, &h.finalize()).unwrap()
}

/// Each of `paths` (with its NAR size) was reported as an `actSubstitute`
/// activity (fields: path, cache) with an `actCopyPath` child (`copying
/// path '…' from '…'`; fields: path, cache, `local`) whose last progress
/// result is complete, and both were stopped.
fn check_copy_activities(
    msgs: &[StderrMessage],
    sd: &StoreDir,
    uri: &str,
    paths: &[(&StorePath, usize)],
) {
    use ekabuild_wire::daemon::{ActivityType, Field, ResultType};
    for (p, size) in paths {
        let shown = sd.display(p);
        let want = vec![Field::String(shown.clone()), Field::String(uri.to_owned())];
        let subst = msgs
            .iter()
            .find_map(|m| match m {
                StderrMessage::StartActivity {
                    id,
                    ty,
                    fields,
                    parent: 0,
                    ..
                } if *ty == ActivityType::SUBSTITUTE && *fields == want => Some(*id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no actSubstitute for {shown}: {msgs:?}"));
        let copy = msgs
            .iter()
            .find_map(|m| match m {
                StderrMessage::StartActivity {
                    id,
                    ty,
                    text,
                    fields,
                    parent,
                    ..
                } if *ty == ActivityType::COPY_PATH && *parent == subst => {
                    assert_eq!(text, &format!("copying path '{shown}' from '{uri}'"));
                    let mut want = want.clone();
                    want.push(Field::String("local".into()));
                    assert_eq!(fields, &want);
                    Some(*id)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no actCopyPath for {shown}"));
        let last = msgs
            .iter()
            .filter_map(|m| match m {
                StderrMessage::Result { id, ty, fields } if *id == copy => {
                    assert_eq!(*ty, ResultType::PROGRESS);
                    Some(fields.clone())
                }
                _ => None,
            })
            .next_back()
            .expect("progress");
        let n = *size as u64;
        assert_eq!(
            last,
            vec![Field::Int(n), Field::Int(n), Field::Int(0), Field::Int(0)]
        );
        for id in [copy, subst] {
            assert!(
                msgs.iter()
                    .any(|m| matches!(m, StderrMessage::StopActivity(s) if *s == id))
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn substitutes_closures_and_answers_queries() {
    let cache = Cache::new();
    let d = Daemon::start(&["--force-trusted"], "");
    let sd = d.store_dir.clone();
    cache.init(&sd);
    let (q, p, r, s) = (
        path("dep", 1),
        path("top", 2),
        path("other", 3),
        path("built", 4),
    );
    let (nq, np, nr, ns) = (
        file_nar(b"dependency", false),
        dir_nar(),
        file_nar(b"other", true),
        file_nar(b"built", false),
    );
    let ni_q = cache.publish(&sd, info(&q, &nq, &[]), &nq, true, Compression::Bzip2);
    let mut ip = info(&p, &np, &[&q]);
    ip.info.deriver = Some(path("top.drv", 9));
    let ni_p = cache.publish(&sd, ip, &np, true, Compression::None);
    cache.publish(&sd, info(&r, &nr, &[]), &nr, true, Compression::None);
    cache.publish(&sd, info(&s, &ns, &[]), &ns, true, Compression::None);
    let missing = path("missing", 5);

    let mut c = d.connect().await;
    // Without the client's substituters, nothing is known.
    let Response::SubstitutablePathInfos(i) = c
        .call(&Request::QuerySubstitutablePathInfos(
            [(p.clone(), None)].into(),
        ))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(i.is_empty());
    c.call(&use_cache(&cache, &[])).await.unwrap();

    let Response::SubstitutablePathInfos(i) = c
        .call(&Request::QuerySubstitutablePathInfos(
            [(p.clone(), None), (missing.clone(), None)].into(),
        ))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(i.len(), 1);
    let pi = &i[&p];
    assert_eq!(pi.references, [q.clone()].into());
    assert_eq!(pi.nar_size, np.len() as u64);
    assert_eq!(pi.download_size, ni_p.file_size);
    assert_eq!(pi.deriver, Some(path("top.drv", 9)));
    let Response::SubstitutablePathInfo(one) = c
        .call(&Request::QuerySubstitutablePathInfo(missing.clone()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(one.is_none());
    let Response::PathSet(subs) = c
        .call(&Request::QuerySubstitutablePaths(
            [p.clone(), q.clone(), missing.clone()].into(),
        ))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(subs, [p.clone(), q.clone()].into());

    // QueryMissing: the closure, with sizes.
    let Response::Missing(m) = c
        .call(&Request::QueryMissing(vec![
            DerivedPath::Opaque(p.clone()),
            DerivedPath::Opaque(missing.clone()),
        ]))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.will_substitute, [p.clone(), q.clone()].into());
    assert_eq!(m.unknown, [missing.clone()].into());
    assert!(m.will_build.is_empty());
    assert_eq!(m.download_size, ni_p.file_size + ni_q.file_size);
    assert_eq!(m.nar_size, (np.len() + nq.len()) as u64);

    // EnsurePath substitutes the closure, references first, reporting
    // each download as upstream's `actSubstitute` with an `actCopyPath`
    // child and its progress (concern 39).
    let req = Request::EnsurePath(p.clone());
    c.send(&req).await;
    let (msgs, err) = c.messages().await;
    assert!(err.is_none(), "{err:?}");
    Response::read(
        req.op(),
        &c.ctx,
        &mut c.r,
        ekabuild_wire::aio::ReadLimits::default(),
    )
    .await
    .unwrap();
    check_copy_activities(&msgs, &sd, &cache.uri(), &[(&q, nq.len()), (&p, np.len())]);
    assert!(c.is_valid(&q).await && c.is_valid(&p).await);
    assert_eq!(c.nar_from_path(&p).await, np);
    assert_eq!(c.nar_from_path(&q).await, nq);
    let Response::PathInfo(Some(got)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(got.references, [q.clone()].into());
    assert_eq!(got.deriver, Some(path("top.drv", 9)));
    assert_eq!(got.sigs.len(), 1);
    assert!(!got.ultimate);
    let link = d.root().join("store").join(p.base_name()).join("link");
    assert_eq!(std::fs::read_link(link).unwrap(), Path::new("bin/hello"));

    // QueryValidPaths with `substitute`.
    let Response::PathSet(v) = c
        .call(&Request::QueryValidPaths(QueryValidPathsRequest {
            paths: [r.clone(), missing.clone()].into(),
            substitute: true,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(v, [r.clone()].into());

    // BuildPathsWithResults substitutes opaque paths.
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: vec![DerivedPath::Opaque(s.clone())],
        mode: BuildMode::Normal,
    });
    let status = |resp: Response| {
        let Response::KeyedBuildResults(rs) = resp else {
            panic!()
        };
        match &rs[0].result.outcome {
            BuildOutcome::Success(s) => s.status,
            f => panic!("{f:?}"),
        }
    };
    assert_eq!(
        status(c.call(&req).await.unwrap()),
        BuildSuccessStatus::Substituted
    );
    assert_eq!(
        status(c.call(&req).await.unwrap()),
        BuildSuccessStatus::AlreadyValid
    );

    // A missing path: upstream's message.
    let e = c
        .call(&Request::EnsurePath(missing.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        e.msg,
        format!(
            "path '{}' is required, but there is no substituter that can build it",
            sd.display(&missing)
        )
    );
    let e = c
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![DerivedPath::Opaque(missing.clone())],
            mode: BuildMode::Normal,
        }))
        .await
        .unwrap_err();
    assert!(e.msg.contains("no substituter that can build it"), "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn signatures_hashes_and_git_content_addresses_are_checked() {
    let cache = Cache::new();
    let d = Daemon::start(&["--force-trusted"], "");
    let sd = d.store_dir.clone();
    cache.init(&sd);

    // Unsigned.
    let u = path("unsigned", 1);
    let nu = file_nar(b"unsigned", false);
    cache.publish(&sd, info(&u, &nu, &[]), &nu, false, Compression::None);
    // Signed, but the NAR in the cache is not the one described.
    let b = path("bad-hash", 2);
    let nb = file_nar(b"described", false);
    let ni = cache.publish(&sd, info(&b, &nb, &[]), &nb, true, Compression::None);
    std::fs::write(cache.path().join(&ni.url), file_nar(b"different", false)).unwrap();
    let mut fixed = ni.clone();
    // Keep FileHash/FileSize consistent with the swapped file so that the
    // NAR hash is what fails.
    let swapped = std::fs::read(cache.path().join(&ni.url)).unwrap();
    fixed.file_hash = Some(sha256(&swapped));
    fixed.file_size = swapped.len() as u64;
    std::fs::write(
        cache.path().join(format!("{}.narinfo", b.hash_part())),
        fixed.to_string(&sd),
    )
    .unwrap();
    // `git:` content addresses: unsigned, exempt from signatures; the
    // store must check them itself.
    let git_path = |name: &str, contents: &[u8]| {
        sd.make_fixed_output_path(
            name,
            ContentAddressMethod::Git,
            &git_blob(contents),
            &BTreeSet::new(),
            false,
        )
        .unwrap()
    };
    let g = git_path("git-ok", b"git content");
    let ng = file_nar(b"git content", false);
    let mut ig = info(&g, &ng, &[]);
    ig.info.ca = Some(ContentAddress {
        method: ContentAddressMethod::Git,
        hash: git_blob(b"git content"),
    });
    cache.publish(&sd, ig, &ng, false, Compression::None);
    // Claims the Git hash of other content (the path matches the claim).
    let gb = git_path("git-bad", b"claimed");
    let ngb = file_nar(b"actual", false);
    let mut igb = info(&gb, &ngb, &[]);
    igb.info.ca = Some(ContentAddress {
        method: ContentAddressMethod::Git,
        hash: git_blob(b"claimed"),
    });
    cache.publish(&sd, igb, &ngb, false, Compression::None);

    let mut c = d.connect().await;
    c.call(&use_cache(&cache, &[])).await.unwrap();
    let (log, e) = c.call_logged(&Request::EnsurePath(u.clone())).await;
    let e = e.unwrap_err();
    assert!(
        e.msg.contains("there is no substituter that can build it"),
        "{e:?}"
    );
    // The reason reaches the client, as upstream's warning.
    assert!(
        log.contains(&format!(
            "ignoring substitute for '{}' from '{}', as it's not signed",
            sd.display(&u),
            cache.uri()
        )),
        "{log}"
    );
    assert!(!c.is_valid(&u).await);

    let (log, e) = c.call_logged(&Request::EnsurePath(b.clone())).await;
    let e = e.unwrap_err();
    assert!(
        e.msg.contains("some substituters failed to provide path"),
        "{e:?}"
    );
    assert!(log.contains("NAR hash mismatch"), "{log}");
    assert!(!c.is_valid(&b).await);
    assert!(!d.root().join("store").join(b.base_name()).exists());

    c.call(&Request::EnsurePath(g.clone())).await.unwrap();
    assert!(c.is_valid(&g).await);
    let (log, e) = c.call_logged(&Request::EnsurePath(gb.clone())).await;
    let e = e.unwrap_err();
    assert!(
        e.msg.contains("some substituters failed to provide path"),
        "{e:?}"
    );
    // Refused by the store's own `git:` check, before registration.
    assert!(log.contains("ca hash mismatch importing path"), "{log}");
    assert!(!c.is_valid(&gb).await);
    assert!(!d.root().join("store").join(gb.base_name()).exists());

    // A trusted client may turn `require-sigs` off.
    c.call(&use_cache(&cache, &[("require-sigs", "false")]))
        .await
        .unwrap();
    c.call(&Request::EnsurePath(u.clone())).await.unwrap();
    assert!(c.is_valid(&u).await);
    // The bad NAR is still refused.
    assert!(c.call(&Request::EnsurePath(b.clone())).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_clients_use_trusted_substituters_only() {
    let cache = Cache::new();
    let other = Cache::new();
    let d = Daemon::start(
        &["--force-untrusted"],
        &format!(
            "trusted-substituters = {}\ntrusted-public-keys = {}\n",
            cache.uri(),
            public_key()
        ),
    );
    let sd = d.store_dir.clone();
    cache.init(&sd);
    other.init(&sd);
    let p = path("p", 1);
    let n = file_nar(b"p", false);
    cache.publish(&sd, info(&p, &n, &[]), &n, true, Compression::None);
    other.publish(&sd, info(&p, &n, &[]), &n, true, Compression::None);

    let mut c = d.connect().await;
    // Not a trusted substituter: ignored (with a warning).
    let uri = other.uri();
    c.call(&set_options(&[("substituters", &uri)]))
        .await
        .unwrap();
    assert!(c.call(&Request::EnsurePath(p.clone())).await.is_err());
    // A trusted substituter may be selected.
    let uri = cache.uri();
    c.call(&set_options(&[("substituters", &uri)]))
        .await
        .unwrap();
    c.call(&Request::EnsurePath(p.clone())).await.unwrap();
    assert!(c.is_valid(&p).await);
    // Substitution off (`--no-substitute`): nothing is queried.
    let q = path("q", 2);
    cache.publish(&sd, info(&q, &n, &[]), &n, true, Compression::None);
    c.call(&Request::SetOptions(
        ekabuild_wire::daemon::ClientSettings {
            use_substitutes: false,
            overrides: BTreeMap::from([("substituters".to_owned(), uri.clone())]),
            ..Default::default()
        },
    ))
    .await
    .unwrap();
    let Response::Missing(m) = c
        .call(&Request::QueryMissing(vec![DerivedPath::Opaque(q.clone())]))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(m.unknown, [q].into());
}

fn verify_repair() -> Request {
    Request::VerifyStore(ekabuild_wire::daemon::VerifyStoreRequest {
        check_contents: true,
        repair: true,
    })
}

/// `--repair` by substitution (upstream `repair.sh` with a binary cache):
/// once the CAS cannot repair a path (its packs are corrupt), `nix-store
/// --verify --check-contents --repair` substitutes it again, and so does
/// a `BuildPaths` in repair mode (`nix-store -r --repair`, `nix build
/// --repair`); a single file and a directory, each replaced atomically.
#[tokio::test(flavor = "multi_thread")]
async fn repair_substitutes_corrupted_paths() {
    let cache = Cache::new();
    let d = Daemon::start(&["--force-trusted"], "");
    let sd = d.store_dir.clone();
    cache.init(&sd);
    let (f, t) = (path("file", 21), path("tree", 22));
    let (nf, nt) = (file_nar(b"good contents", false), dir_nar());
    cache.publish(&sd, info(&f, &nf, &[]), &nf, true, Compression::None);
    cache.publish(&sd, info(&t, &nt, &[]), &nt, true, Compression::None);
    let mut c = d.connect().await;
    c.call(&use_cache(&cache, &[])).await.unwrap();
    c.call(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![
            DerivedPath::Opaque(f.clone()),
            DerivedPath::Opaque(t.clone()),
        ],
        mode: BuildMode::Normal,
    }))
    .await
    .unwrap();
    assert!(c.is_valid(&f).await && c.is_valid(&t).await);
    let read = |p: &StorePath, rel: &str| {
        let mut x = d.root().join("store").join(p.base_name());
        if !rel.is_empty() {
            x = x.join(rel);
        }
        std::fs::read(x).unwrap()
    };

    corrupt_cas_packs(&d);
    corrupt_file(&d, &f, "", b"bad");
    corrupt_file(&d, &t, "bin/hello", b"#!no\n");
    let (log, r) = c.call_logged(&verify_repair()).await;
    // Repaired: no errors.
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");
    assert!(log.contains("was modified! expected hash"), "{log}");
    assert!(log.contains("cannot repair"), "the CAS was used: {log}");
    assert_eq!(read(&f, ""), b"good contents", "{log}");
    assert_eq!(read(&t, "bin/hello"), b"#!sh\n", "{log}");
    let (log, r) = c
        .call_logged(&Request::VerifyStore(
            ekabuild_wire::daemon::VerifyStoreRequest {
                check_contents: true,
                repair: false,
            },
        ))
        .await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");

    // `BuildPaths` in repair mode substitutes again too.
    corrupt_file(&d, &f, "", b"bad again");
    c.call(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![DerivedPath::Opaque(f.clone())],
        mode: BuildMode::Repair,
    }))
    .await
    .unwrap();
    assert_eq!(read(&f, ""), b"good contents");
    assert!(c.is_valid(&f).await);

    // Without substituters (and a broken CAS), nothing can repair it.
    corrupt_file(&d, &f, "", b"bad");
    c.call(&set_options(&[("substituters", "")])).await.unwrap();
    let (log, r) = c.call_logged(&verify_repair()).await;
    assert!(matches!(r.unwrap(), Response::Bool(true)), "{log}");
    assert!(
        log.contains(&format!("cannot repair path '{}'", sd.display(&f))),
        "{log}"
    );
}

/// A repairing substitution whose NAR differs from the registered one (a
/// non-reproducible input-addressed path, concern 202): as upstream
/// (`LocalStore::addToStore` with repair, then `updatePathInfo`), the
/// path takes the substitute's contents and is re-registered with its
/// narHash and narSize; its CAS copy follows, so a later check of the
/// contents finds nothing wrong.
#[tokio::test(flavor = "multi_thread")]
async fn repair_reregisters_a_substitute_with_other_contents() {
    let (old, new) = (Cache::new(), Cache::new());
    let d = Daemon::start(&["--force-trusted"], "");
    let sd = d.store_dir.clone();
    old.init(&sd);
    new.init(&sd);
    let p = path("nondet", 31);
    let (n1, n2) = (
        file_nar(b"built on monday", false),
        file_nar(b"built on tuesday!", false),
    );
    old.publish(&sd, info(&p, &n1, &[]), &n1, true, Compression::None);
    new.publish(&sd, info(&p, &n2, &[]), &n2, true, Compression::None);
    let mut c = d.connect().await;
    c.call(&use_cache(&old, &[])).await.unwrap();
    c.call(&Request::EnsurePath(p.clone())).await.unwrap();
    let file = d.root().join("store").join(p.base_name());
    assert_eq!(std::fs::read(&file).unwrap(), b"built on monday");

    corrupt_cas_packs(&d);
    corrupt_file(&d, &p, "", b"bad");
    c.call(&use_cache(&new, &[])).await.unwrap();
    let (log, r) = c
        .call_logged(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![DerivedPath::Opaque(p.clone())],
            mode: BuildMode::Repair,
        }))
        .await;
    r.unwrap_or_else(|e| panic!("{e:?}\n{log}"));
    assert_eq!(std::fs::read(&file).unwrap(), b"built on tuesday!");
    let Response::PathInfo(Some(got)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!("not valid")
    };
    assert_eq!(got.nar_hash, sha256(&n2));
    assert_eq!(got.nar_size, n2.len() as u64);
    // The tree, the registration and the CAS agree.
    let (log, r) = c
        .call_logged(&Request::VerifyStore(
            ekabuild_wire::daemon::VerifyStoreRequest {
                check_contents: true,
                repair: false,
            },
        ))
        .await;
    assert!(matches!(r.unwrap(), Response::Bool(false)), "{log}");
}

/// More substitutions in one request than tokio's blocking pool has
/// threads (512): each substitution runs on a blocking thread and needs
/// further blocking work (the narinfo cache, the cache's file reads, the
/// sink), so when every blocking thread held a waiting substitution, the
/// daemon hung forever with no download in flight (concern 263: the
/// nixpkgs difftest's 532 input derivations). The scheduler now bounds
/// concurrent substitutions by `max-substitution-jobs`.
/// `QueryValidPaths(substitute)` had the same pattern (one blocking task
/// per path) and now substitutes `max-substitution-jobs` at a time; with
/// this fast `file://` cache it did not hang unbounded, so its part
/// checks only that the bounded version substitutes everything.
#[tokio::test(flavor = "multi_thread")]
async fn more_substitutions_than_blocking_threads() {
    const N: usize = 600;
    let cache = Cache::new();
    let d = Daemon::start(&["--force-trusted"], "");
    let sd = d.store_dir.clone();
    cache.init(&sd);
    let paths: Vec<StorePath> = (0..N)
        .map(|i| {
            let h = sha256(format!("many-{i}").as_bytes());
            let base = format!("{}-many-{i}", nix32::encode(&h.digest()[..20]));
            let p = StorePath::from_base_name(&base).unwrap();
            let nar = file_nar(format!("contents {i}").as_bytes(), false);
            cache.publish(&sd, info(&p, &nar, &[]), &nar, true, Compression::None);
            p
        })
        .collect();
    let mut c = d.connect().await;
    c.call(&use_cache(&cache, &[])).await.unwrap();
    let req = Request::BuildPathsWithResults(BuildPathsRequest {
        paths: paths.iter().cloned().map(DerivedPath::Opaque).collect(),
        mode: BuildMode::Normal,
    });
    let resp = tokio::time::timeout(std::time::Duration::from_secs(120), c.call(&req))
        .await
        .expect("substitution of 600 paths hung")
        .unwrap();
    let Response::KeyedBuildResults(rs) = resp else {
        panic!()
    };
    assert_eq!(rs.len(), N);
    for r in &rs {
        match &r.result.outcome {
            BuildOutcome::Success(s) => assert_eq!(s.status, BuildSuccessStatus::Substituted),
            f => panic!("{f:?}"),
        }
    }

    // `QueryValidPaths` with `substitute`, the same number of paths.
    let more: Vec<StorePath> = (0..N)
        .map(|i| {
            let h = sha256(format!("more-{i}").as_bytes());
            let base = format!("{}-more-{i}", nix32::encode(&h.digest()[..20]));
            let p = StorePath::from_base_name(&base).unwrap();
            let nar = file_nar(format!("more {i}").as_bytes(), false);
            cache.publish(&sd, info(&p, &nar, &[]), &nar, true, Compression::None);
            p
        })
        .collect();
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        c.call(&Request::QueryValidPaths(QueryValidPathsRequest {
            paths: more.iter().cloned().collect(),
            substitute: true,
        })),
    )
    .await
    .expect("QueryValidPaths(substitute) of 600 paths hung")
    .unwrap();
    let Response::PathSet(valid) = resp else {
        panic!()
    };
    assert_eq!(valid.len(), N);
}

/// Determinate Nix's provenance (Decision 42 (i)): a narinfo's
/// `Provenance` is recorded wrapped in `copied{from: <cache>}`, with
/// `experimental-features = provenance` only.
#[tokio::test(flavor = "multi_thread")]
async fn substitutions_record_copied_provenance() {
    use ekabuild_wire::version::FEATURE_PROVENANCE;
    let cache = Cache::new();
    let d = Daemon::start(&["--force-trusted"], "experimental-features = provenance\n");
    let sd = d.store_dir.clone();
    cache.init(&sd);
    let (a, b) = (path("prov-a", 11), path("prov-b", 12));
    let (na, nb) = (file_nar(b"a", false), file_nar(b"b", false));
    let upstream = serde_json::json!({"type": "build", "drv": "x.drv", "next": null});
    let mut ia = info(&a, &na, &[]);
    ia.info.provenance = Some(upstream.to_string());
    let ni = cache.publish(&sd, ia, &na, true, Compression::None);
    assert_eq!(
        ni.provenance.as_deref(),
        Some(upstream.to_string().as_str())
    );
    let text =
        std::fs::read_to_string(cache.path().join(format!("{}.narinfo", a.hash_part()))).unwrap();
    assert!(
        text.ends_with(&format!("Provenance: {upstream}\n")),
        "{text}"
    );
    cache.publish(&sd, info(&b, &nb, &[]), &nb, true, Compression::None);

    let v = ekabuild_wire::WorkerVersion::latest().with_features([FEATURE_PROVENANCE]);
    let mut c = d.connect_with(&v).await;
    assert!(c.version.has_feature(FEATURE_PROVENANCE));
    c.call(&use_cache(&cache, &[])).await.unwrap();
    for p in [&a, &b] {
        c.call(&Request::EnsurePath(p.clone())).await.unwrap();
    }
    async fn prov(c: &mut Client, p: StorePath) -> serde_json::Value {
        let Response::PathInfo(Some(i)) = c.call(&Request::QueryPathInfo(p)).await.unwrap() else {
            panic!()
        };
        serde_json::from_str(&i.provenance.unwrap()).unwrap()
    }
    assert_eq!(
        prov(&mut c, a.clone()).await,
        serde_json::json!({"type": "copied", "from": cache.uri(), "next": upstream})
    );
    assert_eq!(
        prov(&mut c, b.clone()).await,
        serde_json::json!({"type": "copied", "from": cache.uri(), "next": null})
    );
}
