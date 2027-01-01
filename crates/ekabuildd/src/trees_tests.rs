//! `ekabuild-trees-1` end to end over an in-process session (M7f WP17):
//! a trusted client (the feature is trusted-only, Decision 42 (f)) uploads
//! a tree, re-uploads it (nothing sent),
//! changes one file (only that blob and the directories above it are
//! sent), and gets the same paths `AddToStore` gives for the NAR.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use ekabuild_config::{DaemonSettings, NixPaths};
use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{Hash, HashAlgo};
use ekabuild_nar::NarWriter;
use ekabuild_wire::client::{WorkerClient, WorkerClientConfig};
use ekabuild_wire::trees::{LocalTree, TreeAddRequest, TreeAddResult, upload_tree};
use ekabuild_wire::version::FEATURE_EKABUILD_TREES;
use ekacas::{Directory, Name, Node, SymlinkTarget};
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

use crate::state::Daemon;

/// A daemon over a relocated store in `dir`, with `experimental-features`
/// set to `xp`.
pub(crate) fn daemon(dir: &Path, xp: &str) -> Arc<Daemon> {
    daemon_with(dir, xp, |_| {})
}

/// [`daemon`], with `more` applied to its settings.
pub(crate) fn daemon_with(
    dir: &Path,
    xp: &str,
    more: impl FnOnce(&mut DaemonSettings),
) -> Arc<Daemon> {
    let mut paths = NixPaths::from_vars(|_| None).unwrap();
    paths.relocate(&dir.join("home"), &BTreeMap::new()).unwrap();
    for d in [
        paths.real_store_dir.clone().unwrap(),
        paths.ekabuild_state_dir.clone(),
        paths.ekabuild_state_dir.join("tmp"),
    ] {
        std::fs::create_dir_all(d).unwrap();
    }
    let store = ekabuild_store::Store::open(
        &paths.ekabuild_state_dir,
        ekabuild_store::StoreConfig::isolated(),
    )
    .unwrap();
    let mut settings = DaemonSettings {
        substituters: Vec::new(),
        ..DaemonSettings::default()
    };
    settings.set("experimental-features", xp).unwrap();
    more(&mut settings);
    let subst = crate::subst::SubstPool::new(&settings, paths.store_dir.clone());
    let tmp = paths.ekabuild_state_dir.join("tmp");
    Arc::new(Daemon::new(store, paths, settings, tmp, subst))
}

pub(crate) type Client = WorkerClient<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

/// A worker connection to `d` through [`crate::server::serve`], offering
/// `ekabuild-trees-1`.
pub(crate) async fn connect(d: &Arc<Daemon>, trusted: bool) -> Client {
    let (a, b) = tokio::io::duplex(1 << 20);
    let d = Arc::clone(d);
    tokio::spawn(async move {
        let (r, w) = tokio::io::split(b);
        let _ = crate::server::serve(r, w, d, trusted, None).await;
    });
    let (r, w) = tokio::io::split(a);
    let mut cfg = WorkerClientConfig::default();
    cfg.version = cfg.version.with_features([FEATURE_EKABUILD_TREES]);
    WorkerClient::handshake(r, w, cfg).await.unwrap()
}

pub(crate) fn pseudo(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let mut h = blake3::Hasher::new();
    h.update(&seed.to_le_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// A file system object, described in memory.
#[derive(Clone)]
pub(crate) enum Spec {
    File(Vec<u8>, bool),
    Dir(Vec<(&'static str, Spec)>),
    Link(&'static str),
}

fn build(spec: &Spec, tree: &mut LocalTree, nar: &mut NarWriter<Vec<u8>>) -> Node {
    match spec {
        Spec::File(data, x) => {
            nar.file(*x, data.len() as u64).unwrap();
            nar.write_all(data).unwrap();
            tree.file_bytes(data.clone(), *x)
        }
        Spec::Link(t) => {
            nar.symlink(t.as_bytes()).unwrap();
            Node::Symlink {
                target: SymlinkTarget::new(t.as_bytes().to_vec()).unwrap(),
            }
        }
        Spec::Dir(entries) => {
            let mut entries = entries.clone();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            nar.directory().unwrap();
            let mut dir = Directory::new();
            for (name, child) in &entries {
                nar.entry(name.as_bytes()).unwrap();
                let n = build(child, tree, nar);
                dir.insert(Name::new(name.as_bytes().to_vec()).unwrap(), n)
                    .unwrap();
            }
            nar.end_directory().unwrap();
            tree.directory(dir)
        }
    }
}

/// `spec` as a [`LocalTree`] with its root, and as a NAR.
pub(crate) fn materialise(spec: &Spec) -> (LocalTree, Node, Vec<u8>) {
    let mut tree = LocalTree::new();
    let mut nar = NarWriter::new(Vec::new()).unwrap();
    let root = build(spec, &mut tree, &mut nar);
    (tree, root, nar.finish().unwrap())
}

/// A small source tree: `edit` changes `src/lib/b.nix`.
pub(crate) fn source(edit: u64) -> Spec {
    let lib = Spec::Dir(vec![
        ("a.nix", Spec::File(pseudo(500, 1), false)),
        ("b.nix", Spec::File(pseudo(700, 2 + 1000 * edit), false)),
        ("big.nix", Spec::File(pseudo(300_000, 3), false)),
    ]);
    Spec::Dir(vec![
        ("README", Spec::File(b"hello\n".to_vec(), false)),
        (
            "bin",
            Spec::Dir(vec![("run", Spec::File(pseudo(90, 4), true))]),
        ),
        (
            "doc",
            Spec::Dir(vec![("x", Spec::File(pseudo(9000, 5), false))]),
        ),
        ("empty", Spec::Dir(vec![])),
        ("link", Spec::Link("README")),
        ("src", Spec::Dir(vec![("lib", lib)])),
    ])
}

/// The path `AddToStore` gives for `nar` under `name` and `method`.
fn via_add_to_store(
    d: &Arc<Daemon>,
    nar: &[u8],
    name: &str,
    method: ContentAddressMethod,
    algo: HashAlgo,
) -> ekabuild_core::ValidPathInfo {
    let roots = d.temp_roots.session("expected");
    crate::add::add_dump(
        d,
        &roots,
        nar,
        crate::add::Dump::Nar,
        method,
        algo,
        name,
        BTreeSet::new(),
        false,
    )
    .unwrap()
}

fn req(name: &str, method: ContentAddressMethod, algo: HashAlgo, root: &Node) -> TreeAddRequest {
    TreeAddRequest {
        name: name.into(),
        method,
        algo,
        root: root.clone(),
        references: BTreeSet::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upload_sends_only_what_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon(dir.path(), "nix-command ekabuild-trees");
    let mut c = connect(&d, true).await;
    assert!(c.has_trees());

    // Cold: everything is sent.
    let (tree, root, nar) = materialise(&source(0));
    let r = req(
        "source",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
        &root,
    );
    let (res, cold) = upload_tree(&mut c, &tree, &tree, r.clone()).await.unwrap();
    let TreeAddResult::Valid {
        path,
        nar_hash,
        nar_size,
    } = res
    else {
        panic!("{res:?}")
    };
    assert_eq!(
        nar_hash.as_slice(),
        Hash::compute(HashAlgo::Sha256, &nar).digest()
    );
    assert_eq!(nar_size, nar.len() as u64);
    let (dirs, files, chunks) = tree.counts();
    assert_eq!(cold.dirs_sent as usize, dirs);
    assert_eq!(
        cold.objects_sent as usize,
        dirs + files + chunks,
        "{cold:?}"
    );
    // The path is materialised, and is the one `AddToStore` makes.
    let want = via_add_to_store(
        &d,
        &nar,
        "source",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
    );
    assert_eq!(path, want.path);
    let on_disk = d.store_dir_path.join(path.base_name());
    assert_eq!(std::fs::read(on_disk.join("README")).unwrap(), b"hello\n");
    assert_eq!(
        std::fs::read_link(on_disk.join("link")).unwrap(),
        Path::new("README")
    );

    // Unchanged: one key asked, nothing pushed.
    let (res, same) = upload_tree(&mut c, &tree, &tree, r.clone()).await.unwrap();
    assert!(matches!(res, TreeAddResult::Valid { path: ref p, .. } if *p == path));
    assert_eq!((same.rounds, same.keys_asked, same.objects_sent), (1, 1, 0));

    // One file changed: that blob and the three directories above it.
    let (tree2, root2, nar2) = materialise(&source(1));
    let r2 = req(
        "source",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
        &root2,
    );
    let (res, bump) = upload_tree(&mut c, &tree2, &tree2, r2).await.unwrap();
    assert_eq!((bump.objects_sent, bump.dirs_sent), (4, 3), "{bump:?}");
    assert!(bump.request_bytes < nar2.len() as u64 / 10, "{bump:?}");
    let want2 = via_add_to_store(
        &d,
        &nar2,
        "source",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
    );
    assert!(matches!(res, TreeAddResult::Valid { path: ref p, .. } if *p == want2.path));

    // The same tree under a new name, and as Git: nothing pushed.
    for (name, method, algo) in [
        (
            "renamed",
            ContentAddressMethod::NixArchive,
            HashAlgo::Sha256,
        ),
        ("git", ContentAddressMethod::Git, HashAlgo::Sha1),
        ("nar512", ContentAddressMethod::NixArchive, HashAlgo::Sha512),
    ] {
        let (res, st) = upload_tree(&mut c, &tree, &tree, req(name, method, algo, &root))
            .await
            .unwrap();
        assert_eq!(st.objects_sent, 0);
        let want = via_add_to_store(&d, &nar, name, method, algo);
        assert!(
            matches!(res, TreeAddResult::Valid { path: ref p, .. } if *p == want.path),
            "{name}: {res:?}"
        );
    }

    // A single file as `flat`.
    let mut ft = LocalTree::new();
    let froot = ft.file_bytes(pseudo(100_000, 9), false);
    let (res, _) = upload_tree(
        &mut c,
        &ft,
        &ft,
        req("blob", ContentAddressMethod::Flat, HashAlgo::Sha256, &froot),
    )
    .await
    .unwrap();
    assert!(matches!(res, TreeAddResult::Valid { .. }), "{res:?}");
}

/// Decision 42 (f), concern 212: an untrusted session is not offered the
/// feature (it uses `AddToStore`, which gives the same path), and the
/// operations it sends anyway are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_clients_are_not_offered_trees() {
    use ekabuild_core::ValidPathInfo;
    use ekabuild_wire::daemon::{AddToStoreRequest, DumpFormat};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let dir = tempfile::tempdir().unwrap();
    let d = daemon(dir.path(), "ekabuild-trees");
    assert!(connect(&d, true).await.has_trees());
    let mut c = connect(&d, false).await;
    assert!(!c.has_trees());
    let (_, root, nar) = materialise(&source(0));
    let r = req(
        "source",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
        &root,
    );
    assert!(c.trees_add(std::slice::from_ref(&r)).await.is_err());
    // The fallback: plain `AddToStore`, as the CLI does.
    let info: ValidPathInfo = c
        .add_to_store(
            AddToStoreRequest {
                name: "source".into(),
                method: ContentAddressMethod::NixArchive,
                hash_algo: HashAlgo::Sha256,
                references: BTreeSet::new(),
                repair: false,
                provenance: None,
                dump: DumpFormat::Nar,
            },
            &nar,
        )
        .await
        .unwrap();
    let want = via_add_to_store(
        &d,
        &nar,
        "source",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
    );
    assert_eq!(info.path, want.path);

    // A hand-rolled untrusted client that offers the feature and sends
    // `TreesMissing` anyway: the daemon did not negotiate it, so the
    // operation is refused and the connection closed.
    let (a, b) = tokio::io::duplex(1 << 20);
    let d2 = Arc::clone(&d);
    tokio::spawn(async move {
        let (r, w) = tokio::io::split(b);
        let _ = crate::server::serve(r, w, d2, false, None).await;
    });
    let (mut r, mut w) = tokio::io::split(a);
    let u64le = |n: u64| n.to_le_bytes().to_vec();
    let s = |v: &str| {
        let mut o = u64le(v.len() as u64);
        o.extend_from_slice(v.as_bytes());
        o.resize(8 + v.len().div_ceil(8) * 8, 0);
        o
    };
    let mut out = u64le(ekabuild_wire::worker::WORKER_MAGIC_1);
    out.extend(u64le(ekabuild_wire::worker::PROTOCOL_VERSION.to_wire()));
    w.write_all(&out).await.unwrap();
    let mut b8 = [0u8; 8];
    r.read_exact(&mut b8).await.unwrap(); // magic 2
    r.read_exact(&mut b8).await.unwrap(); // daemon version
    let mut out = u64le(1);
    out.extend(s(FEATURE_EKABUILD_TREES));
    out.extend(u64le(0)); // CPU affinity
    out.extend(u64le(0)); // reserve space
    w.write_all(&out).await.unwrap();
    let mut req_body = u64le(ekabuild_wire::worker::Op::TreesMissing as u64);
    req_body.extend(u64le(0)); // an empty frame stream
    w.write_all(&req_body).await.unwrap();
    let mut all = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), r.read_to_end(&mut all))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&all);
    assert!(
        text.contains("invalid operation"),
        "untrusted TreesMissing was not refused: {text:?}"
    );
    assert!(!text.contains(FEATURE_EKABUILD_TREES), "{text:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_trusts_nothing_but_the_root() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon(dir.path(), "ekabuild-trees");
    let mut c = connect(&d, true).await;
    let (tree, root, _) = materialise(&source(0));

    // Nothing pushed: the daemon names what it lacks.
    let res = c
        .trees_add(&[req(
            "source",
            ContentAddressMethod::NixArchive,
            HashAlgo::Sha256,
            &root,
        )])
        .await
        .unwrap();
    let TreeAddResult::Missing(keys) = &res[0] else {
        panic!("{res:?}")
    };
    assert_eq!(keys.len(), 1, "only the root is known to be missing");
    assert_eq!(Some(keys[0]), ekabuild_wire::trees::node_key(&root));

    // Derivations and `text` are refused.
    let res = c
        .trees_add(&[req(
            "x.drv",
            ContentAddressMethod::NixArchive,
            HashAlgo::Sha256,
            &root,
        )])
        .await
        .unwrap();
    assert!(matches!(&res[0], TreeAddResult::Failed(m) if m.contains("derivations")));
    // A directory is not a flat file.
    let (res, _) = upload_tree(
        &mut c,
        &tree,
        &tree,
        req("flat", ContentAddressMethod::Flat, HashAlgo::Sha256, &root),
    )
    .await
    .unwrap();
    assert!(matches!(&res, TreeAddResult::Failed(m) if m.contains("not a regular file")));
}

/// Concern 204: after a restart an unchanged tree's re-add is answered
/// from the persistent `(root → narHash)` tier, with no render; concern
/// 213: a new tree is staged while it is hashed and lands as `AddToStore`'s
/// path, leaving no staging directory behind.
#[test]
fn restart_keeps_the_root_hash_and_new_trees_stage_once() {
    let dir = tempfile::tempdir().unwrap();
    let (_, root, nar) = materialise(&source(0));
    let name = "source";
    let r = req(
        name,
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
        &root,
    );
    let want = {
        let d = daemon(dir.path(), "ekabuild-trees");
        let want = via_add_to_store(&d, &nar, name, r.method, r.algo);
        d.store.flush_write_behind().unwrap();
        want
    };
    let d = daemon(dir.path(), "ekabuild-trees");
    let roots: crate::add::Roots = Arc::new(d.temp_roots.session("t"));
    assert_eq!(d.store.root_hash_stats().entries, 0);
    let crate::add::TreeAdded::Valid(info) = crate::add::add_tree(&d, &roots, &r, false).unwrap()
    else {
        panic!("not valid")
    };
    assert_eq!(info.path, want.path);
    let st = d.store.root_hash_stats();
    assert_eq!(st.db_hits, 1, "{st:?}");

    // A new tree whose objects are in the CAS but that no path has: staged
    // while hashed, then published under the computed path.
    let (_, root2, nar2) = materialise(&source(7));
    let ing = d.store.ingest_nar(&nar2[..], None).unwrap();
    assert_eq!(ing.root(), &root2);
    assert!(!d.store.root_is_registered(&root2));
    let r2 = req(
        "bumped",
        ContentAddressMethod::NixArchive,
        HashAlgo::Sha256,
        &root2,
    );
    let added = crate::add::add_tree(&d, &roots, &r2, false).unwrap();
    drop(ing);
    let crate::add::TreeAdded::Valid(info2) = added else {
        panic!("objects missing")
    };
    let want2 = via_add_to_store(&d, &nar2, "bumped", r2.method, r2.algo);
    assert_eq!(info2.path, want2.path);
    assert_eq!(info2.info.nar_hash, Hash::compute(HashAlgo::Sha256, &nar2));
    let on_disk = d.store_dir_path.join(info2.path.base_name());
    assert_eq!(
        std::fs::read(on_disk.join("src/lib/b.nix")).unwrap(),
        pseudo(700, 2 + 7000)
    );
    let leftovers: Vec<_> = std::fs::read_dir(&d.store_dir_path)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    assert!(d.store.root_is_registered(&root2));
}

#[tokio::test]
async fn feature_is_off_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon(dir.path(), "nix-command");
    let mut c = connect(&d, true).await;
    assert!(!c.has_trees());
    assert!(c.trees_missing(&[[1; 33]]).await.is_err());
}
