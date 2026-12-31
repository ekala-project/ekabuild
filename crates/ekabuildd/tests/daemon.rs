//! End-to-end: spawn `ekabuildd` on a temporary socket with temporary
//! `NIX_*` directories and drive it with ekabuild-wire's own encoders.
//!
//! Never touches `/nix/var/nix` or `/nix/store`: every directory is under a
//! temp dir, and the store is opened `--coexistence isolated`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use common::*;
use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{DerivedPath, Hash, HashAlgo, OutputsSpec};
use ekabuild_wire::daemon::{
    AddBuildLogRequest, AddTextToStoreRequest, AddToStoreNarRequest, AddToStoreRequest,
    BuildPathsRequest, DumpFormat, QueryValidPathsRequest, Request, Response, StderrMessage,
};
use ekabuild_wire::primitives::write_u64;
use ekabuild_wire::version::{FEATURE_EKABUILD_FORCE_UNTRUSTED, FEATURE_REALISATION_WITH_PATH};
use ekabuild_wire::worker::{BuildMode, TrustedFlag, WORKER_MAGIC_1, WORKER_MAGIC_2};
use ekabuild_wire::{VersionNumber, WorkerVersion};
use tokio::io::AsyncWriteExt;

#[tokio::test(flavor = "multi_thread")]
async fn add_query_and_nar_round_trip() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::Trusted));

    // AddToStore, flat: the path is the fixed-output path of the content.
    let req = Request::AddToStore(AddToStoreRequest {
        name: "hello.txt".into(),
        method: ContentAddressMethod::Flat,
        hash_algo: HashAlgo::Sha256,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Flat,
        provenance: None,
    });
    let Response::ValidPathInfo(info) = c.call_framed(&req, b"hello world").await.unwrap() else {
        panic!()
    };
    let want = d
        .store_dir
        .make_fixed_output_path(
            "hello.txt",
            ContentAddressMethod::Flat,
            &Hash::compute(HashAlgo::Sha256, b"hello world"),
            &BTreeSet::new(),
            false,
        )
        .unwrap();
    assert_eq!(info.path, want);
    let nar = file_nar(b"hello world", false);
    assert_eq!(info.info.nar_hash, Hash::compute(HashAlgo::Sha256, &nar));
    assert_eq!(info.info.nar_size, nar.len() as u64);
    assert!(c.is_valid(&want).await);
    // Materialised before the reply.
    let on_disk = d.root().join("store").join(want.base_name());
    assert_eq!(std::fs::read(&on_disk).unwrap(), b"hello world");
    assert_eq!(c.nar_from_path(&want).await, nar);

    // Text, with a reference.
    let text = Request::AddTextToStore(AddTextToStoreRequest {
        name: "t".into(),
        text: "refers".into(),
        references: [want.clone()].into(),
    });
    let Response::Path(tp) = c.call(&text).await.unwrap() else {
        panic!()
    };
    assert_eq!(
        tp,
        d.store_dir
            .make_text_path(
                "t",
                &Hash::compute(HashAlgo::Sha256, b"refers"),
                &[want.clone()].into(),
                false
            )
            .unwrap()
    );
    let Response::PathSet(referrers) = c
        .call(&Request::QueryReferrers(want.clone()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(referrers, [tp.clone()].into());
    // A path that is not valid has no referrers: upstream's
    // `LocalStore::queryReferrers` does no validity check (concern 280).
    let Response::PathSet(none) = c
        .call(&Request::QueryReferrers(input_addressed("never-added")))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(none.is_empty());
    // The session is still usable afterwards.
    assert!(c.is_valid(&want).await);

    // A directory NAR with metadata.
    let nar = dir_nar();
    let p = input_addressed("tree");
    let mut info = info_for(p.clone(), &nar);
    info.info.references = [want.clone()].into();
    c.call_framed(&nar_req(info.clone()), &nar).await.unwrap();
    assert!(c.is_valid(&p).await);
    assert_eq!(c.nar_from_path(&p).await, nar);
    let link = d.root().join("store").join(p.base_name()).join("link");
    assert_eq!(std::fs::read_link(link).unwrap(), Path::new("bin/hello"));
    let Response::PathInfo(Some(got)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(got.nar_hash, info.info.nar_hash);
    assert_eq!(got.references, info.info.references);

    let Response::PathSet(valid) = c
        .call(&Request::QueryValidPaths(QueryValidPathsRequest {
            paths: [p.clone(), input_addressed("missing")].into(),
            substitute: false,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(valid, [p.clone()].into());
    let Response::PathSet(all) = c.call(&Request::QueryAllValidPaths).await.unwrap() else {
        panic!()
    };
    assert_eq!(all, [want.clone(), tp, p.clone()].into());
    let Response::OptPath(found) = c
        .call(&Request::QueryPathFromHashPart(p.hash_part().into()))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(found, Some(p.clone()));

    // A second connection sees the same store; the daemon restarts on it.
    let mut c2 = d.connect().await;
    assert!(c2.is_valid(&p).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_are_framed_like_upstream() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;

    // Wrong narHash: a recoverable error, nothing registered.
    let nar = file_nar(b"x", false);
    let p = input_addressed("bad");
    let mut info = info_for(p.clone(), &nar);
    info.info.nar_hash = Hash::compute(HashAlgo::Sha256, b"other");
    let e = c.call_framed(&nar_req(info), &nar).await.unwrap_err();
    assert!(e.msg.contains("hash mismatch importing path"), "{e:?}");
    assert!(!c.is_valid(&p).await);

    // Wrong content address: refused even for a trusted client.
    let mut info = info_for(input_addressed("ca"), &nar);
    info.info.ca = Some(ekabuild_core::ContentAddress {
        method: ContentAddressMethod::Flat,
        hash: Hash::compute(HashAlgo::Sha256, b"x"),
    });
    let ca_path = info.path.clone();
    c.call(&set_options(&[])).await.unwrap();
    c.send(&nar_req(info)).await;
    ekabuild_wire::aio::write_framed(&mut c.w, &nar, 4096)
        .await
        .unwrap();
    let (msgs, e) = c.messages().await;
    // `LocalStore::addValidPath`, after `isContentAddressed`'s `printError`
    // line (concern 18).
    let shown = d.store_dir.display(&ca_path);
    assert_eq!(
        e.unwrap().msg,
        format!(
            "cannot add path '{shown}' to the Nix store because it claims to be content-addressed but isn't"
        )
    );
    assert!(
        msgs.contains(&ekabuild_wire::daemon::StderrMessage::Next(format!(
            "warning: path '{shown}' claims to be content-addressed but isn't\n"
        ))),
        "{msgs:?}"
    );
    assert!(!c.is_valid(&ca_path).await);

    // A reference that is not valid.
    let mut info = info_for(input_addressed("dangling"), &nar);
    info.info.references = [input_addressed("nowhere")].into();
    let e = c.call_framed(&nar_req(info), &nar).await.unwrap_err();
    assert!(e.msg.contains("is not valid"), "{e:?}");

    // A derivation that is not in the store cannot be built.
    let e = c
        .call(&Request::BuildPaths(BuildPathsRequest {
            paths: vec![DerivedPath::built(
                input_addressed("x.drv"),
                OutputsSpec::All,
            )],
            mode: BuildMode::Normal,
        }))
        .await
        .unwrap_err();
    assert!(e.msg.contains("x.drv"), "{e:?}");
    // ... but an already valid path "builds".
    let req = Request::AddToStore(AddToStoreRequest {
        name: "src".into(),
        method: ContentAddressMethod::NixArchive,
        hash_algo: HashAlgo::Sha256,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Nar,
        provenance: None,
    });
    let Response::ValidPathInfo(info) = c.call_framed(&req, &dir_nar()).await.unwrap() else {
        panic!()
    };
    c.call(&Request::BuildPaths(BuildPathsRequest {
        paths: vec![DerivedPath::Opaque(info.path.clone())],
        mode: BuildMode::Normal,
    }))
    .await
    .unwrap();

    // NarFromPath of an invalid path: fatal (after STDERR_LAST), sent twice.
    c.send(&Request::NarFromPath(input_addressed("missing")))
        .await;
    assert!(c.messages().await.1.is_none());
    let StderrMessage::Error(e) = StderrMessage::read(&mut c.r, &c.version, 1 << 20)
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(e.msg.contains("is not valid"), "{e:?}");
    c.expect_closed().await;

    // The daemon is still serving.
    let mut c = d.connect().await;
    assert!(c.is_valid(&info.path).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_clients() {
    let d = Daemon::start(&["--force-untrusted"], "");
    let mut c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::NotTrusted));

    // Unsigned input-addressed paths are refused (require-sigs default).
    let nar = file_nar(b"unsigned", false);
    let p = input_addressed("unsigned");
    let e = c
        .call_framed(
            &Request::AddToStoreNar(AddToStoreNarRequest {
                info: info_for(p.clone(), &nar),
                repair: false,
                dont_check_sigs: true,
            }),
            &nar,
        )
        .await
        .unwrap_err();
    assert!(
        e.msg.contains("lacks a signature by a trusted key"),
        "{e:?}"
    );
    assert!(!c.is_valid(&p).await);

    // Content-addressed paths need no signature.
    let hash = Hash::compute(HashAlgo::Sha256, b"unsigned");
    let ca = d
        .store_dir
        .make_fixed_output_path(
            "ok",
            ContentAddressMethod::Flat,
            &hash,
            &BTreeSet::new(),
            false,
        )
        .unwrap();
    let mut info = info_for(ca.clone(), &nar);
    info.info.ca = Some(ekabuild_core::ContentAddress {
        method: ContentAddressMethod::Flat,
        hash,
    });
    c.call_framed(&nar_req(info), &nar).await.unwrap();
    assert!(c.is_valid(&ca).await);

    // Logs: not privileged (recoverable).
    let e = c
        .call_framed(
            &Request::AddBuildLog(AddBuildLogRequest {
                drv_path: input_addressed("x.drv"),
            }),
            b"log",
        )
        .await
        .unwrap_err();
    assert_eq!(e.msg, "you are not privileged to add logs");
    assert!(c.is_valid(&ca).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn trust_from_config_and_downgrade_feature() {
    // Everyone is trusted by configuration...
    let d = Daemon::start(&[], "trusted-users = *\n");
    let c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::Trusted));
    // ... unless the client asks to be distrusted.
    let v = WorkerVersion::latest().with_features([
        FEATURE_REALISATION_WITH_PATH,
        FEATURE_EKABUILD_FORCE_UNTRUSTED,
    ]);
    let c = d.connect_with(&v).await;
    assert_eq!(c.trusted, Some(TrustedFlag::NotTrusted));

    let d = Daemon::start(&[], "trusted-users =\nallowed-users = *\n");
    let c = d.connect().await;
    assert_eq!(c.trusted, Some(TrustedFlag::NotTrusted));
}

/// Concern 20: user and group names come from NSS (`getent`), so users
/// and groups that only a directory service knows (LDAP/SSSD, userdb)
/// match `trusted-users`/`allowed-users`, `@group` members included.
#[tokio::test(flavor = "multi_thread")]
async fn names_come_from_nss_getent() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let bin = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(bin.path()).unwrap().uid();
    let gid = std::fs::metadata(bin.path()).unwrap().gid();
    let getent = bin.path().join("getent");
    std::fs::write(
        &getent,
        format!(
            "#!/bin/sh\ncase \"$1 $3\" in\n\
             'passwd {uid}') echo 'nssuser:*:{uid}:{gid}::/:/bin/sh' ;;\n\
             'group {gid}') echo 'nssprimary:*:{gid}:' ;;\n\
             'group nssdevs') echo 'nssdevs:*:91234:other,nssuser' ;;\n\
             *) exit 2 ;;\n\
             esac\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&getent, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::ffi::OsString::from(format!("{}:/usr/bin:/bin", bin.path().display()));
    let env = [("PATH", path.as_os_str())];

    let d = Daemon::start_env(&[], "trusted-users = @nssdevs\nallowed-users =\n", &env);
    assert_eq!(d.connect().await.trusted, Some(TrustedFlag::Trusted));
    let d = Daemon::start_env(&[], "trusted-users = nssuser\nallowed-users =\n", &env);
    assert_eq!(d.connect().await.trusted, Some(TrustedFlag::Trusted));
    let d = Daemon::start_env(&[], "trusted-users = @nssprimary\nallowed-users =\n", &env);
    assert_eq!(d.connect().await.trusted, Some(TrustedFlag::Trusted));
    let d = Daemon::start_env(
        &[],
        "trusted-users = @other\nallowed-users = @nssdevs\n",
        &env,
    );
    assert_eq!(d.connect().await.trusted, Some(TrustedFlag::NotTrusted));
}

#[tokio::test(flavor = "multi_thread")]
async fn build_logs_are_bzip2_in_upstream_layout() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    let drv = input_addressed("foo.drv");
    c.call_framed(
        &Request::AddBuildLog(AddBuildLogRequest {
            drv_path: drv.clone(),
        }),
        b"building foo\n",
    )
    .await
    .unwrap();
    let base = drv.base_name();
    let path = d
        .root()
        .join("var/log/nix/drvs")
        .join(&base[..2])
        .join(format!("{}.bz2", &base[2..]));
    let mut text = String::new();
    bzip2::read::BzDecoder::new(std::fs::File::open(path).unwrap())
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "building foo\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_op_closes_the_connection() {
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    let mut out = Vec::new();
    write_u64(&mut out, 4242).unwrap();
    c.w.write_all(&out).await.unwrap();
    // Sent twice (before startWork), then closed.
    for _ in 0..2 {
        let m = StderrMessage::read(&mut c.r, &c.version, 1 << 20)
            .await
            .unwrap();
        assert!(matches!(m, StderrMessage::Error(_)), "{m:?}");
    }
    c.expect_closed().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stdio_session_serves_directly() {
    // No daemon socket: `--stdio --store auto` serves the store itself.
    let dir = ekabuild_store::testutil::TestDir::new().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for d in ["store", "var/nix", "etc"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_ekabuildd"))
        .args(["--coexistence", "isolated", "--stdio", "--store", "auto"])
        .env_clear()
        .env("NIX_STORE_DIR", root.join("store"))
        .env("NIX_STATE_DIR", root.join("var/nix"))
        .env("NIX_CONF_DIR", root.join("etc"))
        .env("NIX_USER_CONF_FILES", "")
        .env("NIX_DAEMON_SOCKET_PATH", root.join("no-socket"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut out = Vec::new();
    write_u64(&mut out, WORKER_MAGIC_1).unwrap();
    write_u64(&mut out, VersionNumber::new(1, 37).to_wire()).unwrap();
    write_u64(&mut out, 0).unwrap();
    write_u64(&mut out, 0).unwrap();
    stdin.write_all(&out).unwrap();
    let mut buf = [0u8; 16];
    stdout.read_exact(&mut buf).unwrap();
    assert_eq!(
        u64::from_le_bytes(buf[..8].try_into().unwrap()),
        WORKER_MAGIC_2
    );
    drop(stdin);
    let st = child.wait().unwrap();
    assert!(st.success(), "{st}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stdio_serves_a_relocated_store() {
    // `--stdio --store /root?k=v` (upstream's chroot store, the ssh-ng
    // remote side of a remote builder): logical store dir /nix/store, real
    // store and state under the root, query parameters as settings.
    let dir = ekabuild_store::testutil::TestDir::new().unwrap();
    let base = dir.path().canonicalize().unwrap();
    std::fs::create_dir_all(base.join("etc")).unwrap();
    let remote = base.join("remote");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ekabuildd"))
        .args(["--coexistence", "isolated", "--stdio", "--store"])
        .arg(format!("{}?system-features=foo%20bar", remote.display()))
        .env_clear()
        .env("NIX_CONF_DIR", base.join("etc"))
        .env("NIX_STATE_DIR", base.join("main-state"))
        .env("EKABUILD_STATE_DIR", base.join("main-ekabuild"))
        .env("NIX_USER_CONF_FILES", "")
        .env("NIX_DAEMON_SOCKET_PATH", base.join("no-socket"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut out = Vec::new();
    write_u64(&mut out, WORKER_MAGIC_1).unwrap();
    write_u64(&mut out, VersionNumber::new(1, 37).to_wire()).unwrap();
    write_u64(&mut out, 0).unwrap();
    write_u64(&mut out, 0).unwrap();
    stdin.write_all(&out).unwrap();
    let mut buf = [0u8; 16];
    stdout.read_exact(&mut buf).unwrap();
    assert_eq!(
        u64::from_le_bytes(buf[..8].try_into().unwrap()),
        WORKER_MAGIC_2
    );
    drop(stdin);
    let st = child.wait().unwrap();
    assert!(st.success(), "{st}");
    assert!(remote.join("nix/store").is_dir());
    assert!(remote.join("nix/var/nix/ekabuild/db").is_dir());
    assert!(remote.join("nix/var/log/nix/drvs").is_dir());
    assert!(!base.join("main-ekabuild").exists());
}

/// Concern 151: two `--stdio` sessions on one relocated store with
/// different session-scoped settings (here `require-sigs`, as a store URI
/// parameter) run at the same time, on one shared server, each with its
/// own settings, as two upstream `nix-daemon --stdio` processes would.
#[tokio::test(flavor = "multi_thread")]
async fn stdio_sessions_with_different_options_run_concurrently() {
    let dir = ekabuild_store::testutil::TestDir::new().unwrap();
    let base = dir.path().canonicalize().unwrap();
    std::fs::create_dir_all(base.join("etc")).unwrap();
    let remote = base.join("remote");
    let spawn = |uri: String| {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_ekabuildd"))
            .args(["--coexistence", "isolated", "--stdio", "--store", &uri])
            .args(["--option", "keep-failed", "true"])
            .env_clear()
            .env("NIX_CONF_DIR", base.join("etc"))
            .env("NIX_STATE_DIR", base.join("main-state"))
            .env("EKABUILD_STATE_DIR", base.join("main-ekabuild"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_DAEMON_SOCKET_PATH", base.join("no-socket"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    };
    let store_dir = ekabuild_core::StoreDir::default();
    let v = WorkerVersion {
        number: VersionNumber::new(1, 37),
        features: BTreeSet::new(),
    };
    let run = async {
        let mut a = spawn(format!("{}?require-sigs=false", remote.display()));
        let (ar, aw) = (a.stdout.take().unwrap(), a.stdin.take().unwrap());
        let mut ca = Client::handshake_over(ar, aw, &v, store_dir.clone()).await;
        // While A is connected, B (other settings) is served too: before,
        // it waited for A's server to exit (up to 300 s).
        let mut b = spawn(remote.display().to_string());
        let (br, bw) = (b.stdout.take().unwrap(), b.stdin.take().unwrap());
        let mut cb = Client::handshake_over(br, bw, &v, store_dir.clone()).await;
        let add = |name: &str| {
            let nar = file_nar(name.as_bytes(), false);
            let req = Request::AddToStoreNar(AddToStoreNarRequest {
                info: info_for(input_addressed(name), &nar),
                repair: false,
                dont_check_sigs: false,
            });
            (req, nar)
        };
        let (req, nar) = add("unsigned-b");
        let e = cb.call_framed(&req, &nar).await.unwrap_err();
        assert!(
            e.msg.contains("lacks a signature by a trusted key"),
            "{e:?}"
        );
        let (req, nar) = add("unsigned-a");
        ca.call_framed(&req, &nar).await.unwrap();
        assert!(ca.is_valid(&input_addressed("unsigned-a")).await);
        assert!(cb.is_valid(&input_addressed("unsigned-a")).await);
        assert!(!cb.is_valid(&input_addressed("unsigned-b")).await);
        drop(ca);
        drop(cb);
        assert!(a.wait().await.unwrap().success());
        assert!(b.wait().await.unwrap().success());
    };
    tokio::time::timeout(std::time::Duration::from_secs(120), run)
        .await
        .expect("sessions with different options were serialised");
    // One shared server for both.
    let socks: Vec<_> = std::fs::read_dir(remote.join("nix/var/nix/ekabuild"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("stdio-") && n.ends_with(".lock")
        })
        .collect();
    assert_eq!(socks.len(), 1, "{socks:?}");
}

/// `repair` on `AddToStore`, `AddToStoreNar` and `AddMultipleToStore`
/// (trusted clients): a valid path is written again from what the client
/// sends and re-registered (`LocalStore::addToStore` / `addToStoreFromDump`
/// with `Repair`, `nix:src/libstore/local-store.cc`); without it, a valid
/// path is left alone (concern 250).
#[tokio::test(flavor = "multi_thread")]
async fn repair_on_adds_rewrites_valid_paths() {
    use ekabuild_wire::daemon::AddMultipleToStoreRequest;
    let d = Daemon::start(&["--force-trusted"], "");
    let mut c = d.connect().await;
    let store = d.root().join("store");

    // AddToStoreNar.
    let nar = dir_nar();
    let p = input_addressed("tree");
    let info = info_for(p.clone(), &nar);
    c.call_framed(&nar_req(info.clone()), &nar).await.unwrap();
    corrupt_file(&d, &p, "bin/hello", b"evil!");
    c.call_framed(&nar_req(info.clone()), &nar).await.unwrap();
    assert_eq!(
        std::fs::read(store.join(p.base_name()).join("bin/hello")).unwrap(),
        b"evil!"
    );
    let mut signed = info.clone();
    signed.info.sigs = ["k:c2ln".parse().unwrap()].into();
    let repair = Request::AddToStoreNar(AddToStoreNarRequest {
        info: signed,
        repair: true,
        dont_check_sigs: true,
    });
    c.call_framed(&repair, &nar).await.unwrap();
    assert_eq!(
        std::fs::read(store.join(p.base_name()).join("bin/hello")).unwrap(),
        b"#!sh\n"
    );
    assert_eq!(c.nar_from_path(&p).await, nar);
    let Response::PathInfo(Some(got)) = c.call(&Request::QueryPathInfo(p.clone())).await.unwrap()
    else {
        panic!()
    };
    // `updatePathInfo` takes the new signatures.
    assert_eq!(got.sigs.len(), 1);
    // A NAR that does not match the info repairs nothing.
    corrupt_file(&d, &p, "bin/hello", b"evil!");
    let other = file_nar(b"x", false);
    let bad = Request::AddToStoreNar(AddToStoreNarRequest {
        info: info.clone(),
        repair: true,
        dont_check_sigs: true,
    });
    let e = c.call_framed(&bad, &other).await.unwrap_err();
    assert!(e.msg.contains("mismatch importing path"), "{e:?}");
    assert_eq!(
        std::fs::read(store.join(p.base_name()).join("bin/hello")).unwrap(),
        b"evil!"
    );

    // AddMultipleToStore: a missing tree comes back.
    std::fs::set_permissions(
        store.join(p.base_name()),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    std::fs::set_permissions(
        store.join(p.base_name()).join("bin"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    std::fs::remove_dir_all(store.join(p.base_name())).unwrap();
    let ctx =
        ekabuild_wire::WireContext::worker(c.version.clone()).with_store_dir(d.store_dir.clone());
    let mut payload = Vec::new();
    write_u64(&mut payload, 1).unwrap();
    ekabuild_wire::WireEncode::encode(&info, &ctx, &mut payload).unwrap();
    payload.extend_from_slice(&nar);
    let multi = |repair| {
        Request::AddMultipleToStore(AddMultipleToStoreRequest {
            repair,
            dont_check_sigs: true,
        })
    };
    c.call_framed(&multi(false), &payload).await.unwrap();
    assert!(!store.join(p.base_name()).exists());
    c.call_framed(&multi(true), &payload).await.unwrap();
    assert_eq!(c.nar_from_path(&p).await, nar);
    assert_eq!(
        std::fs::read_link(store.join(p.base_name()).join("link")).unwrap(),
        Path::new("bin/hello")
    );

    // AddToStore, flat and NAR dumps.
    for (method, dump, data) in [
        (
            ContentAddressMethod::Flat,
            DumpFormat::Flat,
            b"hello world".to_vec(),
        ),
        (ContentAddressMethod::NixArchive, DumpFormat::Nar, dir_nar()),
    ] {
        let req = |repair| {
            Request::AddToStore(AddToStoreRequest {
                name: "src".into(),
                method,
                hash_algo: HashAlgo::Sha256,
                references: BTreeSet::new(),
                repair,
                dump,
                provenance: None,
            })
        };
        let Response::ValidPathInfo(added) = c.call_framed(&req(false), &data).await.unwrap()
        else {
            panic!()
        };
        let rel = if dump == DumpFormat::Nar {
            "bin/hello"
        } else {
            ""
        };
        corrupt_file(&d, &added.path, rel, b"evil!");
        c.call_framed(&req(false), &data).await.unwrap();
        let f = if rel.is_empty() {
            store.join(added.path.base_name())
        } else {
            store.join(added.path.base_name()).join(rel)
        };
        assert_eq!(std::fs::read(&f).unwrap(), b"evil!");
        let Response::ValidPathInfo(repaired) = c.call_framed(&req(true), &data).await.unwrap()
        else {
            panic!()
        };
        assert_eq!(repaired.path, added.path);
        assert_eq!(repaired.info.nar_hash, added.info.nar_hash);
        assert_ne!(std::fs::read(&f).unwrap(), b"evil!");
        let want = if dump == DumpFormat::Nar {
            dir_nar()
        } else {
            file_nar(&data, false)
        };
        assert_eq!(c.nar_from_path(&added.path).await, want);
    }
}

/// Experimental-feature gates and error texts as upstream (concern 251).
#[tokio::test(flavor = "multi_thread")]
async fn experimental_feature_gates_and_error_texts() {
    use ekabuild_core::{DrvOutput, Realisation, UnkeyedRealisation};
    let realisation = |out: &str| {
        Request::RegisterDrvOutput(Realisation {
            id: DrvOutput {
                drv_path: input_addressed("x.drv"),
                output_name: "out".into(),
            },
            value: UnkeyedRealisation::new(input_addressed(out)),
        })
    };
    let git = Request::AddToStore(AddToStoreRequest {
        name: "g".into(),
        method: ContentAddressMethod::Git,
        hash_algo: HashAlgo::Sha1,
        references: BTreeSet::new(),
        repair: false,
        dump: DumpFormat::Nar,
        provenance: None,
    });

    let d = Daemon::start(&["--force-trusted"], "require-sigs = false\n");
    let mut c = d.connect().await;
    let e = c
        .call_framed(&git, &file_nar(b"x", false))
        .await
        .unwrap_err();
    assert_eq!(
        e.msg,
        "experimental Nix feature 'git-hashing' is disabled; add '--extra-experimental-features git-hashing' to enable it"
    );
    // A `git:` CA in a path info too.
    let nar = file_nar(b"x", false);
    let mut info = info_for(input_addressed("gitca"), &nar);
    info.info.ca = Some(ekabuild_core::ContentAddress {
        method: ContentAddressMethod::Git,
        hash: Hash::compute(HashAlgo::Sha1, b"x"),
    });
    let e = c.call_framed(&nar_req(info), &nar).await.unwrap_err();
    assert!(e.msg.contains("'git-hashing' is disabled"), "{e:?}");
    let e = c.call(&realisation("a")).await.unwrap_err();
    assert!(e.msg.contains("'ca-derivations' is disabled"), "{e:?}");
    let e = c
        .call(&Request::QueryPathFromHashPart("abc".into()))
        .await
        .unwrap_err();
    assert_eq!(e.msg, "invalid hash part");
    // Still serving.
    assert!(!c.is_valid(&input_addressed("a")).await);

    let d = Daemon::start(
        &["--force-trusted"],
        "require-sigs = false\nexperimental-features = ca-derivations git-hashing\n",
    );
    let mut c = d.connect().await;
    let Response::ValidPathInfo(_) = c.call_framed(&git, &file_nar(b"x", false)).await.unwrap()
    else {
        panic!()
    };
    c.call(&realisation("a")).await.unwrap();
    let e = c.call(&realisation("b")).await.unwrap_err();
    let sd = d.store_dir.clone();
    assert_eq!(
        e.msg,
        format!(
            "Trying to register a realisation of '{}^out', but we already have another one locally.\nLocal:  {}\nRemote: {}",
            input_addressed("x.drv"),
            sd.display(&input_addressed("a")),
            sd.display(&input_addressed("b")),
        )
    );
}

/// `--store 'local?read-only=true'` (needs `read-only-local-store`, as
/// upstream's `LocalStore`) and `--readonly-mode` serve the store without
/// writing it (concern 253).
#[tokio::test(flavor = "multi_thread")]
async fn read_only_store_refuses_writes() {
    let started =
        std::panic::catch_unwind(|| Daemon::start(&["--store", "local?read-only=true"], ""));
    assert!(started.is_err(), "read-only needs the experimental feature");

    for (flags, conf) in [
        (
            &["--force-trusted", "--store", "local?read-only=true"][..],
            "experimental-features = read-only-local-store\n",
        ),
        (&["--force-trusted", "--readonly-mode"][..], ""),
    ] {
        let d = Daemon::start(flags, conf);
        let mut c = d.connect().await;
        let req = Request::AddToStore(AddToStoreRequest {
            name: "hello.txt".into(),
            method: ContentAddressMethod::Flat,
            hash_algo: HashAlgo::Sha256,
            references: BTreeSet::new(),
            repair: false,
            dump: DumpFormat::Flat,
            provenance: None,
        });
        let e = c.call_framed(&req, b"hello world").await.unwrap_err();
        assert!(e.msg.contains("the store is read-only"), "{e:?}");
        let nar = dir_nar();
        let p = input_addressed("tree");
        let e = c
            .call_framed(&nar_req(info_for(p.clone(), &nar)), &nar)
            .await
            .unwrap_err();
        assert!(e.msg.contains("the store is read-only"), "{e:?}");
        assert!(!c.is_valid(&p).await);
        let e = c.call(&Request::EnsurePath(p.clone())).await.unwrap_err();
        assert_eq!(
            e.msg,
            format!(
                "cannot substitute path '{}' - no write access to the Nix store",
                d.store_dir.display(&p)
            )
        );
        let e = c
            .call(&Request::AddSignatures(
                ekabuild_wire::daemon::AddSignaturesRequest {
                    path: p.clone(),
                    sigs: BTreeSet::new(),
                },
            ))
            .await
            .unwrap_err();
        assert!(e.msg.contains("the store is read-only"), "{e:?}");
        // Reads and temp roots work.
        c.call(&Request::AddTempRoot(p.clone())).await.unwrap();
        let Response::PathSet(all) = c.call(&Request::QueryAllValidPaths).await.unwrap() else {
            panic!()
        };
        assert!(all.is_empty());
    }
}
