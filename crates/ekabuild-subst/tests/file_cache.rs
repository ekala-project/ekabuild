//! End-to-end substitution from `file://` binary caches into an in-memory
//! sink.

#![allow(clippy::unwrap_used)]
// The dev shell's nightly (1.100) overflows the default limit (128) proving
// spawned futures `Send`; stable 1.98 does not.
#![recursion_limit = "256"]

mod common;

use common::*;
use ekabuild_core::{Hash, HashAlgo};
use ekabuild_subst::error::Stream;
use ekabuild_subst::{Compression, SubstError, SubstituteOutcome, Substituter};

const INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 30\n";

fn substituted(o: &SubstituteOutcome) -> &ekabuild_subst::Substituted {
    match o {
        SubstituteOutcome::Substituted(s) => s,
        SubstituteOutcome::AlreadyValid => panic!("expected a substitution"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn closure_with_every_codec() {
    let tmp = tempfile::tempdir().unwrap();
    let codecs = [
        Compression::None,
        Compression::Xz,
        Compression::Bzip2,
        Compression::Zstd,
        Compression::Brotli,
        Compression::Gzip,
    ];
    // A chain: p0 <- p1 <- ... (each refers to the previous and itself).
    let mut entries: Vec<Entry> = Vec::new();
    let mut prev = None;
    for (i, c) in codecs.into_iter().enumerate() {
        let p = path(i as u8 + 1, &format!("pkg-{c}"));
        let nar = nar_dir(&[
            ("bin", format!("binary {i}").repeat(1000).as_bytes()),
            ("x", b"x"),
        ]);
        let mut refs = vec![&p];
        if let Some(pr) = &prev {
            refs.push(pr);
        }
        let info = info_for(&p, &nar, &refs);
        prev = Some(p.clone());
        entries.push(Entry {
            compression: c,
            ..Entry::new(info, nar)
        });
    }
    write_cache(tmp.path(), INFO, &entries);
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let sink = MemSink::default();

    let top = entries.last().unwrap();
    let out = sub.substitute(&top.info.path, sink.arc()).await.unwrap();
    let s = substituted(&out);
    assert_eq!(s.info.path, top.info.path);
    assert_eq!(s.cache, file_uri(tmp.path()));
    assert!(!s.verified.ca_verified);

    {
        let st = sink.0.lock();
        // Every path, references before referrers, with exactly the NAR bytes.
        let order: Vec<_> = entries.iter().map(|e| e.info.path.clone()).collect();
        assert_eq!(st.order, order);
        for e in &entries {
            let (info, data) = &st.valid[&e.info.path];
            assert_eq!(data, &e.nar);
            assert_eq!(info.info.nar_hash, e.info.info.nar_hash);
            assert_eq!(info.info.references, e.info.info.references);
            assert_eq!(info.info.sigs.len(), 1);
            assert!(!info.info.ultimate);
        }
        assert!(st.aborted.is_empty());
    }

    // Again: already valid, nothing downloaded.
    let begins = sink.0.lock().begins;
    let out = sub.substitute(&top.info.path, sink.arc()).await.unwrap();
    assert_eq!(out, SubstituteOutcome::AlreadyValid);
    assert_eq!(sink.0.lock().begins, begins);
}

#[tokio::test(flavor = "multi_thread")]
async fn signatures_and_content_addressing() {
    let tmp = tempfile::tempdir().unwrap();
    let ia_nar = nar_file(b"unsigned input-addressed");
    let ia = info_for(&path(9, "unsigned"), &ia_nar, &[]);
    let ca_nar = nar_dir(&[("f", b"content addressed")]);
    let ca = ca_info("ca-src", &ca_nar);
    let (flat, flat_nar) = flat_ca_info("flat.tar.gz", b"some tarball bytes");
    let entries = [
        Entry {
            sign: false,
            ..Entry::new(ia.clone(), ia_nar)
        },
        Entry {
            sign: false,
            ..Entry::new(ca.clone(), ca_nar)
        },
        Entry {
            sign: false,
            ..Entry::new(flat.clone(), flat_nar)
        },
    ];
    write_cache(tmp.path(), INFO, &entries);

    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let sink = MemSink::default();
    // An unsigned input-addressed path is refused before any download.
    let err = sub.substitute(&ia.path, sink.arc()).await.unwrap_err();
    assert!(err.is_no_substituters(), "{err}");
    assert_eq!(sink.0.lock().begins, 0);
    // Content-addressed paths need no signature; the content is checked.
    let out = sub.substitute(&ca.path, sink.arc()).await.unwrap();
    assert!(substituted(&out).verified.ca_verified);
    let out = sub.substitute(&flat.path, sink.arc()).await.unwrap();
    assert!(substituted(&out).verified.ca_verified);

    // `?trusted=1` skips the signature check.
    let trusted = format!("{}?trusted=1", file_uri(tmp.path()));
    let sub = Substituter::new(&config(vec![trusted])).unwrap();
    sub.substitute(&ia.path, sink.arc()).await.unwrap();
    assert!(sink.has(&ia.path));

    // So does require-sigs = false.
    let sink = MemSink::default();
    let mut c = config(vec![file_uri(tmp.path())]);
    c.require_sigs = false;
    Substituter::new(&c)
        .unwrap()
        .substitute(&ia.path, sink.arc())
        .await
        .unwrap();
    assert!(sink.has(&ia.path));

    // A signature by an unknown key doesn't count.
    let sink = MemSink::default();
    let mut c = config(vec![file_uri(tmp.path())]);
    c.trusted_public_keys = vec![
        ekabuild_subst::SecretKey::from_seed("other-1", &[1; 32])
            .to_public_key()
            .unwrap()
            .to_string_repr(),
    ];
    let tmp2 = tempfile::tempdir().unwrap();
    write_cache(
        tmp2.path(),
        INFO,
        &[Entry::new(
            ia.clone(),
            nar_file(b"unsigned input-addressed"),
        )],
    );
    c.substituters = vec![file_uri(tmp2.path())];
    let err = Substituter::new(&c)
        .unwrap()
        .substitute(&ia.path, sink.arc())
        .await
        .unwrap_err();
    assert!(err.is_no_substituters(), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn hash_mismatches_abort_before_commit() {
    let tmp = tempfile::tempdir().unwrap();
    let nar = nar_dir(&[("a", &b"payload".repeat(10_000))]);

    // NarHash is wrong but correctly signed: only the content check fails.
    let bad_nar = info_for(&path(1, "bad-nar"), &nar, &[]);
    let mut bad_nar_info = bad_nar.clone();
    bad_nar_info.info.nar_hash = Hash::compute(HashAlgo::Sha256, b"something else");
    // NarSize is wrong.
    let mut bad_size = info_for(&path(2, "bad-size"), &nar, &[]);
    bad_size.info.nar_size += 1;
    let entries = [
        Entry::new(bad_nar_info.clone(), nar.clone()),
        Entry::new(bad_size.clone(), nar.clone()),
        Entry::new(info_for(&path(3, "bad-file"), &nar, &[]), nar.clone()),
    ];
    let nis = write_cache(tmp.path(), INFO, &entries);
    // FileHash wrong (not covered by the signature).
    let mut ni = nis[2].clone();
    ni.file_hash = Some(Hash::compute(HashAlgo::Sha256, b"nope"));
    write_narinfo(tmp.path(), &ni);

    // A CA path whose served NAR is not the content its CA names.
    let ca = ca_info("ca", &nar);
    let other = nar_file(b"different content");
    let mut ca_served = info_for(&ca.path, &other, &[]);
    ca_served.info.ca = ca.info.ca.clone();
    write_cache(
        tmp.path(),
        INFO,
        &[Entry {
            sign: false,
            ..Entry::new(ca_served, other)
        }],
    );

    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let sink = MemSink::default();
    for (p, want) in [
        (&bad_nar.path, "NAR hash mismatch"),
        (&bad_size.path, "NAR size mismatch"),
        (&entries[2].info.path, "file hash mismatch"),
        (&ca.path, "ca hash mismatch"),
    ] {
        let err = sub.substitute(p, sink.arc()).await.unwrap_err();
        assert!(
            matches!(err.inner(), SubstError::SubstitutersFailed(_)),
            "{p}: {err}"
        );
        assert!(!sink.has(p));
        let st = sink.0.lock();
        let (ap, got, reason) = st.aborted.last().unwrap();
        assert_eq!(ap, p);
        assert!(reason.contains(want), "{reason}");
        // The NAR's tail was never delivered.
        assert!(*got < nar.len().max(other_len()), "{got}");
    }
    assert!(sink.0.lock().valid.is_empty());

    fn other_len() -> usize {
        nar_file(b"different content").len()
    }

    // The size mismatch is detected while streaming (smaller expected).
    let st = sink.0.lock();
    assert!(
        st.aborted
            .iter()
            .any(|(_, _, r)| r.contains(&Stream::Nar.to_string()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gone_nar_falls_back_and_priority_orders() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let nar = nar_file(b"hello");
    let p = path(5, "hello");
    let e = Entry::new(info_for(&p, &nar, &[]), nar.clone());
    // `a` is preferred (priority 10 < 30) but its NAR was garbage-collected.
    let nis = write_cache(a.path(), "StoreDir: /nix/store\nPriority: 10\n", &[e]);
    std::fs::remove_file(a.path().join(&nis[0].url)).unwrap();
    write_cache(
        b.path(),
        INFO,
        &[Entry::new(info_for(&p, &nar, &[]), nar.clone())],
    );
    let uris = vec![file_uri(b.path()), file_uri(a.path())];
    let sub = Substituter::new(&config(uris.clone())).unwrap();
    let active: Vec<String> = sub
        .active_caches()
        .await
        .iter()
        .map(|c| c.uri().to_owned())
        .collect();
    assert_eq!(active, vec![file_uri(a.path()), file_uri(b.path())]);

    let sink = MemSink::default();
    let out = sub.substitute(&p, sink.arc()).await.unwrap();
    assert_eq!(substituted(&out).cache, file_uri(b.path()));

    // A URI priority overrides nix-cache-info: now `b` is asked first.
    let sub = Substituter::new(&config(vec![
        file_uri(a.path()),
        format!("{}?priority=1", file_uri(b.path())),
    ]))
    .unwrap();
    assert_eq!(sub.active_caches().await[0].uri(), file_uri(b.path()));

    // Only the gone cache: no substituter (gone is not a failure).
    let sub = Substituter::new(&config(vec![file_uri(a.path())])).unwrap();
    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(
        matches!(err.inner(), SubstError::NoSubstituters(_)),
        "{err}"
    );
}

/// The NAR of a path is downloaded while its references are substituted,
/// but committed only after them; if a reference fails, the downloaded
/// path is aborted, never committed.
#[tokio::test(flavor = "multi_thread")]
async fn referrer_downloads_early_but_commits_after_its_references() {
    let tmp = tempfile::tempdir().unwrap();
    let (dep_nar, top_nar) = (nar_file(b"dep"), nar_file(b"top"));
    let (dep, top) = (path(7, "dep"), path(8, "top"));
    let nis = write_cache(
        tmp.path(),
        INFO,
        &[
            Entry::new(info_for(&dep, &dep_nar, &[]), dep_nar.clone()),
            Entry::new(info_for(&top, &top_nar, &[&dep]), top_nar.clone()),
        ],
    );
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let sink = MemSink::default();
    sub.substitute(&top, sink.arc()).await.unwrap();
    assert_eq!(sink.0.lock().order, vec![dep.clone(), top.clone()]);

    // The reference's NAR is gone: the referrer was downloaded (begun)
    // but is aborted.
    std::fs::remove_file(tmp.path().join(&nis[0].url)).unwrap();
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let sink = MemSink::default();
    let err = sub.substitute(&top, sink.arc()).await.unwrap_err();
    assert!(
        matches!(err.inner(), SubstError::DependencyFailed { .. }),
        "{err}"
    );
    let st = sink.0.lock();
    assert!(st.valid.is_empty(), "{:?}", st.valid.keys());
    assert!(
        st.aborted.iter().any(|(p, n, _)| *p == top && *n > 0),
        "{:?}",
        st.aborted
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn queries() {
    let tmp = tempfile::tempdir().unwrap();
    let nar = nar_file(b"q");
    let (p, dep) = (path(1, "q"), path(2, "dep"));
    let nis = write_cache(
        tmp.path(),
        INFO,
        &[Entry::new(info_for(&p, &nar, &[&dep]), nar.clone())],
    );
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let missing = path(3, "missing");
    let infos = sub
        .query_path_infos([p.clone(), missing.clone()])
        .await
        .unwrap();
    assert_eq!(infos.len(), 1);
    let i = &infos[&p];
    assert_eq!(i.nar_size, nar.len() as u64);
    assert_eq!(i.download_size, nis[0].file_size);
    assert!(i.download_size > 0);
    assert_eq!(i.references, [dep.clone()].into());

    let have = sub
        .query_substitutable_paths([p.clone(), missing.clone()])
        .await;
    assert_eq!(have, [p.clone()].into());

    // Without WantMassQuery the cache isn't asked.
    std::fs::write(tmp.path().join("nix-cache-info"), "StoreDir: /nix/store\n").unwrap();
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    assert!(sub.query_substitutable_paths([p.clone()]).await.is_empty());
    // Same hash part, other name: not this path.
    let renamed =
        ekabuild_core::StorePath::from_base_name(&format!("{}-other", p.hash_part())).unwrap();
    assert!(sub.query_path_infos([renamed]).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn negative_cache_ttl() {
    let tmp = tempfile::tempdir().unwrap();
    write_cache(tmp.path(), INFO, &[]);
    let p = path(4, "later");
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    assert!(sub.query_path_infos([p.clone()]).await.unwrap().is_empty());
    // Published afterwards: still absent within the negative TTL.
    let nar = nar_file(b"later");
    write_cache(
        tmp.path(),
        INFO,
        &[Entry::new(info_for(&p, &nar, &[]), nar)],
    );
    assert!(sub.query_path_infos([p.clone()]).await.unwrap().is_empty());
    // With a zero negative TTL it's seen at once.
    let mut c = config(vec![file_uri(tmp.path())]);
    c.narinfo_cache_negative_ttl = std::time::Duration::ZERO;
    let sub = Substituter::new(&c).unwrap();
    assert_eq!(sub.query_path_infos([p.clone()]).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_caches() {
    let tmp = tempfile::tempdir().unwrap();
    let nar = nar_file(b"x");
    let p = path(1, "x");
    // Another store dir: the cache is skipped.
    write_cache(
        tmp.path(),
        "StoreDir: /gnu/store\n",
        &[Entry::new(info_for(&p, &nar, &[]), nar.clone())],
    );
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    assert!(sub.active_caches().await.is_empty());
    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(err.is_no_substituters(), "{err}");

    // A corrupt narinfo fails the query unless `fallback` is set.
    write_cache(tmp.path(), INFO, &[]);
    std::fs::write(
        tmp.path().join(format!("{}.narinfo", p.hash_part())),
        "StorePath: /nix/store/x\n",
    )
    .unwrap();
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(matches!(err.inner(), SubstError::NarInfo(_)), "{err}");
    assert!(sub.query_path_infos([p.clone()]).await.is_err());
    let mut c = config(vec![file_uri(tmp.path())]);
    c.fallback = true;
    let sub = Substituter::new(&c).unwrap();
    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(
        matches!(err.inner(), SubstError::SubstitutersFailed(_)),
        "{err}"
    );
    assert!(sub.query_path_infos([p.clone()]).await.unwrap().is_empty());

    // A missing reference makes the referrer fail as "no substituters".
    let tmp = tempfile::tempdir().unwrap();
    let dep = path(2, "dep");
    write_cache(
        tmp.path(),
        INFO,
        &[Entry::new(info_for(&p, &nar, &[&dep]), nar.clone())],
    );
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(
        matches!(err.inner(), SubstError::DependencyFailed { .. }) && err.is_no_substituters(),
        "{err}"
    );
    // ... unless the reference is valid locally.
    let sink = MemSink::default();
    sink.mark_valid(&info_for(&dep, b"", &[]));
    sub.substitute(&p, sink.arc()).await.unwrap();

    // A narinfo URL escaping the cache directory is refused.
    let tmp = tempfile::tempdir().unwrap();
    let nis = write_cache(
        tmp.path(),
        INFO,
        &[Entry::new(info_for(&p, &nar, &[]), nar.clone())],
    );
    let mut ni = nis[0].clone();
    ni.url = "../../etc/passwd".into();
    write_narinfo(tmp.path(), &ni);
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let err = sub
        .substitute(&p, MemSink::default().arc())
        .await
        .unwrap_err();
    assert!(
        matches!(err.inner(), SubstError::SubstitutersFailed(_)),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_substitutions_download_once() {
    let tmp = tempfile::tempdir().unwrap();
    let nar = nar_dir(&[("big", &b"0123456789".repeat(200_000))]);
    let (dep_nar, dep) = (nar_file(b"dep"), path(2, "dep"));
    let p = path(1, "shared");
    write_cache(
        tmp.path(),
        INFO,
        &[
            Entry::new(info_for(&p, &nar, &[&dep]), nar.clone()),
            Entry::new(info_for(&dep, &dep_nar, &[]), dep_nar),
        ],
    );
    let sub = Substituter::new(&config(vec![file_uri(tmp.path())])).unwrap();
    let sink = MemSink::default();
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let (sub, sink) = (sub.clone(), sink.arc());
            let target = if i % 2 == 0 { p.clone() } else { dep.clone() };
            tokio::spawn(async move { sub.substitute(&target, sink).await })
        })
        .collect();
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    let st = sink.0.lock();
    assert_eq!(st.begins, 2, "each path downloaded once");
    assert!(st.valid.contains_key(&p) && st.valid.contains_key(&dep));
}

/// Build-trace entries: `build-trace-v2/<drv>/<output>.doi`, signature
/// policy and priority order (`BuildTraceEntrySubstitutionGoal`).
#[tokio::test(flavor = "multi_thread")]
async fn realisations() {
    use ekabuild_core::{DrvOutput, UnkeyedRealisation};
    use ekabuild_subst::cache::realisation_file_for;
    use ekabuild_subst::signing::sign_realisation;

    let id = DrvOutput {
        drv_path: path(1, "foo.drv"),
        output_name: "out".into(),
    };
    let write = |root: &std::path::Path, r: &UnkeyedRealisation| {
        let f = root.join(realisation_file_for(&id));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, r.to_json()).unwrap();
    };
    let unsigned = UnkeyedRealisation::new(path(2, "foo"));
    let mut signed = UnkeyedRealisation::new(path(3, "foo"));
    sign_realisation(&id, &mut signed, &key());

    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_cache(a.path(), "StoreDir: /nix/store\nPriority: 10\n", &[]);
    write_cache(b.path(), "StoreDir: /nix/store\nPriority: 20\n", &[]);
    write(a.path(), &unsigned);
    write(b.path(), &signed);
    assert!(
        realisation_file_for(&id).starts_with("build-trace-v2/"),
        "{}",
        realisation_file_for(&id)
    );

    // The unsigned entry of the first cache is ignored.
    let sub = Substituter::new(&config(vec![file_uri(a.path()), file_uri(b.path())])).unwrap();
    let r = sub.query_realisation(&id).await.unwrap();
    assert_eq!(r.found, Some(signed.clone()));
    assert!(!r.some_failed);

    // A trusted cache needs no signature; priority decides.
    let trusted = format!("{}?trusted=1", file_uri(a.path()));
    let sub = Substituter::new(&config(vec![file_uri(b.path()), trusted])).unwrap();
    assert_eq!(
        sub.query_realisation(&id).await.unwrap().found,
        Some(unsigned)
    );

    // Absent everywhere.
    let other = DrvOutput {
        output_name: "dev".into(),
        ..id.clone()
    };
    let sub = Substituter::new(&config(vec![file_uri(b.path())])).unwrap();
    assert_eq!(
        sub.query_realisation(&other).await.unwrap(),
        Default::default()
    );

    // A corrupt entry is an error (no fallback).
    std::fs::write(b.path().join(realisation_file_for(&other)), "{").unwrap();
    let err = sub.query_realisation(&other).await.unwrap_err();
    assert!(err.to_string().contains("as a build trace value"), "{err}");
}

/// A cache for another store dir (`?store=`, concern 30) serves a
/// content-addressed path without references when the caller knows its
/// content address (`StoreObjectSubstitutionGoal`): it is looked up under
/// the path recomputed in the cache's store dir and registered under ours.
/// Nothing else comes from such a cache.
#[tokio::test(flavor = "multi_thread")]
async fn cache_for_another_store_dir() {
    use ekabuild_core::{ContentAddressMethod, StoreDir};
    let tmp = tempfile::tempdir().unwrap();
    // The cache's paths are in /nix/store; ours in /other/store.
    let (flat, flat_nar) = flat_ca_info("fetchurl.sh", b"#!/bin/sh\necho hi\n");
    let ia_nar = nar_file(b"input-addressed");
    let ia = info_for(&path(3, "ia"), &ia_nar, &[]);
    write_cache(
        tmp.path(),
        INFO,
        &[
            Entry {
                sign: false,
                ..Entry::new(flat.clone(), flat_nar.clone())
            },
            Entry::new(ia.clone(), ia_nar),
        ],
    );
    let ours = StoreDir::new("/other/store");
    let uri = format!("{}?store=/nix/store/", file_uri(tmp.path()));
    let mut c = config(vec![uri]);
    c.store_dir = ours.clone();
    let sub = Substituter::new(&c).unwrap();
    let ca = flat.info.ca.clone().unwrap();
    let here = ours
        .make_fixed_output_path(
            "fetchurl.sh",
            ContentAddressMethod::Flat,
            &ca.hash,
            &Default::default(),
            false,
        )
        .unwrap();
    assert_ne!(here, flat.path);

    let sink = MemSink::default();
    // Without the content address the cache is not asked.
    let err = sub.substitute(&here, sink.arc()).await.unwrap_err();
    assert!(err.is_no_substituters(), "{err}");
    let err = sub.substitute(&ia.path, sink.arc()).await.unwrap_err();
    assert!(err.is_no_substituters(), "{err}");
    assert!(
        sub.query_substitutable_paths([ia.path.clone()])
            .await
            .is_empty()
    );
    assert!(
        sub.query_path_infos([ia.path.clone()])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(sink.0.lock().begins, 0);

    // With it, the object comes under our path.
    let out = sub
        .substitute_ca(&here, Some(ca.clone()), sink.arc())
        .await
        .unwrap();
    let s = substituted(&out);
    assert_eq!(s.info.path, here);
    assert_eq!(s.info.info.ca, Some(ca.clone()));
    assert!(s.verified.ca_verified);
    assert_eq!(sink.0.lock().valid[&here].1, flat_nar);

    // A `store` parameter that `nix-cache-info` contradicts makes the cache
    // unusable.
    let mut c = config(vec![format!("{}?store=/fnord/store", file_uri(tmp.path()))]);
    c.store_dir = ours;
    let sink = MemSink::default();
    let err = Substituter::new(&c)
        .unwrap()
        .substitute_ca(&here, Some(ca), sink.arc())
        .await
        .unwrap_err();
    assert!(err.is_no_substituters(), "{err}");
}
