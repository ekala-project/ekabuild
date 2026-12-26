//! End-to-end registration tests on a temporary store.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use ekabuild_core::content_address::{ContentAddress, ContentAddressMethod};
use ekabuild_core::derivation::{
    BasicDerivation, DerivationOptions, DerivationOutput, DrvRef, OutputChecks, OutputChecksSpec,
};
use ekabuild_core::hash::{Hash, HashAlgo, HashFormat};
use ekabuild_core::store_path::StoreDir;
use ekabuild_core::{BuildFailureStatus, StorePath, UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_db::PathState;
use ekabuild_store::check::check_invariants;
use ekabuild_store::{AddNar, Store, StoreConfig};

use super::*;

struct Env {
    tmp: tempfile::TempDir,
    store: Store,
    dir: StoreDir,
}

impl Env {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("store")).unwrap();
        let store = Store::open(tmp.path().join("state"), StoreConfig::isolated()).unwrap();
        Self {
            tmp,
            store,
            dir: StoreDir::default(),
        }
    }

    fn real(&self) -> PathBuf {
        self.tmp.path().join("store")
    }

    fn at(&self, p: &StorePath) -> PathBuf {
        self.real().join(p.base_name())
    }

    /// Registers a valid input path containing `content`.
    fn add_valid(&self, p: &StorePath, content: &[u8]) {
        let src = self.tmp.path().join("src").join(p.base_name());
        std::fs::create_dir_all(src.parent().unwrap()).unwrap();
        std::fs::write(&src, content).unwrap();
        let nar = ekabuild_nar::dump_path(&src, Vec::new()).unwrap();
        self.store
            .add_nar(
                &nar[..],
                &AddNar {
                    path: p.clone(),
                    expected: None,
                    info: Some(UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash())),
                },
            )
            .unwrap();
        let r = self
            .store
            .materialise(std::slice::from_ref(p), &self.real())
            .unwrap();
        assert!(r.failed.is_empty(), "{:?}", r.failed);
    }

    fn state(&self, p: &StorePath) -> Option<PathState> {
        self.store.path_record(p).unwrap().map(|r| r.state)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = ekabuild_store::make_tree_writable(self.tmp.path());
    }
}

fn sp(seed: u8, name: &str) -> StorePath {
    let mut h = [seed; 20];
    h[0] = seed.wrapping_mul(31).wrapping_add(7);
    StorePath::from_parts(&h, name).unwrap()
}

fn drv_path() -> StorePath {
    sp(200, "test.drv")
}

fn basic(name: &str, outputs: BTreeMap<String, DerivationOutput>) -> BasicDerivation {
    BasicDerivation {
        name: name.to_owned(),
        outputs,
        inputs: BTreeSet::new(),
        platform: "x86_64-linux".into(),
        builder: "/bin/sh".into(),
        args: Vec::new(),
        env: BTreeMap::new(),
        structured_attrs: None,
    }
}

/// Runs registration with defaults (single uid = ours, normal mode).
struct Run<'e> {
    env: &'e Env,
    drv: BasicDerivation,
    options: DerivationOptions<StorePath>,
    scratch: BTreeMap<String, StorePath>,
    initial: BTreeMap<String, InitialOutput>,
    inputs: BTreeSet<StorePath>,
    locations: BTreeMap<String, PathBuf>,
    mode: BuildMode,
    keep_failed: bool,
}

impl<'e> Run<'e> {
    fn new(env: &'e Env, drv: BasicDerivation, scratch: &[(&str, &StorePath)]) -> Self {
        Self {
            env,
            drv,
            options: DerivationOptions::default(),
            scratch: scratch
                .iter()
                .map(|(n, p)| ((*n).to_owned(), (*p).clone()))
                .collect(),
            initial: BTreeMap::new(),
            inputs: BTreeSet::new(),
            locations: BTreeMap::new(),
            mode: BuildMode::Normal,
            keep_failed: false,
        }
    }

    fn go(&self) -> Result<Registered, RegisterError> {
        let me = rustix::process::geteuid().as_raw();
        let real = self.env.real();
        let tmp = self.env.tmp.path().to_path_buf();
        let req = RegisterRequest {
            store: &self.env.store,
            store_dir: &self.env.dir,
            real_store_dir: &real,
            drv_path: &drv_path(),
            drv: &self.drv,
            options: &self.options,
            mode: self.mode,
            scratch_outputs: &self.scratch,
            initial_outputs: &self.initial,
            input_paths: &self.inputs,
            added_paths: &BTreeSet::new(),
            output_locations: &self.locations,
            canon: CanonOptions {
                uid_range: Some((me, me)),
                ignored_acls: default_ignored_acls(),
            },
            register_realisations: true,
            keep_failed: self.keep_failed,
            diff_hook: None,
            tmp_dir: &tmp,
            signer: &NoSigner,
            log_error: &|_| {},
            try_lock_path: &|_| Some(Box::new(())),
            lock_path: &|_| Box::new(()),
        };
        register_outputs(&req)
    }
}

fn build_err(r: Result<Registered, RegisterError>) -> BuildError {
    match r {
        Err(RegisterError::Build(b)) => b,
        other => panic!("expected a build error, got {other:?}"),
    }
}

fn strip_ansi(s: &str) -> String {
    s.replace("\x1b[35;1m", "").replace("\x1b[0m", "")
}

fn nar_hash_of(p: &Path) -> (Hash, u64) {
    let d = ekabuild_store::dump_digest(p).unwrap();
    (d.hash, d.size)
}

#[test]
fn input_addressed_outputs_merged_pass() {
    let env = Env::new();
    let input = sp(1, "dep");
    env.add_valid(&input, b"dep");
    let unused = sp(2, "unused");
    env.add_valid(&unused, b"unused");
    let out = sp(10, "foo");
    let dev = sp(11, "foo-dev");
    // `out` refers to the input and itself; `dev` refers to `out`.
    std::fs::create_dir(env.at(&out)).unwrap();
    std::fs::write(
        env.at(&out).join("f"),
        format!("{}/x {}", env.dir.display(&input), env.dir.display(&out)),
    )
    .unwrap();
    std::fs::set_permissions(
        env.at(&out).join("f"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(env.at(&dev), env.dir.display(&out)).unwrap();
    let drv = basic(
        "foo",
        BTreeMap::from([
            (
                "out".into(),
                DerivationOutput::InputAddressed { path: out.clone() },
            ),
            (
                "dev".into(),
                DerivationOutput::InputAddressed { path: dev.clone() },
            ),
        ]),
    );
    let mut run = Run::new(&env, drv, &[("out", &out), ("dev", &dev)]);
    run.inputs = [input.clone(), unused.clone()].into_iter().collect();
    let r = run.go().unwrap();

    let i = &r.infos["out"];
    assert_eq!(
        i.info.references,
        [input.clone(), out.clone()].into_iter().collect()
    );
    assert_eq!(i.info.deriver, Some(drv_path()));
    assert!(i.info.ultimate);
    assert_eq!(
        (i.info.nar_hash.clone(), i.info.nar_size),
        nar_hash_of(&env.at(&out))
    );
    assert_eq!(
        r.infos["dev"].info.references,
        [out.clone()].into_iter().collect()
    );
    assert_eq!(r.built_outputs["dev"].value.out_path, dev);
    for p in [&out, &dev] {
        assert_eq!(env.state(p), Some(PathState::Materialised));
    }
    let rec = env.store.path_record(&out).unwrap().unwrap();
    assert_eq!(rec.info.info.nar_hash, i.info.nar_hash);
    assert!(
        env.store
            .db()
            .realisation(&ekabuild_core::DrvOutput {
                drv_path: drv_path(),
                output_name: "out".into()
            })
            .unwrap()
            .is_some()
    );
    // Canonical on disk, and the store's invariants hold.
    let m = std::fs::symlink_metadata(env.at(&out).join("f")).unwrap();
    assert_eq!(m.permissions().mode() & 0o7777, 0o555);
    let c = check_invariants(&env.store, Some(&env.real())).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
}

#[test]
fn sandboxed_location_is_moved_in_without_copy() {
    use std::os::unix::fs::MetadataExt;
    let env = Env::new();
    let out = sp(12, "moved");
    let chroot = env.real().join("x.drv.chroot");
    std::fs::create_dir_all(&chroot).unwrap();
    let loc = chroot.join(out.base_name());
    std::fs::write(&loc, b"content").unwrap();
    let ino = std::fs::metadata(&loc).unwrap().ino();
    // A present-but-invalid leftover at the final path is replaced.
    std::fs::write(env.at(&out), b"stale").unwrap();
    let drv = basic(
        "moved",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::InputAddressed { path: out.clone() },
        )]),
    );
    let mut run = Run::new(&env, drv, &[("out", &out)]);
    run.locations.insert("out".into(), loc.clone());
    run.go().unwrap();
    assert!(!loc.exists());
    assert_eq!(std::fs::read(env.at(&out)).unwrap(), b"content");
    assert_eq!(
        std::fs::metadata(env.at(&out)).unwrap().ino(),
        ino,
        "renamed, not copied"
    );
    assert_eq!(env.state(&out), Some(PathState::Materialised));
}

#[test]
fn missing_and_suspicious_outputs() {
    let env = Env::new();
    let out = sp(13, "missing");
    let drv = basic(
        "missing",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::InputAddressed { path: out.clone() },
        )]),
    );
    let e = build_err(Run::new(&env, drv.clone(), &[("out", &out)]).go());
    assert_eq!(e.status, BuildFailureStatus::OutputRejected);
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "builder for '{}' failed to produce output path for output 'out' at \"{}\"",
            env.dir.display(&drv_path()),
            env.at(&out).display()
        )
    );

    std::fs::write(env.at(&out), b"x").unwrap();
    std::fs::set_permissions(env.at(&out), std::fs::Permissions::from_mode(0o666)).unwrap();
    let e = build_err(Run::new(&env, drv, &[("out", &out)]).go());
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "suspicious ownership or permission on \"{}\" for output 'out'; rejecting this build output",
            env.at(&out).display()
        )
    );
    // The failed output was deleted.
    assert!(!env.at(&out).exists());
    assert_eq!(env.state(&out), None);
}

#[test]
fn cycle_between_outputs() {
    let env = Env::new();
    let a = sp(14, "c");
    let b = sp(15, "c-b");
    std::fs::write(env.at(&a), env.dir.display(&b)).unwrap();
    std::fs::write(env.at(&b), env.dir.display(&a)).unwrap();
    let drv = basic(
        "c",
        BTreeMap::from([
            (
                "out".into(),
                DerivationOutput::InputAddressed { path: a.clone() },
            ),
            (
                "b".into(),
                DerivationOutput::InputAddressed { path: b.clone() },
            ),
        ]),
    );
    let e = build_err(Run::new(&env, drv, &[("out", &a), ("b", &b)]).go());
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "cycle detected in build of '{}' in the references of output 'b' from output 'out'",
            env.dir.display(&drv_path())
        )
    );
    assert!(!env.at(&a).exists() && !env.at(&b).exists());
}

#[test]
fn unsafe_discard_references() {
    let env = Env::new();
    let input = sp(16, "dep");
    env.add_valid(&input, b"dep");
    let out = sp(17, "d");
    std::fs::write(env.at(&out), env.dir.display(&input)).unwrap();
    let drv = basic(
        "d",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::InputAddressed { path: out.clone() },
        )]),
    );
    let mut run = Run::new(&env, drv, &[("out", &out)]);
    run.inputs.insert(input);
    run.options
        .unsafe_discard_references
        .insert("out".into(), true);
    assert!(run.go().unwrap().infos["out"].info.references.is_empty());
}

/// Input-addressed output built at a scratch path different from its
/// final path (unsandboxed, `--repair`): self-references are rewritten.
#[test]
fn ia_scratch_rewrite_in_repair_mode() {
    let env = Env::new();
    let fin = sp(18, "r");
    env.add_valid(&fin, b"old broken");
    let scratch = sp(19, "r");
    std::fs::write(
        env.at(&scratch),
        format!("self {}", env.dir.display(&scratch)),
    )
    .unwrap();
    let drv = basic(
        "r",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::InputAddressed { path: fin.clone() },
        )]),
    );
    let mut run = Run::new(&env, drv, &[("out", &scratch)]);
    run.mode = BuildMode::Repair;
    let r = run.go().unwrap();
    let want = format!("self {}", env.dir.display(&fin));
    assert_eq!(std::fs::read_to_string(env.at(&fin)).unwrap(), want);
    assert_eq!(
        r.infos["out"].info.references,
        [fin.clone()].into_iter().collect()
    );
    assert!(!env.at(&scratch).exists());
    let c = check_invariants(&env.store, Some(&env.real())).unwrap();
    assert!(c.is_clean(), "{:?}", c.problems);
}

/// Known answer from C++ Nix (Determinate 3.21.9, based on 2.34): a
/// floating CA derivation (`__contentAddressed`, recursive sha256) whose
/// output refers to itself in a file, an executable, a symlink target and
/// a raw file, built into a temporary chroot store, gave
/// `/nix/store/cfczf78dsm6drfjas4gnghiwcn74y0qd-selfref` with
/// `ca = fixed:r:sha256:01g1dz…` and narHash `sha256-0lC/0x…` (1216
/// bytes). We rebuild the same tree at an arbitrary scratch path.
///
/// Nix 2.17-2.34 do not hash the self-reference positions; our pin (2.37,
/// `0c41ecb45`, NixOS/nix#15837) does, so the 2.37 path differs. The test
/// checks the position-free hash against C++ 2.34 (masking, rewriting,
/// `makeFixedOutputPath` with `self`), the tree bytes against C++'s
/// narHash, and the 2.37 path against the masked hash with positions.
#[test]
fn floating_ca_self_reference_known_answer() {
    let env = Env::new();
    let scratch = sp(20, "selfref");
    let s = env.dir.display(&scratch);
    let root = env.at(&scratch);
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("bin/self"), format!("me: {s}\n")).unwrap();
    std::fs::set_permissions(
        root.join("bin/self"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(root.join("plain"), "hi\n").unwrap();
    symlink(format!("{s}/plain"), root.join("link")).unwrap();
    std::fs::write(root.join("raw"), &s).unwrap();
    let drv = basic(
        "selfref",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::CaFloating {
                method: ContentAddressMethod::NixArchive,
                algo: HashAlgo::Sha256,
            },
        )]),
    );
    let r = Run::new(&env, drv, &[("out", &scratch)]).go().unwrap();
    let i = &r.infos["out"];
    let fin = i.path.clone();
    let cpp = env
        .dir
        .parse_path("/nix/store/cfczf78dsm6drfjas4gnghiwcn74y0qd-selfref")
        .unwrap();
    let nar = ekabuild_nar::dump_path(&env.at(&fin), Vec::new()).unwrap();
    let fh = fin.hash_part().as_bytes().to_vec();

    // 2.34: the masked NAR hash without positions gives C++'s CA and path.
    let mut old = rewrite::RewritingSink::new(
        BTreeMap::from([(fh.clone(), vec![0u8; 32])]),
        ekabuild_nar::AnyHasher::new(HashAlgo::Sha256),
    );
    old.feed(&nar);
    old.flush();
    let old_hash = old.into_next().finish();
    assert_eq!(
        old_hash.to_string_as(HashFormat::Nix32, false),
        "01g1dzbyqzxlj89q25hjpak3zxj0wzp54x13npa7w8sc6mcl5iy1"
    );
    let old_path = env
        .dir
        .make_fixed_output_path(
            "selfref",
            ContentAddressMethod::NixArchive,
            &old_hash,
            &BTreeSet::new(),
            true,
        )
        .unwrap();
    assert_eq!(old_path, cpp);

    // The tree is byte-identical to C++'s, up to the hash part.
    let mut back = rewrite::RewritingSink::new(
        BTreeMap::from([(fh.clone(), cpp.hash_part().as_bytes().to_vec())]),
        Vec::new(),
    );
    back.feed(&nar);
    back.flush();
    let back = back.into_next();
    assert_eq!(back.len(), 1216);
    assert_eq!(
        Hash::compute(HashAlgo::Sha256, &back).to_string_as(HashFormat::Sri, true),
        "sha256-0lC/0xsYuyWl1BeiRQ173rA/8VfdG5uUmuhDc2lzwOw="
    );
    // Four self-references, at the same offsets in both.
    let mut masked = rewrite::MaskedHashSink::new(HashAlgo::Sha256, &fh);
    masked.tap(&nar);
    let (new_hash, n) = masked.finish();
    assert_eq!(n, 1216);
    assert_eq!(i.info.ca.as_ref().unwrap().hash, new_hash);
    assert_ne!(new_hash, old_hash);
    assert_eq!(
        fin,
        env.dir
            .make_fixed_output_path(
                "selfref",
                ContentAddressMethod::NixArchive,
                &new_hash,
                &BTreeSet::new(),
                true
            )
            .unwrap()
    );
    assert_eq!(
        (i.info.nar_hash.clone(), i.info.nar_size),
        nar_hash_of(&env.at(&fin))
    );
    assert_eq!(i.info.references, [fin.clone()].into_iter().collect());
    assert_eq!(
        std::fs::read_to_string(env.at(&fin).join("raw")).unwrap(),
        env.dir.display(&fin)
    );
    assert!(!env.at(&scratch).exists());
    assert_eq!(env.state(&fin), Some(PathState::Materialised));
}

/// A real fixed-output path from the local C++ store (read-only), if any:
/// its CA and our registration must give the same path. Skipped when no
/// suitable path exists.
#[test]
fn fixed_output_matches_local_store() {
    let Ok(rd) = std::fs::read_dir("/nix/store") else {
        return;
    };
    // `source` trees from `fetchFromGitHub` and friends are `fixed:r:sha256`.
    let mut cand: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "patch"))
        .take(50)
        .collect();
    cand.sort();
    for p in cand {
        let Ok(out) = std::process::Command::new("nix")
            .args(["path-info", "--offline", "--json"])
            .arg(&p)
            .output()
        else {
            return;
        };
        let j: serde_json::Value = match serde_json::from_slice(&out.stdout) {
            Ok(j) => j,
            Err(_) => continue,
        };
        let info = j
            .as_object()
            .and_then(|o| o.values().next().cloned())
            .or_else(|| j.as_array().and_then(|a| a.first().cloned()));
        let Some(ca) = info
            .as_ref()
            .and_then(|i| i["ca"].as_str())
            .map(str::to_owned)
        else {
            continue;
        };
        let Ok(ca) = ContentAddress::parse(&ca) else {
            continue;
        };
        if ca.method == ContentAddressMethod::Text {
            continue;
        }
        let env = Env::new();
        let real_path = env.dir.parse_path(&p.display().to_string()).unwrap();
        let name = real_path.name().to_owned();
        let scratch = real_path.clone();
        // Copy the tree (read-only source).
        let nar = ekabuild_nar::dump_path(&p, Vec::new()).unwrap();
        let tmpd = tempfile::tempdir_in(env.real()).unwrap();
        fsops::restore_nar(
            &nar[..],
            fsops::open_dir(tmpd.path()).unwrap().as_fd(),
            b"x",
        )
        .unwrap();
        fsops::move_path(&tmpd.path().join("x"), &env.at(&scratch)).unwrap();
        let drv = basic(
            &name,
            BTreeMap::from([("out".into(), DerivationOutput::CaFixed { ca: ca.clone() })]),
        );
        let r = Run::new(&env, drv, &[("out", &scratch)]).go().unwrap();
        assert_eq!(r.infos["out"].path, real_path, "{}", p.display());
        assert_eq!(r.infos["out"].info.ca.as_ref(), Some(&ca));
        eprintln!("checked against {}", p.display());
        return;
    }
}

#[test]
fn fixed_output_hash_mismatch_keeps_result() {
    let env = Env::new();
    let wanted = ContentAddress {
        method: ContentAddressMethod::Flat,
        hash: Hash::compute(HashAlgo::Sha256, b"expected"),
    };
    let fixed = ekabuild_core::derivation::ca_fixed_path(&env.dir, &wanted, "fod", "out").unwrap();
    std::fs::write(env.at(&fixed), b"actual").unwrap();
    let drv = basic(
        "fod",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::CaFixed { ca: wanted.clone() },
        )]),
    );
    let e = build_err(Run::new(&env, drv.clone(), &[("out", &fixed)]).go());
    assert_eq!(e.status, BuildFailureStatus::HashMismatch);
    let got = Hash::compute(HashAlgo::Sha256, b"actual");
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "hash mismatch in fixed-output derivation '{}':\n  specified: {}\n     got:    {}",
            env.dir.display(&drv_path()),
            wanted.hash.to_string_as(HashFormat::Sri, true),
            got.to_string_as(HashFormat::Sri, true)
        )
    );
    // Registered under its real CA path; the builder's original is gone.
    let real = ekabuild_core::derivation::ca_fixed_path(
        &env.dir,
        &ContentAddress {
            method: ContentAddressMethod::Flat,
            hash: got,
        },
        "fod",
        "out",
    )
    .unwrap();
    assert_eq!(env.state(&real), Some(PathState::Materialised));
    assert!(!env.at(&fixed).exists());

    // The right content registers at the fixed path, as a fresh copy.
    std::fs::write(env.at(&fixed), b"expected").unwrap();
    let r = Run::new(&env, drv, &[("out", &fixed)]).go().unwrap();
    assert_eq!(r.infos["out"].path, fixed);
    assert_eq!(env.state(&fixed), Some(PathState::Materialised));
}

#[test]
fn fixed_output_must_not_reference_paths_and_flat_must_be_a_file() {
    let env = Env::new();
    let input = sp(21, "dep");
    env.add_valid(&input, b"dep");
    let content = env.dir.display(&input);
    let ca = ContentAddress {
        method: ContentAddressMethod::NixArchive,
        hash: ekabuild_store::dump_digest(&{
            let p = env.tmp.path().join("probe");
            std::fs::write(&p, &content).unwrap();
            p
        })
        .unwrap()
        .hash,
    };
    let fixed = ekabuild_core::derivation::ca_fixed_path(&env.dir, &ca, "r", "out").unwrap();
    std::fs::write(env.at(&fixed), &content).unwrap();
    let drv = basic(
        "r",
        BTreeMap::from([("out".into(), DerivationOutput::CaFixed { ca })]),
    );
    let mut run = Run::new(&env, drv, &[("out", &fixed)]);
    run.inputs.insert(input.clone());
    let e = build_err(run.go());
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "fixed-output derivations must not reference store paths: '{}' references 1 distinct paths, e.g. '{}'",
            env.dir.display(&drv_path()),
            env.dir.display(&input)
        )
    );

    let scratch = sp(22, "flat");
    std::fs::create_dir(env.at(&scratch)).unwrap();
    let drv = basic(
        "flat",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::CaFloating {
                method: ContentAddressMethod::Flat,
                algo: HashAlgo::Sha256,
            },
        )]),
    );
    let e = build_err(Run::new(&env, drv, &[("out", &scratch)]).go());
    assert!(
        strip_ansi(&e.msg).ends_with(
            "should be a non-executable regular file since recursive hashing is not enabled (one of outputHashMode={flat,text} is true)"
        ),
        "{}",
        e.msg
    );
}

#[test]
fn git_floating_output() {
    let env = Env::new();
    let scratch = sp(23, "g");
    std::fs::create_dir(env.at(&scratch)).unwrap();
    std::fs::write(env.at(&scratch).join("a"), b"Hello World!\n").unwrap();
    let drv = basic(
        "g",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::CaFloating {
                method: ContentAddressMethod::Git,
                algo: HashAlgo::Sha1,
            },
        )]),
    );
    let r = Run::new(&env, drv, &[("out", &scratch)]).go().unwrap();
    let ca = r.infos["out"].info.ca.clone().unwrap();
    assert_eq!(
        ca.hash.to_string_as(HashFormat::Base16, false),
        "352ba23c5179cd4c17119a3ab7d0a95dc397b14d"
    );
}

#[test]
fn check_mode() {
    let env = Env::new();
    let out = sp(24, "chk");
    env.add_valid(&out, b"one");
    let scratch = sp(25, "chk");
    let drv = basic(
        "chk",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::InputAddressed { path: out.clone() },
        )]),
    );
    let initial = BTreeMap::from([(
        "out".to_owned(),
        InitialOutput {
            known: Some((out.clone(), true)),
        },
    )]);

    // Same result: no error; now ultimate; the scratch copy is gone.
    std::fs::write(env.at(&scratch), b"one").unwrap();
    let mut run = Run::new(&env, drv.clone(), &[("out", &scratch)]);
    run.mode = BuildMode::Check;
    run.initial = initial.clone();
    let r = run.go().unwrap();
    assert!(r.built_outputs.is_empty());
    assert!(
        env.store
            .path_record(&out)
            .unwrap()
            .unwrap()
            .info
            .info
            .ultimate
    );
    assert!(!env.at(&scratch).exists());

    // Different result without keep-failed.
    std::fs::write(env.at(&scratch), b"two").unwrap();
    let e = build_err(run.go());
    assert_eq!(e.status, BuildFailureStatus::NotDeterministic);
    assert!(e.is_non_deterministic);
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "derivation '{}' may not be deterministic: output \"{}\" differs",
            env.dir.display(&drv_path()),
            env.at(&out).display()
        )
    );

    // With keep-failed: kept as `<path>.check`.
    std::fs::write(env.at(&scratch), b"two").unwrap();
    run.keep_failed = true;
    let e = build_err(run.go());
    let check = PathBuf::from(format!("{}.check", env.at(&out).display()));
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "derivation '{}' may not be deterministic: output \"{}\" differs from \"{}\"",
            env.dir.display(&drv_path()),
            env.at(&out).display(),
            check.display()
        )
    );
    assert_eq!(std::fs::read(&check).unwrap(), b"two");
    assert_eq!(std::fs::read(env.at(&out)).unwrap(), b"one");
}

#[test]
fn already_valid_outputs_are_skipped() {
    let env = Env::new();
    let out = sp(26, "v");
    env.add_valid(&out, b"v");
    let drv = basic(
        "v",
        BTreeMap::from([(
            "out".into(),
            DerivationOutput::InputAddressed { path: out.clone() },
        )]),
    );
    let mut run = Run::new(&env, drv, &[("out", &out)]);
    run.initial.insert(
        "out".into(),
        InitialOutput {
            known: Some((out.clone(), true)),
        },
    );
    let r = run.go().unwrap();
    assert!(r.infos.is_empty());
}

// --- checkOutputs ---------------------------------------------------------

fn info(p: &StorePath, size: u64, refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = ValidPathInfo {
        path: p.clone(),
        info: UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash()),
    };
    i.info.nar_size = size;
    i.info.references = refs.iter().map(|r| (*r).clone()).collect();
    i
}

struct Fixture {
    dir: StoreDir,
    out: StorePath,
    dev: StorePath,
    lib: StorePath,
    libdep: StorePath,
    outputs: BTreeMap<String, ValidPathInfo>,
    drv_outputs: BTreeMap<String, DerivationOutput>,
}

/// `out` (100 bytes) → {out, dev, lib}; `dev` (10) → {}; `lib` (1000,
/// valid) → {libdep (5)}.
fn fixture() -> Fixture {
    let out = sp(30, "p");
    let dev = sp(31, "p-dev");
    let lib = sp(32, "lib");
    let libdep = sp(33, "libdep");
    let outputs = BTreeMap::from([
        ("out".to_owned(), info(&out, 100, &[&out, &dev, &lib])),
        ("dev".to_owned(), info(&dev, 10, &[])),
    ]);
    let drv_outputs = BTreeMap::from([
        (
            "out".to_owned(),
            DerivationOutput::InputAddressed { path: out.clone() },
        ),
        (
            "dev".to_owned(),
            DerivationOutput::InputAddressed { path: dev.clone() },
        ),
    ]);
    Fixture {
        dir: StoreDir::default(),
        out,
        dev,
        lib,
        libdep,
        outputs,
        drv_outputs,
    }
}

fn run_checks(f: &Fixture, spec: OutputChecksSpec<StorePath>) -> Result<(), String> {
    let (lib, libdep) = (f.lib.clone(), f.libdep.clone());
    let query = move |p: &StorePath| -> Result<Option<(u64, BTreeSet<StorePath>)>, RegisterError> {
        Ok(if *p == lib {
            Some((1000, [libdep.clone()].into_iter().collect()))
        } else if *p == libdep {
            Some((5, BTreeSet::new()))
        } else {
            None
        })
    };
    check_outputs(
        &f.dir,
        &drv_path(),
        "p",
        &f.drv_outputs,
        &spec,
        &f.outputs,
        &query,
    )
    .map_err(|e| strip_ansi(&e.to_string()))
}

fn all(c: OutputChecks<StorePath>) -> OutputChecksSpec<StorePath> {
    OutputChecksSpec::ForAllOutputs(c)
}

#[test]
fn output_checks_sizes() {
    let f = fixture();
    let d = |p: &StorePath| f.dir.display(p);
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                max_size: Some(50),
                ..Default::default()
            })
        ),
        Err(format!(
            "path '{}' is too large at 100 bytes; limit is 50 bytes",
            d(&f.out)
        ))
    );
    // Name order: `dev` (10 bytes) passes, `out` fails.
    assert!(
        run_checks(
            &f,
            all(OutputChecks {
                max_size: Some(100),
                ..Default::default()
            })
        )
        .is_ok()
    );
    // Closure of out: 100 + 10 + 1000 + 5.
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                max_closure_size: Some(1000),
                ..Default::default()
            })
        ),
        Err(format!(
            "closure of path '{}' is too large at 1115 bytes; limit is 1000 bytes",
            d(&f.out)
        ))
    );
    assert!(
        run_checks(
            &f,
            all(OutputChecks {
                max_closure_size: Some(1115),
                ..Default::default()
            })
        )
        .is_ok()
    );
}

#[test]
fn output_checks_references() {
    let f = fixture();
    let d = |p: &StorePath| f.dir.display(p);
    let set = |v: Vec<DrvRef<StorePath>>| v.into_iter().collect::<BTreeSet<_>>();
    let name = |s: &str| DrvRef::OutputName(s.to_owned());
    let input = |p: &StorePath| DrvRef::Input(p.clone());

    // allowedReferences: `out` may refer to itself and `dev`, not `lib`.
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                allowed_references: Some(set(vec![name("out"), name("dev")])),
                ..Default::default()
            })
        ),
        Err(format!(
            "output '{}' is not allowed to refer to the following paths:\n  {}",
            d(&f.out),
            d(&f.lib)
        ))
    );
    // allowedRequisites: the closure also has `libdep`.
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                allowed_requisites: Some(set(vec![name("out"), name("dev"), input(&f.lib)])),
                ..Default::default()
            })
        ),
        Err(format!(
            "output '{}' is not allowed to refer to the following paths:\n  {}",
            d(&f.out),
            d(&f.libdep)
        ))
    );
    // ignoreSelfRefs (legacy form) drops the self-reference from requisites.
    assert!(
        run_checks(
            &f,
            all(OutputChecks {
                ignore_self_refs: true,
                allowed_requisites: Some(set(vec![name("dev"), input(&f.lib), input(&f.libdep)])),
                ..Default::default()
            })
        )
        .is_ok()
    );
    // disallowedReferences / disallowedRequisites.
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                disallowed_references: set(vec![input(&f.lib), input(&f.libdep)]),
                ..Default::default()
            })
        ),
        Err(format!(
            "output '{}' is not allowed to refer to the following paths:\n  {}",
            d(&f.out),
            d(&f.lib)
        ))
    );
    assert!(
        run_checks(
            &f,
            all(OutputChecks {
                disallowed_references: set(vec![input(&f.libdep)]),
                ..Default::default()
            })
        )
        .is_ok()
    );
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                disallowed_requisites: set(vec![input(&f.libdep)]),
                ..Default::default()
            })
        ),
        Err(format!(
            "output '{}' is not allowed to refer to the following paths:\n  {}",
            d(&f.out),
            d(&f.libdep)
        ))
    );
    // Unknown output name in a check.
    assert_eq!(
        run_checks(
            &f,
            all(OutputChecks {
                allowed_references: Some(set(vec![name("bin")])),
                ..Default::default()
            })
        ),
        Err(format!(
            "derivation '{}' output check for 'dev' contains output name 'bin', but this is not a valid output of this derivation. (Valid outputs are [dev, out].)",
            d(&drv_path())
        ))
    );
    // Structured form: per output; `dev` unconstrained, `out` checked.
    let per = OutputChecksSpec::PerOutput(BTreeMap::from([(
        "out".to_owned(),
        OutputChecks {
            allowed_references: Some(BTreeSet::new()),
            ..Default::default()
        },
    )]));
    let mut bad = [f.out.clone(), f.dev.clone(), f.lib.clone()];
    bad.sort();
    let list: String = bad.iter().map(|p| format!("\n  {}", d(p))).collect();
    assert_eq!(
        run_checks(&f, per),
        Err(format!(
            "output '{}' is not allowed to refer to the following paths:{list}",
            d(&f.out)
        ))
    );
}

#[test]
fn output_checks_names_and_ca() {
    let f = fixture();
    let mut f2 = fixture();
    f2.outputs
        .insert("bin".into(), info(&sp(34, "p-bin"), 1, &[]));
    assert_eq!(
        run_checks(&f2, all(OutputChecks::default())),
        Err(format!(
            "builder for '{}' submitted unknown output 'bin' (Valid outputs are [bin, dev, out])",
            f.dir.display(&drv_path())
        ))
    );
    let mut f3 = fixture();
    f3.outputs
        .insert("dev".into(), info(&sp(31, "wrong"), 1, &[]));
    assert_eq!(
        run_checks(&f3, all(OutputChecks::default())),
        Err(format!(
            "derivation '{}' output 'dev' (at '{}') was named 'wrong', expected 'p-dev'",
            f.dir.display(&drv_path()),
            f.dir.display(&sp(31, "wrong"))
        ))
    );

    let floating = DerivationOutput::CaFloating {
        method: ContentAddressMethod::NixArchive,
        algo: HashAlgo::Sha256,
    };
    let mut i = info(&f.out, 1, &[]);
    let e = check_ca_output(&f.dir, &drv_path(), &floating, &i, "out").unwrap_err();
    assert_eq!(
        strip_ansi(&e.msg),
        format!(
            "floating content-addressing derivation '{}' output 'out' (at '{}') was not content-addressed",
            f.dir.display(&drv_path()),
            f.dir.display(&f.out)
        )
    );
    i.info.ca = Some(ContentAddress {
        method: ContentAddressMethod::Flat,
        hash: Hash::compute(HashAlgo::Sha256, b""),
    });
    let e = check_ca_output(&f.dir, &drv_path(), &floating, &i, "out").unwrap_err();
    assert!(
        strip_ansi(&e.msg).ends_with("was hashed with method 'flat', expected 'nar'"),
        "{}",
        e.msg
    );
    i.info.ca = Some(ContentAddress {
        method: ContentAddressMethod::NixArchive,
        hash: Hash::compute(HashAlgo::Sha1, b""),
    });
    let e = check_ca_output(&f.dir, &drv_path(), &floating, &i, "out").unwrap_err();
    assert!(
        strip_ansi(&e.msg).ends_with("was hashed with algorithm 'sha1', expected 'sha256'"),
        "{}",
        e.msg
    );
}

#[test]
fn topo_sort_matches_upstream() {
    let items: BTreeSet<String> = ["a", "b", "c"].iter().map(|s| (*s).to_owned()).collect();
    // a → b → c: dependencies first.
    let edges = |n: &str| -> BTreeSet<String> {
        match n {
            "a" => ["b".to_owned(), "a".to_owned()].into_iter().collect(),
            "b" => ["c".to_owned()].into_iter().collect(),
            _ => BTreeSet::new(),
        }
    };
    assert_eq!(topo_sort(&items, &edges).unwrap(), ["c", "b", "a"]);
    let cyc = |n: &str| -> BTreeSet<String> {
        match n {
            "a" => ["b".to_owned()].into_iter().collect(),
            "b" => ["a".to_owned()].into_iter().collect(),
            _ => BTreeSet::new(),
        }
    };
    assert_eq!(
        topo_sort(&items, &cyc).unwrap_err(),
        ("a".to_owned(), "b".to_owned())
    );
}
