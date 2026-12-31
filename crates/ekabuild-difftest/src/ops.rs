//! Random operation sequences, C++ daemon vs ekabuildd
//! (research/conformance-testing.md §2.4 item 5(b)).
//!
//! A proptest strategy generates sequences of worker operations a client
//! can legitimately send: adding small generated store objects
//! (`AddToStore`, `AddTextToStore`, `AddToStoreNar`, `AddMultipleToStore`),
//! queries, temporary, indirect and permanent roots, `CollectGarbage`,
//! `OptimiseStore`, `VerifyStore`, `AddSignatures`, `QueryMissing`, and
//! builds of trivial fixed-output derivations. Paths are referred to by a
//! [`Sel`]: an index into the paths the client has added so far (a small
//! model kept on the client side, so most operations hit existing paths), or
//! a path that is never valid.
//!
//! Each case is planned once ([`plan`]: the concrete requests, payloads and
//! client-side steps such as creating an indirect root's symlink), then run
//! on each backend in turn on a fresh store at the same path (as the
//! derivation difftest, [`crate::run_backend`]), and the normalised outcomes
//! are compared step by step. Compared: whether each step succeeded, failed
//! with the connection kept (a recoverable `STDERR_ERROR`) or lost it, and
//! the normalised response (path infos without registration times, build
//! results as [`record::ResultRecord`], temporary and runtime root names
//! without PIDs). Error messages are compared only with `exact_errors`;
//! otherwise differences are listed as notes.
//!
//! On a divergence proptest shrinks the sequence; the minimal one is
//! printed as JSON that `--replay` runs again. Further divergences with
//! the same signature (operation and kind of difference) are then ignored
//! and the search continues with the next seed, so one run reports several
//! distinct divergences.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::derived_path::{DerivedPath, OutputsSpec};
use ekabuild_core::hash::{Hash, HashAlgo, HashFormat};
use ekabuild_core::path_info::{UnkeyedValidPathInfo, ValidPathInfo};
use ekabuild_core::signature::Signature;
use ekabuild_core::store_path::{HASH_BYTES, StoreDir, StorePath, compress_hash};
use ekabuild_wire::daemon::{
    AddMultipleToStoreRequest, AddPermRootRequest, AddSignaturesRequest, AddTextToStoreRequest,
    AddToStoreNarRequest, AddToStoreRequest, BuildPathsRequest, DumpFormat, GcOptions, GcPaths,
    QueryValidPathsRequest, Request, Response, VerifyStoreRequest,
};
use ekabuild_wire::worker::{BuildMode, GcAction};
use ekabuild_wire::{WireContext, WorkerVersion};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner};
use serde::{Deserialize, Serialize};

use crate::backend::{Backend, Daemon, RunDir, Tools};
use crate::client::{Client, Stderr, probe_settings};
use crate::{Error, record};

// ---------------------------------------------------------------------------
// Generated operations
// ---------------------------------------------------------------------------

/// A path the client knows: index (modulo) into the paths added so far, one
/// past the end being a path that is never valid.
pub type Sel = u8;

/// A small file system object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Tree {
    File { executable: bool, contents: String },
    Symlink { target: String },
    Dir { entries: BTreeMap<String, Tree> },
}

/// `AddToStore`'s content-address method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Method {
    Text,
    Flat,
    Nar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Algo {
    Sha256,
    Sha1,
    Sha512,
    Md5,
}

impl Algo {
    fn hash_algo(self) -> HashAlgo {
        match self {
            Self::Sha256 => HashAlgo::Sha256,
            Self::Sha1 => HashAlgo::Sha1,
            Self::Sha512 => HashAlgo::Sha512,
            Self::Md5 => HashAlgo::Md5,
        }
    }
}

/// One path of `AddToStoreNar` / `AddMultipleToStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NarItem {
    pub name: String,
    pub content: Tree,
    pub refs: Vec<Sel>,
    /// Content-addressed (`fixed:r:sha256`); otherwise an arbitrary
    /// input-addressed-looking path.
    pub ca: bool,
    /// Carry a (bogus) signature.
    pub sig: bool,
    /// Send a wrong NAR hash.
    pub corrupt: bool,
    /// A deriver among the known derivations, if any.
    pub deriver: Option<Sel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GcKind {
    ReturnLive,
    ReturnDead,
    DeleteDead,
    DeleteSpecific,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BuildKind {
    /// Writes the declared content.
    Ok,
    /// Declares a hash the output does not have.
    WrongHash,
    /// The builder exits 1.
    Fail,
}

/// One generated operation (some are several protocol steps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase", tag = "op")]
pub enum Op {
    AddToStore {
        name: String,
        method: Method,
        algo: Algo,
        content: Tree,
        refs: Vec<Sel>,
    },
    AddTextToStore {
        name: String,
        text: String,
        refs: Vec<Sel>,
    },
    AddToStoreNar {
        item: NarItem,
        dont_check_sigs: bool,
    },
    AddMultipleToStore {
        items: Vec<NarItem>,
        dont_check_sigs: bool,
    },
    QueryPathInfo {
        path: Sel,
    },
    IsValidPath {
        path: Sel,
    },
    QueryValidPaths {
        paths: Vec<Sel>,
    },
    QueryReferrers {
        path: Sel,
    },
    QueryDeriver {
        path: Sel,
    },
    QueryPathFromHashPart {
        path: Sel,
    },
    QueryAllValidPaths,
    EnsurePath {
        path: Sel,
    },
    AddTempRoot {
        path: Sel,
    },
    /// Client-side symlink `roots/ind-<slot>`, then `AddIndirectRoot`.
    AddIndirectRoot {
        path: Sel,
        slot: u8,
    },
    /// `AddPermRoot` at `roots/perm-<slot>`.
    AddPermRoot {
        path: Sel,
        slot: u8,
    },
    /// The client deletes a root link (`perm-` or `ind-`).
    RemoveRoot {
        slot: u8,
        perm: bool,
    },
    FindRoots,
    CollectGarbage {
        action: GcKind,
        paths: Vec<Sel>,
        ignore_liveness: bool,
        max_freed: u64,
    },
    OptimiseStore,
    VerifyStore {
        check_contents: bool,
    },
    AddSignatures {
        path: Sel,
        keys: Vec<u8>,
    },
    QueryMissing {
        paths: Vec<Sel>,
        drvs: Vec<Sel>,
    },
    /// `AddTextToStore` of a fixed-output `.drv`, then
    /// `BuildPathsWithResults` of it.
    Build {
        name: String,
        word: String,
        kind: BuildKind,
    },
    /// `BuildPathsWithResults` of a known `.drv` again.
    BuildExisting {
        drv: Sel,
        check: bool,
    },
    /// Close the connection (dropping its temporary roots) and open another.
    Reconnect,
}

const NAMES: &[&str] = &["foo", "bar", "a-1", "x.y", "foo", "z_"];
const BUILD_NAMES: &[&str] = &["b", "built", "out-1"];
const WORDS: &[&str] = &["", "hello", "hello", "abc", "0", "world"];
const ENTRY_NAMES: &[&str] = &["a", "b", "bin", "lib"];
const LINK_TARGETS: &[&str] = &["a", "../b", "/nonexistent"];

fn name() -> impl Strategy<Value = String> {
    prop::sample::select(NAMES).prop_map(str::to_owned)
}

fn word() -> impl Strategy<Value = String> {
    prop::sample::select(WORDS).prop_map(str::to_owned)
}

fn leaf() -> impl Strategy<Value = Tree> {
    prop_oneof![
        4 => (prop::bool::weighted(0.2), word())
            .prop_map(|(executable, contents)| Tree::File { executable, contents }),
        1 => prop::sample::select(LINK_TARGETS)
            .prop_map(|t| Tree::Symlink { target: t.to_owned() }),
    ]
}

fn tree() -> impl Strategy<Value = Tree> {
    prop_oneof![
        3 => leaf(),
        1 => prop::collection::btree_map(
            prop::sample::select(ENTRY_NAMES).prop_map(str::to_owned),
            leaf(),
            0..3,
        )
        .prop_map(|entries| Tree::Dir { entries }),
    ]
}

fn sels(max: usize) -> impl Strategy<Value = Vec<Sel>> {
    prop::collection::vec(any::<Sel>(), 0..=max)
}

fn nar_item() -> impl Strategy<Value = NarItem> {
    (
        name(),
        tree(),
        sels(2),
        prop::bool::weighted(0.6),
        prop::bool::weighted(0.2),
        prop::bool::weighted(0.1),
        prop::option::weighted(0.2, any::<Sel>()),
    )
        .prop_map(|(name, content, refs, ca, sig, corrupt, deriver)| NarItem {
            name,
            content,
            refs,
            ca,
            sig,
            corrupt,
            deriver,
        })
}

fn adds() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (
            name(),
            prop::sample::select(&[Method::Nar, Method::Flat, Method::Text][..]),
            prop::sample::select(&[Algo::Sha256, Algo::Sha256, Algo::Sha1, Algo::Sha512, Algo::Md5][..]),
            tree(),
            sels(2),
        )
            .prop_map(|(name, method, algo, content, refs)| Op::AddToStore {
                name,
                method,
                algo,
                content,
                refs,
            }),
        2 => (name(), word(), sels(2))
            .prop_map(|(name, text, refs)| Op::AddTextToStore { name, text, refs }),
        2 => (nar_item(), prop::bool::weighted(0.7))
            .prop_map(|(item, dont_check_sigs)| Op::AddToStoreNar { item, dont_check_sigs }),
        1 => (prop::collection::vec(nar_item(), 0..4), prop::bool::weighted(0.7))
            .prop_map(|(items, dont_check_sigs)| Op::AddMultipleToStore { items, dont_check_sigs }),
    ]
}

fn queries() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => any::<Sel>().prop_map(|path| Op::QueryPathInfo { path }),
        2 => any::<Sel>().prop_map(|path| Op::IsValidPath { path }),
        1 => sels(3).prop_map(|paths| Op::QueryValidPaths { paths }),
        2 => any::<Sel>().prop_map(|path| Op::QueryReferrers { path }),
        1 => any::<Sel>().prop_map(|path| Op::QueryDeriver { path }),
        1 => any::<Sel>().prop_map(|path| Op::QueryPathFromHashPart { path }),
        1 => Just(Op::QueryAllValidPaths),
        1 => any::<Sel>().prop_map(|path| Op::EnsurePath { path }),
        1 => (sels(2), sels(1)).prop_map(|(paths, drvs)| Op::QueryMissing { paths, drvs }),
    ]
}

fn roots() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => any::<Sel>().prop_map(|path| Op::AddTempRoot { path }),
        2 => (any::<Sel>(), 0..3u8).prop_map(|(path, slot)| Op::AddIndirectRoot { path, slot }),
        2 => (any::<Sel>(), 0..3u8).prop_map(|(path, slot)| Op::AddPermRoot { path, slot }),
        1 => (0..3u8, any::<bool>()).prop_map(|(slot, perm)| Op::RemoveRoot { slot, perm }),
        1 => Just(Op::FindRoots),
        1 => Just(Op::Reconnect),
    ]
}

fn maintenance() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (
            prop::sample::select(&[
                GcKind::DeleteDead,
                GcKind::DeleteDead,
                GcKind::ReturnDead,
                GcKind::ReturnLive,
                GcKind::DeleteSpecific,
                GcKind::DeleteSpecific,
            ][..]),
            sels(2),
            prop::bool::weighted(0.05),
            prop::sample::select(&[u64::MAX, u64::MAX, u64::MAX, 1, 200][..]),
        )
            .prop_map(|(action, paths, ignore_liveness, max_freed)| Op::CollectGarbage {
                action,
                paths,
                ignore_liveness,
                max_freed,
            }),
        1 => Just(Op::OptimiseStore),
        1 => any::<bool>().prop_map(|check_contents| Op::VerifyStore { check_contents }),
        2 => (any::<Sel>(), prop::collection::vec(0..3u8, 0..3))
            .prop_map(|(path, keys)| Op::AddSignatures { path, keys }),
    ]
}

fn builds() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (
            prop::sample::select(BUILD_NAMES).prop_map(str::to_owned),
            word(),
            prop::sample::select(&[BuildKind::Ok, BuildKind::Ok, BuildKind::Ok, BuildKind::WrongHash, BuildKind::Fail][..]),
        )
            .prop_map(|(name, word, kind)| Op::Build { name, word, kind }),
        1 => (any::<Sel>(), prop::bool::weighted(0.3))
            .prop_map(|(drv, check)| Op::BuildExisting { drv, check }),
    ]
}

/// One operation; without `with_builds`, never a build.
pub fn op(with_builds: bool) -> BoxedStrategy<Op> {
    if with_builds {
        prop_oneof![
            8 => adds(),
            7 => queries(),
            5 => roots(),
            4 => maintenance(),
            3 => builds(),
        ]
        .boxed()
    } else {
        prop_oneof![
            8 => adds(),
            7 => queries(),
            5 => roots(),
            4 => maintenance(),
        ]
        .boxed()
    }
}

/// A sequence of 1 to `max_ops` operations.
pub fn sequence(max_ops: usize, with_builds: bool) -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(op(with_builds), 1..=max_ops.max(1))
}

// ---------------------------------------------------------------------------
// Planning: operations to concrete protocol steps
// ---------------------------------------------------------------------------

/// What one step does.
#[derive(Debug, Clone)]
pub enum Action {
    /// A request and, for uploads, its framed payload.
    Request {
        req: Request,
        payload: Option<Vec<u8>>,
    },
    /// Create (or replace) a symlink, as `nix-store --add-root --indirect`
    /// does before `AddIndirectRoot`.
    Symlink { link: PathBuf, target: String },
    /// Remove a root link.
    Unlink(PathBuf),
    /// Close the connection and open another.
    Reconnect,
}

/// One protocol (or client-side) step of a planned case.
#[derive(Debug, Clone)]
pub struct Step {
    /// Index of the generated [`Op`].
    pub op: usize,
    pub desc: String,
    pub action: Action,
}

impl Step {
    /// The name used in divergence signatures.
    pub fn kind(&self) -> String {
        match &self.action {
            Action::Request { req, .. } => format!("{:?}", req.op()),
            Action::Symlink { .. } => "symlink".into(),
            Action::Unlink(_) => "unlink".into(),
            Action::Reconnect => "reconnect".into(),
        }
    }
}

/// The client's view of the store: paths it added (whether or not still
/// valid) and the derivations among them.
struct Model<'a> {
    store_dir: &'a StoreDir,
    shell: Option<&'a Path>,
    known: Vec<StorePath>,
    drvs: Vec<StorePath>,
    never: StorePath,
}

impl Model<'_> {
    fn sel(&self, s: Sel) -> StorePath {
        let n = self.known.len();
        let i = usize::from(s) % (n + 1);
        self.known.get(i).unwrap_or(&self.never).clone()
    }

    fn sels(&self, v: &[Sel]) -> BTreeSet<StorePath> {
        v.iter().map(|s| self.sel(*s)).collect()
    }

    fn drv(&self, s: Sel) -> Option<StorePath> {
        if self.drvs.is_empty() {
            return None;
        }
        Some(self.drvs[usize::from(s) % self.drvs.len()].clone())
    }

    fn add(&mut self, p: StorePath) {
        if !self.known.contains(&p) {
            self.known.push(p);
        }
    }

    fn show(&self, p: &StorePath) -> String {
        p.to_string()
    }

    fn show_set(&self, s: &BTreeSet<StorePath>) -> String {
        let v: Vec<String> = s.iter().map(|p| self.show(p)).collect();
        format!("[{}]", v.join(", "))
    }
}

/// The never-valid path [`Sel`]s can resolve to.
pub fn never_valid() -> Result<StorePath, Error> {
    StorePath::from_base_name("00000000000000000000000000000000-never-valid")
        .map_err(|e| Error::new(format!("never-valid path: {e}")))
}

/// The NAR serialisation of `t`.
pub fn nar(t: &Tree) -> Result<Vec<u8>, Error> {
    fn node(w: &mut ekabuild_nar::NarWriter<Vec<u8>>, t: &Tree) -> Result<(), Error> {
        use std::io::Write;
        let e = |e: ekabuild_nar::NarError| Error::new(format!("NAR: {e}"));
        match t {
            Tree::File {
                executable,
                contents,
            } => {
                w.file(*executable, contents.len() as u64).map_err(e)?;
                w.write_all(contents.as_bytes())
                    .map_err(|e| Error::new(format!("NAR: {e}")))?;
            }
            Tree::Symlink { target } => w.symlink(target.as_bytes()).map_err(e)?,
            Tree::Dir { entries } => {
                w.directory().map_err(e)?;
                for (name, child) in entries {
                    w.entry(name.as_bytes()).map_err(e)?;
                    node(w, child)?;
                }
                w.end_directory().map_err(e)?;
            }
        }
        Ok(())
    }
    let mut w =
        ekabuild_nar::NarWriter::new(Vec::new()).map_err(|e| Error::new(format!("NAR: {e}")))?;
    node(&mut w, t)?;
    w.finish().map_err(|e| Error::new(format!("NAR: {e}")))
}

fn sha256(data: &[u8]) -> Hash {
    Hash::compute(HashAlgo::Sha256, data)
}

/// An arbitrary input-addressed-looking path for `name`, from `seed`.
fn ia_path(name: &str, seed: &[u8]) -> Result<StorePath, Error> {
    let mut data = b"ekabuild-difftest-ops:".to_vec();
    data.extend_from_slice(name.as_bytes());
    data.push(0);
    data.extend_from_slice(seed);
    let digest = compress_hash(sha256(&data).digest(), HASH_BYTES);
    let mut h = [0u8; HASH_BYTES];
    h.copy_from_slice(&digest);
    StorePath::from_parts(&h, name).map_err(|e| Error::new(format!("'{name}': {e}")))
}

fn sig(key: u8, payload: &[u8]) -> Signature {
    let mut sig = sha256(payload).digest().to_vec();
    sig.extend_from_slice(sha256(&sig).digest());
    Signature {
        key_name: format!("ekb-ops-{key}"),
        sig,
    }
}

/// The path info and NAR of an `AddToStoreNar` item.
fn nar_info(m: &mut Model<'_>, it: &NarItem) -> Result<(ValidPathInfo, Vec<u8>), Error> {
    let nar = nar(&it.content)?;
    let nar_hash = sha256(&nar);
    let refs = m.sels(&it.refs);
    let ca = if it.ca {
        ValidPathInfo::make_from_ca(
            m.store_dir,
            &it.name,
            ContentAddressMethod::NixArchive,
            nar_hash.clone(),
            refs.clone(),
            false,
            nar_hash.clone(),
        )
        .ok()
    } else {
        None
    };
    let mut info = match ca {
        Some(i) => i,
        None => {
            let mut info = UnkeyedValidPathInfo::new(nar_hash.clone());
            info.references = refs;
            ValidPathInfo {
                path: ia_path(&it.name, &nar)?,
                info,
            }
        }
    };
    info.info.nar_size = nar.len() as u64;
    info.info.deriver = it.deriver.and_then(|d| m.drv(d));
    if it.sig {
        info.info
            .sigs
            .insert(sig(0, info.path.base_name().as_bytes()));
    }
    if it.corrupt {
        let mut other = nar.clone();
        other.push(b'!');
        info.info.nar_hash = sha256(&other);
    }
    m.add(info.path.clone());
    Ok((info, nar))
}

fn describe_info(m: &Model<'_>, info: &ValidPathInfo) -> String {
    format!(
        "{} refs={} ca={} deriver={} sigs={} narHash={}",
        info.path,
        m.show_set(&info.info.references),
        info.info.ca.as_ref().map_or("-".into(), |c| c.to_string()),
        info.info
            .deriver
            .as_ref()
            .map_or("-".into(), |d| d.to_string()),
        info.info.sigs.len(),
        info.info.nar_hash.to_string_as(HashFormat::Sri, true),
    )
}

/// Escapes an ATerm string (`nix:src/libstore/derivations.cc`
/// `printString`).
fn aterm_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The system string of builds (`nix:src/libutil/config-global.cc`
/// `SYSTEM`, e.g. `x86_64-linux`).
fn system() -> String {
    format!("{}-linux", std::env::consts::ARCH)
}

/// Turns generated operations into concrete steps. Deterministic: both
/// backends run the same steps.
pub fn plan(
    ops: &[Op],
    store_dir: &StoreDir,
    roots: &Path,
    shell: Option<&Path>,
) -> Result<Vec<Step>, Error> {
    let mut m = Model {
        store_dir,
        shell,
        known: Vec::new(),
        drvs: Vec::new(),
        never: never_valid()?,
    };
    let mut steps = Vec::new();
    for (i, o) in ops.iter().enumerate() {
        let mut push = |desc: String, action: Action| {
            steps.push(Step {
                op: i,
                desc,
                action,
            });
        };
        let req = |req: Request| Action::Request { req, payload: None };
        match o {
            Op::AddToStore {
                name,
                method,
                algo,
                content,
                refs,
            } => {
                // A client only sends flat dumps of regular files, and
                // text with SHA-256 (`addTextToStore`).
                let (method, bytes, dump) = match (method, content) {
                    (Method::Flat | Method::Text, Tree::File { contents, .. }) => {
                        let cam = if *method == Method::Text {
                            ContentAddressMethod::Text
                        } else {
                            ContentAddressMethod::Flat
                        };
                        (cam, contents.as_bytes().to_vec(), DumpFormat::Flat)
                    }
                    _ => (
                        ContentAddressMethod::NixArchive,
                        nar(content)?,
                        DumpFormat::Nar,
                    ),
                };
                let algo = if method == ContentAddressMethod::Text {
                    HashAlgo::Sha256
                } else {
                    algo.hash_algo()
                };
                let refs = m.sels(refs);
                let hash = Hash::compute(algo, &bytes);
                let expect = store_dir.make_fixed_output_path(name, method, &hash, &refs, false);
                let desc = format!(
                    "AddToStore {name} {} refs={} -> {}",
                    method.render_with_algo(algo),
                    m.show_set(&refs),
                    expect
                        .as_ref()
                        .map_or_else(|e| format!("(no path: {e})"), |p| p.to_string())
                );
                if let Ok(p) = expect {
                    m.add(p);
                }
                push(
                    desc,
                    Action::Request {
                        req: Request::AddToStore(AddToStoreRequest {
                            name: name.clone(),
                            method,
                            hash_algo: algo,
                            references: refs,
                            repair: false,
                            dump,
                            provenance: None,
                        }),
                        payload: Some(bytes),
                    },
                );
            }
            Op::AddTextToStore { name, text, refs } => {
                let refs = m.sels(refs);
                let expect = store_dir.make_text_path(name, &sha256(text.as_bytes()), &refs, false);
                let desc = format!(
                    "AddTextToStore {name} {text:?} refs={} -> {}",
                    m.show_set(&refs),
                    expect
                        .as_ref()
                        .map_or_else(|e| format!("(no path: {e})"), |p| p.to_string())
                );
                if let Ok(p) = expect {
                    m.add(p);
                }
                push(
                    desc,
                    req(Request::AddTextToStore(AddTextToStoreRequest {
                        name: name.clone(),
                        text: text.clone(),
                        references: refs,
                    })),
                );
            }
            Op::AddToStoreNar {
                item,
                dont_check_sigs,
            } => {
                let (info, nar) = nar_info(&mut m, item)?;
                push(
                    format!(
                        "AddToStoreNar {} dontCheckSigs={dont_check_sigs}{}",
                        describe_info(&m, &info),
                        if item.corrupt { " (wrong narHash)" } else { "" }
                    ),
                    Action::Request {
                        req: Request::AddToStoreNar(AddToStoreNarRequest {
                            info,
                            repair: false,
                            dont_check_sigs: *dont_check_sigs,
                        }),
                        payload: Some(nar),
                    },
                );
            }
            Op::AddMultipleToStore {
                items,
                dont_check_sigs,
            } => {
                // Path infos inside the stream are encoded at 1.16
                // (`remote-store.cc` `addMultipleToStore`).
                let ctx16 = WireContext::worker(WorkerVersion::new(1, 16))
                    .with_store_dir(store_dir.clone());
                let mut body = Vec::new();
                ekabuild_wire::primitives::write_u64(&mut body, items.len() as u64)?;
                let mut descs = Vec::new();
                for it in items {
                    let (info, nar) = nar_info(&mut m, it)?;
                    descs.push(describe_info(&m, &info));
                    body.extend(ctx16.encode_to_vec(&info)?);
                    body.extend(nar);
                }
                push(
                    format!(
                        "AddMultipleToStore dontCheckSigs={dont_check_sigs} [{}]",
                        descs.join("; ")
                    ),
                    Action::Request {
                        req: Request::AddMultipleToStore(AddMultipleToStoreRequest {
                            repair: false,
                            dont_check_sigs: *dont_check_sigs,
                        }),
                        payload: Some(body),
                    },
                );
            }
            Op::QueryPathInfo { path } => {
                let p = m.sel(*path);
                push(format!("QueryPathInfo {p}"), req(Request::QueryPathInfo(p)));
            }
            Op::IsValidPath { path } => {
                let p = m.sel(*path);
                push(format!("IsValidPath {p}"), req(Request::IsValidPath(p)));
            }
            Op::QueryValidPaths { paths } => {
                let ps = m.sels(paths);
                push(
                    format!("QueryValidPaths {}", m.show_set(&ps)),
                    req(Request::QueryValidPaths(QueryValidPathsRequest {
                        paths: ps,
                        substitute: false,
                    })),
                );
            }
            Op::QueryReferrers { path } => {
                let p = m.sel(*path);
                push(
                    format!("QueryReferrers {p}"),
                    req(Request::QueryReferrers(p)),
                );
            }
            Op::QueryDeriver { path } => {
                let p = m.sel(*path);
                push(format!("QueryDeriver {p}"), req(Request::QueryDeriver(p)));
            }
            Op::QueryPathFromHashPart { path } => {
                let p = m.sel(*path);
                push(
                    format!("QueryPathFromHashPart {}", p.hash_part()),
                    req(Request::QueryPathFromHashPart(p.hash_part().to_owned())),
                );
            }
            Op::QueryAllValidPaths => {
                push(
                    "QueryAllValidPaths".into(),
                    req(Request::QueryAllValidPaths),
                );
            }
            Op::EnsurePath { path } => {
                let p = m.sel(*path);
                push(format!("EnsurePath {p}"), req(Request::EnsurePath(p)));
            }
            Op::AddTempRoot { path } => {
                let p = m.sel(*path);
                push(format!("AddTempRoot {p}"), req(Request::AddTempRoot(p)));
            }
            Op::AddIndirectRoot { path, slot } => {
                let p = m.sel(*path);
                let link = roots.join(format!("ind-{slot}"));
                push(
                    format!("symlink roots/ind-{slot} -> {p}"),
                    Action::Symlink {
                        link: link.clone(),
                        target: store_dir.display(&p),
                    },
                );
                push(
                    format!("AddIndirectRoot roots/ind-{slot}"),
                    req(Request::AddIndirectRoot(
                        link.to_string_lossy().into_owned(),
                    )),
                );
            }
            Op::AddPermRoot { path, slot } => {
                let p = m.sel(*path);
                let link = roots.join(format!("perm-{slot}"));
                push(
                    format!("AddPermRoot {p} roots/perm-{slot}"),
                    req(Request::AddPermRoot(AddPermRootRequest {
                        path: p,
                        gc_root: link.to_string_lossy().into_owned(),
                    })),
                );
            }
            Op::RemoveRoot { slot, perm } => {
                let name = format!("{}-{slot}", if *perm { "perm" } else { "ind" });
                push(
                    format!("rm roots/{name}"),
                    Action::Unlink(roots.join(&name)),
                );
            }
            Op::FindRoots => push("FindRoots".into(), req(Request::FindRoots)),
            Op::CollectGarbage {
                action,
                paths,
                ignore_liveness,
                max_freed,
            } => {
                let (action, gc_paths, desc_paths) = match action {
                    GcKind::DeleteSpecific => {
                        let ps = m.sels(paths);
                        let d = m.show_set(&ps);
                        (
                            GcAction::DeleteSpecific,
                            GcPaths::Specific {
                                paths: ps,
                                delete_referrers: false,
                            },
                            d,
                        )
                    }
                    GcKind::ReturnLive => (GcAction::ReturnLive, GcPaths::WholeStore, "*".into()),
                    GcKind::ReturnDead => (GcAction::ReturnDead, GcPaths::WholeStore, "*".into()),
                    GcKind::DeleteDead => (GcAction::DeleteDead, GcPaths::WholeStore, "*".into()),
                };
                push(
                    format!(
                        "CollectGarbage {action:?} {desc_paths} ignoreLiveness={ignore_liveness} maxFreed={}",
                        if *max_freed == u64::MAX {
                            "max".into()
                        } else {
                            max_freed.to_string()
                        }
                    ),
                    req(Request::CollectGarbage(GcOptions {
                        action,
                        paths: gc_paths,
                        ignore_liveness: *ignore_liveness,
                        max_freed: *max_freed,
                    })),
                );
            }
            Op::OptimiseStore => push("OptimiseStore".into(), req(Request::OptimiseStore)),
            Op::VerifyStore { check_contents } => push(
                format!("VerifyStore checkContents={check_contents}"),
                req(Request::VerifyStore(VerifyStoreRequest {
                    check_contents: *check_contents,
                    repair: false,
                })),
            ),
            Op::AddSignatures { path, keys } => {
                let p = m.sel(*path);
                let sigs: BTreeSet<Signature> = keys
                    .iter()
                    .map(|k| sig(*k, p.base_name().as_bytes()))
                    .collect();
                let names: Vec<&str> = sigs.iter().map(|s| s.key_name.as_str()).collect();
                push(
                    format!("AddSignatures {p} [{}]", names.join(", ")),
                    req(Request::AddSignatures(AddSignaturesRequest {
                        path: p,
                        sigs,
                    })),
                );
            }
            Op::QueryMissing { paths, drvs } => {
                let mut targets: Vec<DerivedPath> =
                    m.sels(paths).into_iter().map(DerivedPath::Opaque).collect();
                for d in drvs {
                    if let Some(d) = m.drv(*d) {
                        targets.push(DerivedPath::built(d, OutputsSpec::All));
                    }
                }
                let shown: Vec<String> = targets.iter().map(|t| t.render_with(store_dir)).collect();
                push(
                    format!("QueryMissing [{}]", shown.join(", ")),
                    req(Request::QueryMissing(targets)),
                );
            }
            Op::Build { name, word, kind } => {
                let Some(shell) = m.shell else {
                    continue;
                };
                let shell = shell.to_string_lossy().into_owned();
                let declared = match kind {
                    BuildKind::WrongHash => sha256(format!("{word}!").as_bytes()),
                    _ => sha256(word.as_bytes()),
                };
                let out = store_dir
                    .make_fixed_output_path(
                        name,
                        ContentAddressMethod::Flat,
                        &declared,
                        &BTreeSet::new(),
                        false,
                    )
                    .map_err(|e| Error::new(format!("build '{name}': {e}")))?;
                let out_s = store_dir.display(&out);
                let script = match kind {
                    BuildKind::Fail => "exit 1".to_owned(),
                    _ => format!("printf %s '{word}' > $out"),
                };
                let sys = system();
                let s = aterm_string;
                let text = format!(
                    "Derive([({},{},{},{})],[],[],{},{},[{},{}],[({},{}),({},{}),({},{}),({},{})])",
                    s("out"),
                    s(&out_s),
                    s("sha256"),
                    s(&declared.to_string_as(HashFormat::Base16, false)),
                    s(&sys),
                    s(&shell),
                    s("-c"),
                    s(&script),
                    s("builder"),
                    s(&shell),
                    s("name"),
                    s(name),
                    s("out"),
                    s(&out_s),
                    s("system"),
                    s(&sys),
                );
                let drv_name = format!("{name}.drv");
                let drv = store_dir
                    .make_text_path(&drv_name, &sha256(text.as_bytes()), &BTreeSet::new(), false)
                    .map_err(|e| Error::new(format!("build '{name}': {e}")))?;
                m.add(drv.clone());
                if !m.drvs.contains(&drv) {
                    m.drvs.push(drv.clone());
                }
                m.add(out.clone());
                push(
                    format!("AddTextToStore {drv_name} (fixed-output, {kind:?}) -> {drv}"),
                    req(Request::AddTextToStore(AddTextToStoreRequest {
                        name: drv_name,
                        text,
                        references: BTreeSet::new(),
                    })),
                );
                push(
                    format!("BuildPathsWithResults {drv}^* -> {out}"),
                    req(Request::BuildPathsWithResults(BuildPathsRequest {
                        paths: vec![DerivedPath::built(drv, OutputsSpec::All)],
                        mode: BuildMode::Normal,
                    })),
                );
            }
            Op::BuildExisting { drv, check } => {
                let Some(d) = m.drv(*drv) else {
                    continue;
                };
                let mode = if *check {
                    BuildMode::Check
                } else {
                    BuildMode::Normal
                };
                push(
                    format!("BuildPathsWithResults {d}^* mode={mode:?}"),
                    req(Request::BuildPathsWithResults(BuildPathsRequest {
                        paths: vec![DerivedPath::built(d, OutputsSpec::All)],
                        mode,
                    })),
                );
            }
            Op::Reconnect => push("reconnect".into(), Action::Reconnect),
        }
    }
    Ok(steps)
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Class {
    Ok,
    /// `STDERR_ERROR`, connection still usable.
    Error,
    /// The daemon closed the connection (or broke the protocol).
    Fatal,
    /// A client-side step.
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    pub class: Class,
    /// The normalised response, or the error message.
    pub text: String,
}

impl Outcome {
    fn new(class: Class, text: impl Into<String>) -> Self {
        Self {
            class,
            text: text.into(),
        }
    }
}

fn info_text(i: &UnkeyedValidPathInfo) -> String {
    let r = record::PathInfoRecord::new(i);
    format!(
        "narHash={} narSize={} refs={:?} ca={:?} deriver={:?} ultimate={} sigs={:?}",
        r.nar_hash, r.nar_size, r.references, r.ca, r.deriver, r.ultimate, r.sigs
    )
}

/// A root link name without the PIDs and runtime details that differ
/// between runs (`{temp:PID}`, `/proc/PID/...`).
fn root_link(link: &str) -> String {
    if link.starts_with("{temp") {
        "{temp}".into()
    } else if link.starts_with("/proc/") {
        "{runtime}".into()
    } else {
        link.to_owned()
    }
}

/// A response with what is expected to differ between daemons (times,
/// PIDs) removed.
pub fn normalise(resp: &Response, store_dir: &StoreDir) -> String {
    let set = |s: &BTreeSet<StorePath>| {
        let v: Vec<String> = s.iter().map(ToString::to_string).collect();
        format!("[{}]", v.join(", "))
    };
    match resp {
        Response::None => "()".into(),
        Response::Ack => "ack".into(),
        Response::Bool(b) => b.to_string(),
        Response::Path(p) => p.to_string(),
        Response::OptPath(p) => p.as_ref().map_or("none".into(), ToString::to_string),
        Response::PathSet(s) => set(s),
        Response::StringSet(s) => format!("{s:?}"),
        Response::String(s) => format!("{s:?}"),
        Response::ValidPathInfo(v) => format!("{} {}", v.path, info_text(&v.info)),
        Response::PathInfo(None) => "invalid".into(),
        Response::PathInfo(Some(i)) => info_text(i),
        Response::PathInfos(is) => is
            .iter()
            .map(|v| format!("{} {}", v.path, info_text(&v.info)))
            .collect::<Vec<_>>()
            .join("; "),
        Response::Roots(roots) => {
            let m: BTreeMap<String, BTreeSet<String>> = roots
                .iter()
                .map(|(t, links)| (t.to_string(), links.iter().map(|l| root_link(l)).collect()))
                .collect();
            format!("{m:?}")
        }
        Response::Gc(g) => format!("paths={:?} bytesFreed={}", g.paths, g.bytes_freed),
        Response::Missing(mi) => format!(
            "willBuild={} willSubstitute={} unknown={} downloadSize={} narSize={}",
            set(&mi.will_build),
            set(&mi.will_substitute),
            set(&mi.unknown),
            mi.download_size,
            mi.nar_size
        ),
        Response::KeyedBuildResults(rs) => rs
            .iter()
            .map(|r| format!("{:?}", record::ResultRecord::new(r, store_dir)))
            .collect::<Vec<_>>()
            .join("; "),
        other => format!("{other:?}"),
    }
}

async fn connect(socket: &Path, store_dir: &StoreDir) -> Result<Client, Error> {
    let mut c = Client::connect(socket, store_dir).await?;
    if let Err(e) = c.set_options(probe_settings(Vec::new())).await? {
        return Err(Error::new(format!("SetOptions failed: {e}")));
    }
    Ok(c)
}

/// Runs `steps` on the daemon at `socket`.
async fn execute(
    socket: &Path,
    store_dir: &StoreDir,
    steps: &[Step],
) -> Result<Vec<Outcome>, Error> {
    let never = never_valid()?;
    let mut c = connect(socket, store_dir).await?;
    let mut out = Vec::with_capacity(steps.len());
    for step in steps {
        let o = match &step.action {
            Action::Symlink { link, target } => {
                let _ = std::fs::remove_file(link);
                match std::os::unix::fs::symlink(target, link) {
                    Ok(()) => Outcome::new(Class::Local, "ok"),
                    Err(e) => Outcome::new(Class::Local, e.to_string()),
                }
            }
            Action::Unlink(link) => match std::fs::remove_file(link) {
                Ok(()) => Outcome::new(Class::Local, "ok"),
                Err(e) => Outcome::new(Class::Local, e.kind().to_string()),
            },
            Action::Reconnect => {
                drop(c);
                c = connect(socket, store_dir).await?;
                Outcome::new(Class::Local, "ok")
            }
            Action::Request { req, payload } => {
                let mut se = Stderr::default();
                let res = match payload {
                    Some(p) => c.op_with_payload(req, p, &mut se).await,
                    None => c.op(req, &mut se).await,
                };
                match res {
                    Ok(Ok(resp)) => Outcome::new(Class::Ok, normalise(&resp, store_dir)),
                    Ok(Err(msg)) => {
                        // Recoverable errors leave the connection usable; a
                        // fatal one closes it (after a second
                        // `STDERR_ERROR`, `daemon.cc` `processConnection`).
                        let probe = c
                            .op(&Request::IsValidPath(never.clone()), &mut Stderr::default())
                            .await;
                        if matches!(probe, Ok(Ok(Response::Bool(_)))) {
                            Outcome::new(Class::Error, msg)
                        } else {
                            c = connect(socket, store_dir).await?;
                            Outcome::new(Class::Fatal, msg)
                        }
                    }
                    Err(e) => {
                        c = connect(socket, store_dir).await?;
                        Outcome::new(Class::Fatal, format!("connection: {e}"))
                    }
                }
            }
        };
        out.push(o);
    }
    Ok(out)
}

/// Bound on one backend's run of one case.
const CASE_TIMEOUT: Duration = Duration::from_secs(120);

/// Runs `steps` on `backend` on a fresh store at `run`.
pub fn run_on(
    rt: &tokio::runtime::Runtime,
    backend: Backend,
    run: &RunDir,
    tools: &Tools,
    steps: &[Step],
) -> Result<Vec<Outcome>, Error> {
    run.remove()?;
    run.create(None)?;
    let roots = run.root.join("roots");
    std::fs::create_dir_all(&roots).map_err(|e| crate::backend::io(&roots, e))?;
    let store_dir = StoreDir::new(&run.store().to_string_lossy());
    let daemon = Daemon::start(backend, run, tools)?;
    let res = rt
        .block_on(async {
            tokio::time::timeout(CASE_TIMEOUT, execute(&run.socket(), &store_dir, steps)).await
        })
        .map_err(|_| {
            Error::new(format!(
                "{} did not finish a case within {} s",
                backend.name(),
                CASE_TIMEOUT.as_secs()
            ))
        })
        .and_then(|r| r)
        .map_err(|e| {
            Error::new(format!(
                "{}: {e}; daemon log:\n{}",
                backend.name(),
                crate::backend::tail(&run.daemon_log())
            ))
        });
    drop(daemon);
    res
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

/// The first step where the backends differ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepDiff {
    pub step: usize,
    /// Operation kind and what differs, e.g. `CollectGarbage: response`.
    pub signature: String,
    pub reference: Outcome,
    pub candidate: Outcome,
}

/// Compares outcomes step by step. Returns the first divergence and the
/// error-message differences before it (notes, unless `exact_errors`).
/// `s` without ANSI escape sequences (`ESC [ … letter`).
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Removes operations one at a time while the case still diverges with
/// `signature` (proptest's shrinking can stop early: removing an operation
/// shifts which paths later [`Sel`]s resolve to).
fn minimise(case: &Case<'_>, mut ops: Vec<Op>, signature: &str) -> Result<Vec<Op>, Error> {
    let mut i = 0;
    let mut tries = 0;
    while i < ops.len() && ops.len() > 1 && tries < 60 {
        tries += 1;
        let mut fewer = ops.clone();
        fewer.remove(i);
        let r = case.run(&fewer)?;
        let (diff, _) = compare(&r.steps, &r.reference, &r.candidate, case.cfg.exact_errors);
        if diff.is_some_and(|d| d.signature == signature) {
            ops = fewer;
        } else {
            i += 1;
        }
    }
    Ok(ops)
}

pub fn compare(
    steps: &[Step],
    reference: &[Outcome],
    candidate: &[Outcome],
    exact_errors: bool,
) -> (Option<StepDiff>, Vec<StepDiff>) {
    let mut notes = Vec::new();
    for (i, ((a, b), step)) in reference.iter().zip(candidate).zip(steps).enumerate() {
        let what = if a.class != b.class {
            Some(format!("{:?} vs {:?}", a.class, b.class))
        } else if a.text != b.text {
            match a.class {
                Class::Ok | Class::Local => Some("response".to_owned()),
                // Colours alone (upstream's `hintfmt` magenta) are a note
                // even with `exact_errors`: clients strip them off a
                // terminal (research/conformance-testing.md §2.4).
                Class::Error | Class::Fatal
                    if exact_errors && strip_ansi(&a.text) != strip_ansi(&b.text) =>
                {
                    Some("error message".to_owned())
                }
                Class::Error | Class::Fatal => {
                    let what = if strip_ansi(&a.text) == strip_ansi(&b.text) {
                        "error message colours (ANSI)"
                    } else {
                        "error message"
                    };
                    notes.push(StepDiff {
                        step: i,
                        signature: format!("{}: {what}", step.kind()),
                        reference: a.clone(),
                        candidate: b.clone(),
                    });
                    None
                }
            }
        } else {
            None
        };
        if let Some(what) = what {
            return (
                Some(StepDiff {
                    step: i,
                    signature: format!("{}: {what}", step.kind()),
                    reference: a.clone(),
                    candidate: b.clone(),
                }),
                notes,
            );
        }
    }
    if reference.len() != candidate.len() {
        return (
            Some(StepDiff {
                step: reference.len().min(candidate.len()),
                signature: "step count".into(),
                reference: Outcome::new(Class::Local, reference.len().to_string()),
                candidate: Outcome::new(Class::Local, candidate.len().to_string()),
            }),
            notes,
        );
    }
    (None, notes)
}

// ---------------------------------------------------------------------------
// The search
// ---------------------------------------------------------------------------

/// Settings of `ekabuild-difftest ops`.
#[derive(Debug, Clone)]
pub struct OpsConfig {
    pub reference: Backend,
    pub candidate: Backend,
    /// bash for the builds; `None`: no builds.
    pub shell: Option<PathBuf>,
    /// Cases to generate (over all rounds).
    pub cases: u32,
    pub seed: u64,
    pub max_ops: usize,
    pub max_shrink_iters: u32,
    pub exact_errors: bool,
    /// Stop after this many distinct divergences.
    pub max_divergences: usize,
}

/// A shrunk divergence.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Divergence {
    pub signature: String,
    /// The round's seed.
    pub seed: u64,
    /// The minimal sequence (the `--replay` input).
    pub ops: Vec<Op>,
    /// One line per step: description, both outcomes.
    pub table: Vec<String>,
    pub diff: StepDiff,
}

/// The result of a search.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsReport {
    pub reference: String,
    pub candidate: String,
    pub cases: u32,
    pub seconds: u64,
    pub divergences: Vec<Divergence>,
    /// Error-message differences seen in passing cases, one example each.
    pub notes: BTreeMap<String, StepDiff>,
}

impl OpsReport {
    pub fn render(&self) -> String {
        let mut s = String::new();
        for (i, d) in self.divergences.iter().enumerate() {
            s.push_str(&format!(
                "DIVERGENCE {} [{}] (seed {}, {} ops after shrinking)\n",
                i + 1,
                d.signature,
                d.seed,
                d.ops.len()
            ));
            for line in &d.table {
                s.push_str("    ");
                s.push_str(line);
                s.push('\n');
            }
            let json = serde_json::to_string(&d.ops).unwrap_or_default();
            s.push_str(&format!(
                "  replay ({}):\n  {json}\n",
                "ekabuild-difftest ops --replay FILE"
            ));
        }
        if !self.notes.is_empty() {
            s.push_str("error-message differences (not compared without --exact-errors):\n");
            for (sig, n) in &self.notes {
                s.push_str(&format!(
                    "  {sig}\n    reference: {}\n    candidate: {}\n",
                    one_line(&n.reference.text),
                    one_line(&n.candidate.text)
                ));
            }
        }
        s.push_str(&format!(
            "ops {} vs {}: {} cases in {} s, {} divergences\n",
            self.reference,
            self.candidate,
            self.cases,
            self.seconds,
            self.divergences.len()
        ));
        s
    }
}

/// `s` on one line, at most `max` characters (0: no limit).
fn one_line_max(s: &str, max: usize) -> String {
    let s = s.replace('\n', " | ");
    if max > 0 && s.chars().count() > max {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    } else {
        s
    }
}

fn one_line(s: &str) -> String {
    one_line_max(s, 300)
}

/// The step-by-step table of a case: outcomes both backends agree on are
/// shortened, differing ones shown whole.
pub fn table(steps: &[Step], a: &[Outcome], b: &[Outcome]) -> Vec<String> {
    let mut v = Vec::new();
    for (i, st) in steps.iter().enumerate() {
        let show = |o: Option<&Outcome>, max: usize| {
            o.map_or("-".into(), |o| {
                format!("{:?} {}", o.class, one_line_max(&o.text, max))
            })
        };
        let (oa, ob) = (a.get(i), b.get(i));
        let mark = if oa == ob { " " } else { "!" };
        v.push(format!("{mark}{i:>3} [op {}] {}", st.op, st.desc));
        if oa == ob {
            v.push(format!("        both:      {}", show(oa, 300)));
        } else {
            v.push(format!("        reference: {}", show(oa, 0)));
            v.push(format!("        candidate: {}", show(ob, 0)));
        }
    }
    v
}

/// Runs one case on both backends.
struct Case<'a> {
    cfg: &'a OpsConfig,
    tools: &'a Tools,
    run: RunDir,
    rt: tokio::runtime::Runtime,
}

struct CaseResult {
    steps: Vec<Step>,
    reference: Vec<Outcome>,
    candidate: Vec<Outcome>,
}

impl Case<'_> {
    fn run(&self, ops: &[Op]) -> Result<CaseResult, Error> {
        let store_dir = StoreDir::new(&self.run.store().to_string_lossy());
        let roots = self.run.root.join("roots");
        let steps = plan(ops, &store_dir, &roots, self.cfg.shell.as_deref())?;
        let reference = run_on(&self.rt, self.cfg.reference, &self.run, self.tools, &steps)?;
        let candidate = run_on(&self.rt, self.cfg.candidate, &self.run, self.tools, &steps)?;
        Ok(CaseResult {
            steps,
            reference,
            candidate,
        })
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))
}

/// `--replay`: runs `ops` once on both backends and prints the table.
pub fn replay(cfg: &OpsConfig, tools: &Tools, work: &Path, ops: &[Op]) -> Result<bool, Error> {
    let case = Case {
        cfg,
        tools,
        run: RunDir {
            root: work.join("run"),
        },
        rt: runtime()?,
    };
    let r = case.run(ops);
    let _ = case.run.remove();
    let r = r?;
    for line in table(&r.steps, &r.reference, &r.candidate) {
        println!("{line}");
    }
    let (diff, _) = compare(&r.steps, &r.reference, &r.candidate, cfg.exact_errors);
    match &diff {
        Some(d) => println!("DIFFERENT at step {} [{}]", d.step, d.signature),
        None => println!("same ({} steps)", r.steps.len()),
    }
    Ok(diff.is_none())
}

/// The search: proptest cases, shrinking each divergence, until
/// `cfg.cases` cases ran or `cfg.max_divergences` were found.
pub fn search(cfg: &OpsConfig, tools: &Tools, work: &Path) -> Result<OpsReport, Error> {
    let start = Instant::now();
    let case = Case {
        cfg,
        tools,
        run: RunDir {
            root: work.join("run"),
        },
        rt: runtime()?,
    };
    let strategy = sequence(cfg.max_ops, cfg.shell.is_some());
    let infra: RefCell<Option<Error>> = RefCell::new(None);
    let ignored: RefCell<BTreeSet<String>> = RefCell::new(BTreeSet::new());
    let notes: RefCell<BTreeMap<String, StepDiff>> = RefCell::new(BTreeMap::new());
    let generated = Cell::new(0u32);
    let shrinking = Cell::new(false);
    let mut divergences = Vec::new();
    let mut remaining = cfg.cases;
    let mut seed = cfg.seed;
    while remaining > 0 && divergences.len() < cfg.max_divergences {
        generated.set(0);
        shrinking.set(false);
        let mut rng_seed = [0u8; 32];
        rng_seed[..8].copy_from_slice(&seed.to_le_bytes());
        let config = Config {
            cases: remaining,
            max_shrink_iters: cfg.max_shrink_iters,
            failure_persistence: None,
            ..Config::default()
        };
        let mut runner =
            TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &rng_seed));
        let res = runner.run(&strategy, |ops| {
            if infra.borrow().is_some() {
                return Err(TestCaseError::fail("infrastructure error"));
            }
            if !shrinking.get() {
                generated.set(generated.get() + 1);
                eprint!(
                    "\rops: case {} of {}, {} divergences ",
                    cfg.cases - remaining + generated.get(),
                    cfg.cases,
                    divergences_len(&ignored)
                );
            }
            let r = match case.run(&ops) {
                Ok(r) => r,
                Err(e) => {
                    *infra.borrow_mut() = Some(e);
                    return Err(TestCaseError::fail("infrastructure error"));
                }
            };
            let (diff, case_notes) =
                compare(&r.steps, &r.reference, &r.candidate, cfg.exact_errors);
            for n in case_notes {
                notes.borrow_mut().entry(n.signature.clone()).or_insert(n);
            }
            match diff {
                Some(d) if !ignored.borrow().contains(&d.signature) => {
                    shrinking.set(true);
                    Err(TestCaseError::fail(d.signature))
                }
                _ => Ok(()),
            }
        });
        eprintln!();
        if let Some(e) = infra.borrow_mut().take() {
            let _ = case.run.remove();
            return Err(e);
        }
        match res {
            Ok(()) => {
                remaining = 0;
            }
            Err(TestError::Abort(r)) => {
                let _ = case.run.remove();
                return Err(Error::new(format!("proptest aborted: {r}")));
            }
            Err(TestError::Fail(reason, minimal)) => {
                let minimal = match minimise(&case, minimal, reason.message()) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = case.run.remove();
                        return Err(e);
                    }
                };
                let r = case.run(&minimal);
                let r = match r {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = case.run.remove();
                        return Err(e);
                    }
                };
                let (diff, _) = compare(&r.steps, &r.reference, &r.candidate, cfg.exact_errors);
                // A flaky divergence may not reproduce; keep what shrinking
                // reported.
                let diff = diff.unwrap_or_else(|| StepDiff {
                    step: 0,
                    signature: "did not reproduce on rerun".into(),
                    reference: Outcome::new(Class::Local, ""),
                    candidate: Outcome::new(Class::Local, ""),
                });
                eprintln!(
                    "ops: divergence [{}], shrunk to {} ops",
                    diff.signature,
                    minimal.len()
                );
                ignored.borrow_mut().insert(diff.signature.clone());
                divergences.push(Divergence {
                    signature: diff.signature.clone(),
                    seed,
                    table: table(&r.steps, &r.reference, &r.candidate),
                    ops: minimal,
                    diff,
                });
                remaining = remaining.saturating_sub(generated.get());
                seed = seed.wrapping_add(1);
            }
        }
    }
    let _ = case.run.remove();
    Ok(OpsReport {
        reference: cfg.reference.name().into(),
        candidate: cfg.candidate.name().into(),
        cases: cfg.cases - remaining,
        seconds: start.elapsed().as_secs(),
        divergences,
        notes: notes.into_inner(),
    })
}

fn divergences_len(ignored: &RefCell<BTreeSet<String>>) -> usize {
    ignored.borrow().len()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use proptest::strategy::ValueTree;

    #[test]
    fn plans_are_deterministic_and_reference_known_paths() {
        let store_dir = StoreDir::new("/tmp/ekb-ops-test/store");
        let roots = Path::new("/tmp/ekb-ops-test/roots");
        let ops = vec![
            Op::AddTextToStore {
                name: "foo".into(),
                text: "hello".into(),
                refs: vec![],
            },
            Op::AddToStore {
                name: "bar".into(),
                method: Method::Nar,
                algo: Algo::Sha256,
                content: Tree::File {
                    executable: false,
                    contents: "x".into(),
                },
                refs: vec![0],
            },
            Op::QueryPathInfo { path: 1 },
            Op::QueryPathInfo { path: 2 },
            Op::AddIndirectRoot { path: 0, slot: 1 },
        ];
        let a = plan(&ops, &store_dir, roots, None).unwrap();
        let b = plan(&ops, &store_dir, roots, None).unwrap();
        assert_eq!(format!("{a:?}"), format!("{b:?}"));
        assert_eq!(a.len(), 6);
        // Sel 1 is the second added path; 2 is one past the end: never valid.
        assert!(a[2].desc.contains("-bar"), "{}", a[2].desc);
        assert!(a[3].desc.contains("never-valid"), "{}", a[3].desc);
        let Action::Request {
            req: Request::AddToStore(r),
            ..
        } = &a[1].action
        else {
            panic!("expected AddToStore");
        };
        assert_eq!(r.references.len(), 1);
        assert!(matches!(a[4].action, Action::Symlink { .. }));
    }

    #[test]
    fn nar_of_a_file_matches_upstream_layout() {
        let n = nar(&Tree::File {
            executable: false,
            contents: "hi".into(),
        })
        .unwrap();
        // nix-archive-1 ( type regular contents "hi" )
        // Seven strings of at most 8 bytes (16 each), "nix-archive-1" 24:
        // 120 bytes, the narSize the C++ daemon reports for such a file.
        assert_eq!(n.len(), 120);
        assert!(n.windows(13).any(|w| w == b"nix-archive-1"));
    }

    #[test]
    fn comparison_classes() {
        let steps = vec![Step {
            op: 0,
            desc: "x".into(),
            action: Action::Request {
                req: Request::OptimiseStore,
                payload: None,
            },
        }];
        let ok = vec![Outcome::new(Class::Ok, "ack")];
        let err = vec![Outcome::new(Class::Error, "boom")];
        let err2 = vec![Outcome::new(Class::Error, "bang")];
        assert!(compare(&steps, &ok, &ok, false).0.is_none());
        let (d, _) = compare(&steps, &ok, &err, false);
        assert_eq!(d.unwrap().signature, "OptimiseStore: Ok vs Error");
        let (d, notes) = compare(&steps, &err, &err2, false);
        assert!(d.is_none());
        assert_eq!(notes.len(), 1);
        assert!(compare(&steps, &err, &err2, true).0.is_some());
        let red = vec![Outcome::new(
            Class::Error,
            "path '\u{1b}[35;1m/s/x\u{1b}[0m' is not valid",
        )];
        let plain = vec![Outcome::new(Class::Error, "path '/s/x' is not valid")];
        let (d, notes) = compare(&steps, &red, &plain, true);
        assert!(d.is_none());
        assert_eq!(
            notes[0].signature,
            "OptimiseStore: error message colours (ANSI)"
        );
    }

    #[test]
    fn ops_roundtrip_as_json() {
        let mut runner = TestRunner::deterministic();
        let s = sequence(10, true);
        for _ in 0..20 {
            let ops = s.new_tree(&mut runner).unwrap().current();
            let j = serde_json::to_string(&ops).unwrap();
            let back: Vec<Op> = serde_json::from_str(&j).unwrap();
            assert_eq!(ops, back);
        }
    }

    #[test]
    fn root_links_are_normalised() {
        assert_eq!(root_link("{temp:1234}"), "{temp}");
        assert_eq!(root_link("/proc/12/maps"), "{runtime}");
        assert_eq!(root_link("/r/roots/perm-1"), "/r/roots/perm-1");
    }
}
