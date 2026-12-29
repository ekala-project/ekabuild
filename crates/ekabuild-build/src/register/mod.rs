//! Output registration (`docs/m3-design.md` §5): upstream
//! `DerivationBuilderImpl::registerOutputs`
//! (`nix:src/libstore/build/derivation-builder-impl.cc:108-715`), on the
//! ekabuild store.
//!
//! The local executor calls [`register_outputs`] after the builder has
//! exited and no build process survives. Per output, in upstream's order:
//!
//! 1. **Pass 1** (every output, name order): the output must exist
//!    ("failed to produce output path"), must not be group- or
//!    world-writable or foreign-owned ("suspicious ownership or
//!    permission"); it is [canonicalised](canon) in place; its references
//!    are found by [scanning](scan) its NAR for the hash parts of the
//!    input closure and the scratch outputs (unless
//!    `unsafeDiscardReferences`).
//! 2. The outputs are sorted topologically by their references to each
//!    other ("cycle detected").
//! 3. **Pass 2** (dependencies first):
//!    - input-addressed: hashes of scratch paths are [rewritten](rewrite)
//!      to the final paths where needed;
//!    - floating CA, fixed-output and impure: the [content address](ca)
//!      is computed with self-references masked, the final path from it,
//!      and self-references rewritten to it. Fixed-output and impure
//!      outputs are first copied (dump and restore) into a private
//!      directory in the store, so that no file descriptor a builder kept
//!      can reach the registered inodes (CVE-2024-27297);
//!    - the output is moved to its final path inside the store dir (a
//!      `rename`, never a copy), replacing a present-but-invalid tree;
//!    - it is ingested into the CAS **in place**
//!      ([`Store::ingest_in_place`]), which yields its narHash;
//!    - it is signed; a content-addressed output is registered at once
//!      (so a fixed-output derivation with the wrong hash still keeps its
//!      result, as upstream).
//! 4. [`checkOutputs`](checks::check_outputs): the CA checks (hash
//!    mismatch), `maxSize`, `maxClosureSize`, allowed/disallowed
//!    references and requisites.
//! 5. Every other output is registered valid in **one** transaction
//!    ([`Store::commit_outputs`]), with the realisations.
//!
//! When every output is input-addressed and already at its final path
//! (the common case: no rewrites can happen), passes 1 and 2 merge: the
//! scanner is a tap on the in-place ingest, so every file is read once.
//!
//! `--check` ([`BuildMode::Check`]) registers nothing: it compares narHashes
//! and on a difference moves the new output to `<path>.check` (with
//! `keep-failed` or a `diff-hook`), runs the diff hook and fails with
//! `NotDeterministic`. On failure, outputs this call moved into the store
//! dir and did not register are deleted (`keep-failed` keeps only the
//! build directory; an accepted divergence, see `docs/concerns.md`).

mod ca;
pub mod canon;
pub mod checks;
mod error;
mod fsops;
pub mod rewrite;
pub mod scan;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufWriter};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use ekabuild_core::derivation::{
    BasicDerivation, DerivationOptions, DerivationOutput, output_path_name,
};
use ekabuild_core::store_path::StoreDir;
use ekabuild_core::{
    BuildFailureStatus, DrvOutput, Realisation, StorePath, UnkeyedRealisation, ValidPathInfo,
};
use ekabuild_db::PathState;
use ekabuild_nar::{DumpOptions, NarHasher, NarTap};
use ekabuild_store::{IngestedNar, OutputCommit, Store};

pub use ca::{ca_hash, is_flat};
pub use canon::{CanonOptions, InodesSeen, canonicalise_path_meta_data, default_ignored_acls};
pub use checks::{check_ca_output, check_outputs};
pub use error::{BuildError, RegisterError, magenta, path_fmt};
pub use fsops::restore_nar;
pub use scan::{PathRefScanner, RefScanner};

use fsops::{StoreTempDir, delete_path, exists, move_path};
use rewrite::RewritingReader;

/// Upstream `BuildMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildMode {
    #[default]
    Normal,
    Repair,
    Check,
}

/// What was known about an output before the build (upstream
/// `InitialOutput`): its statically known path, if any, and whether that
/// path was valid.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InitialOutput {
    pub known: Option<(StorePath, bool)>,
}

/// Signs path infos and realisations with the daemon's `secret-key-files`
/// (upstream `signPathInfo`/`signRealisation`, `nix:src/libstore/store-api.cc`).
/// Upstream reads every key file when it signs, so an unreadable or invalid
/// key fails the registration (a `SysError`/`Error` escaping
/// `registerOutputs`) instead of leaving the output unsigned; the error is
/// upstream's message.
pub trait Signer {
    fn sign_path(&self, info: &mut ValidPathInfo) -> Result<(), String>;
    fn sign_realisation(&self, r: &mut Realisation) -> Result<(), String>;
}

/// A [`Signer`] without keys.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSigner;

impl Signer for NoSigner {
    fn sign_path(&self, _: &mut ValidPathInfo) -> Result<(), String> {
        Ok(())
    }
    fn sign_realisation(&self, _: &mut Realisation) -> Result<(), String> {
        Ok(())
    }
}

/// Everything [`register_outputs`] needs.
#[allow(missing_debug_implementations)]
pub struct RegisterRequest<'a> {
    pub store: &'a Store,
    /// The logical store dir (for printing and computing paths).
    pub store_dir: &'a StoreDir,
    /// Where store paths live on disk (upstream `realStoreDir`).
    pub real_store_dir: &'a Path,
    /// The derivation built (for CA derivations: the resolved one).
    pub drv_path: &'a StorePath,
    pub drv: &'a BasicDerivation,
    pub options: &'a DerivationOptions<StorePath>,
    pub mode: BuildMode,
    /// The path each output was built at (upstream `scratchOutputs`).
    pub scratch_outputs: &'a BTreeMap<String, StorePath>,
    pub initial_outputs: &'a BTreeMap<String, InitialOutput>,
    /// The input closure (upstream `inputPaths`).
    pub input_paths: &'a BTreeSet<StorePath>,
    /// Paths added by recursive Nix during the build.
    pub added_paths: &'a BTreeSet<StorePath>,
    /// Where each scratch output is on the host (upstream
    /// `realPathInHost`); an output missing here is at
    /// `<real_store_dir>/<scratch base name>`.
    pub output_locations: &'a BTreeMap<String, PathBuf>,
    /// `uid_range`: the build uid(s) (Decision 26: the daemon's own uid);
    /// `ignored_acls`: the `ignored-acls` setting.
    pub canon: CanonOptions,
    /// Register realisations (`ca-derivations` enabled and not impure).
    pub register_realisations: bool,
    pub keep_failed: bool,
    /// `diff-hook`, if `run-diff-hook` is set.
    pub diff_hook: Option<&'a Path>,
    /// The build's top temporary directory (the diff hook's 4th argument).
    pub tmp_dir: &'a Path,
    pub signer: &'a dyn Signer,
    /// Upstream `printError`/`logError` (diff hook output and failures).
    pub log_error: &'a dyn Fn(&str),
    /// Try-locks a path the build did not lock (the scheduler's
    /// [`PathLocks`](ekabuild_sched::PathLocks)): the lock while held, or
    /// `None` if another build holds it.
    pub try_lock_path: TryLockPath<'a>,
    /// Locks a path the build did not lock, waiting while another build
    /// holds it: the final path of a floating content-addressed or impure
    /// output (two derivations can produce the same one concurrently).
    pub lock_path: LockPath<'a>,
}

/// See [`RegisterRequest::try_lock_path`].
pub type TryLockPath<'a> = &'a dyn Fn(&StorePath) -> Option<Box<dyn Send>>;

/// See [`RegisterRequest::lock_path`].
pub type LockPath<'a> = &'a dyn Fn(&StorePath) -> Box<dyn Send>;

/// The result of [`register_outputs`].
#[derive(Debug, Clone, Default)]
pub struct Registered {
    /// The registered (or, for `--check`, compared) info of each output
    /// that was not already valid.
    pub infos: BTreeMap<String, ValidPathInfo>,
    /// Upstream `builtOutputs` (empty for `--check`).
    pub built_outputs: BTreeMap<String, Realisation>,
}

enum Pass1 {
    AlreadyRegistered(StorePath),
    Perhaps {
        refs: BTreeSet<StorePath>,
        others: BTreeSet<String>,
        is_reg: bool,
        is_exec: bool,
        /// Set when passes 1 and 2 merged: the output is at its final
        /// path and ingested.
        ingested: Option<IngestedNar>,
    },
}

/// Upstream `topoSort` on output names: returns names with dependencies
/// first (the reverse of upstream's result, which `registerOutputs`
/// iterates reversed), or the cycle `(path, parent)`.
fn topo_sort(
    items: &BTreeSet<String>,
    children: &dyn Fn(&str) -> BTreeSet<String>,
) -> Result<Vec<String>, (String, String)> {
    fn visit(
        p: &str,
        parent: Option<&str>,
        items: &BTreeSet<String>,
        children: &dyn Fn(&str) -> BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        parents: &mut BTreeSet<String>,
        sorted: &mut Vec<String>,
    ) -> Result<(), (String, String)> {
        if parents.contains(p) {
            return Err((p.to_owned(), parent.unwrap_or_default().to_owned()));
        }
        if !visited.insert(p.to_owned()) {
            return Ok(());
        }
        parents.insert(p.to_owned());
        for c in children(p) {
            if c != p && items.contains(&c) {
                visit(&c, Some(p), items, children, visited, parents, sorted)?;
            }
        }
        sorted.push(p.to_owned());
        parents.remove(p);
        Ok(())
    }
    let (mut visited, mut parents, mut sorted) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
    for i in items {
        visit(
            i,
            None,
            items,
            children,
            &mut visited,
            &mut parents,
            &mut sorted,
        )?;
    }
    Ok(sorted)
}

/// The narHash and narSize of the tree at `path` (`hashPath`).
fn hash_path(path: &Path) -> Result<(ekabuild_core::Hash, u64), RegisterError> {
    let pfd = fsops::open_parent(path)?;
    let sink = BufWriter::with_capacity(256 * 1024, NarHasher::new(io::sink()));
    struct W<T>(T);
    impl<T: io::Write> NarTap for W<T> {
        fn tap(&mut self, d: &[u8]) {
            let _ = self.0.write_all(d);
        }
    }
    let mut w = W(sink);
    ekabuild_nar::tap::dump_to_tap(
        pfd.as_fd(),
        fsops::file_name(path)?,
        DumpOptions::default(),
        &mut w,
    )?;
    let hasher = w.0.into_inner().map_err(|e| e.into_error())?;
    let (_, h, n) = hasher.finish();
    Ok((h, n))
}

/// Scans the NAR of `path` for `refs` (`scanForReferences`).
fn scan_path(
    path: &Path,
    refs: &BTreeSet<StorePath>,
) -> Result<BTreeSet<StorePath>, RegisterError> {
    let pfd = fsops::open_parent(path)?;
    let mut s = PathRefScanner::from_paths(refs);
    ekabuild_nar::tap::dump_to_tap(
        pfd.as_fd(),
        fsops::file_name(path)?,
        DumpOptions::default(),
        &mut s,
    )?;
    Ok(s.result_paths())
}

/// State shared by the per-output steps.
struct Ctx<'r, 'a> {
    req: &'r RegisterRequest<'a>,
    seen: InodesSeen,
    /// Trees this call put in the store dir and has not registered;
    /// deleted on failure.
    unregistered: Vec<PathBuf>,
}

impl Ctx<'_, '_> {
    fn real(&self, p: &StorePath) -> PathBuf {
        self.req.real_store_dir.join(p.base_name())
    }

    fn print(&self, p: &StorePath) -> String {
        self.req.store_dir.display(p)
    }

    fn is_valid(&self, p: &StorePath) -> Result<bool, RegisterError> {
        Ok(matches!(
            self.req.store.path_record(p)?,
            Some(r) if r.state == PathState::Materialised
        ))
    }

    fn canon_no_uid(&mut self, path: &Path) -> Result<(), RegisterError> {
        let opts = CanonOptions {
            uid_range: None,
            ignored_acls: self.req.canon.ignored_acls.clone(),
        };
        canonicalise_path_meta_data(path, &opts, &mut self.seen)
    }

    /// `rewriteOutput`: dump with the rewrites applied, restore into a
    /// private directory in the store, and replace the tree with it.
    fn rewrite_output(
        &mut self,
        actual: &Path,
        rewrites: &BTreeMap<String, String>,
    ) -> Result<(), RegisterError> {
        if rewrites.is_empty() {
            return Ok(());
        }
        let rw: BTreeMap<Vec<u8>, Vec<u8>> = rewrites
            .iter()
            .map(|(a, b)| (a.as_bytes().to_vec(), b.as_bytes().to_vec()))
            .collect();
        let tmp = StoreTempDir::new(self.req.real_store_dir)?;
        {
            let pfd = fsops::open_parent(actual)?;
            let src = ekabuild_nar::DumpReader::new(
                pfd.as_fd(),
                fsops::file_name(actual)?,
                DumpOptions::default(),
            )?;
            restore_nar(RewritingReader::new(src, rw), tmp.fd(), b"x")?;
        }
        delete_path(actual)?;
        move_path(&tmp.path().join("x"), actual)?;
        self.canon_no_uid(actual)
    }

    /// `moveOutputToTempDir`: a fresh copy (new inodes) in a private
    /// directory in the store.
    fn copy_to_temp(&mut self, actual: &Path) -> Result<(StoreTempDir, PathBuf), RegisterError> {
        let tmp = StoreTempDir::new(self.req.real_store_dir)?;
        {
            let pfd = fsops::open_parent(actual)?;
            let src = ekabuild_nar::DumpReader::new(
                pfd.as_fd(),
                fsops::file_name(actual)?,
                DumpOptions::default(),
            )?;
            restore_nar(src, tmp.fd(), b"x")?;
        }
        let x = tmp.path().join("x");
        self.canon_no_uid(&x)?;
        Ok((tmp, x))
    }

    /// Puts `actual` at the final path `dest` (upstream: "Move files, if
    /// needed"). Returns whether the path was already valid (then nothing
    /// was moved and `actual` deleted).
    fn move_into_place(&mut self, actual: &Path, path: &StorePath) -> Result<bool, RegisterError> {
        let dest = self.real(path);
        if actual == dest {
            return Ok(false);
        }
        match self.req.mode {
            BuildMode::Repair => {
                replace_valid_path(&dest, actual, self.req.real_store_dir)?;
                Ok(false)
            }
            BuildMode::Check => Ok(false),
            BuildMode::Normal => {
                if self.is_valid(path)? {
                    delete_path(actual)?;
                    return Ok(true);
                }
                if exists(&dest) {
                    self.req
                        .store
                        .remove_invalid_path(self.req.real_store_dir, path)?;
                }
                move_path(actual, &dest)?;
                self.unregistered.push(dest);
                Ok(false)
            }
        }
    }
}

/// `replaceValidPath`, without upstream's window in which the valid path
/// is missing (docs/concerns.md #64): the new tree (canonical, on the store
/// dir's mount) is exchanged with the old one atomically
/// ([`ekabuild_store::swap`]). Where the file system cannot exchange two
/// paths, upstream's way: move the old tree aside, the new one in, delete
/// the old one; on failure put the old one back.
fn replace_valid_path(dest: &Path, tmp: &Path, real_store_dir: &Path) -> Result<(), RegisterError> {
    let name = std::str::from_utf8(fsops::file_name(dest)?)
        .map_err(|_| RegisterError::Other(format!("bad store path '{}'", dest.display())))?;
    match ekabuild_store::swap::swap_path_into_place(real_store_dir, tmp, name) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
        Err(e) => {
            return Err(RegisterError::sys(
                format_args!("replacing {} with {}", dest.display(), tmp.display()),
                e,
            ));
        }
    }
    let aside = StoreTempDir::new(real_store_dir)?;
    let old = aside.path().join("old");
    let had_old = exists(dest);
    if had_old {
        move_path(dest, &old)?;
    }
    if let Err(e) = move_path(tmp, dest) {
        if had_old {
            let _ = move_path(&old, dest);
        }
        return Err(e);
    }
    Ok(())
}

/// Registers the outputs of a finished build. See the [module docs](self).
pub fn register_outputs(req: &RegisterRequest<'_>) -> Result<Registered, RegisterError> {
    let mut ctx = Ctx {
        req,
        seen: InodesSeen::new(),
        unregistered: Vec::new(),
    };
    let r = register_inner(&mut ctx);
    // Outputs moved into the store but not registered are deleted, and so
    // are scratch outputs left in the store dir that did not become valid
    // (a copied fixed-output or impure output's original, `--check`
    // results, failed builds).
    let mut leftovers = std::mem::take(&mut ctx.unregistered);
    for (name, scratch) in req.scratch_outputs {
        let loc = location(req, name, scratch);
        if loc.parent() == Some(req.real_store_dir) {
            leftovers.push(loc);
        }
    }
    for p in leftovers {
        let Some(base) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(sp) = StorePath::from_base_name(base) else {
            continue;
        };
        if matches!(ctx.is_valid(&sp), Ok(false)) && exists(&p) {
            let _ = req.store.remove_invalid_path(req.real_store_dir, &sp);
        }
    }
    r
}

fn location(req: &RegisterRequest<'_>, name: &str, scratch: &StorePath) -> PathBuf {
    req.output_locations
        .get(name)
        .cloned()
        .unwrap_or_else(|| req.real_store_dir.join(scratch.base_name()))
}

#[allow(clippy::too_many_lines)]
fn register_inner(ctx: &mut Ctx<'_, '_>) -> Result<Registered, RegisterError> {
    let req = ctx.req;
    let drv = req.drv;
    let pdrv = ctx.print(req.drv_path);

    let mut referenceable: BTreeSet<StorePath> = req.input_paths.clone();
    referenceable.extend(req.scratch_outputs.values().cloned());
    referenceable.extend(req.added_paths.iter().cloned());
    let scratch_inverse: BTreeMap<&StorePath, &str> = req
        .scratch_outputs
        .iter()
        .map(|(n, p)| (p, n.as_str()))
        .collect();
    let scratch = |name: &str| -> Result<&StorePath, RegisterError> {
        req.scratch_outputs
            .get(name)
            .ok_or_else(|| RegisterError::Other(format!("no scratch path for output '{name}'")))
    };

    // Merge passes 1 and 2 when no rewrite can happen: every output
    // input-addressed and built at its final path.
    let merged = req.mode == BuildMode::Normal
        && drv.outputs.iter().all(|(name, o)| match o {
            DerivationOutput::InputAddressed { path } => {
                req.scratch_outputs.get(name) == Some(path)
            }
            _ => false,
        });

    // Pass 1.
    let mut pass1: BTreeMap<String, Pass1> = BTreeMap::new();
    for name in drv.outputs.keys() {
        let scratch_path = scratch(name)?;
        let actual = location(req, name, scratch_path);
        let initial = req.initial_outputs.get(name).cloned().unwrap_or_default();
        let wanted = req.mode == BuildMode::Check || !matches!(initial.known, Some((_, true)));
        if !wanted {
            if let Some((p, _)) = initial.known {
                pass1.insert(name.clone(), Pass1::AlreadyRegistered(p));
            }
            continue;
        }
        let st = match rustix::fs::lstat(&actual) {
            Ok(st) => st,
            Err(_) => {
                return Err(BuildError::rejected(format!(
                    "builder for '{}' failed to produce output path for output '{}' at {}",
                    magenta(&pdrv),
                    magenta(name),
                    magenta(path_fmt(actual.display()))
                ))
                .into());
            }
        };
        let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
        let foreign = req
            .canon
            .uid_range
            .is_some_and(|(lo, hi)| st.st_uid < lo || st.st_uid > hi);
        if (ft != rustix::fs::FileType::Symlink && st.st_mode & 0o022 != 0) || foreign {
            return Err(BuildError::rejected(format!(
                "suspicious ownership or permission on {} for output '{}'; rejecting this build output",
                magenta(path_fmt(actual.display())),
                magenta(name)
            ))
            .into());
        }
        // Canonicalise first, so that the tree we rewrite or ingest cannot
        // contain a hard link to a foreign file.
        canonicalise_path_meta_data(&actual, &req.canon, &mut ctx.seen)?;

        let discard = req
            .options
            .unsafe_discard_references
            .get(name)
            .copied()
            .unwrap_or(false);
        let mut ingested = None;
        let refs = if merged {
            // `scratch == final`: move into place (if built elsewhere) and
            // ingest, scanning on the way.
            let already_valid = ctx.move_into_place(&actual, scratch_path)?;
            if already_valid {
                // Someone else registered it meanwhile: never for an
                // input-addressed path under the scheduler's locks.
                return Err(RegisterError::Other(format!(
                    "output '{}' became valid during the build",
                    ctx.print(scratch_path)
                )));
            }
            let mut scanner = (!discard).then(|| PathRefScanner::from_paths(&referenceable));
            let tap: Option<&mut dyn NarTap> = scanner.as_mut().map(|s| s as &mut dyn NarTap);
            ingested = Some(
                req.store
                    .ingest_in_place(req.real_store_dir, scratch_path, tap)?,
            );
            scanner.map(|s| s.result_paths()).unwrap_or_default()
        } else if discard {
            BTreeSet::new()
        } else {
            scan_path(&actual, &referenceable)?
        };
        let others = refs
            .iter()
            .filter_map(|r| scratch_inverse.get(r).map(|n| (*n).to_owned()))
            .collect();
        pass1.insert(
            name.clone(),
            Pass1::Perhaps {
                refs,
                others,
                is_reg: ft == rustix::fs::FileType::RegularFile,
                is_exec: st.st_mode & 0o100 != 0,
                ingested,
            },
        );
    }

    let items: BTreeSet<String> = drv.outputs.keys().cloned().collect();
    let sorted = {
        let get = |n: &str| match pass1.get(n) {
            Some(Pass1::Perhaps { others, .. }) => others.clone(),
            _ => BTreeSet::new(),
        };
        topo_sort(&items, &get).map_err(|(path, parent)| {
            BuildError::rejected(format!(
                "cycle detected in build of '{}' in the references of output '{}' from output '{}'",
                magenta(&pdrv),
                magenta(path),
                magenta(parent)
            ))
        })?
    };

    // Pass 2, dependencies first.
    let mut output_rewrites: BTreeMap<String, String> = BTreeMap::new();
    let mut infos: BTreeMap<String, ValidPathInfo> = BTreeMap::new();
    let mut to_commit: Vec<OutputCommit> = Vec::new();
    // Locks on final paths the scheduler did not lock, held until the
    // outputs are registered.
    let mut final_locks: Vec<Box<dyn Send>> = Vec::new();
    for name in sorted {
        let output = drv
            .outputs
            .get(&name)
            .ok_or_else(|| RegisterError::Other(format!("unknown output '{name}'")))?;
        let scratch_path = scratch(&name)?.clone();
        let mut actual = location(req, &name, &scratch_path);
        let Some(p1) = pass1.remove(&name) else {
            return Err(BuildError::rejected(format!(
                "no output reference for '{}' in build of '{}'",
                magenta(&name),
                magenta(&pdrv)
            ))
            .into());
        };
        let (refs, is_reg, is_exec, merged_ingest) = match p1 {
            Pass1::AlreadyRegistered(p) => {
                if scratch_path != p {
                    output_rewrites.insert(
                        scratch_path.hash_part().to_owned(),
                        p.hash_part().to_owned(),
                    );
                }
                continue;
            }
            Pass1::Perhaps {
                refs,
                is_reg,
                is_exec,
                ingested,
                ..
            } => (refs, is_reg, is_exec, ingested),
        };
        // Rewrites only matter if the tree contains a hash to rewrite.
        let needs =
            |rw: &BTreeMap<String, String>| refs.iter().any(|r| rw.contains_key(r.hash_part()));
        // `rewriteRefs`: references with other outputs' final paths; the
        // self-reference is a flag (the CA fixed point).
        let rewrite_refs =
            |rw: &BTreeMap<String, String>| -> Result<(BTreeSet<StorePath>, bool), RegisterError> {
                let mut others = BTreeSet::new();
                let mut self_ref = false;
                for r in &refs {
                    if *r == scratch_path {
                        self_ref = true;
                    } else if let Some(h) = rw.get(r.hash_part()) {
                        others.insert(StorePath::from_base_name(&format!("{h}-{}", r.name()))?);
                    } else {
                        others.insert(r.clone());
                    }
                }
                Ok((others, self_ref))
            };

        // Keeps a copied FOD/impure output's private directory alive
        // until the output is moved out of it.
        let mut _tmp_guard: Option<StoreTempDir> = None;
        let mut info = match output {
            DerivationOutput::InputAddressed { path: required } => {
                if scratch_path != *required {
                    output_rewrites.insert(
                        scratch_path.hash_part().to_owned(),
                        required.hash_part().to_owned(),
                    );
                }
                if merged_ingest.is_none() && needs(&output_rewrites) {
                    ctx.rewrite_output(&actual, &output_rewrites)?;
                }
                let (mut others, self_ref) = rewrite_refs(&output_rewrites)?;
                if self_ref {
                    others.insert(required.clone());
                }
                let mut info = ValidPathInfo {
                    path: required.clone(),
                    info: ekabuild_core::UnkeyedValidPathInfo::new(
                        ekabuild_core::UnkeyedValidPathInfo::dummy_hash(),
                    ),
                };
                info.info.references = others;
                info
            }
            DerivationOutput::CaFixed { .. }
            | DerivationOutput::CaFloating { .. }
            | DerivationOutput::Impure { .. } => {
                let (method, algo) = match output {
                    DerivationOutput::CaFixed { ca } => (ca.method, ca.hash.algo()),
                    DerivationOutput::CaFloating { method, algo }
                    | DerivationOutput::Impure { method, algo } => (*method, *algo),
                    _ => unreachable!("matched above"),
                };
                if !matches!(output, DerivationOutput::CaFloating { .. }) {
                    let (guard, copy) = ctx.copy_to_temp(&actual)?;
                    _tmp_guard = Some(guard);
                    actual = copy;
                }
                if is_flat(method) && (!is_reg || is_exec) {
                    return Err(BuildError::rejected(format!(
                        "output path {} should be a non-executable regular file since recursive hashing is not enabled (one of outputHashMode={{flat,text}} is true)",
                        magenta(path_fmt(actual.display()))
                    ))
                    .into());
                }
                if needs(&output_rewrites) {
                    ctx.rewrite_output(&actual, &output_rewrites)?;
                }
                let old_hash = scratch_path.hash_part().to_owned();
                let got = ca_hash(method, algo, &actual, &old_hash)?;
                let (others, self_ref) = rewrite_refs(&output_rewrites)?;
                let info = ca::info_from_ca(
                    req.store_dir,
                    &output_path_name(&drv.name, &name),
                    method,
                    got,
                    others,
                    self_ref,
                )?;
                if scratch_path != info.path && self_ref {
                    let rw = BTreeMap::from([(old_hash, info.path.hash_part().to_owned())]);
                    ctx.rewrite_output(&actual, &rw)?;
                }
                info
            }
            DerivationOutput::Deferred => {
                return Err(RegisterError::Other(format!(
                    "output '{name}' of '{pdrv}' is deferred; the derivation must be resolved first"
                )));
            }
        };
        // Lock the final path if it is not the one the scheduler locked:
        // a fixed-output derivation with the wrong hash. Without waiting:
        // a build of the derivation with the right hash may hold it, and
        // waiting for it could deadlock (NixOS/nix#15846). If it is held,
        // the output is dropped and the hash mismatch reported
        // (`derivation-builder-impl.cc`, "Lock final output path").
        // Floating CA and impure outputs (no path known before the build,
        // so the scheduler locked `(drv, output)`) wait for the final
        // path's lock, as upstream does: another derivation may produce
        // the same path concurrently, and without the lock one build
        // deleted the other's unregistered tree while it was being
        // ingested (concern 153). Under the lock, `move_into_place` sees
        // the path valid and keeps the registered copy.
        if matches!(
            output,
            DerivationOutput::CaFloating { .. } | DerivationOutput::Impure { .. }
        ) && req.mode != BuildMode::Check
        {
            final_locks.push((req.lock_path)(&info.path));
        }
        if let DerivationOutput::CaFixed { .. } = output
            && output.path(req.store_dir, &drv.name, &name)?.as_ref() != Some(&info.path)
        {
            match (req.try_lock_path)(&info.path) {
                Some(g) => final_locks.push(g),
                None => {
                    tracing::debug!(
                        "failed to lock correct output path of {pdrv}, namely {}, not moving output",
                        ctx.real(&info.path).display()
                    );
                    delete_path(&actual)?;
                    check_ca_output(req.store_dir, req.drv_path, output, &info, &name)?;
                    return Err(RegisterError::Other(format!(
                        "output '{name}' of '{pdrv}' is at '{}', which another build holds",
                        ctx.print(&info.path)
                    )));
                }
            }
        }
        if merged_ingest.is_none() {
            ctx.canon_no_uid(&actual)?;
        }

        let already_valid = if merged_ingest.is_some() {
            false
        } else {
            ctx.move_into_place(&actual, &info.path)?
        };
        let dest = ctx.real(&info.path);

        if req.mode == BuildMode::Check {
            let at = if actual == dest {
                dest.clone()
            } else {
                actual.clone()
            };
            let (h, n) = hash_path(&at)?;
            info.info.nar_hash = h;
            info.info.nar_size = n;
            if let Some(old) = req.store.path_record(&info.path)?
                && old.state == PathState::Materialised
            {
                let mut old = old.info;
                if info.info.nar_hash != old.info.nar_hash {
                    let mut err = if req.diff_hook.is_some() || req.keep_failed {
                        let mut dst = dest.clone().into_os_string();
                        dst.push(".check");
                        let dst = PathBuf::from(dst);
                        delete_path(&dst)?;
                        move_path(&at, &dst)?;
                        if let Some(hook) = req.diff_hook {
                            run_diff_hook(
                                hook,
                                &ctx.print(&info.path),
                                &dst,
                                &pdrv,
                                req.tmp_dir,
                                req.log_error,
                            );
                        }
                        BuildError::new(
                            BuildFailureStatus::NotDeterministic,
                            format!(
                                "derivation '{}' may not be deterministic: output {} differs from {}",
                                magenta(&pdrv),
                                magenta(path_fmt(dest.display())),
                                magenta(path_fmt(dst.display()))
                            ),
                        )
                    } else {
                        BuildError::new(
                            BuildFailureStatus::NotDeterministic,
                            format!(
                                "derivation '{}' may not be deterministic: output {} differs",
                                magenta(&pdrv),
                                magenta(path_fmt(dest.display()))
                            ),
                        )
                    };
                    err.is_non_deterministic = true;
                    return Err(err.into());
                }
                // Verified: now ultimately trusted.
                if !old.info.ultimate {
                    old.info.ultimate = true;
                    req.signer
                        .sign_path(&mut old)
                        .map_err(RegisterError::Other)?;
                    req.store.commit_outputs(
                        req.real_store_dir,
                        vec![OutputCommit {
                            info: old,
                            content: None,
                        }],
                        Vec::new(),
                    )?;
                }
            }
        } else {
            let content = if already_valid {
                let rec = req
                    .store
                    .path_record(&info.path)?
                    .ok_or_else(|| RegisterError::Other(format!("'{}' vanished", info.path)))?;
                info.info.nar_hash = rec.info.info.nar_hash;
                info.info.nar_size = rec.info.info.nar_size;
                None
            } else {
                let ing = match merged_ingest {
                    Some(i) => i,
                    None => req
                        .store
                        .ingest_in_place(req.real_store_dir, &info.path, None)?,
                };
                info.info.nar_hash = ing.nar().hash.clone();
                info.info.nar_size = ing.nar().size;
                Some(ing)
            };
            info.info.deriver = Some(req.drv_path.clone());
            info.info.ultimate = true;
            req.signer
                .sign_path(&mut info)
                .map_err(RegisterError::Other)?;
            if scratch_path != info.path {
                output_rewrites.insert(
                    scratch_path.hash_part().to_owned(),
                    info.path.hash_part().to_owned(),
                );
            }
            let commit = OutputCommit {
                info: info.clone(),
                content,
            };
            if info.info.ca.is_some() {
                // Registered at once, so that a fixed-output derivation
                // with the wrong hash still keeps its result.
                req.store
                    .commit_outputs(req.real_store_dir, vec![commit], Vec::new())?;
                ctx.unregistered.retain(|p| *p != dest);
            } else {
                to_commit.push(commit);
            }
        }
        infos.insert(name, info);
    }

    let query = |p: &StorePath| -> Result<Option<(u64, BTreeSet<StorePath>)>, RegisterError> {
        Ok(match req.store.path_record(p)? {
            Some(r) if r.state == PathState::Materialised => {
                Some((r.info.info.nar_size, r.info.info.references))
            }
            _ => None,
        })
    };
    check_outputs(
        req.store_dir,
        req.drv_path,
        &drv.name,
        &drv.outputs,
        &req.options.output_checks,
        &infos,
        &query,
    )?;

    if req.mode == BuildMode::Check {
        return Ok(Registered {
            infos,
            built_outputs: BTreeMap::new(),
        });
    }

    let mut built_outputs = BTreeMap::new();
    let mut realisations = Vec::new();
    for (name, info) in &infos {
        let mut r = Realisation {
            id: DrvOutput {
                drv_path: req.drv_path.clone(),
                output_name: name.clone(),
            },
            value: UnkeyedRealisation::new(info.path.clone()),
        };
        if req.register_realisations {
            req.signer
                .sign_realisation(&mut r)
                .map_err(RegisterError::Other)?;
            realisations.push(r.clone());
        }
        built_outputs.insert(name.clone(), r);
    }
    let committed: Vec<PathBuf> = to_commit.iter().map(|c| ctx.real(&c.info.path)).collect();
    req.store
        .commit_outputs(req.real_store_dir, to_commit, realisations)?;
    ctx.unregistered.retain(|p| !committed.contains(p));
    Ok(Registered {
        infos,
        built_outputs,
    })
}

/// `handleDiffHook`: runs `hook tryA tryB drvPath tmpDir` in `/`; its
/// output is logged as an error, a failure only logged.
fn run_diff_hook(
    hook: &Path,
    try_a: &str,
    try_b: &Path,
    drv_path: &str,
    tmp_dir: &Path,
    log_error: &dyn Fn(&str),
) {
    let r = std::process::Command::new(hook)
        .args([
            std::ffi::OsStr::new(try_a),
            try_b.as_os_str(),
            std::ffi::OsStr::new(drv_path),
            tmp_dir.as_os_str(),
        ])
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output();
    match r {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout);
            let s = s.trim_end_matches(['\n', '\r']);
            if !s.is_empty() {
                log_error(s);
            }
        }
        // `HintFmt("diff hook execution failed: %s", ei.msg.str())`
        // wraps the inner (already formatted) message once more.
        Ok(out) => log_error(&format!(
            "diff hook execution failed: {}",
            magenta(format!(
                "diff-hook program {} {}",
                magenta(path_fmt(hook.display())),
                magenta(status_to_string(out.status))
            ))
        )),
        Err(e) => log_error(&format!(
            "diff hook execution failed: {}",
            magenta(format!(
                "executing {}: {e}",
                magenta(path_fmt(hook.display()))
            ))
        )),
    }
}

/// Upstream `statusToString`.
fn status_to_string(st: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    if let Some(c) = st.code() {
        format!("failed with exit code {c}")
    } else if let Some(s) = st.signal() {
        format!("failed due to signal {s}")
    } else {
        "died abnormally".to_owned()
    }
}

#[cfg(test)]
mod tests;
