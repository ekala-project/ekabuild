//! Recursive Nix and `builder-rpc-v0` (M3c WP10, `docs/m3-design.md` §1,
//! Decision 14): the daemon a build talks to through `<build>/.nix-socket`.
//!
//! Upstream: `UnixDerivationBuilderImpl::startDaemon`/`stopDaemon`/
//! `submitOutput` (`nix:src/libstore/unix/build/unix-derivation-builder.cc:666-807`),
//! `RestrictionContext` (`nix:src/libstore/include/nix/store/restricted-store.hh`)
//! and `checkSubmittedOutputs`
//! (`nix:src/libstore/build/derivation-builder-impl.cc:717-772`).
//!
//! A build whose `requiredSystemFeatures` contain `recursive-nix` or
//! `builder-rpc-v0` gets a Unix socket `.nix-socket` in its build directory
//! (`tmpDir`) and `NIX_REMOTE=unix://<tmpDirInSandbox>/.nix-socket`. The
//! executor binds the socket ([`bind_socket`]) and hands it, with a
//! [`RestrictionContext`], to the daemon's [`RecursiveDaemon`], which
//! serves the worker protocol on it over a restricted view of the store
//! (in `ekabuildd`). The socket lives in the build directory, which the
//! namespace sandbox (M3b) bind-mounts at `sandbox-build-dir`; so the same
//! placement works with and without the sandbox, and `NIX_REMOTE` names
//! the in-sandbox path.
//!
//! The context records what the build may see: its input closure
//! (`originalPaths`), plus every path it added or built through the socket
//! (`addedPaths`), which the outputs may then reference. With
//! `builder-rpc-v0` the builder submits its outputs
//! ([`RestrictionContext::submit_output`]) instead of writing them, and
//! [`check_submitted_outputs`] registers them.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixListener;
use std::path::Path;

use ekabuild_core::derivation::{BasicDerivation, DerivationOptions, DerivationOutput};
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_core::{
    BuildFailureStatus, DrvOutput, Realisation, SingleDerivedPath, UnkeyedRealisation,
    ValidPathInfo,
};
use ekabuild_db::PathState;
use ekabuild_store::Store;
use futures::future::BoxFuture;
use parking_lot::Mutex;

use crate::register::{BuildError, RegisterError, Signer, check_outputs, magenta};

/// The socket's name in the build directory (`startDaemon`).
pub const SOCKET_NAME: &str = ".nix-socket";

/// The system feature that gives a build a recursive Nix daemon.
pub const FEATURE_RECURSIVE_NIX: &str = "recursive-nix";
/// The system feature that gives a build the `builder-rpc-v0` daemon
/// (`drvFeatureBuilderRpcV0`).
pub const FEATURE_BUILDER_RPC_V0: &str = "builder-rpc-v0";

/// Which daemon a build gets (`daemon::RecursiveFlag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecursiveMode {
    /// `recursive-nix`: the full (restricted) protocol.
    Recursive,
    /// `builder-rpc-v0`: an allowlist of operations plus `SubmitOutput`;
    /// the outputs are the submitted paths.
    Submitted,
}

impl RecursiveMode {
    /// The mode `required` (`getRequiredSystemFeatures`) asks for, if any:
    /// `builder-rpc-v0` wins (`usingSubmitted`).
    pub fn from_features(required: &BTreeSet<String>) -> Option<Self> {
        if required.contains(FEATURE_BUILDER_RPC_V0) {
            Some(Self::Submitted)
        } else if required.contains(FEATURE_RECURSIVE_NIX) {
            Some(Self::Recursive)
        } else {
            None
        }
    }
}

/// Makes an added path appear in the build's view of the store
/// (`addDependencyImpl`). Unsandboxed builds see the whole store, so they
/// need none; the namespace sandbox (M3b) bind-mounts the path.
pub type AddDependencyFn = Box<dyn Fn(&StorePath) -> Result<(), String> + Send + Sync>;

#[derive(Debug, Default)]
struct State {
    added_paths: BTreeSet<StorePath>,
    added_drv_outputs: BTreeSet<DrvOutput>,
    submitted: BTreeMap<String, StorePath>,
}

/// What a recursive build may see and has submitted
/// (`RestrictionContext`, shared by every connection of the build).
pub struct RestrictionContext {
    pub store_dir: StoreDir,
    pub drv_path: StorePath,
    pub mode: RecursiveMode,
    original: BTreeSet<StorePath>,
    state: Mutex<State>,
    add_dependency_impl: Option<AddDependencyFn>,
}

impl std::fmt::Debug for RestrictionContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestrictionContext")
            .field("drv_path", &self.drv_path)
            .field("mode", &self.mode)
            .field("original", &self.original.len())
            .field("state", &*self.state.lock())
            .finish_non_exhaustive()
    }
}

impl RestrictionContext {
    /// `original`: the input closure (`inputPaths`).
    pub fn new(
        store_dir: StoreDir,
        drv_path: StorePath,
        mode: RecursiveMode,
        original: BTreeSet<StorePath>,
    ) -> Self {
        Self {
            store_dir,
            drv_path,
            mode,
            original,
            state: Mutex::new(State::default()),
            add_dependency_impl: None,
        }
    }

    /// Set how added paths are made visible to the builder (the sandbox).
    #[must_use]
    pub fn with_add_dependency(mut self, f: AddDependencyFn) -> Self {
        self.add_dependency_impl = Some(f);
        self
    }

    /// `originalPaths`.
    pub fn original_paths(&self) -> &BTreeSet<StorePath> {
        &self.original
    }

    /// `isAllowed(StorePath)`: in the input closure, or added.
    pub fn is_allowed(&self, path: &StorePath) -> bool {
        self.original.contains(path) || self.state.lock().added_paths.contains(path)
    }

    /// `isAllowed(DrvOutput)`: built through the socket.
    pub fn is_allowed_output(&self, id: &DrvOutput) -> bool {
        self.state.lock().added_drv_outputs.contains(id)
    }

    /// `isAllowed(DerivedPath)`: the store path part (`pathPartOfReq`).
    pub fn is_allowed_derived(&self, path: &SingleDerivedPath) -> bool {
        self.is_allowed(path_part(path))
    }

    /// `addDependency`: `path` may be referenced by the outputs and is
    /// visible to the builder. A path that is already allowed is a no-op.
    /// With `builder-rpc-v0` the sandbox is not modified
    /// (`shouldModifySandbox`).
    pub fn add_dependency(&self, path: &StorePath) -> Result<(), String> {
        if self.is_allowed(path) {
            return Ok(());
        }
        if self.mode == RecursiveMode::Recursive
            && let Some(f) = &self.add_dependency_impl
        {
            f(path)?;
        }
        self.state.lock().added_paths.insert(path.clone());
        Ok(())
    }

    /// Record a derivation output built through the socket.
    pub fn add_drv_output(&self, id: DrvOutput) {
        self.state.lock().added_drv_outputs.insert(id);
    }

    /// `queryAllValidPaths` of the restricted store: the input closure and
    /// the added paths.
    pub fn all_paths(&self) -> BTreeSet<StorePath> {
        let mut all = self.original.clone();
        all.extend(self.state.lock().added_paths.iter().cloned());
        all
    }

    /// `addedPaths`.
    pub fn added_paths(&self) -> BTreeSet<StorePath> {
        self.state.lock().added_paths.clone()
    }

    /// `submitOutput` (`unix-derivation-builder.cc:785-805`): only opaque
    /// paths, each output once.
    pub fn submit_output(&self, path: &SingleDerivedPath, output: &str) -> Result<(), String> {
        let sd = &self.store_dir;
        let SingleDerivedPath::Opaque(p) = path else {
            return Err(format!(
                "Attempted to submit Built path '{}' for output '{}'.\n \
                 Only Opaque paths are supported, see https://github.com/NixOS/nix/issues/12727",
                magenta(path.render_with(sd)),
                magenta(output)
            ));
        };
        let mut st = self.state.lock();
        if let Some(old) = st.submitted.get(output) {
            return Err(format!(
                "Attempted to submit duplicate output '{}' (old '{}', new '{}')",
                magenta(output),
                magenta(sd.display(old)),
                magenta(sd.display(p))
            ));
        }
        st.submitted.insert(output.to_owned(), p.clone());
        Ok(())
    }

    /// The submitted outputs.
    pub fn submitted(&self) -> BTreeMap<String, StorePath> {
        self.state.lock().submitted.clone()
    }
}

/// `pathPartOfReq`: the innermost store path.
pub fn path_part(p: &SingleDerivedPath) -> &StorePath {
    match p {
        SingleDerivedPath::Opaque(p) => p,
        SingleDerivedPath::Built { drv_path, .. } => path_part(drv_path),
    }
}

/// Serves a build's socket (implemented by the daemon, which owns the
/// session code).
pub trait RecursiveDaemon: Send + Sync + 'static {
    /// Start serving `listener` for the build `ctx` describes. Called
    /// within the tokio runtime.
    fn start(
        &self,
        listener: UnixListener,
        ctx: std::sync::Arc<RestrictionContext>,
    ) -> Result<RecursiveHandle, String>;
}

/// A running build daemon; dropping it kills it and its connections.
pub struct RecursiveHandle {
    stop: Option<Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>>,
}

impl std::fmt::Debug for RecursiveHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecursiveHandle").finish_non_exhaustive()
    }
}

impl RecursiveHandle {
    /// `stop`: stop accepting, then wait for the open connections to end
    /// (`stopDaemon`). Its future must also cancel everything when dropped.
    pub fn new(stop: impl FnOnce() -> BoxFuture<'static, ()> + Send + 'static) -> Self {
        Self {
            stop: Some(Box::new(stop)),
        }
    }

    /// `stopDaemon`: the builder has exited, so its connections end.
    pub async fn stop(mut self) {
        if let Some(s) = self.stop.take() {
            s().await;
        }
    }
}

impl Drop for RecursiveHandle {
    fn drop(&mut self) {
        // The stop future, dropped unpolled, cancels the daemon.
        if let Some(s) = self.stop.take() {
            drop(s());
        }
    }
}

/// Longest `sun_path` (including the terminating NUL).
const SUN_PATH_MAX: usize = 108;

/// `createUnixDomainSocket(<dir>/.nix-socket, 0600)`. A path too long for
/// `sun_path` is bound through `/proc/self/fd/<dir fd>/` (upstream forks
/// and `chdir`s instead).
pub fn bind_socket(dir: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(SOCKET_NAME);
    let _ = std::fs::remove_file(&path);
    let listener = if path.as_os_str().len() < SUN_PATH_MAX {
        UnixListener::bind(&path)?
    } else {
        let d = std::fs::File::open(dir)?;
        use std::os::fd::AsRawFd;
        let short = format!("/proc/self/fd/{}/{SOCKET_NAME}", d.as_raw_fd());
        UnixListener::bind(short)?
    };
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// `checkSubmittedOutputs` (`derivation-builder-impl.cc:717-772`): the
/// submitted paths pass `checkOutputs`; every output must have been
/// submitted; a realisation is registered for each (signed). Nothing is
/// scanned or moved: the paths are already valid.
#[allow(clippy::too_many_arguments)]
pub fn check_submitted_outputs(
    store: &Store,
    store_dir: &StoreDir,
    real_store_dir: &Path,
    drv_path: &StorePath,
    drv: &BasicDerivation,
    options: &DerivationOptions<StorePath>,
    submitted: &BTreeMap<String, StorePath>,
    signer: &dyn Signer,
) -> Result<BTreeMap<String, Realisation>, RegisterError> {
    let mut infos: BTreeMap<String, ValidPathInfo> = BTreeMap::new();
    for (name, path) in submitted {
        match store.path_record(path)? {
            Some(r) if r.state == PathState::Materialised => {
                infos.insert(name.clone(), r.info);
            }
            _ => {
                return Err(RegisterError::Build(BuildError::new(
                    BuildFailureStatus::MiscFailure,
                    format!("path '{}' is not valid", magenta(store_dir.display(path))),
                )));
            }
        }
    }
    let query = |p: &StorePath| -> Result<Option<(u64, BTreeSet<StorePath>)>, RegisterError> {
        Ok(match store.path_record(p)? {
            Some(r) if r.state == PathState::Materialised => {
                Some((r.info.info.nar_size, r.info.info.references))
            }
            _ => None,
        })
    };
    check_outputs(
        store_dir,
        drv_path,
        &drv.name,
        &drv.outputs,
        &options.output_checks,
        &infos,
        &query,
    )?;
    let mut built = BTreeMap::new();
    let mut realisations = Vec::new();
    for (name, output) in &drv.outputs {
        let Some(path) = submitted.get(name) else {
            return Err(RegisterError::Build(BuildError::new(
                BuildFailureStatus::OutputRejected,
                format!(
                    "builder for '{}' failed to submit output path for '{}'",
                    magenta(store_dir.display(drv_path)),
                    magenta(name)
                ),
            )));
        };
        debug_assert!(matches!(
            output,
            DerivationOutput::CaFloating { .. } | DerivationOutput::CaFixed { .. }
        ));
        let mut r = Realisation {
            id: DrvOutput {
                drv_path: drv_path.clone(),
                output_name: name.clone(),
            },
            value: UnkeyedRealisation::new(path.clone()),
        };
        signer
            .sign_realisation(&mut r)
            .map_err(RegisterError::Other)?;
        realisations.push(r.clone());
        built.insert(name.clone(), r);
    }
    store.commit_outputs(real_store_dir, Vec::new(), realisations)?;
    Ok(built)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sp(s: &str) -> StorePath {
        StoreDir::default().parse_path(s).unwrap()
    }

    #[test]
    fn restriction_and_submission() {
        let input = sp("/nix/store/9m03d616k15b936bvccc2i10sv701j06-input");
        let added = sp("/nix/store/8b34bfyrmg4hjip1janpiciaawxznp4l-added");
        let drv = sp("/nix/store/zxlkppyns8lig12q2v94dlxbdpcl2js1-x.drv");
        let ctx = RestrictionContext::new(
            StoreDir::default(),
            drv.clone(),
            RecursiveMode::Submitted,
            BTreeSet::from([input.clone()]),
        );
        assert!(ctx.is_allowed(&input));
        assert!(!ctx.is_allowed(&added));
        ctx.add_dependency(&added).unwrap();
        assert!(ctx.is_allowed(&added));
        assert_eq!(ctx.all_paths().len(), 2);
        assert_eq!(ctx.added_paths(), BTreeSet::from([added.clone()]));
        let built = SingleDerivedPath::Built {
            drv_path: Box::new(SingleDerivedPath::Opaque(drv)),
            output: "out".into(),
        };
        assert!(ctx.is_allowed_derived(&SingleDerivedPath::Opaque(input.clone())));
        assert!(
            ctx.submit_output(&built, "out")
                .unwrap_err()
                .contains("Only Opaque paths are supported")
        );
        ctx.submit_output(&SingleDerivedPath::Opaque(added.clone()), "out")
            .unwrap();
        let e = ctx
            .submit_output(&SingleDerivedPath::Opaque(input), "out")
            .unwrap_err();
        assert!(e.contains("submit duplicate output"), "{e}");
        assert_eq!(ctx.submitted()["out"], added);
    }

    #[test]
    fn mode_from_features() {
        let f = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
        assert_eq!(RecursiveMode::from_features(&f(&["kvm"])), None);
        assert_eq!(
            RecursiveMode::from_features(&f(&["recursive-nix"])),
            Some(RecursiveMode::Recursive)
        );
        assert_eq!(
            RecursiveMode::from_features(&f(&["recursive-nix", "builder-rpc-v0"])),
            Some(RecursiveMode::Submitted)
        );
    }

    #[test]
    fn long_socket_paths_bind() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a".repeat(60)).join("b".repeat(60));
        std::fs::create_dir_all(&deep).unwrap();
        let l = bind_socket(&deep).unwrap();
        assert!(deep.join(SOCKET_NAME).exists());
        drop(l);
        let short = bind_socket(dir.path()).unwrap();
        drop(short);
    }
}
