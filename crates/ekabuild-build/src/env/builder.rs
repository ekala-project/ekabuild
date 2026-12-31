//! The builder's environment, arguments and extra files (`initEnv`).
//!
//! Mirrors `UnixDerivationBuilderImpl::initEnv`, `startDaemon` (for
//! `NIX_REMOTE`) and the exec part of `runChild`
//! (`nix:src/libstore/unix/build/unix-derivation-builder.cc:572-680,915-929`),
//! plus `setBuildTmpDir`/`tmpDirInSandbox` of the plain and chroot
//! builders (`unix-derivation-builder-impl.hh:172-184`,
//! `chroot-derivation-builder.cc:9-27`).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use ekabuild_core::derivation::{ByteString, DerivationError, DerivationType, rewrite_strings};
use ekabuild_core::store_path::StoreDir;

use super::EnvError;
use super::desugar::DesugaredEnv;

/// `homeDir`: a path that must not exist.
pub const HOME_DIR: &str = "/homeless-shelter";

/// The build directory as seen from the host and from the builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildDirLayout {
    /// `topTmpDir`: the directory created under `build-dir`.
    pub top_tmp_dir: PathBuf,
    /// `tmpDir`: where the builder's files live on the host.
    pub tmp_dir: PathBuf,
    /// `tmpDirInSandbox()`: the same directory as the builder sees it.
    pub tmp_dir_in_sandbox: PathBuf,
    /// Whether the builder gets a private store view (a chroot).
    pub sandboxed: bool,
}

impl BuildDirLayout {
    /// The unsandboxed builder: the builder sees the host path.
    pub fn unsandboxed(top_tmp_dir: PathBuf) -> Self {
        Self {
            tmp_dir: top_tmp_dir.clone(),
            tmp_dir_in_sandbox: top_tmp_dir.clone(),
            top_tmp_dir,
            sandboxed: false,
        }
    }

    /// The chroot builder: files live in `<top>/build` (under a
    /// directory the builder cannot reach) and appear at
    /// `sandbox_build_dir` (`sandbox-build-dir`, default `/build`).
    pub fn sandboxed(top_tmp_dir: PathBuf, sandbox_build_dir: PathBuf) -> Self {
        Self {
            tmp_dir: top_tmp_dir.join("build"),
            tmp_dir_in_sandbox: sandbox_build_dir,
            top_tmp_dir,
            sandboxed: true,
        }
    }

    /// An `external-builders` program (`ExternalDerivationBuilder`,
    /// `nix:src/libstore/unix/build/external-derivation-builder.cc`): files
    /// live in `<top>/build` and the builder is told they are in `/build`,
    /// but there is no private store view.
    pub fn external(top_tmp_dir: PathBuf) -> Self {
        Self {
            tmp_dir: top_tmp_dir.join("build"),
            tmp_dir_in_sandbox: PathBuf::from("/build"),
            top_tmp_dir,
            sandboxed: false,
        }
    }

    /// `needsHashRewrite`: without a private store view, present outputs
    /// must be built at another path.
    pub fn needs_hash_rewrite(&self) -> bool {
        !self.sandboxed
    }

    /// `getPathsInSandbox`'s check: the store dir must not lie inside
    /// the sandbox build dir (a string prefix test, as upstream).
    pub fn check(&self, store_dir: &StoreDir) -> Result<(), EnvError> {
        if self.sandboxed
            && store_dir
                .as_str()
                .as_bytes()
                .starts_with(self.tmp_dir_in_sandbox.as_os_str().as_bytes())
        {
            return Err(EnvError::Invalid(
                "`sandbox-build-dir` must not contain the storeDir".to_owned(),
            ));
        }
        Ok(())
    }

    /// `tmpDirInSandbox() / name`.
    pub fn in_sandbox(&self, name: &Path) -> PathBuf {
        self.tmp_dir_in_sandbox.join(name)
    }
}

/// The inputs of `initEnv` that are not in the [`DesugaredEnv`].
#[derive(Clone, Copy)]
pub struct EnvParams<'a> {
    pub store_dir: &'a StoreDir,
    pub layout: &'a BuildDirLayout,
    pub drv_type: DerivationType,
    /// `NIX_BUILD_CORES`: the share granted at admission (Decision 27;
    /// upstream: `cores`, or the detected default when 0).
    pub build_cores: u64,
    /// The derivation's `impureEnvVars` option.
    pub impure_env_vars: &'a BTreeSet<String>,
    /// The `impure-env` setting.
    pub impure_env: &'a BTreeMap<String, String>,
    /// Whether `configurable-impure-env` is enabled; required when
    /// `impure_env` is non-empty and the derivation is not sandboxed.
    pub configurable_impure_env: bool,
    /// The daemon's own environment (`getEnv`), for `impureEnvVars`.
    pub host_env: &'a dyn Fn(&str) -> Option<String>,
    /// Recursive Nix / `builder-rpc-v0`: set `NIX_REMOTE` to the socket
    /// `.nix-socket` in the build directory.
    pub recursive_nix: bool,
}

impl std::fmt::Debug for EnvParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvParams")
            .field("store_dir", &self.store_dir)
            .field("layout", &self.layout)
            .field("drv_type", &self.drv_type)
            .field("build_cores", &self.build_cores)
            .field("impure_env_vars", &self.impure_env_vars)
            .field("recursive_nix", &self.recursive_nix)
            .finish_non_exhaustive()
    }
}

/// What the builder is started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderEnv {
    /// `env`, before `inputRewrites`.
    pub env: BTreeMap<ByteString, ByteString>,
    /// Files to write into the build directory (`tmpDir`, by name,
    /// `O_EXCL`, owned by the builder), already rewritten.
    pub extra_files: BTreeMap<String, Vec<u8>>,
    /// The program to exec: `drv.builder`, *not* rewritten.
    pub program: ByteString,
    /// `argv`: `baseNameOf(builder)`, then the rewritten args.
    pub argv: Vec<Vec<u8>>,
    /// `envp`: `rewriteStrings(name + "=" + value)` in `env` order. The
    /// rewrite runs over the joined string, as upstream.
    pub envp: Vec<Vec<u8>>,
}

impl BuilderEnv {
    /// `initEnv` followed by the rewriting `runChild` does before exec.
    pub fn new(
        builder: &ByteString,
        args: &[ByteString],
        desugared: &DesugaredEnv,
        input_rewrites: &BTreeMap<String, String>,
        p: &EnvParams<'_>,
    ) -> Result<Self, EnvError> {
        let env = init_env(desugared, p)?;
        let extra_files = desugared
            .extra_files
            .iter()
            .map(|(name, contents)| (name.clone(), rewrite_strings(contents, input_rewrites)))
            .collect();
        let mut argv = vec![base_name_of(builder).to_vec()];
        argv.extend(args.iter().map(|a| rewrite_strings(a, input_rewrites)));
        let envp = env
            .iter()
            .map(|(k, v)| {
                let mut kv = Vec::with_capacity(k.len() + 1 + v.len());
                kv.extend_from_slice(k);
                kv.push(b'=');
                kv.extend_from_slice(v);
                rewrite_strings(&kv, input_rewrites)
            })
            .collect();
        Ok(Self {
            env,
            extra_files,
            program: builder.clone(),
            argv,
            envp,
        })
    }
}

fn path_bytes(p: &Path) -> ByteString {
    p.as_os_str().as_bytes().into()
}

/// `initEnv`: the environment (map order is the exec order).
pub fn init_env(
    desugared: &DesugaredEnv,
    p: &EnvParams<'_>,
) -> Result<BTreeMap<ByteString, ByteString>, EnvError> {
    let mut env: BTreeMap<ByteString, ByteString> = BTreeMap::new();
    let mut set = |k: &str, v: ByteString| {
        env.insert(k.into(), v);
    };
    set("PATH", "/path-not-set".into());
    set("HOME", HOME_DIR.into());
    set("NIX_STORE", p.store_dir.as_str().into());
    set("NIX_BUILD_CORES", p.build_cores.to_string().into());

    for (name, info) in &desugared.variables {
        let value = if info.prepend_build_directory {
            path_bytes(
                &p.layout
                    .in_sandbox(Path::new(std::ffi::OsStr::from_bytes(&info.value))),
            )
        } else {
            info.value.clone()
        };
        env.insert(name.clone(), value);
    }

    let top = path_bytes(&p.layout.tmp_dir_in_sandbox);
    for k in ["NIX_BUILD_TOP", "TMPDIR", "TEMPDIR", "TMP", "TEMP", "PWD"] {
        env.insert(k.into(), top.clone());
    }

    if p.drv_type.is_fixed() {
        env.insert("NIX_OUTPUT_CHECKED".into(), "1".into());
    }

    if !p.drv_type.is_sandboxed() {
        if !p.impure_env.is_empty() && !p.configurable_impure_env {
            return Err(EnvError::Derivation(DerivationError::MissingFeature {
                feature: "configurable-impure-env",
                reason: String::new(),
            }));
        }
        for i in p.impure_env_vars {
            let v = match p.impure_env.get(i) {
                Some(v) => v.clone(),
                None => (p.host_env)(i).unwrap_or_default(),
            };
            env.insert(i.as_str().into(), v.into());
        }
    }

    env.insert("NIX_LOG_FD".into(), "2".into());
    env.insert("TERM".into(), "xterm-256color".into());

    if p.recursive_nix {
        let mut v = b"unix://".to_vec();
        v.extend_from_slice(
            p.layout
                .in_sandbox(Path::new(".nix-socket"))
                .as_os_str()
                .as_bytes(),
        );
        env.insert("NIX_REMOTE".into(), v.into());
    }
    Ok(env)
}

/// `baseNameOf` (`nix:src/libutil/file-system.cc:141-157`): the last
/// component, ignoring trailing slashes.
pub fn base_name_of(path: &[u8]) -> &[u8] {
    if path.is_empty() {
        return path;
    }
    let mut last = path.len() - 1;
    while last > 0 && path[last] == b'/' {
        last -= 1;
    }
    let pos = path[..=last]
        .iter()
        .rposition(|&c| c == b'/')
        .map_or(0, |p| p + 1);
    &path[pos..=last]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_name() {
        for (p, b) in [
            ("/nix/store/x-bash/bin/bash", "bash"),
            ("bash", "bash"),
            ("/a/b//", "b"),
            ("/", ""),
            ("", ""),
            ("builtin:fetchurl", "builtin:fetchurl"),
        ] {
            assert_eq!(base_name_of(p.as_bytes()), b.as_bytes(), "{p}");
        }
    }
}
