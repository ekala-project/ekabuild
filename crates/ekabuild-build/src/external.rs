//! `external-builders` (upstream 2.37, `nix:src/libstore/unix/build/external-derivation-builder.cc`):
//! a derivation whose `system` an entry lists is handed to that program
//! instead of being run in the sandbox.
//!
//! As upstream's `ExternalDerivationBuilder` (a `UnixDerivationBuilderImpl`
//! without a chroot):
//! - creating it requires the `external-builders` experimental feature
//!   ([`XP_DISABLED`]), and `recursive-nix` is refused
//!   ([`RECURSIVE_NIX_UNSUPPORTED`]);
//! - the build directory is `<topTmpDir>/build`, which the builder is told
//!   is `/build` (`tmpDirInSandbox`), and outputs are built as without a
//!   sandbox (scratch paths when needed, in the real store dir);
//! - `<topTmpDir>/build.json` describes the build ([`build_json`]);
//! - the program runs in `tmpDir` as `program args… <topTmpDir>/build.json`
//!   with the daemon's own environment (`execv`), stdin `/dev/null` and
//!   stdout and stderr the build log, in a session of its own
//!   (`commonChildInit`), and without the sandbox's hardening;
//! - it must print `"\2\n"` once its setup is done, as upstream's own
//!   child does before `execve` (`processSandboxSetupMessages`); lines
//!   before it are setup messages, the rest is the build log;
//! - its exit status is the builder's, and outputs are registered as for
//!   any build.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ekabuild_core::derivation::{BasicDerivation, ByteString, rewrite_strings};
use ekabuild_core::store_path::{StoreDir, StorePath};

/// The JSON file's name in the top build directory.
pub const BUILD_JSON: &str = "build.json";

/// `experimentalFeatureSettings.require(Xp::ExternalBuilders)` in the
/// builder's constructor (`MissingExperimentalFeature`,
/// `nix:src/libutil/experimental-features.cc`).
pub const XP_DISABLED: &str = "experimental Nix feature 'external-builders' is disabled; add \
                               '--extra-experimental-features external-builders' to enable it";

/// `ExternalDerivationBuilder::startChild`.
pub const RECURSIVE_NIX_UNSUPPORTED: &str =
    "'recursive-nix' is not supported yet by external derivation builders";

/// What [`build_json`] describes.
#[derive(Debug)]
pub struct BuildDescription<'a> {
    pub drv: &'a BasicDerivation,
    /// The builder's environment before rewriting (`env`).
    pub env: &'a BTreeMap<ByteString, ByteString>,
    /// `inputRewrites`.
    pub input_rewrites: &'a BTreeMap<String, String>,
    pub top_tmp_dir: &'a Path,
    pub tmp_dir: &'a Path,
    pub tmp_dir_in_sandbox: &'a Path,
    pub store_dir: &'a StoreDir,
    pub real_store_dir: &'a Path,
    pub input_paths: &'a BTreeSet<StorePath>,
    /// `scratchOutputs`.
    pub outputs: &'a BTreeMap<String, StorePath>,
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn p(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The build's JSON description, as `ExternalDerivationBuilder::startChild`
/// writes it (`json.dump()`: compact, keys sorted): `version` 1,
/// `builder` (not rewritten), `args` and `env` values with
/// `inputRewrites` applied, the build directories, `storeDir`,
/// `realStoreDir`, `system`, `inputPaths` and the scratch `outputs`.
pub fn build_json(d: &BuildDescription<'_>) -> String {
    let args: Vec<String> = d
        .drv
        .args
        .iter()
        .map(|a| s(&rewrite_strings(a, d.input_rewrites)))
        .collect();
    let env: BTreeMap<String, String> = d
        .env
        .iter()
        .map(|(k, v)| (s(k), s(&rewrite_strings(v, d.input_rewrites))))
        .collect();
    let input_paths: Vec<String> = d
        .input_paths
        .iter()
        .map(|i| d.store_dir.display(i))
        .collect();
    let outputs: BTreeMap<&str, String> = d
        .outputs
        .iter()
        .map(|(n, o)| (n.as_str(), d.store_dir.display(o)))
        .collect();
    let v = serde_json::json!({
        "version": 1,
        "builder": s(&d.drv.builder),
        "args": args,
        "env": env,
        "topTmpDir": p(d.top_tmp_dir),
        "tmpDir": p(d.tmp_dir),
        "tmpDirInSandbox": p(d.tmp_dir_in_sandbox),
        "storeDir": d.store_dir.as_str(),
        "realStoreDir": p(d.real_store_dir),
        "system": s(&d.drv.platform),
        "inputPaths": input_paths,
        "outputs": outputs,
    });
    // serde_json's maps are sorted, as nlohmann's.
    serde_json::to_string(&v).unwrap_or_default()
}
