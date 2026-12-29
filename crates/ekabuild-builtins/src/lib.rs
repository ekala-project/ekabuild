//! The `builtin:` builders (`docs/m3-design.md` §9.1, WP8).
//!
//! Upstream runs builtins *inside the forked builder child*, after the
//! sandbox is set up (`nix:src/libstore/unix/build/unix-derivation-builder.cc`,
//! `runChild`). ekabuild never forks the daemon, so the executor instead
//! runs the `ekabuild-builtins` binary **as the builder**, through the same
//! sandbox helper and with the same `ekabuild_sandbox::SandboxSpec` as any
//! other builder: builtins get identical isolation.
//!
//! # Invocation contract
//!
//! ```text
//! ekabuild-builtins <name> [--context <file>]
//! ```
//!
//! - `<name>` is the builder without its `builtin:` prefix (`fetchurl`,
//!   `buildenv`, `unpack-channel`); the full `builtin:<name>` is accepted
//!   too. An unknown name fails with upstream's
//!   `unsupported builtin builder '<name>'`. The derivation's own `args` are
//!   ignored, as upstream.
//! - **Environment and working directory:** the normal builder environment
//!   (`initEnv`, design §2.2) and the build directory. Attributes are read
//!   from it with [`Attrs`]: plain variables, `passAsFile` attributes from
//!   their `<name>Path` file, and, under `__structuredAttrs`, from
//!   `$NIX_ATTRS_JSON_FILE` (coerced to strings as `derivationStrict` coerces
//!   env values). The output path is `$out` (structured: `outputs.out`), i.e.
//!   the scratch path, as upstream's `ctx.outputs`.
//! - **`--context <file>`:** a one-line JSON [`Context`] with what upstream
//!   takes from the derivation's outputs and from the daemon's settings
//!   rather than the environment (the derivation type, the fixed output hash,
//!   `hashed-mirrors`, the *contents* of `netrc-file` and `ssl-cert-file`,
//!   transfer settings, and for an `s3://` `url` the daemon's AWS
//!   credentials). The executor writes it into the build directory
//!   (upstream writes `netrc` and `ca-certificates.crt` into
//!   `tmpDirInSandbox` too) and the builtin **deletes it** as soon as it is
//!   read. Because it holds netrc (and AWS) credentials, the executor must never keep
//!   a builtin's build directory (`keep-failed` does not apply to builtins,
//!   `unix-derivation-builder.cc:989-991`). Without `--context`, fetchurl
//!   derives the type from `outputHash`/`__impure`, uses no netrc and the
//!   native TLS roots.
//! - **Output:** stdout and stderr are the build log. Warnings are
//!   `@nix {"action":"msg",…}` JSON lines, as upstream's builtins log through
//!   `makeJSONLogger(stderr)`. On failure the error is written as one
//!   (ANSI-coloured) `error: …` line, like upstream's `e.what()`, and the exit
//!   status is 1.
//!
//! The output hash of `builtin:fetchurl` is **not** checked here: as
//! upstream, the daemon's output registration checks every fixed output
//! (`nix:src/libstore/build/derivation-builder-impl.cc`, `registerOutputs`, and
//! `nix:src/libstore/build/derivation-check.cc`;
//! ekabuild: `ekabuild-build::register`, design §5).

mod attrs;
pub mod buildenv;
mod error;
pub mod fetchurl;
mod nar;
pub mod tar;
pub mod unpack_channel;

use std::path::{Path, PathBuf};

use ekabuild_core::content_address::{ContentAddress, ContentAddressMethod};
use ekabuild_core::hash::HashFormat;
use serde::{Deserialize, Serialize};

pub use attrs::Attrs;
pub use error::{Error, hl, hl_path, warn};

/// The only accepted [`Context::version`].
pub const CONTEXT_VERSION: u32 = 1;

/// Upper bound on the size of a context file.
pub const MAX_CONTEXT_BYTES: u64 = 64 << 20;

/// Out-of-band input to a builtin (`BuiltinBuilderContext` minus what the
/// environment carries). See the [crate docs](crate).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Context {
    /// Must be [`CONTEXT_VERSION`].
    pub version: u32,
    /// The derivation is fixed-output, with this hash (`DerivationOutput::CAFixed`).
    pub fixed_output: Option<FixedOutput>,
    /// The derivation is impure (`__impure`).
    pub impure: bool,
    /// `hashed-mirrors`.
    pub hashed_mirrors: Vec<String>,
    /// The contents of `netrc-file`, if it could be read.
    pub netrc: Option<String>,
    /// The contents of `ssl-cert-file`, if it is set and could be read.
    /// `None` means **no** trusted roots, as upstream, which then hands curl
    /// an empty CA file.
    pub ca_file: Option<String>,
    /// `user-agent-suffix`.
    pub user_agent_suffix: String,
    /// `connect-timeout` in seconds; 0 means the default (300 s, curl's).
    pub connect_timeout_secs: u64,
    /// `stalled-download-timeout` in seconds; 0 means the default (300 s).
    pub stalled_download_timeout_secs: u64,
    /// `filetransfer-retry-attempts` (alias `download-attempts`, default 5):
    /// the attempts in all; 0 and 1 both mean a single attempt, as upstream
    /// (`nix:src/libstore/filetransfer.cc` `maybeRetry`: `attempt >= tries`).
    pub download_attempts: u32,
    /// `download-speed` in KiB/s; 0 means unlimited.
    pub download_speed: u64,
    /// AWS credentials for an `s3://` `url`, resolved by the daemon
    /// (upstream's `preResolveAwsCredentials`); `None`: anonymous.
    pub aws_credentials: Option<AwsCredentials>,
}

/// AWS credentials in a [`Context`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

/// A fixed output's hash, as needed for `hashed-mirrors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixedOutput {
    /// The file ingestion method is flat (`flat`, or `text`, which ingests
    /// flat): only then are `hashed-mirrors` tried.
    pub flat: bool,
    /// The hash algorithm name (`sha256`, …).
    pub algo: String,
    /// The hash in base 16, without the algorithm.
    pub base16: String,
}

impl FixedOutput {
    /// From a `CAFixed` output's content address.
    pub fn from_ca(ca: &ContentAddress) -> Self {
        Self {
            flat: matches!(
                ca.method,
                ContentAddressMethod::Flat | ContentAddressMethod::Text
            ),
            algo: ca.hash.algo().to_string(),
            base16: ca.hash.to_string_as(HashFormat::Base16, false),
        }
    }
}

impl Context {
    /// A context with upstream's defaults and no settings.
    pub fn new() -> Self {
        Self {
            version: CONTEXT_VERSION,
            download_attempts: 5,
            ..Self::default()
        }
    }

    /// One line of JSON, as the builtin reads it.
    pub fn to_line(&self) -> String {
        // Serialising plain strings, bools and integers cannot fail.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Read a context file and delete it (it may hold credentials).
    pub fn read_and_remove(path: &Path) -> Result<Self, Error> {
        use std::io::Read;
        let res = std::fs::File::open(path).and_then(|f| {
            let mut s = String::new();
            f.take(MAX_CONTEXT_BYTES).read_to_string(&mut s)?;
            Ok(s)
        });
        let _ = std::fs::remove_file(path);
        let s = res.map_err(|e| Error::io(format!("reading {}", hl_path(path)), &e))?;
        let ctx: Self = serde_json::from_str(&s)
            .map_err(|e| Error::new(format!("invalid builtin context: {e}")))?;
        if ctx.version != CONTEXT_VERSION {
            return Err(Error::new(format!(
                "unsupported builtin context version {} (expected {CONTEXT_VERSION})",
                ctx.version
            )));
        }
        Ok(ctx)
    }
}

/// The builtin builders by name (`RegisterBuiltinBuilder::builtinBuilders`).
pub const BUILTINS: [&str; 3] = ["buildenv", "fetchurl", "unpack-channel"];

/// Run builtin `name` (with or without the `builtin:` prefix).
///
/// `ctx` is `None` when no `--context` was given.
pub fn run(name: &str, attrs: &Attrs, ctx: Option<&Context>) -> Result<(), Error> {
    let name = name.strip_prefix("builtin:").unwrap_or(name);
    match name {
        "fetchurl" => fetchurl::run(attrs, ctx),
        "buildenv" => buildenv::run(attrs),
        "unpack-channel" => unpack_channel::run(attrs),
        _ => Err(Error::new(format!(
            "unsupported builtin builder '{}'",
            hl(name)
        ))),
    }
}

/// The binary's entry point: parse `argv`, run, and report as upstream.
/// Returns the process exit code.
pub fn main_with_args(args: Vec<String>) -> i32 {
    match main_inner(args) {
        Ok(()) => 0,
        Err(e) => {
            e.report();
            1
        }
    }
}

fn main_inner(args: Vec<String>) -> Result<(), Error> {
    let usage = || Error::new("usage: ekabuild-builtins <name> [--context <file>]".to_owned());
    let mut it = args.into_iter().skip(1);
    let name = it.next().ok_or_else(usage)?;
    let mut ctx_path: Option<PathBuf> = None;
    while let Some(a) = it.next() {
        match a.as_str() {
            "--context" => ctx_path = Some(it.next().ok_or_else(usage)?.into()),
            _ => return Err(usage()),
        }
    }
    // Read (and remove) the context first, whatever happens next.
    let ctx = ctx_path
        .as_deref()
        .map(Context::read_and_remove)
        .transpose()?;
    let attrs = Attrs::from_env()?;
    run(&name, &attrs, ctx.as_ref())
}
