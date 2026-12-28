//! Shared test harness: runs the real helper binary on hand-written specs.
#![allow(dead_code, unreachable_pub)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use ekabuild_sandbox::{Hardening, Isolation, Report, SPEC_VERSION, SandboxSpec};

pub const HELPER: &str = env!("CARGO_BIN_EXE_ekabuild-sandbox");

/// An executable from `$PATH` (coreutils in `/nix/store` in the dev shell).
/// Not canonicalised: coreutils is a multi-call binary dispatching on
/// `argv[0]`, which the helper sets to the basename of this path.
pub fn tool(name: &str) -> PathBuf {
    try_tool(name).unwrap_or_else(|| panic!("{name} not found on PATH"))
}

pub fn try_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// The directory holding `sleep`, `ls`, … for the builder's `PATH`.
pub fn tool_dir() -> PathBuf {
    tool("sleep").parent().expect("parent").to_owned()
}

pub fn sh_spec(script: &str, cwd: &Path) -> SandboxSpec {
    SandboxSpec {
        version: SPEC_VERSION,
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        env: BTreeMap::from([("PATH".into(), tool_dir().into_os_string())]),
        cwd: cwd.to_owned(),
        isolation: Isolation::None,
        hardening: Hardening::available(),
        timeout_secs: None,
        lifeline: false,
        control: false,
        userns_fd: None,
        userns_fd_passed: false,
        id_map: None,
    }
}

#[derive(Debug)]
pub struct Outcome {
    pub report: Report,
    pub status: ExitStatus,
    /// Everything on the helper's stderr (the build log), including the
    /// `"\2\n"` handshake.
    pub log: Vec<u8>,
}

impl Outcome {
    /// The log after the `"\2\n"` handshake.
    pub fn builder_output(&self) -> String {
        let s = String::from_utf8_lossy(&self.log).into_owned();
        match s.split_once("\x02\n") {
            Some((_, rest)) => rest.to_owned(),
            None => panic!("no handshake in log {s:?}"),
        }
    }
}

pub fn run_line(line: &[u8]) -> Outcome {
    let mut child = Command::new(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn helper");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(line)
        .expect("write spec");
    let out = child.wait_with_output().expect("wait helper");
    let report = Report::parse(&out.stdout)
        .unwrap_or_else(|e| panic!("bad report {:?}: {e}", String::from_utf8_lossy(&out.stdout)));
    Outcome {
        report,
        status: out.status,
        log: out.stderr,
    }
}

pub fn run(spec: &SandboxSpec) -> Outcome {
    run_line(&spec.to_line())
}

/// Read a whole pipe/fd to the end.
pub fn read_all(mut r: impl Read) -> Vec<u8> {
    let mut v = Vec::new();
    r.read_to_end(&mut v).expect("read");
    v
}
