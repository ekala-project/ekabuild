//! Hooks (WP6, `docs/m3-design.md` §7): `post-build-hook`.
//!
//! The diff hook (`run-diff-hook`) runs inside output registration
//! (`register`, `--check`); `pre-build-hook` only makes sense with a chroot
//! (M3b).
//!
//! Upstream: `runPostBuildHook` and `PostBuildHookState`
//! (`nix:src/libstore/build/derivation-building-goal.cc:100-167,281-328`).
//! The hook runs as the daemon user with the daemon's environment plus
//! `DRV_PATH`, `OUT_PATHS` (sorted, space-separated) and `NIX_CONFIG`;
//! stdin is `/dev/null`, stdout and stderr go to one pipe whose lines become
//! `resPostBuildLogLine` results of an `actPostBuildHook` activity. A
//! failure is an `Error("program \"%s\" %s", hook, statusToString)`.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use crate::register::magenta;

/// `strsignal` (glibc) descriptions for the signals a builder or hook
/// usually dies of.
fn signal_description(sig: i32) -> &'static str {
    match sig {
        1 => "Hangup",
        2 => "Interrupt",
        3 => "Quit",
        4 => "Illegal instruction",
        5 => "Trace/breakpoint trap",
        6 => "Aborted",
        7 => "Bus error",
        8 => "Floating point exception",
        9 => "Killed",
        10 => "User defined signal 1",
        11 => "Segmentation fault",
        12 => "User defined signal 2",
        13 => "Broken pipe",
        14 => "Alarm clock",
        15 => "Terminated",
        24 => "CPU time limit exceeded",
        25 => "File size limit exceeded",
        31 => "Bad system call",
        _ => "Unknown signal",
    }
}

/// How a process ended, for [`status_to_string`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcStatus {
    Exited(i32),
    Signaled(i32),
}

impl From<std::process::ExitStatus> for ProcStatus {
    fn from(s: std::process::ExitStatus) -> Self {
        use std::os::unix::process::ExitStatusExt;
        match (s.code(), s.signal()) {
            (Some(c), _) => Self::Exited(c),
            (None, Some(sig)) => Self::Signaled(sig),
            (None, None) => Self::Exited(-1),
        }
    }
}

impl ProcStatus {
    pub fn success(self) -> bool {
        self == Self::Exited(0)
    }
}

/// `statusToString` (`nix:src/libutil/unix/processes.cc:391-408`).
pub fn status_to_string(s: ProcStatus) -> String {
    match s {
        ProcStatus::Exited(0) => "succeeded".to_owned(),
        ProcStatus::Exited(c) => format!("failed with exit code {c}"),
        ProcStatus::Signaled(sig) => {
            format!("failed due to signal {sig} ({})", signal_description(sig))
        }
    }
}

/// What the post-build hook is run with.
#[derive(Debug, Clone)]
pub struct PostBuildHook<'a> {
    /// The `post-build-hook` setting: a program, looked up in `PATH`.
    pub hook: &'a str,
    /// `DRV_PATH`, printed.
    pub drv_path: &'a str,
    /// The output paths, printed; sorted here.
    pub out_paths: Vec<String>,
    /// `NIX_CONFIG`: the settings as `name = value` lines
    /// (`globalConfig.toKeyValue()`).
    pub nix_config: &'a str,
    /// Further variables (set before the three above).
    pub extra_env: &'a [(String, String)],
}

/// The activity text of the hook: upstream's plain `fmt("running
/// post-build-hook '%s'", hook)` (no colour, unlike a `HintFmt`;
/// `PostBuildHookState`, `nix:src/libstore/build/derivation-building-goal.cc`).
pub fn post_build_hook_text(hook: &str) -> String {
    format!("running post-build-hook '{hook}'")
}

/// Run the hook, blocking. Each output line (without its `\n`; a last
/// unterminated line is reported too) goes to `on_line`. Returns upstream's
/// error message on failure.
pub fn run_post_build_hook(
    h: &PostBuildHook<'_>,
    on_line: &mut dyn FnMut(String),
) -> Result<(), String> {
    let mut out_paths = h.out_paths.clone();
    out_paths.sort();
    let (reader, writer) = std::io::pipe().map_err(|e| format!("creating a pipe: {e}"))?;
    let writer2 = writer
        .try_clone()
        .map_err(|e| format!("duplicating a pipe: {e}"))?;
    let mut cmd = Command::new(h.hook);
    cmd.envs(h.extra_env.iter().map(|(k, v)| (k, v)));
    cmd.env("DRV_PATH", h.drv_path)
        .env("OUT_PATHS", out_paths.join(" ").trim_end())
        .env("NIX_CONFIG", h.nix_config)
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(writer2);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("executing {}: {e}", magenta(format!("\"{}\"", h.hook))))?;
    // Drop our copies of the write side so EOF arrives when the hook ends.
    drop(cmd);
    let mut r = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(_) => {
                if buf.last() == Some(&b'\n') {
                    buf.pop();
                }
                on_line(String::from_utf8_lossy(&buf).into_owned());
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let status = child
        .wait()
        .map_err(|e| format!("waiting for the post-build hook: {e}"))?;
    let st = ProcStatus::from(status);
    if st.success() {
        Ok(())
    } else {
        Err(format!(
            "program \"{}\" {}",
            magenta(h.hook),
            magenta(status_to_string(st))
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        assert_eq!(status_to_string(ProcStatus::Exited(0)), "succeeded");
        assert_eq!(
            status_to_string(ProcStatus::Exited(3)),
            "failed with exit code 3"
        );
        assert_eq!(
            status_to_string(ProcStatus::Signaled(9)),
            "failed due to signal 9 (Killed)"
        );
    }

    #[test]
    fn runs_hook() {
        let dir = tempfile::tempdir().unwrap();
        let hook = dir.path().join("hook.sh");
        let sh = which("sh");
        std::fs::write(
            &hook,
            format!("#!{sh}\necho \"drv=$DRV_PATH\"\necho \"out=$OUT_PATHS\" >&2\nprintf last\n"),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut lines = Vec::new();
        let h = PostBuildHook {
            hook: hook.to_str().unwrap(),
            drv_path: "/nix/store/x.drv",
            out_paths: vec!["/b".into(), "/a".into()],
            nix_config: "",
            extra_env: &[],
        };
        run_post_build_hook(&h, &mut |l| lines.push(l)).unwrap();
        assert_eq!(lines, ["drv=/nix/store/x.drv", "out=/a /b", "last"]);

        std::fs::write(&hook, format!("#!{sh}\nexit 3\n")).unwrap();
        let e = run_post_build_hook(&h, &mut |_| {}).unwrap_err();
        assert!(e.contains("failed with exit code 3"), "{e}");
    }

    fn which(name: &str) -> String {
        for dir in std::env::var("PATH").unwrap_or_default().split(':') {
            let p = std::path::Path::new(dir).join(name);
            if p.exists() {
                return p.to_string_lossy().into_owned();
            }
        }
        "/bin/sh".to_owned()
    }
}
