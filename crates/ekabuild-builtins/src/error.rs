//! Errors and log lines in upstream's format.
//!
//! A builtin's failure is written as `e.what()` (`showErrorInfo`: a red
//! `error:` prefix, then the message with interpolated arguments in magenta,
//! as `HintFmt` does), and warnings go through upstream's JSON logger
//! (`nix:src/libutil/logging.cc`, `JSONLogger`).

use std::fmt;
use std::io::{self, Write};
use std::path::Path;

const ANSI_NORMAL: &str = "\x1b[0m";
const ANSI_RED: &str = "\x1b[31;1m";
const ANSI_MAGENTA: &str = "\x1b[35;1m";

/// `lvlWarn`.
const LVL_WARN: u8 = 1;

/// A builtin failure; the message is already rendered (with colours).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    msg: String,
}

impl Error {
    pub fn new(msg: String) -> Self {
        Self { msg }
    }

    /// A `SysError`: `<msg>: <strerror>`.
    pub fn io(msg: String, e: &io::Error) -> Self {
        Self {
            msg: format!("{msg}: {}", strerror(e)),
        }
    }

    /// The message without the `error:` prefix.
    pub fn msg(&self) -> &str {
        &self.msg
    }

    /// Write the error to stderr as upstream's builtin child does
    /// (`writeFull(STDERR_FILENO, e.what() + "\n")`).
    pub fn report(&self) {
        let line = format!("{ANSI_RED}error:{ANSI_NORMAL} {}\n", self.msg);
        let _ = io::stderr().lock().write_all(line.as_bytes());
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

/// An interpolated `HintFmt` argument (magenta).
pub fn hl(s: impl fmt::Display) -> String {
    format!("{ANSI_MAGENTA}{s}{ANSI_NORMAL}")
}

/// A `PathFmt` argument of `HintFmt`: quoted, in magenta.
pub fn hl_path(p: &Path) -> String {
    hl(quoted(p))
}

/// `PathFmt` without colour (used by plain `fmt`, e.g. in warnings).
pub(crate) fn quoted(p: &Path) -> String {
    format!("\"{}\"", p.display())
}

/// The `strerror` text of an I/O error, without Rust's ` (os error N)`.
pub(crate) fn strerror(e: &io::Error) -> String {
    let s = e.to_string();
    match (e.raw_os_error(), s.rfind(" (os error ")) {
        (Some(_), Some(i)) => s[..i].to_owned(),
        _ => s,
    }
}

/// `warn(...)` through the JSON logger: one `@nix` line on stderr.
pub fn warn(msg: &str) {
    let line = warn_line(msg);
    let _ = io::stderr().lock().write_all(line.as_bytes());
}

pub(crate) fn warn_line(msg: &str) -> String {
    let json = serde_json::json!({
        "action": "msg",
        "level": LVL_WARN,
        "msg": format!("{ANSI_MAGENTA}warning:{ANSI_NORMAL} {msg}"),
    });
    format!("@nix {json}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warn_line_matches_json_logger() {
        assert_eq!(
            warn_line("x \"y\""),
            "@nix {\"action\":\"msg\",\"level\":1,\"msg\":\"\\u001b[35;1mwarning:\\u001b[0m x \\\"y\\\"\"}\n"
        );
    }

    #[test]
    fn strerror_strips_os_error() {
        let e = io::Error::from_raw_os_error(2);
        assert_eq!(strerror(&e), "No such file or directory");
    }
}
