//! Build logs (WP6, `docs/m3-design.md` §6): upstream's `BuildLog` line
//! splitting and `@nix` JSON messages, and the log files `nix log` reads.
//!
//! - [`BuildLogParser`] mirrors `BuildLog::operator()`/`flushLine`
//!   (`nix:src/libstore/build/build-log.cc:11-54`): `\r` resets the column
//!   unless it ends a `\r\n`, lines starting with `@nix ` are structured
//!   messages (`parseJSONMessage`, `nix:src/libutil/logging.cc:440-450`),
//!   every other line is a `resBuildLogLine`.
//! - [`LogFile`] mirrors `LogFile` (`derivation-building-goal.cc:1438-1479`):
//!   `<log-dir>/drvs/<first two chars>/<rest of the drv base name>[.bz2]`,
//!   bzip2-compressed when `compress-build-log` is set. C++ `nix log` reads
//!   these files directly, so the layout is load-bearing.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use ekabuild_core::StorePath;

/// `LocalFSStore::drvsLogDir`.
pub const DRVS_LOG_DIR: &str = "drvs";

/// The log file of `drv_path` under `log_dir` (upstream `LogFile`, and
/// `LocalFSStore::getBuildLogExact` for reading).
pub fn log_file_path(log_dir: &Path, drv_path: &StorePath, compress: bool) -> PathBuf {
    let base = drv_path.base_name();
    let (head, rest) = base.split_at(2.min(base.len()));
    let mut name = rest.to_owned();
    if compress {
        name.push_str(".bz2");
    }
    log_dir.join(DRVS_LOG_DIR).join(head).join(name)
}

/// One line of builder output, as `BuildLog::flushLine` classifies it.
#[derive(Debug, Clone, PartialEq)]
pub enum LogLine {
    /// A plain line (`resBuildLogLine`), without its terminator.
    Text(Vec<u8>),
    /// An `@nix` structured message, and the line it came from (shown as
    /// a plain line if it cannot be handled).
    Json {
        value: serde_json::Value,
        line: Vec<u8>,
    },
    /// An `@nix` line that is not valid JSON: upstream logs
    /// `bad JSON log message from %s: %s` and then treats it as text.
    BadJson { line: Vec<u8>, error: String },
}

/// `parseJSONMessage`: `None` if the line is not an `@nix` message.
pub fn parse_json_message(line: &[u8]) -> Option<Result<serde_json::Value, String>> {
    let rest = line.strip_prefix(b"@nix ")?;
    Some(serde_json::from_slice(rest).map_err(|e| e.to_string()))
}

/// `BuildLog`'s line splitter.
#[derive(Debug, Default, Clone)]
pub struct BuildLogParser {
    current: Vec<u8>,
    pos: usize,
    pending_cr: bool,
}

impl BuildLogParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed builder output; complete lines are appended to `out`.
    pub fn feed(&mut self, data: &[u8], out: &mut Vec<LogLine>) {
        for &c in data {
            if self.pending_cr {
                self.pending_cr = false;
                if c != b'\n' {
                    self.pos = 0;
                }
            }
            match c {
                b'\r' => self.pending_cr = true,
                b'\n' => out.push(self.flush_line()),
                _ => {
                    if self.pos >= self.current.len() {
                        self.current.resize(self.pos + 1, 0);
                    }
                    self.current[self.pos] = c;
                    self.pos += 1;
                }
            }
        }
    }

    /// `BuildLog::flush`: the unterminated last line, if any.
    pub fn finish(&mut self, out: &mut Vec<LogLine>) {
        if !self.current.is_empty() {
            out.push(self.flush_line());
        }
    }

    fn flush_line(&mut self) -> LogLine {
        self.current.truncate(self.pos);
        let line = std::mem::take(&mut self.current);
        self.pos = 0;
        match parse_json_message(&line) {
            None => LogLine::Text(line),
            Some(Ok(value)) => LogLine::Json { value, line },
            Some(Err(error)) => LogLine::BadJson { line, error },
        }
    }
}

/// Upstream's log-file settings (`LogFileSettings`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFileSettings {
    /// `log-dir` (`NIX_LOG_DIR`).
    pub log_dir: PathBuf,
    /// `keep-build-log`.
    pub keep_log: bool,
    /// `compress-build-log`.
    pub compress: bool,
}

/// A build's log file. Writes block (bzip2): use it from a blocking
/// thread. Dropping it without [`LogFile::finish`] still finishes the
/// stream, ignoring errors, as upstream's destructor.
pub struct LogFile {
    sink: Option<Sink>,
    path: PathBuf,
}

enum Sink {
    Plain(File),
    Bz2(bzip2::write::BzEncoder<File>),
}

impl std::fmt::Debug for LogFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl LogFile {
    /// Open (truncate) the log file of `drv_path`, or a disabled one if
    /// `keep-build-log` is off. Opened `O_NOFOLLOW` (upstream follows
    /// symlinks, a FIXME there), mode 0666 minus the umask.
    pub fn create(settings: &LogFileSettings, drv_path: &StorePath) -> io::Result<Self> {
        let path = log_file_path(&settings.log_dir, drv_path, settings.compress);
        Self::create_at(settings, path)
    }

    fn create_at(settings: &LogFileSettings, path: PathBuf) -> io::Result<Self> {
        if !settings.keep_log {
            return Ok(Self { sink: None, path });
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o666)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("creating log file \"{}\": {e}", path.display()),
                )
            })?;
        let sink = if settings.compress {
            Sink::Bz2(bzip2::write::BzEncoder::new(
                file,
                bzip2::Compression::default(),
            ))
        } else {
            Sink::Plain(file)
        };
        Ok(Self {
            sink: Some(sink),
            path,
        })
    }

    /// The log file of one run of `drv_path`: the build's own
    /// ([`LogFile::create`]) for a first run, or, for a speculative second
    /// run (M7e, concern 232 (a)), a private file beside it
    /// (`<log file><suffix>`) that is renamed over the build's log if the
    /// run wins and removed otherwise ([`ekabuild_sched::SpeculativeLog`]).
    /// Either way it is written exactly as a build's log is.
    pub fn create_for(
        settings: &LogFileSettings,
        drv_path: &StorePath,
        speculative: Option<&ekabuild_sched::SpeculativeLog>,
    ) -> io::Result<Self> {
        let Some(spec) = speculative else {
            return Self::create(settings, drv_path);
        };
        let target = log_file_path(&settings.log_dir, drv_path, settings.compress);
        let mut name = target.clone().into_os_string();
        name.push(spec.suffix());
        let path = PathBuf::from(name);
        let file = Self::create_at(settings, path.clone())?;
        if file.is_enabled() {
            spec.on_decided(move |won| {
                let r = if won {
                    std::fs::rename(&path, &target)
                } else {
                    std::fs::remove_file(&path)
                };
                if let Err(e) = r
                    && e.kind() != io::ErrorKind::NotFound
                {
                    tracing::warn!("settling speculative log '{}': {e}", path.display());
                }
            });
        }
        Ok(file)
    }

    /// Where the log goes.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether anything is written at all.
    pub fn is_enabled(&self) -> bool {
        self.sink.is_some()
    }

    /// Append raw builder output (upstream writes the bytes as read,
    /// `@nix` lines included).
    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.sink {
            None => Ok(()),
            Some(Sink::Plain(f)) => f.write_all(data),
            Some(Sink::Bz2(e)) => e.write_all(data),
        }
    }

    /// Finish the compressed stream and flush.
    pub fn finish(mut self) -> io::Result<()> {
        self.close()
    }

    fn close(&mut self) -> io::Result<()> {
        match self.sink.take() {
            None => Ok(()),
            Some(Sink::Plain(mut f)) => f.flush(),
            Some(Sink::Bz2(e)) => e.finish()?.flush(),
        }
    }
}

impl Drop for LogFile {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(lines: &[LogLine]) -> Vec<String> {
        lines
            .iter()
            .map(|l| match l {
                LogLine::Text(t) => String::from_utf8_lossy(t).into_owned(),
                LogLine::Json { value, .. } => format!("json:{value}"),
                LogLine::BadJson { line, .. } => format!("bad:{}", String::from_utf8_lossy(line)),
            })
            .collect()
    }

    #[test]
    fn splits_like_build_log() {
        let mut p = BuildLogParser::new();
        let mut out = Vec::new();
        p.feed(b"a\r\nb\rcc\n12345\rxy\n", &mut out);
        // `\r\n` is a terminator; a lone `\r` resets the column, and the line ends at the column.
        assert_eq!(texts(&out), ["a", "cc", "xy"]);
        out.clear();
        // A `\r` split from its `\n` across chunks.
        p.feed(b"d\r", &mut out);
        p.feed(b"\ne", &mut out);
        p.finish(&mut out);
        assert_eq!(texts(&out), ["d", "e"]);
    }

    #[test]
    fn json_messages() {
        let mut p = BuildLogParser::new();
        let mut out = Vec::new();
        p.feed(
            b"@nix {\"action\":\"setPhase\",\"phase\":\"x\"}\n@nix nope\n@nixy\n",
            &mut out,
        );
        assert_eq!(
            texts(&out),
            [
                "json:{\"action\":\"setPhase\",\"phase\":\"x\"}",
                "bad:@nix nope",
                "@nixy"
            ]
        );
    }

    #[test]
    fn layout() {
        let p = StorePath::from_base_name("ffffffffffffffffffffffffffffffff-x.drv").unwrap();
        assert_eq!(
            log_file_path(Path::new("/l"), &p, true),
            Path::new("/l/drvs/ff/ffffffffffffffffffffffffffffff-x.drv.bz2")
        );
        assert_eq!(
            log_file_path(Path::new("/l"), &p, false),
            Path::new("/l/drvs/ff/ffffffffffffffffffffffffffffff-x.drv")
        );
    }

    /// Concern 232 (a): a speculative run's log is private until its run
    /// wins; then it replaces the build's (the cancelled first run's
    /// partial log is not served), and a losing run's log is removed.
    #[test]
    fn speculative_logs() {
        let dir = tempfile::tempdir().unwrap();
        let p = StorePath::from_base_name("ffffffffffffffffffffffffffffffff-x.drv").unwrap();
        let s = LogFileSettings {
            log_dir: dir.path().to_owned(),
            keep_log: true,
            compress: false,
        };
        let target = log_file_path(dir.path(), &p, false);
        let mut first = LogFile::create_for(&s, &p, None).unwrap();
        assert_eq!(first.path(), target);
        first.write(b"straggler, partial\n").unwrap();

        let lost = ekabuild_sched::SpeculativeLog::new();
        let mut l = LogFile::create_for(&s, &p, Some(&lost)).unwrap();
        assert_ne!(l.path(), target);
        l.write(b"loser\n").unwrap();
        let lost_path = l.path().to_owned();
        l.finish().unwrap();
        lost.discard();
        assert!(!lost_path.exists());

        let won = ekabuild_sched::SpeculativeLog::new();
        let mut w = LogFile::create_for(&s, &p, Some(&won)).unwrap();
        w.write(b"hedge\n").unwrap();
        let won_path = w.path().to_owned();
        w.finish().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"straggler, partial\n");
        won.commit();
        // The cancelled first run's writer may still be open: its bytes go
        // to the replaced file, not the build's log.
        first.write(b"late\n").unwrap();
        drop(first);
        assert!(!won_path.exists());
        assert_eq!(std::fs::read(&target).unwrap(), b"hedge\n");

        // Decided before the file exists (a hedge cancelled early): it is
        // removed as soon as it is created.
        let early = ekabuild_sched::SpeculativeLog::new();
        early.discard();
        let e = LogFile::create_for(&s, &p, Some(&early)).unwrap();
        assert!(!e.path().exists());
        assert_eq!(
            std::fs::read_dir(target.parent().unwrap()).unwrap().count(),
            1
        );
    }

    #[test]
    fn writes_bz2() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let p = StorePath::from_base_name("ffffffffffffffffffffffffffffffff-x.drv").unwrap();
        let s = LogFileSettings {
            log_dir: dir.path().to_owned(),
            keep_log: true,
            compress: true,
        };
        let mut f = LogFile::create(&s, &p).unwrap();
        f.write(b"hello\n").unwrap();
        let path = f.path().to_owned();
        f.finish().unwrap();
        let mut out = String::new();
        bzip2::read::BzDecoder::new(File::open(path).unwrap())
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "hello\n");
    }
}
