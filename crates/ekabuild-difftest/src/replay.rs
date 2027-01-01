//! Recorded client sessions, replayed against a fresh daemon and compared
//! operation by operation (Decision 42 (a); research/conformance-testing.md
//! §2.3 and §2.4 item 4).
//!
//! - [`record_script`]: runs a shell script of stock `nix` commands against
//!   a fresh daemon (C++ or ekabuildd) on a [`RunDir`] through the recording
//!   proxy ([`ekabuild_wire::recording::run_proxy`]) and writes the
//!   recording.
//! - [`replay_file`]: starts a fresh daemon on the recording's store dir,
//!   replays every session (operations of concurrent sessions in their
//!   recorded order: each operation's client bytes are sent unchanged and
//!   the answer is read with the typed codecs), then compares each answer
//!   with the recorded one ([`compare`]).
//!
//! The comparison works on *fields*: each answer becomes a map from a field
//! name (`end`, `error.msg`, `result.narHash`, `result[0].status`,
//! `stderr.activities`, `stderr.log`, `trailing.activities`, `nar.sha256`, …)
//! to a normalised value. Normalised away: the daemon's version string,
//! registration times, build start/stop and CPU times, activity ids
//! (renumbered per session in order of appearance), progress results
//! (`resProgress`, `resSetExpected`), and PIDs and counters in paths
//! (`/proc/<pid>`, `{temp:<pid>}`, `nix-<pid>-<n>`, `nix-build-…-<n>`).
//!
//! Differences are checked against the divergence registry
//! (`conformance/difftest/divergences.toml`, [`Registry`]): each entry
//! accepts one operation's field (optionally only on one backend, only when
//! the values agree without ANSI escapes, or only when they contain given
//! text) and names the concern that documents it. Anything else is an
//! unknown divergence.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ekabuild_core::build_result::{BuildOutcome, BuildResult};
use ekabuild_core::hash::{Hash, HashAlgo, HashFormat};
use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::StoreDir;
use ekabuild_wire::WireContext;
use ekabuild_wire::daemon::{Field, Response, ResultType, StderrMessage};
use ekabuild_wire::recording::{
    self, DaemonHello, META_STORE_DIR, ProxyConfig, Recording, RecordingWriter, Reply, ReplyEnd,
};
use ekabuild_wire::worker::Op;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::backend::{Backend, Daemon, RunDir, Tools, io};
use crate::ops::strip_ansi;
use crate::{Error, record};

/// A file in a run directory that the record and replay commands may
/// delete and recreate.
pub const MARKER: &str = ".ekabuild-replay";

/// Bound on one operation (a build in a recording may take a while).
pub const OP_TIMEOUT: Duration = Duration::from_secs(600);

// ---------------------------------------------------------------------------
// Divergence registry
// ---------------------------------------------------------------------------

/// How the values of an accepted divergence must relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Compare {
    /// Any difference.
    Any,
    /// Equal once ANSI escape sequences are removed.
    StripAnsi,
}

/// One accepted divergence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Accepted {
    /// Operation name (`QueryPathInfo`), `handshake`, or `*`.
    pub op: String,
    /// Field name; a trailing `*` matches any field with that prefix.
    pub field: String,
    pub concern: u32,
    pub reason: String,
    /// Only when replaying against this backend (`cpp`, `ekabuild`).
    pub backend: Option<String>,
    pub compare: Compare,
    pub reference_contains: Option<String>,
    pub candidate_contains: Option<String>,
}

impl Accepted {
    fn matches(&self, d: &Divergence, backend: &str) -> bool {
        let field = match self.field.strip_suffix('*') {
            Some(prefix) => d.field.starts_with(prefix),
            None => d.field == self.field,
        };
        (self.op == "*" || self.op == d.op)
            && field
            && self.backend.as_deref().is_none_or(|b| b == backend)
            && self
                .reference_contains
                .as_deref()
                .is_none_or(|s| d.reference.contains(s))
            && self
                .candidate_contains
                .as_deref()
                .is_none_or(|s| d.candidate.contains(s))
            && match self.compare {
                Compare::Any => true,
                Compare::StripAnsi => strip_ansi(&d.reference) == strip_ansi(&d.candidate),
            }
    }
}

/// The divergence registry: a small TOML subset, a list of
/// `[[divergence]]` tables with string and integer values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Registry {
    pub entries: Vec<Accepted>,
}

fn toml_value(v: &str, line: usize) -> Result<String, Error> {
    let bad = |what: &str| Error::new(format!("divergences, line {line}: {what}"));
    if let Some(body) = v.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = body.chars();
        loop {
            match chars.next() {
                None => return Err(bad("unterminated string")),
                Some('"') => break,
                Some('\\') => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('e') => out.push('\u{1b}'),
                    _ => return Err(bad("unsupported escape")),
                },
                Some(c) => out.push(c),
            }
        }
        let rest = chars.as_str().trim();
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err(bad("text after a string"));
        }
        Ok(out)
    } else {
        let n = v.split('#').next().unwrap_or("").trim();
        if n.is_empty() || !n.chars().all(|c| c.is_ascii_digit()) {
            return Err(bad("expected a string or a number"));
        }
        Ok(n.to_owned())
    }
}

impl Registry {
    /// Parse `divergences.toml`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut tables: Vec<(usize, BTreeMap<String, String>)> = Vec::new();
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if l == "[[divergence]]" {
                tables.push((line, BTreeMap::new()));
                continue;
            }
            let Some((k, v)) = l.split_once('=') else {
                return Err(Error::new(format!(
                    "divergences, line {line}: expected 'key = value'"
                )));
            };
            let Some((_, t)) = tables.last_mut() else {
                return Err(Error::new(format!(
                    "divergences, line {line}: a key before the first [[divergence]]"
                )));
            };
            let k = k.trim().to_owned();
            if t.insert(k.clone(), toml_value(v.trim(), line)?).is_some() {
                return Err(Error::new(format!(
                    "divergences, line {line}: duplicate key '{k}'"
                )));
            }
        }
        let mut entries = Vec::new();
        for (line, mut t) in tables {
            let mut need = |k: &str| {
                t.remove(k).ok_or_else(|| {
                    Error::new(format!("divergences, entry at line {line}: missing '{k}'"))
                })
            };
            let op = need("op")?;
            let field = need("field")?;
            let concern = need("concern")?.parse().map_err(|_| {
                Error::new(format!(
                    "divergences, entry at line {line}: 'concern' must be a number"
                ))
            })?;
            let reason = need("reason")?;
            let compare = match t.remove("compare").as_deref() {
                None | Some("any") => Compare::Any,
                Some("strip-ansi") => Compare::StripAnsi,
                Some(other) => {
                    return Err(Error::new(format!(
                        "divergences, entry at line {line}: unknown compare '{other}' (any, strip-ansi)"
                    )));
                }
            };
            let e = Accepted {
                op,
                field,
                concern,
                reason,
                backend: t.remove("backend"),
                compare,
                reference_contains: t.remove("reference_contains"),
                candidate_contains: t.remove("candidate_contains"),
            };
            if let Some(k) = t.keys().next() {
                return Err(Error::new(format!(
                    "divergences, entry at line {line}: unknown key '{k}'"
                )));
            }
            entries.push(e);
        }
        Ok(Self { entries })
    }

    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|e| io(path, e))?;
        Self::parse(&text).map_err(|e| Error::new(format!("{}: {e}", path.display())))
    }

    /// The first entry accepting `d` on `backend`.
    pub fn find(&self, d: &Divergence, backend: &str) -> Option<&Accepted> {
        self.entries.iter().find(|e| e.matches(d, backend))
    }
}

// ---------------------------------------------------------------------------
// Normalisation
// ---------------------------------------------------------------------------

/// Field name to normalised value.
pub type Fields = BTreeMap<String, String>;

/// Activity ids renumbered in order of first appearance (`-` for none).
#[derive(Debug, Default)]
pub struct Ids(BTreeMap<u64, u64>);

impl Ids {
    fn get(&mut self, id: u64) -> String {
        if id == 0 {
            return "-".into();
        }
        let next = self.0.len() as u64 + 1;
        format!("#{}", self.0.entry(id).or_insert(next))
    }
}

/// `s` with PIDs and per-process counters in paths replaced:
/// `/proc/<pid>`, `{temp:<pid>}`, `/nix-<pid>-<n>` and the trailing
/// counter of `nix-build-<name>-<n>`.
pub fn normalise_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let digits = |from: usize| b[from..].iter().take_while(|c| c.is_ascii_digit()).count();
    let mut i = 0;
    while i < b.len() {
        let rest = &s[i..];
        if let Some(p) = ["/proc/", "{temp:"].iter().find(|p| rest.starts_with(**p)) {
            let n = digits(i + p.len());
            out.push_str(p);
            i += p.len();
            if n > 0 {
                out.push_str("<pid>");
                i += n;
            }
            continue;
        }
        if rest.starts_with("/nix-") {
            let a = digits(i + 5);
            if a > 0 && b.get(i + 5 + a) == Some(&b'-') {
                let c = digits(i + 6 + a);
                if c > 0 {
                    out.push_str("/nix-<pid>-<n>");
                    i += 6 + a + c;
                    continue;
                }
            }
        }
        if rest.starts_with("nix-build-") {
            let end = rest
                .find(|c: char| c == '/' || c == '\'' || c == '"' || c.is_whitespace())
                .unwrap_or(rest.len());
            let comp = &rest[..end];
            let trimmed = comp.trim_end_matches(|c: char| c.is_ascii_digit());
            if trimmed.len() < comp.len() && trimmed.ends_with('-') {
                out.push_str(trimmed);
                out.push_str("<n>");
                i += end;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn put(f: &mut Fields, k: impl Into<String>, v: impl AsRef<str>) {
    f.insert(k.into(), normalise_text(v.as_ref()));
}

fn field_list(fields: &[Field]) -> String {
    let v: Vec<String> = fields.iter().map(field).collect();
    format!("[{}]", v.join(", "))
}

fn field(f: &Field) -> String {
    match f {
        Field::Int(n) => n.to_string(),
        Field::String(s) => format!("{s:?}"),
        Field::Json(s) => format!("json:{s}"),
    }
}

/// Determinate's named fields (`*_STRINGLY` messages).
fn metadata_list(metadata: &[(String, Field)]) -> String {
    let v: Vec<String> = metadata
        .iter()
        .map(|(k, f)| format!("{k}={}", field(f)))
        .collect();
    format!("[{}]", v.join(", "))
}

/// A log line with file-system-dependent figures masked: the GC's
/// `note: hard linking is currently saving N KiB` is computed from the
/// `.links` directory's block count (`nix:src/libstore/gc.cc`), which
/// differs between file systems (btrfs `-4.0`, others `0.0` for an empty
/// directory).
fn log_line(s: &str) -> String {
    const SAVING: &str = "note: hard linking is currently saving ";
    match s.strip_prefix(SAVING) {
        Some(rest) if rest.ends_with(" KiB") => format!("{SAVING}<n> KiB"),
        _ => s.to_owned(),
    }
}

/// `prefix.log` (log lines) and `prefix.activities` (everything else but
/// progress results).
fn stderr_fields(msgs: &[StderrMessage], ids: &mut Ids, prefix: &str, f: &mut Fields) {
    let mut log = Vec::new();
    let mut acts = Vec::new();
    for m in msgs {
        match m {
            StderrMessage::Next(s) => log.push(log_line(s.trim_end_matches('\n'))),
            StderrMessage::StartActivity {
                id,
                level,
                ty,
                text,
                fields,
                parent,
            } => {
                let (id, parent) = (ids.get(*id), ids.get(*parent));
                acts.push(format!(
                    "start {id} parent={parent} type={} level={level:?} text={text:?} fields={}",
                    ty.0,
                    field_list(fields)
                ));
            }
            StderrMessage::StartActivityStringly {
                id,
                level,
                name,
                text,
                metadata,
                parent,
            } => {
                let (id, parent) = (ids.get(*id), ids.get(*parent));
                acts.push(format!(
                    "start {id} parent={parent} name={name:?} level={level:?} text={text:?} metadata={}",
                    metadata_list(metadata)
                ));
            }
            StderrMessage::ResultStringly { id, metadata } => acts.push(format!(
                "result {} metadata={}",
                ids.get(*id),
                metadata_list(metadata)
            )),
            StderrMessage::StopActivity(id) => acts.push(format!("stop {}", ids.get(*id))),
            StderrMessage::Result { ty, .. }
                if ty.0 == ResultType::PROGRESS.0 || ty.0 == ResultType::SET_EXPECTED.0 => {}
            StderrMessage::Result { id, ty, fields }
                if ty.0 == ResultType::BUILD_LOG_LINE.0
                    || ty.0 == ResultType::POST_BUILD_LOG_LINE.0 =>
            {
                log.push(format!("{} {}", ids.get(*id), field_list(fields)));
            }
            StderrMessage::Result { id, ty, fields } => acts.push(format!(
                "result {} type={} fields={}",
                ids.get(*id),
                ty.0,
                field_list(fields)
            )),
            StderrMessage::Last => acts.push("last".into()),
            StderrMessage::Error(e) => acts.push(format!("error {:?}", e.msg)),
            StderrMessage::Read(n) => acts.push(format!("read {n}")),
            StderrMessage::Write(d) => acts.push(format!("write {} bytes", d.len())),
        }
    }
    if !log.is_empty() {
        put(f, format!("{prefix}log"), log.join("\n"));
    }
    if !acts.is_empty() {
        put(f, format!("{prefix}activities"), acts.join("\n"));
    }
}

/// A JSON value flattened into `prefix.key` fields.
fn flatten(prefix: &str, v: &serde_json::Value, f: &mut Fields) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                flatten(&format!("{prefix}.{k}"), v, f);
            }
        }
        serde_json::Value::String(s) => put(f, prefix, s),
        other => put(f, prefix, other.to_string()),
    }
}

fn info_fields(prefix: &str, info: &UnkeyedValidPathInfo, f: &mut Fields) {
    // Everything but `registrationTime`.
    if let Ok(v) = serde_json::to_value(record::PathInfoRecord::new(info)) {
        flatten(prefix, &v, f);
    }
}

fn build_result_fields(prefix: &str, r: &BuildResult, f: &mut Fields) {
    // Everything but the start, stop and CPU times.
    put(f, format!("{prefix}.status"), format!("{:?}", r.status()));
    put(
        f,
        format!("{prefix}.timesBuilt"),
        r.timings.times_built.to_string(),
    );
    match &r.outcome {
        BuildOutcome::Success(s) => {
            for (name, real) in &s.built_outputs {
                put(
                    f,
                    format!("{prefix}.builtOutputs.{name}"),
                    format!("{real:?}"),
                );
            }
        }
        BuildOutcome::Failure(e) => {
            put(f, format!("{prefix}.errorMsg"), &e.msg);
            put(
                f,
                format!("{prefix}.isNonDeterministic"),
                e.is_non_deterministic.to_string(),
            );
        }
    }
}

/// A root link without its PID (`{temp:PID}`, `/proc/PID/...`).
fn root_link(link: &str) -> String {
    if link.starts_with("{temp") {
        "{temp}".into()
    } else if link.starts_with("/proc/") {
        "{runtime}".into()
    } else {
        link.to_owned()
    }
}

fn join<T: std::fmt::Display>(it: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = it.into_iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(", "))
}

fn response_fields(resp: &Response, sd: &StoreDir, f: &mut Fields) {
    match resp {
        Response::None => {}
        Response::Ack => put(f, "result", "ack"),
        Response::Bool(b) => put(f, "result", b.to_string()),
        Response::Path(p) => put(f, "result", p.to_string()),
        Response::OptPath(p) => put(
            f,
            "result",
            p.as_ref().map_or("-".into(), |p| p.to_string()),
        ),
        Response::PathSet(s) => put(f, "result", join(s)),
        Response::StringSet(s) => put(f, "result", format!("{s:?}")),
        Response::String(s) => put(f, "result", s),
        Response::ValidPathInfo(v) => {
            put(f, "result.path", v.path.to_string());
            info_fields("result", &v.info, f);
        }
        Response::PathInfo(None) => put(f, "result", "invalid"),
        Response::PathInfo(Some(i)) => info_fields("result", i, f),
        Response::PathInfos(is) => {
            put(f, "result.count", is.len().to_string());
            for (n, v) in is.iter().enumerate() {
                put(f, format!("result[{n}].path"), v.path.to_string());
                info_fields(&format!("result[{n}]"), &v.info, f);
            }
        }
        Response::OutputMap(m) => {
            for (k, v) in m {
                put(
                    f,
                    format!("result.{k}"),
                    v.as_ref().map_or("-".into(), |p| p.to_string()),
                );
            }
        }
        Response::Roots(roots) => {
            let m: BTreeMap<String, Vec<String>> = roots
                .iter()
                .map(|(t, links)| {
                    let mut l: Vec<String> = links.iter().map(|l| root_link(l)).collect();
                    l.sort();
                    (t.to_string(), l)
                })
                .collect();
            put(f, "result", format!("{m:?}"));
        }
        Response::Gc(g) => {
            put(f, "result.paths", format!("{:?}", g.paths));
            put(f, "result.bytesFreed", g.bytes_freed.to_string());
        }
        Response::Missing(m) => {
            put(f, "result.willBuild", join(&m.will_build));
            put(f, "result.willSubstitute", join(&m.will_substitute));
            put(f, "result.unknown", join(&m.unknown));
            put(f, "result.downloadSize", m.download_size.to_string());
            put(f, "result.narSize", m.nar_size.to_string());
        }
        Response::BuildResult(r) => build_result_fields("result", r, f),
        Response::KeyedBuildResults(rs) => {
            put(f, "result.count", rs.len().to_string());
            for (n, r) in rs.iter().enumerate() {
                put(f, format!("result[{n}].path"), r.path.render_with(sd));
                build_result_fields(&format!("result[{n}]"), &r.result, f);
            }
        }
        other => put(f, "result", format!("{other:?}")),
    }
}

/// The normalised fields of an answer.
pub fn reply_fields(reply: &Reply, sd: &StoreDir, ids: &mut Ids) -> Fields {
    let mut f = Fields::new();
    stderr_fields(&reply.stderr, ids, "stderr.", &mut f);
    match &reply.end {
        ReplyEnd::Last(resp) => {
            put(&mut f, "end", "last");
            response_fields(resp, sd, &mut f);
        }
        ReplyEnd::Error(e) => {
            put(&mut f, "end", "error");
            put(&mut f, "error.msg", &e.msg);
            put(&mut f, "error.level", format!("{:?}", e.level));
            if !e.traces.is_empty() {
                put(&mut f, "error.traces", e.traces.join("\n"));
            }
        }
        ReplyEnd::Broken(why) => put(&mut f, "end", format!("broken: {why}")),
    }
    if let Some(nar) = &reply.nar {
        put(&mut f, "nar.size", nar.len().to_string());
        put(
            &mut f,
            "nar.sha256",
            Hash::compute(HashAlgo::Sha256, nar).to_string_as(HashFormat::Sri, true),
        );
    }
    stderr_fields(&reply.trailing, ids, "trailing.", &mut f);
    if reply.garbage > 0 {
        put(
            &mut f,
            "trailing.garbage",
            format!("{} bytes", reply.garbage),
        );
    }
    f
}

/// The normalised fields of the daemon's handshake. The daemon's version
/// string and offered protocol version are left out; the negotiated
/// version and features are compared.
pub fn hello_fields(h: &DaemonHello, ids: &mut Ids) -> Fields {
    let mut f = Fields::new();
    put(&mut f, "version", h.negotiated.number.to_string());
    put(&mut f, "features", format!("{:?}", h.negotiated.features));
    put(&mut f, "trusted", format!("{:?}", h.info.remote_trusts_us));
    stderr_fields(&h.stderr, ids, "stderr.", &mut f);
    if let Some(e) = &h.error {
        put(&mut f, "error.msg", &e.msg);
    }
    f
}

// ---------------------------------------------------------------------------
// Live replay
// ---------------------------------------------------------------------------

/// What a live daemon answered in one replayed session.
#[derive(Debug)]
pub struct LiveSession {
    pub hello: Result<DaemonHello, String>,
    /// Per recorded operation; `Err` says why it was not replayed.
    pub replies: Vec<Result<Reply, String>>,
}

struct Conn {
    stream: UnixStream,
    ctx: WireContext,
    /// Why later operations are not sent.
    broken: Option<String>,
    /// Index of the last operation that got an answer.
    last: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Open(usize),
    Op(usize, usize),
    Close(usize),
}

impl Event {
    fn rank(self) -> (u8, usize, usize) {
        match self {
            Self::Open(s) => (0, s, 0),
            Self::Op(s, i) => (1, s, i),
            Self::Close(s) => (2, s, 0),
        }
    }
}

/// Send one recorded operation and read the answer, writing and reading
/// at once (a daemon may log while it reads a large payload).
async fn send_op(conn: &mut Conn, op: Op, client: &[u8], timeout: Duration) -> Reply {
    let (mut r, mut w) = conn.stream.split();
    let ctx = &conn.ctx;
    let work = async {
        let write = async {
            w.write_all(client).await?;
            w.flush().await
        };
        let read = recording::read_reply(op, ctx, &mut r);
        tokio::pin!(write, read);
        let mut written: Option<std::io::Result<()>> = None;
        let reply = loop {
            tokio::select! {
                res = &mut write, if written.is_none() => written = Some(res),
                reply = &mut read => break reply,
            }
        };
        if written.is_none() {
            // The daemon answered before taking the whole request (an
            // early error); give the rest a moment to go out.
            written = tokio::time::timeout(Duration::from_secs(2), &mut write)
                .await
                .ok();
        }
        (reply, written)
    };
    match tokio::time::timeout(timeout, work).await {
        Ok((reply, written)) => {
            match written {
                None => {
                    conn.broken = Some("the daemon did not read the whole request".into());
                }
                Some(Err(e)) if !matches!(reply.end, ReplyEnd::Error(_)) => {
                    conn.broken = Some(format!("sending the request: {e}"));
                }
                _ => {}
            }
            if let ReplyEnd::Broken(why) = &reply.end {
                conn.broken = Some(why.clone());
            }
            reply
        }
        Err(_) => {
            conn.broken = Some("timed out".into());
            Reply {
                stderr: Vec::new(),
                end: ReplyEnd::Broken(format!("no answer within {} s", timeout.as_secs())),
                nar: None,
                trailing: Vec::new(),
                garbage: 0,
            }
        }
    }
}

/// Replay `rec` against the daemon at `socket`. Client-side symlinks the
/// recording names (roots registered with `AddIndirectRoot`) are made again
/// before their operation, but only beneath `link_root`.
pub async fn replay_on_socket(
    rec: &Recording,
    socket: &Path,
    link_root: Option<&Path>,
    timeout: Duration,
) -> Vec<LiveSession> {
    let sd = rec.store_dir().unwrap_or_default();
    let mut live: Vec<LiveSession> = rec
        .sessions
        .iter()
        .map(|s| LiveSession {
            hello: Err("not replayed".into()),
            replies: s.ops.iter().map(|_| Err("not replayed".into())).collect(),
        })
        .collect();
    let mut events: Vec<(u64, Event)> = Vec::new();
    for (si, s) in rec.sessions.iter().enumerate() {
        events.push((s.start_ns, Event::Open(si)));
        for (i, op) in s.ops.iter().enumerate() {
            events.push((op.start_ns, Event::Op(si, i)));
        }
        events.push((s.end_ns.max(s.start_ns), Event::Close(si)));
    }
    events.sort_by_key(|(t, e)| (*t, e.rank()));
    let mut conns: BTreeMap<usize, Conn> = BTreeMap::new();
    for (_, ev) in events {
        match ev {
            Event::Open(si) => {
                let s = &rec.sessions[si];
                let recorded = match recording::decode_hello(&s.hello) {
                    Ok(h) => h,
                    Err(e) => {
                        live[si].hello = Err(format!("recorded handshake: {e}"));
                        continue;
                    }
                };
                let res = async {
                    let mut stream = UnixStream::connect(socket)
                        .await
                        .map_err(|e| format!("connecting: {e}"))?;
                    stream
                        .write_all(&s.hello.client)
                        .await
                        .map_err(|e| format!("sending the handshake: {e}"))?;
                    let h = tokio::time::timeout(
                        timeout,
                        recording::read_daemon_hello(
                            &mut stream,
                            recorded.client_version,
                            &recorded.client_features,
                        ),
                    )
                    .await
                    .map_err(|_| "no handshake answer".to_owned())?
                    .map_err(|e| format!("handshake: {e}"))?;
                    Ok::<_, String>((stream, h))
                }
                .await;
                match res {
                    Ok((stream, h)) => {
                        let broken = (h.negotiated.number != recorded.daemon.negotiated.number)
                            .then(|| {
                                format!(
                                    "negotiated protocol {} instead of the recorded {}",
                                    h.negotiated.number, recorded.daemon.negotiated.number
                                )
                            });
                        conns.insert(
                            si,
                            Conn {
                                stream,
                                ctx: h.context(&sd),
                                broken,
                                last: None,
                            },
                        );
                        live[si].hello = Ok(h);
                    }
                    Err(e) => live[si].hello = Err(e),
                }
            }
            Event::Op(si, i) => {
                let Some(conn) = conns.get_mut(&si) else {
                    live[si].replies[i] = Err("the session's handshake failed".into());
                    continue;
                };
                if let Some(why) = &conn.broken {
                    live[si].replies[i] = Err(format!("not sent: {why}"));
                    continue;
                }
                let rec_op = &rec.sessions[si].ops[i];
                let Some(op) = Op::from_u64(rec_op.op) else {
                    live[si].replies[i] = Err(format!("unknown opcode {}", rec_op.op));
                    continue;
                };
                if let Some((link, target)) = &rec_op.symlink {
                    // The client made this link before registering it.
                    if let Some(root) = link_root
                        && Path::new(link).starts_with(root)
                    {
                        let _ = std::fs::remove_file(link);
                        if let Some(dir) = Path::new(link).parent() {
                            let _ = std::fs::create_dir_all(dir);
                        }
                        let _ = std::os::unix::fs::symlink(target, link);
                    }
                }
                let reply = send_op(conn, op, &rec_op.client, timeout).await;
                conn.last = Some(i);
                live[si].replies[i] = Ok(reply);
            }
            Event::Close(si) => {
                let Some(mut conn) = conns.remove(&si) else {
                    continue;
                };
                let _ = conn.stream.shutdown().await;
                let mut rest = Vec::new();
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    conn.stream.read_to_end(&mut rest),
                )
                .await;
                if let (Some(i), Some(v)) = (conn.last, conn.ctx.worker_version())
                    && let Ok(reply) = &mut live[si].replies[i]
                    && !matches!(reply.end, ReplyEnd::Broken(_))
                {
                    let (trailing, garbage) = recording::decode_trailing(v, &rest);
                    reply.trailing.extend(trailing);
                    reply.garbage += garbage;
                }
            }
        }
    }
    live
}

// ---------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------

/// One field that differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Divergence {
    /// The session's id in the recording.
    pub session: u64,
    /// The operation's index in its session (`None`: the handshake).
    pub step: Option<usize>,
    pub op: String,
    pub field: String,
    /// The recorded value.
    pub reference: String,
    /// The replayed value.
    pub candidate: String,
    /// The concern of the registry entry that accepts it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concern: Option<u32>,
}

/// The comparison of one replay.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReplayReport {
    pub recording: String,
    /// The backend replayed against.
    pub backend: String,
    pub sessions: usize,
    pub ops: usize,
    /// Operations replayed, by name.
    pub op_counts: BTreeMap<String, usize>,
    pub accepted: Vec<Divergence>,
    pub unknown: Vec<Divergence>,
}

const ABSENT: &str = "<absent>";

fn diff_fields(reference: &Fields, candidate: &Fields, mut push: impl FnMut(&str, String, String)) {
    let keys: std::collections::BTreeSet<&String> =
        reference.keys().chain(candidate.keys()).collect();
    for k in keys {
        let a = reference.get(k).map_or(ABSENT, String::as_str);
        let b = candidate.get(k).map_or(ABSENT, String::as_str);
        if a != b {
            push(k, a.to_owned(), b.to_owned());
        }
    }
}

/// Compare the recorded answers with the replayed ones.
pub fn compare(
    rec: &Recording,
    live: &[LiveSession],
    backend: &str,
    registry: &Registry,
) -> ReplayReport {
    let sd = rec.store_dir().unwrap_or_default();
    let mut report = ReplayReport {
        backend: backend.to_owned(),
        sessions: rec.sessions.len(),
        ops: rec.op_count(),
        op_counts: rec
            .sessions
            .iter()
            .flat_map(|s| &s.ops)
            .fold(BTreeMap::new(), |mut m, op| {
                *m.entry(op.name()).or_insert(0) += 1;
                m
            }),
        ..ReplayReport::default()
    };
    let mut add = |d: Divergence| match registry.find(&d, backend) {
        Some(e) => report.accepted.push(Divergence {
            concern: Some(e.concern),
            ..d
        }),
        None => report.unknown.push(d),
    };
    for (s, l) in rec.sessions.iter().zip(live) {
        let (mut ids_a, mut ids_b) = (Ids::default(), Ids::default());
        let recorded = match recording::decode_hello(&s.hello) {
            Ok(h) => h,
            Err(e) => {
                add(Divergence {
                    session: s.id,
                    step: None,
                    op: "handshake".into(),
                    field: "recording".into(),
                    reference: format!("undecodable: {e}"),
                    candidate: String::new(),
                    concern: None,
                });
                continue;
            }
        };
        let a = hello_fields(&recorded.daemon, &mut ids_a);
        let b = match &l.hello {
            Ok(h) => hello_fields(h, &mut ids_b),
            Err(e) => Fields::from([("end".to_owned(), format!("failed: {e}"))]),
        };
        diff_fields(&a, &b, |field, reference, candidate| {
            add(Divergence {
                session: s.id,
                step: None,
                op: "handshake".into(),
                field: field.to_owned(),
                reference,
                candidate,
                concern: None,
            });
        });
        let ctx = recorded.daemon.context(&sd);
        for (i, (op, live_reply)) in s.ops.iter().zip(&l.replies).enumerate() {
            let name = op.name();
            let Some(code) = Op::from_u64(op.op) else {
                continue;
            };
            let a = reply_fields(
                &recording::decode_reply(code, &ctx, &op.daemon),
                &sd,
                &mut ids_a,
            );
            let b = match live_reply {
                Ok(r) => reply_fields(r, &sd, &mut ids_b),
                Err(e) => Fields::from([("end".to_owned(), format!("not replayed: {e}"))]),
            };
            diff_fields(&a, &b, |field, reference, candidate| {
                add(Divergence {
                    session: s.id,
                    step: Some(i),
                    op: name.clone(),
                    field: field.to_owned(),
                    reference,
                    candidate,
                    concern: None,
                });
            });
        }
        if let Some(t) = &s.tail {
            add(Divergence {
                session: s.id,
                step: Some(s.ops.len()),
                op: "tail".into(),
                field: "recording".into(),
                reference: format!(
                    "{} ({} client bytes, {} daemon bytes not replayed)",
                    t.reason,
                    t.client.len(),
                    t.daemon.len()
                ),
                candidate: String::new(),
                concern: None,
            });
        }
    }
    report
}

/// For a multi-line value, the first line that differs.
fn first_difference(a: &str, b: &str) -> (String, String) {
    if !a.contains('\n') && !b.contains('\n') {
        return (a.to_owned(), b.to_owned());
    }
    let (la, lb): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    let n = la.iter().zip(&lb).take_while(|(x, y)| x == y).count();
    let at = |v: &[&str]| {
        v.get(n).map_or(format!("line {}: {ABSENT}", n + 1), |l| {
            format!("line {}: {l}", n + 1)
        })
    };
    (at(&la), at(&lb))
}

fn short(s: &str) -> String {
    let s = s.escape_debug().to_string();
    if s.chars().count() > 300 {
        format!("{}…", s.chars().take(300).collect::<String>())
    } else {
        s
    }
}

impl ReplayReport {
    pub fn is_clean(&self) -> bool {
        self.unknown.is_empty()
    }

    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let line = |out: &mut String, tag: &str, d: &Divergence| {
            let at = d.step.map_or("hello".to_owned(), |i| format!("op {i}"));
            let concern = d
                .concern
                .map(|c| format!(" (concern {c})"))
                .unwrap_or_default();
            let (a, b) = first_difference(&d.reference, &d.candidate);
            let _ = writeln!(
                out,
                "{tag:<9} session {} {at} {} {}{concern}\n            recorded: {}\n            replayed: {}",
                d.session,
                d.op,
                d.field,
                short(&a),
                short(&b)
            );
        };
        for d in &self.accepted {
            line(&mut out, "ACCEPTED", d);
        }
        for d in &self.unknown {
            line(&mut out, "DIVERGED", d);
        }
        let _ = writeln!(
            out,
            "{}: replayed on {}: {} session(s), {} op(s), {} accepted, {} unknown divergence(s)",
            self.recording,
            self.backend,
            self.sessions,
            self.ops,
            self.accepted.len(),
            self.unknown.len()
        );
        let counts: Vec<String> = self
            .op_counts
            .iter()
            .map(|(name, n)| format!("{name} {n}"))
            .collect();
        let _ = writeln!(out, "  ops: {}", counts.join(", "));
        out
    }
}

// ---------------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------------

/// A run directory at `root`, emptied: refuses a directory without
/// [`MARKER`] (never deletes something this tool didn't create).
pub fn prepare_root(root: &Path) -> Result<RunDir, Error> {
    if root.exists() && !root.join(MARKER).exists() {
        return Err(Error::new(format!(
            "refusing to reuse '{}': it exists and has no {MARKER} file",
            root.display()
        )));
    }
    let run = RunDir {
        root: root.to_owned(),
    };
    run.remove()?;
    run.create(None)?;
    let m = root.join(MARKER);
    std::fs::write(&m, "").map_err(|e| io(&m, e))?;
    Ok(run)
}

/// A recording must not live in the run directory, which is deleted.
fn outside(file: &Path, root: &Path) -> Result<(), Error> {
    if file.starts_with(root) {
        return Err(Error::new(format!(
            "'{}' is inside the run directory '{}', which is deleted and recreated",
            file.display(),
            root.display()
        )));
    }
    Ok(())
}

/// `record --backend B --root DIR --script FILE --out FILE`.
#[derive(Debug, Clone)]
pub struct RecordConfig {
    pub backend: Backend,
    /// The run directory; the store is `<root>/store` and a replay uses the
    /// same path.
    pub root: PathBuf,
    /// Run with `shell`; `NIX_REMOTE` points at the recorder, `EKB_ROOT` at
    /// the run directory, `PATH` starts with the pinned client.
    pub script: PathBuf,
    pub shell: PathBuf,
    pub out: PathBuf,
    pub keep: bool,
}

fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| Error::new(format!("tokio: {e}")))
}

/// The recording's metadata.
fn meta(store: &Path, backend: &str, note: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            META_STORE_DIR.to_owned(),
            store.to_string_lossy().into_owned(),
        ),
        ("recordedWith".to_owned(), backend.to_owned()),
        ("note".to_owned(), note.to_owned()),
    ])
}

/// Run `cfg.script` against a fresh `cfg.backend` daemon through the
/// recorder. Returns the number of sessions written.
pub fn record_script(cfg: &RecordConfig, tools: &Tools) -> Result<u64, Error> {
    outside(&cfg.out, &cfg.root)?;
    let run = prepare_root(&cfg.root)?;
    let store_dir = StoreDir::new(&run.store().to_string_lossy());
    let daemon = Daemon::start(cfg.backend, &run, tools)?;
    let rt = runtime()?;
    let proxy_sock = run.root.join("rec.sock");
    let listener = rt
        .block_on(async { tokio::net::UnixListener::bind(&proxy_sock) })
        .map_err(|e| io(&proxy_sock, e))?;
    let script_name = cfg
        .script
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let writer = RecordingWriter::create(
        &cfg.out,
        &meta(&run.store(), cfg.backend.name(), &script_name),
    )
    .map_err(|e| Error::new(format!("{}: {e}", cfg.out.display())))?;
    let writer = Arc::new(Mutex::new(writer));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let proxy = rt.spawn(recording::run_proxy(
        listener,
        ProxyConfig {
            upstream: run.socket(),
            store_dir,
            max_sessions: None,
            drain: Duration::from_secs(30),
        },
        writer,
        async {
            let _ = rx.await;
        },
    ));
    let mut env = run.client_env(tools);
    let host_path = std::env::var("PATH").unwrap_or_default();
    for (k, v) in &mut env {
        match k.as_str() {
            "NIX_REMOTE" => *v = format!("unix://{}", proxy_sock.display()),
            "NIX_DAEMON_SOCKET_PATH" => *v = proxy_sock.to_string_lossy().into_owned(),
            "PATH" => *v = format!("{}:{host_path}", tools.nix_bin.display()),
            _ => {}
        }
    }
    env.push(("EKB_ROOT".into(), run.root.to_string_lossy().into_owned()));
    env.push((
        "EKB_STORE_DIR".into(),
        run.store().to_string_lossy().into_owned(),
    ));
    let status = Command::new(&cfg.shell)
        .arg(&cfg.script)
        .env_clear()
        .envs(env)
        .current_dir(run.root.join("tmp"))
        .status();
    let _ = tx.send(());
    let sessions = rt.block_on(proxy);
    drop(daemon);
    if !cfg.keep {
        run.remove()?;
    }
    let status =
        status.map_err(|e| Error::new(format!("running {}: {e}", cfg.script.display())))?;
    let sessions = sessions
        .map_err(|e| Error::new(format!("recorder: {e}")))?
        .map_err(|e| Error::new(format!("recorder: {e}")))?;
    if !status.success() {
        return Err(Error::new(format!(
            "{} failed ({status}); the recording is incomplete",
            cfg.script.display()
        )));
    }
    Ok(sessions)
}

/// Replay the recording at `path` against a fresh `backend` daemon on the
/// recording's store dir and compare.
pub fn replay_file(
    path: &Path,
    backend: Backend,
    tools: &Tools,
    registry: &Registry,
    keep: bool,
) -> Result<ReplayReport, Error> {
    let rec =
        Recording::read_file(path).map_err(|e| Error::new(format!("{}: {e}", path.display())))?;
    let store = rec
        .meta
        .get(META_STORE_DIR)
        .map(PathBuf::from)
        .ok_or_else(|| Error::new(format!("{}: no {META_STORE_DIR}", path.display())))?;
    let root = match (store.parent(), store.file_name()) {
        (Some(p), Some(n)) if n == "store" && store.is_absolute() => p.to_owned(),
        _ => {
            return Err(Error::new(format!(
                "{}: store dir '{}' is not <run directory>/store",
                path.display(),
                store.display()
            )));
        }
    };
    outside(path, &root)?;
    let run = prepare_root(&root)?;
    let daemon = Daemon::start(backend, &run, tools)?;
    let rt = runtime()?;
    let live = rt.block_on(replay_on_socket(
        &rec,
        &run.socket(),
        Some(&run.root),
        OP_TIMEOUT,
    ));
    drop(daemon);
    let log = crate::backend::tail(&run.daemon_log());
    if !keep {
        run.remove()?;
    }
    let mut report = compare(&rec, &live, backend.name(), registry);
    report.recording = path.display().to_string();
    if !report.is_clean() && !log.is_empty() {
        eprintln!("{} daemon log (tail):\n{log}", backend.name());
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn text_normalisation() {
        assert_eq!(
            normalise_text("/proc/1234/fd/3 {temp:77} x"),
            "/proc/<pid>/fd/3 {temp:<pid>} x"
        );
        assert_eq!(
            normalise_text("in '/tmp/x/nix-4242-7/build' and /tmp/nix-build-hello.drv-12/src"),
            "in '/tmp/x/nix-<pid>-<n>/build' and /tmp/nix-build-hello.drv-<n>/src"
        );
        assert_eq!(
            normalise_text("/proc/self /nix-store ü"),
            "/proc/self /nix-store ü"
        );
        assert_eq!(
            log_line("note: hard linking is currently saving -4.0 KiB"),
            log_line("note: hard linking is currently saving 0.0 KiB")
        );
        assert_eq!(log_line("other"), "other");
    }

    #[test]
    fn registry_parsing_and_matching() {
        let r = Registry::parse(
            r#"
# comment
[[divergence]]
op = "CollectGarbage"
field = "result.*"   # any result field
concern = 273
reason = "cleanup \"of\" failed adds"
backend = "ekabuild"

[[divergence]]
op = "*"
field = "error.msg"
concern = 274
reason = "colour"
compare = "strip-ansi"
"#,
        )
        .unwrap();
        assert_eq!(r.entries.len(), 2);
        assert_eq!(r.entries[0].reason, "cleanup \"of\" failed adds");
        let d = |op: &str, field: &str, a: &str, b: &str| Divergence {
            session: 0,
            step: Some(0),
            op: op.into(),
            field: field.into(),
            reference: a.into(),
            candidate: b.into(),
            concern: None,
        };
        let gc = d("CollectGarbage", "result.bytesFreed", "3", "0");
        assert_eq!(r.find(&gc, "ekabuild").unwrap().concern, 273);
        assert!(r.find(&gc, "cpp").is_none());
        let colour = d(
            "AddToStore",
            "error.msg",
            "path '\u{1b}[35;1mx\u{1b}[0m'",
            "path 'x'",
        );
        assert_eq!(r.find(&colour, "cpp").unwrap().concern, 274);
        assert!(
            r.find(&d("AddToStore", "error.msg", "a", "b"), "cpp")
                .is_none()
        );

        for bad in [
            "op = \"x\"",
            "[[divergence]]\nop = \"x\"",
            "[[divergence]]\nop = \"x\"\nfield = \"y\"\nconcern = \"z\"\nreason = \"r\"",
            "[[divergence]]\nop = \"x\"\nfield = \"y\"\nconcern = 1\nreason = \"r\"\nextra = 1",
            "[[divergence]]\nop = \"x\nfield = \"y\"",
        ] {
            assert!(Registry::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checked_in_registry_parses() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/difftest/divergences.toml");
        let r = Registry::load(&path).unwrap();
        assert!(!r.entries.is_empty());
        for e in &r.entries {
            assert!(e.concern > 0 && !e.reason.is_empty(), "{e:?}");
        }
    }
}
