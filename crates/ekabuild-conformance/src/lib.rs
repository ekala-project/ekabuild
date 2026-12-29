//! Outcome comparison for upstream Nix's functional test suite.
//!
//! Reads meson's `meson-logs/testlog.json` (one JSON object per line, written
//! by `nix:tests/functional` via `meson test`), maps every test to pass, skip
//! (with the reason `skipTest` printed) or fail, and compares the result with
//! `conformance/upstream/expectations.toml`. See
//! `research/conformance-testing.md` §1.8.

pub mod activity;

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

/// Test identity: (meson suite, test name), e.g. `("main", "build")`.
pub type TestId = (String, String);

/// What a test did in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// meson `OK`.
    Pass,
    /// meson `SKIP` (exit 77), with the reason from `skipTest` when found.
    Skip(Option<String>),
    /// Anything else (`FAIL`, `TIMEOUT`, `ERROR`, …); holds meson's result.
    Fail(String),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Pass => f.write_str("pass"),
            Outcome::Skip(Some(r)) => write!(f, "skip ({r})"),
            Outcome::Skip(None) => f.write_str("skip (no reason found)"),
            Outcome::Fail(res) => write!(f, "fail ({res})"),
        }
    }
}

/// What `expectations.toml` says a test should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expectation {
    /// `"pass"`.
    Pass,
    /// `"skip"` (any reason) or `{ skip = "<reason>" }` (exact reason).
    Skip(Option<String>),
    /// `{ xfail = "<category>: <why>" }`: must fail.
    Xfail(String),
}

impl fmt::Display for Expectation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expectation::Pass => f.write_str("pass"),
            Expectation::Skip(Some(r)) => write!(f, "skip ({r})"),
            Expectation::Skip(None) => f.write_str("skip"),
            Expectation::Xfail(r) => write!(f, "xfail ({r})"),
        }
    }
}

/// A parse error with a 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// 1-based line in the input.
    pub line: usize,
    /// What went wrong.
    pub msg: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for ParseError {}

fn perr(line: usize, msg: impl Into<String>) -> ParseError {
    ParseError {
        line,
        msg: msg.into(),
    }
}

/// Splits a meson test name into (suite, test).
///
/// meson names tests `"<suites> - <project>:<test>"` (`mtest.py`
/// `get_pretty_suite`); a bare `"<suite>:<test>"` is accepted too.
fn split_test_name(name: &str) -> Option<TestId> {
    if let Some((suites, rest)) = name.split_once(" - ") {
        let test = rest.rsplit_once(':').map_or(rest, |(_, t)| t);
        // Several suites are joined with '+'; the first is the meson suite.
        let suite = suites.split('+').next().unwrap_or(suites);
        return Some((suite.to_owned(), test.to_owned()));
    }
    let (suite, test) = name.split_once(':')?;
    Some((suite.to_owned(), test.to_owned()))
}

/// Finds the reason `skipTest` printed: `"<reason>, skipping this test..."`
/// (`nix:tests/functional/common/functions.sh`). `bash -x` trace lines
/// (starting with `+`) are ignored; the last match wins.
pub fn skip_reason(output: &str) -> Option<String> {
    output
        .lines()
        .filter(|l| !l.starts_with('+'))
        .filter_map(|l| l.trim_end().strip_suffix(", skipping this test..."))
        .next_back()
        .map(|r| r.trim().to_owned())
}

/// Parses meson's `testlog.json` into outcomes per test.
pub fn parse_testlog(text: &str) -> Result<BTreeMap<TestId, Outcome>, ParseError> {
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let lineno = i + 1;
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| perr(lineno, format!("bad JSON: {e}")))?;
        let name = v["name"]
            .as_str()
            .ok_or_else(|| perr(lineno, "missing \"name\""))?;
        let result = v["result"]
            .as_str()
            .ok_or_else(|| perr(lineno, "missing \"result\""))?;
        let id = split_test_name(name)
            .ok_or_else(|| perr(lineno, format!("unrecognised test name {name:?}")))?;
        let outcome = match result {
            "OK" => Outcome::Pass,
            "SKIP" => {
                let stderr = v["stderr"].as_str().unwrap_or("");
                let stdout = v["stdout"].as_str().unwrap_or("");
                Outcome::Skip(skip_reason(stderr).or_else(|| skip_reason(stdout)))
            }
            other => Outcome::Fail(other.to_owned()),
        };
        if out.insert(id.clone(), outcome).is_some() {
            return Err(perr(lineno, format!("duplicate test {}:{}", id.0, id.1)));
        }
    }
    Ok(out)
}

/// Parses a TOML basic string starting at `s` (which begins with `"`).
/// Returns the string and the rest of the input.
fn parse_string(s: &str, line: usize) -> Result<(String, &str), ParseError> {
    let mut chars = s.char_indices();
    if chars.next().map(|(_, c)| c) != Some('"') {
        return Err(perr(line, "expected '\"'"));
    }
    let mut buf = String::new();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((buf, &s[i + 1..])),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('"') => buf.push('"'),
                Some('\\') => buf.push('\\'),
                Some('n') => buf.push('\n'),
                Some('t') => buf.push('\t'),
                other => return Err(perr(line, format!("unsupported escape {other:?}"))),
            },
            c => buf.push(c),
        }
    }
    Err(perr(line, "unterminated string"))
}

/// Parses a key: bare (`[A-Za-z0-9_-]+`) or a basic string.
fn parse_key(s: &str, line: usize) -> Result<(String, &str), ParseError> {
    let s = s.trim_start();
    if s.starts_with('"') {
        return parse_string(s, line);
    }
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or(s.len());
    if end == 0 {
        return Err(perr(line, "expected a key"));
    }
    Ok((s[..end].to_owned(), &s[end..]))
}

/// Ensures only whitespace or a comment remains.
fn expect_eol(s: &str, line: usize) -> Result<(), ParseError> {
    let s = s.trim_start();
    if s.is_empty() || s.starts_with('#') {
        Ok(())
    } else {
        Err(perr(line, format!("trailing input {s:?}")))
    }
}

/// Parses `expectations.toml`.
///
/// This is the subset of TOML the file uses: `[suite]` tables whose entries
/// are `"test" = "pass" | "skip"` or a one-key inline table
/// `{ skip = "…" }` / `{ xfail = "…" }`. (The workspace has no TOML crate.)
pub fn parse_expectations(text: &str) -> Result<BTreeMap<TestId, Expectation>, ParseError> {
    let mut out = BTreeMap::new();
    let mut suite: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let s = raw.trim_start();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(rest) = s.strip_prefix('[') {
            let (name, rest) = parse_key(rest, line)?;
            let rest = rest
                .trim_start()
                .strip_prefix(']')
                .ok_or_else(|| perr(line, "expected ']'"))?;
            expect_eol(rest, line)?;
            suite = Some(name);
            continue;
        }
        let suite = suite
            .as_ref()
            .ok_or_else(|| perr(line, "entry outside a [suite] table"))?;
        let (test, rest) = parse_key(s, line)?;
        let rest = rest
            .trim_start()
            .strip_prefix('=')
            .ok_or_else(|| perr(line, "expected '='"))?
            .trim_start();
        let (exp, rest) = if rest.starts_with('"') {
            let (v, rest) = parse_string(rest, line)?;
            let exp = match v.as_str() {
                "pass" => Expectation::Pass,
                "skip" => Expectation::Skip(None),
                other => {
                    return Err(perr(
                        line,
                        format!("unknown expectation {other:?} (want \"pass\" or \"skip\")"),
                    ));
                }
            };
            (exp, rest)
        } else if let Some(rest) = rest.strip_prefix('{') {
            let (k, rest) = parse_key(rest, line)?;
            let rest = rest
                .trim_start()
                .strip_prefix('=')
                .ok_or_else(|| perr(line, "expected '='"))?
                .trim_start();
            let (v, rest) = parse_string(rest, line)?;
            let rest = rest
                .trim_start()
                .strip_prefix('}')
                .ok_or_else(|| perr(line, "expected '}' (one key per inline table)"))?;
            if v.trim().is_empty() {
                return Err(perr(line, format!("{k} needs a non-empty reason")));
            }
            let exp = match k.as_str() {
                "skip" => Expectation::Skip(Some(v)),
                "xfail" => Expectation::Xfail(v),
                other => return Err(perr(line, format!("unknown key {other:?}"))),
            };
            (exp, rest)
        } else {
            return Err(perr(line, "expected a string or an inline table"));
        };
        expect_eol(rest, line)?;
        let id = (suite.clone(), test);
        if out.insert(id.clone(), exp).is_some() {
            return Err(perr(line, format!("duplicate entry {}:{}", id.0, id.1)));
        }
    }
    Ok(out)
}

/// One disagreement between a run and the expectations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    /// The test.
    pub id: TestId,
    /// The expectation, if the test has one.
    pub expected: Option<Expectation>,
    /// The outcome, if the test ran.
    pub actual: Option<Outcome>,
}

/// Mismatch categories, in report order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Expected pass or skip, got fail.
    UnexpectedFailure,
    /// Expected skip or xfail, got pass.
    UnexpectedPass,
    /// Expected pass or xfail, got skip; or skipped for a different reason.
    UnexpectedSkip,
    /// Ran but has no expectation.
    NewTest,
    /// Has an expectation but did not run.
    MissingTest,
}

impl Kind {
    fn title(self) -> &'static str {
        match self {
            Kind::UnexpectedFailure => "unexpected failures",
            Kind::UnexpectedPass => "unexpected passes",
            Kind::UnexpectedSkip => "unexpected skips",
            Kind::NewTest => "tests without an expectation",
            Kind::MissingTest => "expected tests that did not run",
        }
    }
}

impl Mismatch {
    /// The category of this mismatch.
    pub fn kind(&self) -> Kind {
        match (&self.expected, &self.actual) {
            (None, _) => Kind::NewTest,
            (_, None) => Kind::MissingTest,
            (_, Some(Outcome::Fail(_))) => Kind::UnexpectedFailure,
            (_, Some(Outcome::Pass)) => Kind::UnexpectedPass,
            (_, Some(Outcome::Skip(_))) => Kind::UnexpectedSkip,
        }
    }
}

/// The expectations for the control backend (the C++ daemon): an `xfail`
/// records a gap in ekabuildd, so the control run must pass it.
pub fn for_control(expectations: BTreeMap<TestId, Expectation>) -> BTreeMap<TestId, Expectation> {
    expectations
        .into_iter()
        .map(|(id, e)| match e {
            Expectation::Xfail(_) => (id, Expectation::Pass),
            e => (id, e),
        })
        .collect()
}

/// Whether `actual` satisfies `expected`.
pub fn matches(expected: &Expectation, actual: &Outcome) -> bool {
    match (expected, actual) {
        (Expectation::Pass, Outcome::Pass) => true,
        (Expectation::Skip(None), Outcome::Skip(_)) => true,
        (Expectation::Skip(Some(want)), Outcome::Skip(Some(got))) => want == got,
        (Expectation::Xfail(_), Outcome::Fail(_)) => true,
        _ => false,
    }
}

/// The result of comparing a run with the expectations.
#[derive(Debug, Clone, Default)]
pub struct Comparison {
    /// Every disagreement, ordered by test.
    pub mismatches: Vec<Mismatch>,
    /// Outcome counts: (pass, skip, fail).
    pub counts: (usize, usize, usize),
}

/// Compares outcomes with expectations.
pub fn compare(
    outcomes: &BTreeMap<TestId, Outcome>,
    expectations: &BTreeMap<TestId, Expectation>,
) -> Comparison {
    let mut c = Comparison::default();
    for (id, actual) in outcomes {
        match actual {
            Outcome::Pass => c.counts.0 += 1,
            Outcome::Skip(_) => c.counts.1 += 1,
            Outcome::Fail(_) => c.counts.2 += 1,
        }
        let expected = expectations.get(id);
        if expected.is_none_or(|e| !matches(e, actual)) {
            c.mismatches.push(Mismatch {
                id: id.clone(),
                expected: expected.cloned(),
                actual: Some(actual.clone()),
            });
        }
    }
    for (id, expected) in expectations {
        if !outcomes.contains_key(id) {
            c.mismatches.push(Mismatch {
                id: id.clone(),
                expected: Some(expected.clone()),
                actual: None,
            });
        }
    }
    c.mismatches
        .sort_by(|a, b| (a.kind(), &a.id).cmp(&(b.kind(), &b.id)));
    c
}

/// Renders a human-readable report.
pub fn report(c: &Comparison) -> String {
    let (p, s, f) = c.counts;
    let mut out = String::new();
    let _ = writeln!(out, "outcomes: {p} pass, {s} skip, {f} fail");
    let mut current = None;
    for m in &c.mismatches {
        let kind = m.kind();
        if current != Some(kind) {
            let n = c.mismatches.iter().filter(|x| x.kind() == kind).count();
            let _ = writeln!(out, "\n{} ({n}):", kind.title());
            current = Some(kind);
        }
        let exp = m
            .expected
            .as_ref()
            .map_or_else(|| "-".to_owned(), ToString::to_string);
        let act = m
            .actual
            .as_ref()
            .map_or_else(|| "did not run".to_owned(), ToString::to_string);
        let _ = writeln!(out, "  {}:{}: expected {exp}, got {act}", m.id.0, m.id.1);
    }
    if c.mismatches.is_empty() {
        let _ = writeln!(out, "all outcomes match the expectations");
    } else {
        let _ = writeln!(out, "\n{} mismatches", c.mismatches.len());
    }
    out
}

fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Renders expectations from a run's outcomes, as `[suite]` tables: passes
/// become `"pass"`, skips `{ skip = "<reason>" }`, and failures keep the
/// `xfail` reason from `previous` or get `{ xfail = "TODO: …" }`.
pub fn seed(
    outcomes: &BTreeMap<TestId, Outcome>,
    previous: &BTreeMap<TestId, Expectation>,
) -> String {
    let mut out = String::new();
    let mut suite: Option<&str> = None;
    for (id, outcome) in outcomes {
        if suite != Some(id.0.as_str()) {
            if suite.is_some() {
                out.push('\n');
            }
            let _ = writeln!(out, "[{}]", id.0);
            suite = Some(&id.0);
        }
        let value = match outcome {
            Outcome::Pass => "\"pass\"".to_owned(),
            Outcome::Skip(Some(r)) => format!("{{ skip = {} }}", toml_string(r)),
            Outcome::Skip(None) => "\"skip\"".to_owned(),
            Outcome::Fail(res) => {
                let reason = match previous.get(id) {
                    Some(Expectation::Xfail(r)) => r.clone(),
                    _ => format!("TODO: {res}"),
                };
                format!("{{ xfail = {} }}", toml_string(&reason))
            }
        };
        let _ = writeln!(out, "{} = {value}", toml_string(&id.1));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(s: &str, t: &str) -> TestId {
        (s.to_owned(), t.to_owned())
    }

    #[test]
    fn test_names() {
        assert_eq!(
            split_test_name("main - nix-functional-tests:build"),
            Some(id("main", "build"))
        );
        assert_eq!(
            split_test_name("ca+slow - nix-functional-tests:gc"),
            Some(id("ca", "gc"))
        );
        assert_eq!(split_test_name("flakes:init"), Some(id("flakes", "init")));
        assert_eq!(split_test_name("nosuite"), None);
    }

    #[test]
    fn skip_reasons() {
        let err = "+ skipTest 'Daemon is too old'\n\
                   + echo 'Daemon is too old, skipping this test...'\n\
                   Daemon is too old, skipping this test...\n\
                   + exit 77\n";
        assert_eq!(skip_reason(err).as_deref(), Some("Daemon is too old"));
        assert_eq!(skip_reason("+ exit 77\n"), None);
    }

    #[test]
    fn testlog() {
        let log = concat!(
            r#"{"name": "main - nix-functional-tests:a", "result": "OK", "stdout": ""}"#,
            "\n",
            r#"{"name": "main - nix-functional-tests:b", "result": "SKIP", "stdout": "", "stderr": "x, skipping this test...\n"}"#,
            "\n",
            r#"{"name": "ca - nix-functional-tests:c", "result": "TIMEOUT", "stdout": ""}"#,
            "\n"
        );
        let o = parse_testlog(log).unwrap();
        assert_eq!(o[&id("main", "a")], Outcome::Pass);
        assert_eq!(o[&id("main", "b")], Outcome::Skip(Some("x".into())));
        assert_eq!(o[&id("ca", "c")], Outcome::Fail("TIMEOUT".into()));
    }

    #[test]
    fn expectations() {
        let text = r#"
# comment
[main]
"a" = "pass"   # trailing
b = "skip"
"c" = { skip = "Can't run through the daemon (x)" }
"d" = { xfail = "M3: builds \"quoted\"" }

["ca"]
"e" = "pass"
"#;
        let e = parse_expectations(text).unwrap();
        assert_eq!(e.len(), 5);
        assert_eq!(e[&id("main", "b")], Expectation::Skip(None));
        assert_eq!(
            e[&id("main", "c")],
            Expectation::Skip(Some("Can't run through the daemon (x)".into()))
        );
        assert_eq!(
            e[&id("main", "d")],
            Expectation::Xfail("M3: builds \"quoted\"".into())
        );
        assert_eq!(e[&id("ca", "e")], Expectation::Pass);

        for bad in [
            "\"a\" = \"pass\"",
            "[m]\n\"a\" = \"maybe\"",
            "[m]\n\"a\" = { xfail = \"\" }",
            "[m]\n\"a\" = { exclude = \"x\" }",
            "[m]\n\"a\" = \"pass\"\n\"a\" = \"pass\"",
            "[m]\n\"a\" = \"pass\" junk",
        ] {
            assert!(parse_expectations(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn control_treats_xfail_as_pass() {
        let exp: BTreeMap<TestId, Expectation> = [
            (id("m", "a"), Expectation::Xfail("M3: builds".into())),
            (id("m", "b"), Expectation::Skip(None)),
        ]
        .into();
        let ctl = for_control(exp);
        assert_eq!(ctl[&id("m", "a")], Expectation::Pass);
        assert_eq!(ctl[&id("m", "b")], Expectation::Skip(None));
    }

    #[test]
    fn comparison() {
        let mut exp = BTreeMap::new();
        exp.insert(id("m", "ok"), Expectation::Pass);
        exp.insert(id("m", "uf"), Expectation::Pass);
        exp.insert(id("m", "up"), Expectation::Xfail("bug: x".into()));
        exp.insert(id("m", "xf"), Expectation::Xfail("bug: x".into()));
        exp.insert(id("m", "sk"), Expectation::Skip(Some("r".into())));
        exp.insert(id("m", "sr"), Expectation::Skip(Some("r".into())));
        exp.insert(id("m", "gone"), Expectation::Pass);
        let mut out = BTreeMap::new();
        out.insert(id("m", "ok"), Outcome::Pass);
        out.insert(id("m", "uf"), Outcome::Fail("FAIL".into()));
        out.insert(id("m", "up"), Outcome::Pass);
        out.insert(id("m", "xf"), Outcome::Fail("FAIL".into()));
        out.insert(id("m", "sk"), Outcome::Skip(Some("r".into())));
        out.insert(id("m", "sr"), Outcome::Skip(Some("other".into())));
        out.insert(id("m", "new"), Outcome::Pass);
        let c = compare(&out, &exp);
        let kinds: Vec<_> = c
            .mismatches
            .iter()
            .map(|m| (m.kind(), m.id.1.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (Kind::UnexpectedFailure, "uf"),
                (Kind::UnexpectedPass, "up"),
                (Kind::UnexpectedSkip, "sr"),
                (Kind::NewTest, "new"),
                (Kind::MissingTest, "gone"),
            ]
        );
        assert_eq!(c.counts, (3, 2, 2));
        assert!(report(&c).contains("5 mismatches"));
    }

    #[test]
    fn seed_roundtrips() {
        let mut out = BTreeMap::new();
        out.insert(id("main", "a"), Outcome::Pass);
        out.insert(id("main", "b"), Outcome::Skip(Some("say \"hi\"".into())));
        out.insert(id("ca", "c"), Outcome::Fail("FAIL".into()));
        let mut prev = BTreeMap::new();
        prev.insert(id("ca", "c"), Expectation::Xfail("M3: builds".into()));
        let text = seed(&out, &prev);
        let e = parse_expectations(&text).unwrap();
        assert!(compare(&out, &e).mismatches.is_empty());
        assert_eq!(e[&id("ca", "c")], Expectation::Xfail("M3: builds".into()));
    }
}
