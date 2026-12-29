//! Structural comparison of activity streams (concerns 66, 235): what
//! `nix build --log-format internal-json` prints for the same request
//! against the C++ daemon (the reference) and ekabuildd (the candidate),
//! as `conformance/activity/run.sh` captures it.
//!
//! Each `@nix {…}` line is an action of upstream's `JSONLogger`
//! (`nix:src/libutil/logging.cc`): `start`, `stop`, `result`, `msg`
//! (other actions are ignored). Ids and timings are ignored; an activity
//! is compared by its type, level, text and fields and by the same of
//! its ancestors (the tree), with a summary of its results:
//!
//! - `resBuildLogLine`, `resPostBuildLogLine`, `resSetPhase` and unknown
//!   result types: the whole sequence;
//! - `resProgress` of `actBuilds` and `actCopyPaths` (upstream's `Worker`
//!   counters): the last `done`, `running` and `failed`, and the distinct
//!   `done` and `failed` counts seen, as the intermediate values depend on
//!   goal and thread timing. Not `expected`: upstream counts goals
//!   (`DerivationGoal`s, one per wanted output, also of outputs then
//!   substituted; a built one is uncounted silently when its goal is
//!   freed), ekabuildd the builds and downloads it knows of (a known
//!   difference, concern 66). Of other activities: the last value only;
//! - `resSetExpected`: the last value per activity type.
//!
//! An `actFileTransfer` that did not complete (no results, or its last
//! progress short of the expected size) is left out: upstream starts it
//! lazily, so whether a failed transfer (a narinfo's 404) shows one
//! depends on timing. So is an `actBuildWaiting` at `lvlVomit`:
//! ekabuildd's slot waits (upstream shows none), timing-dependent and
//! below every client verbosity (concern 66).
//!
//! Ordering constraints, checked when both streams have the activities
//! (which of two independent builds goes first may differ): `actBuild`s
//! that do not overlap in the reference do not overlap in the candidate
//! (a build stops before the next starts, concern 66); an
//! `actPostBuildHook` lies within its build's `actBuild` exactly when it
//! does in the reference; and, in each stream, `actBuilds` counts a build
//! as done or failed by its first progress after the build's `actBuild`
//! stopped (concern 66).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;

const ACT_FILE_TRANSFER: u64 = 101;
const ACT_BUILDS: u64 = 104;
const ACT_COPY_PATHS: u64 = 103;
const ACT_BUILD: u64 = 105;
const ACT_POST_BUILD_HOOK: u64 = 110;
const ACT_BUILD_WAITING: u64 = 111;
const LVL_VOMIT: u64 = 7;
const RES_PROGRESS: u64 = 105;
const RES_SET_EXPECTED: u64 = 106;

fn type_name(t: u64) -> String {
    match t {
        0 => "actUnknown".into(),
        100 => "actCopyPath".into(),
        101 => "actFileTransfer".into(),
        102 => "actRealise".into(),
        103 => "actCopyPaths".into(),
        104 => "actBuilds".into(),
        105 => "actBuild".into(),
        106 => "actOptimiseStore".into(),
        107 => "actVerifyPaths".into(),
        108 => "actSubstitute".into(),
        109 => "actQueryPathInfo".into(),
        110 => "actPostBuildHook".into(),
        111 => "actBuildWaiting".into(),
        112 => "actFetchTree".into(),
        113 => "actFetchToStore".into(),
        t => format!("activity type {t}"),
    }
}

fn result_name(t: u64) -> String {
    match t {
        100 => "resFileLinked".into(),
        101 => "resBuildLogLine".into(),
        102 => "resUntrustedPath".into(),
        103 => "resCorruptedPath".into(),
        104 => "resSetPhase".into(),
        105 => "resProgress".into(),
        106 => "resSetExpected".into(),
        107 => "resPostBuildLogLine".into(),
        108 => "resFetchStatus".into(),
        t => format!("result type {t}"),
    }
}

/// One activity of a stream.
#[derive(Debug, Clone)]
struct Act {
    ty: u64,
    level: u64,
    text: String,
    fields: Vec<String>,
    /// Index of the parent in [`Stream::acts`], if it started in the stream.
    parent: Option<usize>,
    results: Vec<(u64, Vec<String>)>,
    /// Positions of the start and stop in the stream's event order.
    start: usize,
    stop: Option<usize>,
}

/// A parsed stream.
#[derive(Debug, Default)]
pub struct Stream {
    acts: Vec<Act>,
    msgs: Vec<(u64, String)>,
    /// `actBuilds` progress results: (position, done + failed).
    builds_progress: Vec<(usize, u64)>,
}

fn field_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Parses the `@nix` lines of `text`; `root` (if any) is replaced by
/// `<root>` in texts and fields.
pub fn parse(text: &str, root: Option<&str>) -> Result<Stream, String> {
    let norm = |s: &str| match root {
        Some(r) if !r.is_empty() => s.replace(r, "<root>"),
        _ => s.to_owned(),
    };
    let mut st = Stream::default();
    let mut by_id: BTreeMap<u64, usize> = BTreeMap::new();
    let mut builds_acts: Vec<usize> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let Some(json) = line.strip_prefix("@nix ") else {
            continue;
        };
        let v: Value = serde_json::from_str(json).map_err(|e| format!("line {}: {e}", n + 1))?;
        let get_u = |k: &str| v.get(k).and_then(Value::as_u64);
        let fields = || -> Vec<String> {
            v.get("fields")
                .and_then(Value::as_array)
                .map(|a| a.iter().map(|f| norm(&field_str(f))).collect())
                .unwrap_or_default()
        };
        let pos = n;
        match v.get("action").and_then(Value::as_str) {
            Some("start") => {
                let id = get_u("id").ok_or(format!("line {}: start without id", n + 1))?;
                let parent = get_u("parent").and_then(|p| by_id.get(&p).copied());
                let ty = get_u("type").unwrap_or(0);
                let i = st.acts.len();
                st.acts.push(Act {
                    ty,
                    level: get_u("level").unwrap_or(0),
                    text: norm(v.get("text").and_then(Value::as_str).unwrap_or("")),
                    fields: fields(),
                    parent,
                    results: Vec::new(),
                    start: pos,
                    stop: None,
                });
                if ty == ACT_BUILDS {
                    builds_acts.push(i);
                }
                by_id.insert(id, i);
            }
            Some("stop") => {
                let id = get_u("id").ok_or(format!("line {}: stop without id", n + 1))?;
                if let Some(&i) = by_id.get(&id) {
                    st.acts[i].stop = Some(pos);
                }
            }
            Some("result") => {
                let id = get_u("id").ok_or(format!("line {}: result without id", n + 1))?;
                let ty = get_u("type").unwrap_or(0);
                if let Some(&i) = by_id.get(&id) {
                    let f = fields();
                    if st.acts[i].ty == ACT_BUILDS && ty == RES_PROGRESS {
                        let num = |k: usize| f.get(k).and_then(|x| x.parse::<u64>().ok());
                        st.builds_progress
                            .push((pos, num(0).unwrap_or(0) + num(3).unwrap_or(0)));
                    }
                    st.acts[i].results.push((ty, f));
                }
            }
            Some("msg") => {
                let level = get_u("level").unwrap_or(0);
                let msg = norm(v.get("msg").and_then(Value::as_str).unwrap_or(""));
                st.msgs.push((level, msg));
            }
            _ => {}
        }
    }
    Ok(st)
}

impl Act {
    fn head(&self) -> String {
        let mut s = format!("{} lvl {}", type_name(self.ty), self.level);
        if !self.text.is_empty() {
            let _ = write!(s, " {:?}", self.text);
        }
        if !self.fields.is_empty() {
            let _ = write!(s, " {:?}", self.fields);
        }
        s
    }

    /// The results as compared (see the module docs).
    fn summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut last_progress: Option<&Vec<String>> = None;
        let mut expected: BTreeMap<String, &str> = BTreeMap::new();
        let counters = self.ty == ACT_BUILDS || self.ty == ACT_COPY_PATHS;
        let mut dones = std::collections::BTreeSet::new();
        let mut faileds = std::collections::BTreeSet::new();
        for (ty, f) in &self.results {
            match *ty {
                RES_PROGRESS => {
                    last_progress = Some(f);
                    if counters {
                        dones.insert(f.first().cloned().unwrap_or_default());
                        faileds.insert(f.get(3).cloned().unwrap_or_default());
                    }
                }
                RES_SET_EXPECTED => {
                    if let (Some(t), Some(n)) = (f.first(), f.get(1)) {
                        let t = t.parse().map_or_else(|_| t.clone(), type_name);
                        expected.insert(t, n);
                    }
                }
                _ => out.push(format!("{} {:?}", result_name(*ty), f)),
            }
        }
        if let Some(f) = last_progress {
            if counters {
                let mut f = f.clone();
                if let Some(e) = f.get_mut(1) {
                    "*".clone_into(e);
                }
                out.push(format!("last resProgress {f:?}"));
            } else {
                out.push(format!("last resProgress {f:?}"));
            }
        }
        if counters && !dones.is_empty() {
            let num = |s: &std::collections::BTreeSet<String>| {
                let mut v: Vec<u64> = s.iter().filter_map(|x| x.parse().ok()).collect();
                v.sort_unstable();
                v
            };
            out.push(format!(
                "resProgress done values {:?}, failed values {:?}",
                num(&dones),
                num(&faileds)
            ));
        }
        for (t, n) in expected {
            out.push(format!("last resSetExpected {t} {n}"));
        }
        if self.stop.is_none() {
            out.push("never stopped".into());
        }
        out
    }

    /// Left out of the comparison (see the module docs).
    fn ignored(&self) -> bool {
        let complete = self
            .results
            .iter()
            .rev()
            .find(|(t, _)| *t == RES_PROGRESS)
            .is_some_and(|(_, f)| f.first() == f.get(1));
        (self.ty == ACT_FILE_TRANSFER && !complete)
            || (self.ty == ACT_BUILD_WAITING && self.level == LVL_VOMIT)
    }
}

impl Stream {
    /// The activity with its ancestors, outermost first.
    fn path(&self, i: usize) -> String {
        let mut chain = vec![self.acts[i].head()];
        let mut p = self.acts[i].parent;
        while let Some(j) = p {
            chain.push(self.acts[j].head());
            p = self.acts[j].parent;
        }
        chain.reverse();
        chain.join("\n    > ")
    }

    /// Each compared activity as its rendered tree path and results.
    fn rendered(&self) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = (0..self.acts.len())
            .filter(|&i| !self.acts[i].ignored())
            .map(|i| {
                let mut s = self.path(i);
                for r in self.acts[i].summary() {
                    let _ = write!(s, "\n      {r}");
                }
                (s, i)
            })
            .collect();
        out.sort();
        out
    }

    /// Violations of "a build counts as done or failed by the first
    /// `actBuilds` progress after its `actBuild` stopped".
    fn late_counts(&self) -> Vec<String> {
        let mut stops: Vec<(usize, usize)> = self
            .acts
            .iter()
            .enumerate()
            .filter(|(_, a)| a.ty == ACT_BUILD)
            .filter_map(|(i, a)| a.stop.map(|s| (s, i)))
            .collect();
        stops.sort_unstable();
        let mut out = Vec::new();
        for (k, (stop, i)) in stops.iter().enumerate() {
            let next = self.builds_progress.iter().find(|(p, _)| p > stop);
            match next {
                Some((_, counted)) if *counted >= (k + 1) as u64 => {}
                Some((_, counted)) => out.push(format!(
                    "{}: after it stopped, actBuilds counts {counted} builds done or \
                     failed, want at least {}",
                    self.acts[*i].head(),
                    k + 1
                )),
                None => out.push(format!(
                    "{}: no actBuilds progress after it stopped",
                    self.acts[*i].head()
                )),
            }
        }
        out
    }
}

/// The outcome of [`compare`].
#[derive(Debug, Default)]
pub struct Diff {
    /// Activities of the reference that the candidate lacks (rendered).
    pub missing: Vec<String>,
    /// Activities only the candidate has.
    pub unexpected: Vec<String>,
    /// Messages (`msg`) only in one stream: `(in reference, rendered)`.
    pub messages: Vec<(bool, String)>,
    /// Ordering violations.
    pub order: Vec<String>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty()
            && self.unexpected.is_empty()
            && self.messages.is_empty()
            && self.order.is_empty()
    }
}

/// Compares `cand` with `reference` (see the module docs).
pub fn compare(reference: &Stream, cand: &Stream) -> Diff {
    let mut d = Diff::default();
    let r = reference.rendered();
    let c = cand.rendered();
    // Multiset difference, and a matching of equal activities.
    let mut pool: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (s, i) in &c {
        pool.entry(s.as_str()).or_default().push(*i);
    }
    let mut matched: Vec<(usize, usize)> = Vec::new();
    for (s, i) in &r {
        match pool.get_mut(s.as_str()).and_then(|v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        }) {
            Some(j) => matched.push((*i, j)),
            None => d.missing.push(s.clone()),
        }
    }
    for (s, v) in pool {
        for _ in v {
            d.unexpected.push(s.to_owned());
        }
    }
    // Messages, as multisets.
    let mut msgs: BTreeMap<String, i64> = BTreeMap::new();
    for (l, m) in &reference.msgs {
        *msgs.entry(format!("msg lvl {l} {m:?}")).or_default() += 1;
    }
    for (l, m) in &cand.msgs {
        *msgs.entry(format!("msg lvl {l} {m:?}")).or_default() -= 1;
    }
    for (m, n) in msgs {
        for _ in 0..n.unsigned_abs() {
            d.messages.push((n > 0, m.clone()));
        }
    }
    // Ordering that does not depend on which independent build goes
    // first: builds that do not overlap in the reference do not overlap in
    // the candidate, and a post-build hook runs within its build.
    let span = |s: &Stream, i: usize| (s.acts[i].start, s.acts[i].stop.unwrap_or(usize::MAX));
    let builds: Vec<(usize, usize)> = matched
        .iter()
        .copied()
        .filter(|(i, _)| reference.acts[*i].ty == ACT_BUILD)
        .collect();
    for (k, (ra, ca)) in builds.iter().enumerate() {
        for (rb, cb) in &builds[k + 1..] {
            let disjoint = |s: &Stream, a: usize, b: usize| {
                let (x, y) = (span(s, a), span(s, b));
                x.1 < y.0 || y.1 < x.0
            };
            if disjoint(reference, *ra, *rb) && !disjoint(cand, *ca, *cb) {
                d.order.push(format!(
                    "{} and {} overlap (they do not in the reference)",
                    reference.acts[*ra].head(),
                    reference.acts[*rb].head()
                ));
            }
        }
    }
    for (rh, ch) in &matched {
        if reference.acts[*rh].ty != ACT_POST_BUILD_HOOK {
            continue;
        }
        let drv = reference.acts[*rh].fields.first();
        for (rb, cb) in &builds {
            if reference.acts[*rb].fields.first() != drv {
                continue;
            }
            let within = |s: &Stream, h: usize, b: usize| {
                let (h, b) = (span(s, h), span(s, b));
                b.0 < h.0 && h.1 < b.1
            };
            if within(reference, *rh, *rb) != within(cand, *ch, *cb) {
                d.order.push(format!(
                    "{}: within its build in the reference: {}, in the candidate: {}",
                    reference.acts[*rh].head(),
                    within(reference, *rh, *rb),
                    within(cand, *ch, *cb)
                ));
            }
        }
    }
    for v in reference.late_counts() {
        d.order.push(format!("reference: {v}"));
    }
    for v in cand.late_counts() {
        d.order.push(format!("candidate: {v}"));
    }
    d
}

/// A report of `d`.
pub fn render(d: &Diff) -> String {
    let mut s = String::new();
    for m in &d.missing {
        let _ = writeln!(s, "missing in the candidate:\n    {m}");
    }
    for m in &d.unexpected {
        let _ = writeln!(s, "only in the candidate:\n    {m}");
    }
    for (in_ref, m) in &d.messages {
        let side = if *in_ref {
            "missing in the candidate"
        } else {
            "only in the candidate"
        };
        let _ = writeln!(s, "{side}: {m}");
    }
    for o in &d.order {
        let _ = writeln!(s, "order: {o}");
    }
    if d.is_empty() {
        s.push_str("activity streams match\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const REF: &str = r#"noise
@nix {"action":"start","id":1,"level":0,"parent":0,"text":"","type":104}
@nix {"action":"result","fields":[0,1,0,0],"id":1,"type":105}
@nix {"action":"start","fields":["/r/store/x.drv","",1,1],"id":2,"level":3,"parent":0,"text":"building '/r/store/x.drv'","type":105}
@nix {"action":"result","fields":["hello"],"id":2,"type":101}
@nix {"action":"start","fields":["u"],"id":3,"level":4,"parent":2,"text":"downloading 'u'","type":101}
@nix {"action":"stop","id":3}
@nix {"action":"stop","id":2}
@nix {"action":"result","fields":[1,1,0,0],"id":1,"type":105}
@nix {"action":"stop","id":1}
@nix {"action":"msg","level":3,"msg":"done"}
"#;

    #[test]
    fn equal_streams_match_ignoring_ids_and_root() {
        let r = parse(REF, Some("/r")).unwrap();
        let c = parse(
            &REF.replace("\"id\":2", "\"id\":20")
                .replace("\"parent\":2", "\"parent\":20")
                .replace("/r/", "/q/"),
            Some("/q"),
        )
        .unwrap();
        let d = compare(&r, &c);
        assert!(d.is_empty(), "{}", render(&d));
    }

    #[test]
    fn late_build_counts_and_missing_results_differ() {
        let r = parse(REF, None).unwrap();
        // The build's stop after the final count (concern 66), and no log
        // line.
        let late = REF
            .replace(
                "@nix {\"action\":\"stop\",\"id\":2}\n@nix {\"action\":\"result\",\"fields\":[1,1,0,0],\"id\":1,\"type\":105}\n",
                "@nix {\"action\":\"result\",\"fields\":[1,1,0,0],\"id\":1,\"type\":105}\n@nix {\"action\":\"stop\",\"id\":2}\n",
            )
            .replace("@nix {\"action\":\"result\",\"fields\":[\"hello\"],\"id\":2,\"type\":101}\n", "");
        let c = parse(&late, None).unwrap();
        let d = compare(&r, &c);
        assert_eq!(d.missing.len(), 1, "{}", render(&d));
        assert_eq!(d.unexpected.len(), 1, "{}", render(&d));
        assert!(
            d.order.iter().any(|o| o.contains("no actBuilds progress")),
            "{}",
            render(&d)
        );
    }

    #[test]
    fn transfers_without_results_are_ignored() {
        let with = parse(REF, None).unwrap();
        let without = parse(
            &REF.replace(
                "@nix {\"action\":\"start\",\"fields\":[\"u\"],\"id\":3,\"level\":4,\"parent\":2,\"text\":\"downloading 'u'\",\"type\":101}\n@nix {\"action\":\"stop\",\"id\":3}\n",
                "",
            ),
            None,
        )
        .unwrap();
        assert!(compare(&with, &without).is_empty());
    }
}
