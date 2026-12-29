//! `ekabuild-conformance`: gate upstream functional-test outcomes on
//! `conformance/upstream/expectations.toml`.
//!
//! ```text
//! ekabuild-conformance compare [--control] <testlog.json> <expectations.toml>
//! ekabuild-conformance seed <testlog.json> [<previous-expectations.toml>]
//! ekabuild-conformance activities [--root DIR] <reference.log> <candidate.log>
//! ```
//!
//! `compare` exits 1 on any mismatch (unexpected failure, pass or skip, or a
//! test that is new or missing) and 2 on usage or input errors. With
//! `--control` (the C++ daemon), `xfail` entries must pass. `seed` prints
//! `[suite]` tables for a new expectations file to stdout. `activities`
//! compares two `--log-format internal-json` streams structurally
//! ([`ekabuild_conformance::activity`], `conformance/activity/run.sh`) and
//! exits 1 when they differ.

use std::collections::BTreeMap;
use std::process::ExitCode;

use ekabuild_conformance::{compare, for_control, parse_expectations, parse_testlog, report, seed};

const USAGE: &str = "usage:
  ekabuild-conformance compare [--control] <testlog.json> <expectations.toml>
  ekabuild-conformance seed <testlog.json> [<previous-expectations.toml>]
  ekabuild-conformance activities [--root DIR] <reference.log> <candidate.log>";

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    let control = args.len() > 1 && args[0] == "compare" && args[1] == "--control";
    if control {
        args.remove(1);
    }
    match args.as_slice() {
        ["compare", log, exp] => {
            let outcomes = parse_testlog(&read(log)?).map_err(|e| format!("{log}: {e}"))?;
            if outcomes.is_empty() {
                return Err(format!("{log}: no test results"));
            }
            let mut expectations =
                parse_expectations(&read(exp)?).map_err(|e| format!("{exp}: {e}"))?;
            if control {
                expectations = for_control(expectations);
            }
            let c = compare(&outcomes, &expectations);
            print!("{}", report(&c));
            Ok(if c.mismatches.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        ["seed", log, rest @ ..] if rest.len() <= 1 => {
            let outcomes = parse_testlog(&read(log)?).map_err(|e| format!("{log}: {e}"))?;
            let previous = match rest.first() {
                Some(p) => parse_expectations(&read(p)?).map_err(|e| format!("{p}: {e}"))?,
                None => BTreeMap::new(),
            };
            print!("{}", seed(&outcomes, &previous));
            Ok(ExitCode::SUCCESS)
        }
        ["activities", rest @ ..] => {
            let (root, files) = match rest {
                ["--root", root, files @ ..] => (Some(*root), files),
                files => (None, files),
            };
            let [reference, candidate] = files else {
                return Err(USAGE.to_owned());
            };
            let parse = |p: &str| {
                ekabuild_conformance::activity::parse(&read(p)?, root)
                    .map_err(|e| format!("{p}: {e}"))
            };
            let d = ekabuild_conformance::activity::compare(&parse(reference)?, &parse(candidate)?);
            print!("{}", ekabuild_conformance::activity::render(&d));
            Ok(if d.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ekabuild-conformance: {e}");
            ExitCode::from(2)
        }
    }
}
