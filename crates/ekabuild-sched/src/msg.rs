//! Upstream's messages, byte for byte, including the ANSI escapes. Upstream
//! colours every argument of a `HintFmt`-formatted error (`BuildError`
//! with a format string, `Error(...)`) magenta, and only explicitly
//! `Magenta(...)`-wrapped arguments of plain `fmt(...)` strings
//! (`nix:src/libutil/include/nix/util/fmt.hh`). Clients strip the escapes
//! when stderr is not a terminal.

use std::collections::BTreeSet;

use ekabuild_core::{DrvOutput, StoreDir, StorePath};

use crate::executor::Rejection;

pub(crate) const ANSI_NORMAL: &str = "\x1b[0m";
pub(crate) const ANSI_BOLD: &str = "\x1b[1m";
pub(crate) const ANSI_RED: &str = "\x1b[31;1m";
pub(crate) const ANSI_MAGENTA: &str = "\x1b[35;1m";

/// `Magenta(s)`.
pub(crate) fn m(s: impl std::fmt::Display) -> String {
    format!("{ANSI_MAGENTA}{s}{ANSI_NORMAL}")
}

/// `showKnownOutputs` (`nix:src/libstore/build/derivation-building-goal.cc:58-72`).
pub(crate) fn known_outputs(store_dir: &StoreDir, paths: &BTreeSet<StorePath>) -> String {
    let mut msg = String::new();
    if !paths.is_empty() {
        msg.push_str("\nOutput paths:");
        for p in paths {
            msg.push_str(&format!("\n  {}", m(store_dir.display(p))));
        }
    }
    msg
}

/// `dependenciesFailed` (`derivation-building-goal.cc:81-95`).
pub(crate) fn dependencies_failed(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    outputs: &BTreeSet<StorePath>,
    nr_failed: usize,
) -> String {
    format!(
        "Cannot build '{}'.\nReason: {ANSI_RED}{nr_failed} {} failed{ANSI_NORMAL}.{}",
        m(store_dir.display(drv_path)),
        if nr_failed == 1 {
            "dependency"
        } else {
            "dependencies"
        },
        known_outputs(store_dir, outputs)
    )
}

/// `reject` (`derivation-building-goal.cc:431-476`).
pub(crate) fn reject(drv: &str, max_jobs_zero: bool, rejection: &Rejection) -> String {
    let mut msg = format!("Cannot build '{}'.", m(drv));
    if max_jobs_zero {
        msg.push_str(&format!(
            "\nReason: {ANSI_RED}local builds are disabled{ANSI_NORMAL} (max-jobs = 0)\
             \nHint: set 'max-jobs' to a non-zero value to enable local builds, \
             or configure remote builders via 'builders'"
        ));
    }
    if let Some((drv_sys, local)) = &rejection.bad_platform {
        msg.push_str(&format!(
            "\nReason: {ANSI_RED}platform mismatch{ANSI_NORMAL}\nRequired system: '{}'\nCurrent system: '{}'",
            m(drv_sys),
            m(local)
        ));
    }
    if let Some((required, available)) = &rejection.missing_features {
        let join = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(", ");
        msg.push_str(&format!(
            "\nReason: {ANSI_RED}missing system features{ANSI_NORMAL}\nRequired features: {{{}}}\nAvailable features: {{{}}}",
            join(required),
            join(available)
        ));
    }
    msg
}

/// `fixupBuilderFailureErrorMessage` (`derivation-building-goal.cc:1335-1365`).
/// The daemon's logger is never verbose, so the tail is always shown.
pub(crate) fn builder_failed(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    builder_status: &str,
    outputs: &BTreeSet<StorePath>,
    tail: &[String],
    nix_command: bool,
    extra_after: &str,
) -> String {
    let drv = store_dir.display(drv_path);
    let mut msg = format!(
        "Cannot build '{}'.\nReason: {ANSI_RED}builder {builder_status}{ANSI_NORMAL}.",
        m(&drv)
    );
    msg.push_str(&known_outputs(store_dir, outputs));
    if !tail.is_empty() {
        msg.push_str(&format!("\nLast {} log lines:\n", tail.len()));
        for line in tail {
            msg.push_str("> ");
            msg.push_str(line);
            msg.push('\n');
        }
        let cmd = if nix_command {
            "nix log"
        } else {
            "nix-store -l"
        };
        msg.push_str(&format!(
            "For full logs, run:\n  {ANSI_BOLD}{cmd} {drv}{ANSI_NORMAL}"
        ));
    }
    msg.push_str(extra_after);
    msg
}

/// `TimedOut` (`nix:src/libstore/build/goal.cc:12-16`).
pub(crate) fn timed_out(secs: u64) -> String {
    format!("timed out after {} seconds", m(secs))
}

/// `logLimitExceeded` (`derivation-building-goal.cc:1481-1488`).
pub(crate) fn log_limit(store_dir: &StoreDir, drv_path: &StorePath, limit: u64) -> String {
    format!(
        "{} killed after writing more than {} bytes of log output",
        m(format!(
            "building derivation '{}'",
            store_dir.display(drv_path)
        )),
        m(limit)
    )
}

/// `derivation-goal.cc:137-147`.
pub(crate) fn substituter_failed(store_dir: &StoreDir, drv_path: &StorePath) -> String {
    format!(
        "some substitutes for the outputs of derivation '{}' failed (usually happens due to networking issues); try '--fallback' to build derivation from source ",
        m(store_dir.display(drv_path))
    )
}

/// `store-object-substitution-goal.cc:198-202`.
pub(crate) fn no_substituters(store_dir: &StoreDir, path: &StorePath) -> String {
    format!(
        "path '{}' is required, but there is no substituter that can build it",
        m(store_dir.display(path))
    )
}

/// `build-trace-entry-substitution-goal.cc:56-77`, `some_failed`
/// selecting the transient variant.
pub(crate) fn trace_entry_missing(
    store_dir: &StoreDir,
    id: &DrvOutput,
    some_failed: bool,
) -> String {
    if some_failed {
        format!(
            "some substituters failed to provide derivation output '{}' (usually happens due to networking issues)",
            m(id.render(store_dir))
        )
    } else {
        format!(
            "derivation output '{}' is required, but there is no substituter that can provide it",
            m(id.render(store_dir))
        )
    }
}

/// `build-trace-trampoline-goal.cc:78-87`.
pub(crate) fn no_output_named(store_dir: &StoreDir, drv_path: &StorePath, output: &str) -> String {
    format!(
        "derivation '{}' has no output named '{}'",
        m(store_dir.display(drv_path)),
        m(output)
    )
}

/// `build-trace-trampoline-goal.cc:97-99`.
pub(crate) fn impure_no_trace(store_dir: &StoreDir, drv_path: &StorePath) -> String {
    format!(
        "impure derivation '{}' has no build trace entries",
        m(store_dir.display(drv_path))
    )
}

/// `build-trace-trampoline-goal.cc:118-123`.
pub(crate) fn cannot_resolve_trace(store_dir: &StoreDir, drv_path: &StorePath) -> String {
    format!(
        "cannot resolve '{}' to look up its build trace entry",
        m(store_dir.display(drv_path))
    )
}

/// `derivation-goal.cc:52-58`.
pub(crate) fn no_wanted_output(store_dir: &StoreDir, drv_path: &StorePath, output: &str) -> String {
    format!(
        "derivation '{}' does not have wanted output '{}'",
        m(store_dir.display(drv_path)),
        m(output)
    )
}

/// `derivation-goal.cc:149-155`.
pub(crate) fn check_not_valid(store_dir: &StoreDir, drv_path: &StorePath) -> String {
    format!(
        "some outputs of '{}' are not valid, so checking is not possible\n\
         Hint: --rebuild and --check error if the derivation was not previously built and cannot be substituted.\n      \
         Remove it to perform a fresh build, or use --repair to rewrite missing or corrupted builds in the store.",
        m(store_dir.display(drv_path))
    )
}

/// `derivation-goal.cc:249-254`.
pub(crate) fn missing_input_output(
    store_dir: &StoreDir,
    drv_path: &StorePath,
    output: &str,
    input: &StorePath,
) -> String {
    format!(
        "derivation '{}' requires non-existent output '{}' from input derivation '{}'",
        m(store_dir.display(drv_path)),
        m(output),
        m(store_dir.display(input))
    )
}

/// `derivation-building-goal.cc:497-501`.
pub(crate) fn no_substitution(
    store_dir: &StoreDir,
    dep: &StorePath,
    drv_path: &StorePath,
) -> String {
    format!(
        "dependency '{}' of '{}' does not exist, and substitution is disabled",
        m(store_dir.display(dep)),
        m(store_dir.display(drv_path))
    )
}

/// `derivation-trampoline-goal.cc:100-104`.
pub(crate) fn obtain_failed(drv: &str) -> String {
    format!("failed to obtain derivation of '{}'", m(drv))
}

/// `derivation-goal.cc:214-218`.
pub(crate) fn resolved_failed(store_dir: &StoreDir, resolved: &StorePath) -> String {
    format!(
        "build of resolved derivation '{}' failed",
        m(store_dir.display(resolved))
    )
}

/// `acquireResources` (`derivation-building-goal.cc:654-660`).
pub(crate) fn waiting_for_lock(locks: &[String]) -> String {
    let joined = locks
        .iter()
        .map(|l| format!("'{l}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("waiting for lock on {}", m(joined))
}

/// The build hook's message when no machine fits
/// (`nix:src/nix/build-remote/build-remote.cc:217-243`): `drv` is the
/// derivation's base name.
pub(crate) fn no_machine(
    drv: &str,
    system: &str,
    features: &BTreeSet<String>,
    machines: &[&crate::place::MachineSpec],
) -> String {
    let join = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(", ");
    let mut msg = format!(
        "Failed to find a machine for remote build!\nderivation: {}\nrequired (system, features): ({}, [{}])\n{} available machines:\n(systems, maxjobs, supportedFeatures, mandatoryFeatures)",
        m(drv),
        m(system),
        m(join(features)),
        m(machines.len()),
    );
    for s in machines {
        msg.push_str(&format!(
            "\n([{}], {}, [{}], [{}])",
            m(join(&s.systems)),
            m(s.max_jobs),
            m(join(&s.supported_features)),
            m(join(&s.mandatory_features))
        ));
    }
    msg
}

/// A run lost more often than [`crate::SchedConfig::max_lost_retries`]
/// allows (`research/orchestrator.md` §5: infrastructure failures after
/// retries are `TransientFailure`).
pub(crate) fn lost(store_dir: &StoreDir, drv_path: &StorePath, reason: &str) -> String {
    format!(
        "build of '{}' was lost: {reason}",
        m(store_dir.display(drv_path))
    )
}

/// A `verified` machine's run waits for a second one (§5.1).
pub(crate) fn confirming(store_dir: &StoreDir, drv_path: &StorePath, uri: &str) -> String {
    format!(
        "built '{}' on verified machine '{uri}'; building it again elsewhere to confirm the output",
        m(store_dir.display(drv_path))
    )
}

/// No executor is left to confirm a `verified` run.
pub(crate) fn unconfirmed(store_dir: &StoreDir, drv_path: &StorePath, uri: &str) -> String {
    format!(
        "output of '{}' built on verified machine '{uri}' cannot be confirmed: no other machine can build it",
        m(store_dir.display(drv_path))
    )
}

/// Two runs of a derivation disagree (§5.1).
pub(crate) fn verified_disagree(store_dir: &StoreDir, drv_path: &StorePath, why: &str) -> String {
    format!(
        "derivation '{}' may not be deterministic: {why}",
        m(store_dir.display(drv_path))
    )
}
