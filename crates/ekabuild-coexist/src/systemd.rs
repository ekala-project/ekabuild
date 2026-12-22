//! Read-only systemd unit state via `systemctl show` (no D-Bus dependency).
//!
//! Querying a unit's properties never starts it, unlike `connect()`ing to a
//! socket-activated daemon socket (coexistence.md §3.1).

use std::process::Command;

/// Units whose state matters for coexistence (coexistence.md §3.1).
pub const NIX_UNITS: &[&str] = &[
    "nix-daemon.socket",
    "nix-daemon.service",
    "determinate-nixd.socket",
    "determinate-nixd.service",
    "nix-gc.timer",
    "nix-gc.service",
    "nix-optimise.timer",
    "nix-optimise.service",
];

/// Template instances to enumerate (Determinate's per-connection workers).
pub const NIX_UNIT_PATTERNS: &[&str] = &["nix-worker@*.service"];

/// Units that mean "C++ Nix serves the daemon socket" when active.
pub const DAEMON_UNITS: &[&str] = &[
    "nix-daemon.socket",
    "nix-daemon.service",
    "determinate-nixd.socket",
    "determinate-nixd.service",
];

/// The properties we read of one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitState {
    /// Unit name.
    pub unit: String,
    /// `LoadState` (`loaded`, `not-found`, `masked`, ...).
    pub load_state: String,
    /// `ActiveState` (`active`, `inactive`, `failed`, ...).
    pub active_state: String,
    /// `UnitFileState` (`enabled`, `disabled`, `masked`, `static`, empty).
    pub unit_file_state: String,
    /// `MainPID`, if non-zero.
    pub main_pid: Option<u32>,
}

impl UnitState {
    /// Running, or in transition (which also counts as "Nix is in charge").
    pub fn is_active(&self) -> bool {
        matches!(
            self.active_state.as_str(),
            "active" | "activating" | "reloading" | "deactivating" | "refreshing"
        )
    }

    /// Masked (cannot be started).
    pub fn is_masked(&self) -> bool {
        self.load_state == "masked" || self.unit_file_state.starts_with("masked")
    }

    /// The unit exists at all.
    pub fn exists(&self) -> bool {
        self.load_state != "not-found"
    }
}

/// Result of asking systemd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemdStatus {
    /// Not asked (disabled in [`DetectOptions`](crate::DetectOptions)).
    NotQueried,
    /// `systemctl` is missing or systemd is not running; the reason.
    Unavailable(String),
    /// Unit states, in query order.
    Units(Vec<UnitState>),
}

impl SystemdStatus {
    /// Unit states, if available.
    pub fn units(&self) -> &[UnitState] {
        match self {
            Self::Units(u) => u,
            _ => &[],
        }
    }

    /// Active units that serve the Nix daemon socket.
    pub fn active_daemon_units(&self) -> Vec<&UnitState> {
        self.units()
            .iter()
            .filter(|u| {
                u.is_active()
                    && (DAEMON_UNITS.contains(&u.unit.as_str())
                        || u.unit.starts_with("nix-worker@"))
            })
            .collect()
    }

    /// Active C++ GC/optimise units (timers count).
    pub fn active_gc_units(&self) -> Vec<&UnitState> {
        self.units()
            .iter()
            .filter(|u| {
                u.is_active()
                    && (u.unit.starts_with("nix-gc.") || u.unit.starts_with("nix-optimise."))
            })
            .collect()
    }
}

/// Parses `systemctl show -p LoadState,ActiveState,UnitFileState,MainPID`
/// output for one unit.
pub fn parse_show_output(unit: &str, text: &str) -> UnitState {
    let mut s = UnitState {
        unit: unit.to_owned(),
        load_state: String::new(),
        active_state: String::new(),
        unit_file_state: String::new(),
        main_pid: None,
    };
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "LoadState" => s.load_state = v.to_owned(),
            "ActiveState" => s.active_state = v.to_owned(),
            "UnitFileState" => s.unit_file_state = v.to_owned(),
            "MainPID" => s.main_pid = v.parse().ok().filter(|&p: &u32| p != 0),
            _ => {}
        }
    }
    s
}

fn systemctl(args: &[&str]) -> Result<String, String> {
    let out = Command::new("systemctl")
        .args(["--system", "--no-pager", "--no-ask-password"])
        .args(args)
        .env("SYSTEMD_PAGER", "")
        .output()
        .map_err(|e| format!("cannot run systemctl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "systemctl {} failed ({}): {}",
            args.join(" "),
            out.status,
            err.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Queries `units` plus instances of `patterns`, read-only. Any `systemctl`
/// failure (missing binary, not booted with systemd) yields
/// [`SystemdStatus::Unavailable`].
pub fn query_units(units: &[&str], patterns: &[&str]) -> SystemdStatus {
    let mut names: Vec<String> = units.iter().map(|&u| u.to_owned()).collect();
    if !patterns.is_empty() {
        let mut args = vec!["list-units", "--all", "--plain", "--no-legend", "--full"];
        args.extend_from_slice(patterns);
        match systemctl(&args) {
            Ok(text) => names.extend(
                text.lines()
                    .filter_map(|l| l.split_whitespace().next())
                    .filter(|n| !names.iter().any(|m| m == n))
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            ),
            Err(e) => return SystemdStatus::Unavailable(e),
        }
    }
    let mut states = Vec::with_capacity(names.len());
    for name in &names {
        match systemctl(&[
            "show",
            "-p",
            "LoadState,ActiveState,UnitFileState,MainPID",
            "--",
            name,
        ]) {
            Ok(text) => states.push(parse_show_output(name, &text)),
            Err(e) => return SystemdStatus::Unavailable(e),
        }
    }
    SystemdStatus::Units(states)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_show() {
        let s = parse_show_output(
            "nix-daemon.service",
            "MainPID=3401\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n",
        );
        assert_eq!(s.main_pid, Some(3401));
        assert!(s.is_active() && !s.is_masked() && s.exists());

        let m = parse_show_output(
            "nix-daemon.socket",
            "MainPID=0\nLoadState=masked\nActiveState=inactive\nUnitFileState=masked\n",
        );
        assert!(m.is_masked() && !m.is_active());
        assert_eq!(m.main_pid, None);

        let nf = parse_show_output(
            "determinate-nixd.socket",
            "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n",
        );
        assert!(!nf.exists());
    }

    #[test]
    fn daemon_unit_filter() {
        let mk = |u: &str, a: &str| UnitState {
            unit: u.into(),
            load_state: "loaded".into(),
            active_state: a.into(),
            unit_file_state: "enabled".into(),
            main_pid: None,
        };
        let st = SystemdStatus::Units(vec![
            mk("nix-daemon.socket", "active"),
            mk("nix-daemon.service", "inactive"),
            mk("nix-worker@3.service", "active"),
            mk("nix-gc.timer", "active"),
        ]);
        let d: Vec<_> = st
            .active_daemon_units()
            .iter()
            .map(|u| u.unit.clone())
            .collect();
        assert_eq!(d, ["nix-daemon.socket", "nix-worker@3.service"]);
        assert_eq!(st.active_gc_units().len(), 1);
    }
}
