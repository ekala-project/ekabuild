//! Command line, compatible with `nix-daemon` and `nix daemon`
//! (`nix:src/nix/unix/daemon.cc`, `main_nix_daemon` and `CmdDaemon`).

use std::path::PathBuf;

/// The Nix version ekabuildd reports (`--version`, the handshake).
pub(crate) const NIX_VERSION: &str = "2.37.0";

pub(crate) const USAGE: &str = "\
Usage: ekabuildd [OPTIONS]

  --stdio                 serve one session on standard input/output
  --force-trusted         trust every client
  --force-untrusted       trust no client
  --default-trust         decide trust from trusted-users (default)
  --process-ops           process operations even when the store is a daemon
  --socket-path PATH      listen on PATH (default: $NIX_DAEMON_SOCKET_PATH)
  --store URI             store to serve (auto, local, /ROOT, local?root=/ROOT;
                          with --stdio also daemon, unix://PATH)
  --coexistence MODE      auto, guest, owner or isolated (default: auto)
  --option NAME VALUE     set a configuration setting (overrides nix.conf)
  --NAME VALUE, --extra-NAME VALUE, --[no-]BOOL
                          the same, as nix-daemon's setting flags
  -j, --max-jobs N, --cores N, --timeout N, --max-silent-time N, -K, -k,
  --fallback, --readonly-mode
                          nix-daemon's common flags
  --config-profile P      upstream (default: nix.conf, the user's nix.conf
                          files, NIX_CONFIG, as nix-daemon) or system
                          (nix.conf and NIX_CONFIG only)
  --version               print the Nix version this daemon implements
  --peer-id               print this daemon's peer node id (creating its key)
  --rotate-peer-key       replace the peer node key; print the new node id
";

/// How the store relates to C++ Nix (`--coexistence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CoexistenceArg {
    #[default]
    Auto,
    Guest,
    Owner,
    Isolated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Action {
    #[default]
    Run,
    Version,
    Help,
    /// `--peer-id` (ekabuild, M6).
    PeerId,
    /// `--rotate-peer-key` (ekabuild, M6).
    RotatePeerKey,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Args {
    pub(crate) action: Action,
    pub(crate) stdio: bool,
    /// `Some(true)`: `--force-trusted`; `Some(false)`: `--force-untrusted`.
    pub(crate) force_trust: Option<bool>,
    pub(crate) process_ops: bool,
    pub(crate) socket_path: Option<PathBuf>,
    pub(crate) store: Option<String>,
    pub(crate) coexistence: CoexistenceArg,
    /// `--option NAME VALUE`, in order (applied over `nix.conf`).
    pub(crate) options: Vec<(String, String)>,
    /// `--readonly-mode` (`settings.readOnlyMode`): serve the store
    /// read-only.
    pub(crate) readonly_mode: bool,
    /// `--config-profile` (ekabuild; docs/concerns.md #2).
    pub(crate) config_profile: ekabuild_config::LoadProfile,
    /// Internal: the shared server of `--stdio` sessions on a relocated
    /// store (spawned by the first one; exits when idle).
    pub(crate) stdio_server: bool,
}

impl Args {
    pub(crate) fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut a = Self::default();
        let mut it = args.into_iter();
        while let Some(arg) = it.next() {
            let mut value = |name: &str| {
                it.next()
                    .ok_or_else(|| format!("flag '{name}' requires an argument"))
            };
            match arg.as_str() {
                "--stdio" => a.stdio = true,
                "--force-trusted" => a.force_trust = Some(true),
                "--force-untrusted" => a.force_trust = Some(false),
                "--default-trust" => a.force_trust = None,
                "--process-ops" => a.process_ops = true,
                // Ignored for backwards compatibility, as upstream.
                "--daemon" => {}
                "--version" => a.action = Action::Version,
                "--help" => a.action = Action::Help,
                "--peer-id" => a.action = Action::PeerId,
                "--rotate-peer-key" => a.action = Action::RotatePeerKey,
                "--socket-path" => a.socket_path = Some(PathBuf::from(value("--socket-path")?)),
                "--store" => a.store = Some(value("--store")?),
                "--option" => {
                    let name = value("--option")?;
                    let v = value("--option")?;
                    a.options.push((name, v));
                }
                "--stdio-server" => a.stdio_server = true,
                "--config-profile" => {
                    let v = value("--config-profile")?;
                    a.config_profile =
                        ekabuild_config::LoadProfile::parse(&v).ok_or_else(|| {
                            format!("invalid --config-profile '{v}' (want upstream or system)")
                        })?;
                }
                "--coexistence" => {
                    a.coexistence = match value("--coexistence")?.as_str() {
                        "auto" => CoexistenceArg::Auto,
                        "guest" => CoexistenceArg::Guest,
                        "owner" => CoexistenceArg::Owner,
                        "isolated" => CoexistenceArg::Isolated,
                        other => {
                            return Err(format!(
                                "invalid --coexistence '{other}' (want auto, guest, owner or isolated)"
                            ));
                        }
                    }
                }
                // Logging flags `nix` accepts everywhere; ekabuildd logs
                // plain lines to stderr.
                "--log-format" => {
                    value("--log-format")?;
                }
                "-v" | "--verbose" | "--quiet" | "--debug" | "--print-build-logs" | "-L" => {}
                s if s.starts_with("-v") && s[1..].chars().all(|c| c == 'v') => {}
                // `LegacyArgs` (`nix:src/libmain/shared.cc`), which
                // `nix-daemon` parses its command line with.
                "-Q" | "--no-build-output" | "--no-gc-warning" => {}
                "-K" => a.options.push(("keep-failed".into(), "true".into())),
                "-k" => a.options.push(("keep-going".into(), "true".into())),
                "-j" => a.options.push(("max-jobs".into(), value("-j")?)),
                "--readonly-mode" => a.readonly_mode = true,
                "--cores" | "--max-silent-time" | "--timeout" => {
                    let v = value(&arg)?;
                    let n = ekabuild_config::settings::parse_int_with_unit_prefix(&v)?;
                    a.options.push((arg[2..].to_owned(), n.to_string()));
                }
                // `MixCommonArgs`: every setting as a flag
                // (`Config::convertToArgs`).
                other => match ekabuild_config::settings::setting_flag(other) {
                    Some(ekabuild_config::settings::SettingFlag::Set { name, value }) => {
                        a.options.push((name, value.to_owned()));
                    }
                    Some(ekabuild_config::settings::SettingFlag::WithValue { name }) => {
                        let v = value(other)?;
                        a.options.push((name, v));
                    }
                    None => return Err(format!("unrecognised flag '{other}'")),
                },
            }
        }
        if a.stdio && a.socket_path.is_some() {
            return Err("'--stdio' and '--socket-path' are incompatible".into());
        }
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn parse(s: &[&str]) -> Result<Args, String> {
        Args::parse(s.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn flags() {
        let a = parse(&["--coexistence", "isolated", "--stdio", "--force-untrusted"]).unwrap();
        assert!(a.stdio);
        assert_eq!(a.force_trust, Some(false));
        assert_eq!(a.coexistence, CoexistenceArg::Isolated);
        let a = parse(&["--force-trusted", "--default-trust", "--process-ops"]).unwrap();
        assert_eq!(a.force_trust, None);
        assert!(a.process_ops);
        assert_eq!(parse(&["--version"]).unwrap().action, Action::Version);
        assert_eq!(parse(&["--peer-id"]).unwrap().action, Action::PeerId);
        assert_eq!(
            parse(&["--rotate-peer-key"]).unwrap().action,
            Action::RotatePeerKey
        );
        assert!(parse(&["--frobnicate"]).is_err());
        assert!(parse(&["--stdio", "--socket-path", "/x"]).is_err());
        assert!(parse(&["--coexistence", "maybe"]).is_err());
        assert_eq!(
            parse(&[]).unwrap().config_profile,
            ekabuild_config::LoadProfile::Upstream
        );
        assert_eq!(
            parse(&["--config-profile", "system"])
                .unwrap()
                .config_profile,
            ekabuild_config::LoadProfile::System
        );
        assert!(parse(&["--config-profile", "home"]).is_err());
        let a = parse(&[
            "--stdio", "--option", "builders", "", "--option", "cores", "2",
        ])
        .unwrap();
        assert_eq!(
            a.options,
            [
                ("builders".to_owned(), String::new()),
                ("cores".to_owned(), "2".to_owned())
            ]
        );
        assert!(parse(&["--option", "builders"]).is_err());
        // `nix-daemon`'s common and legacy flags (concern 253).
        let a = parse(&[
            "-j",
            "4",
            "--cores",
            "2K",
            "-K",
            "--no-substitute",
            "--extra-substituters",
            "https://x",
            "--relaxed-sandbox",
            "--timeout",
            "60",
            "--build-hook",
            "",
            "-Q",
            "--readonly-mode",
        ])
        .unwrap();
        let o: Vec<(&str, &str)> = a
            .options
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            o,
            [
                ("max-jobs", "4"),
                ("cores", "2048"),
                ("keep-failed", "true"),
                ("substitute", "false"),
                ("extra-substituters", "https://x"),
                ("sandbox", "relaxed"),
                ("timeout", "60"),
                ("build-hook", ""),
            ]
        );
        assert!(a.readonly_mode);
        assert!(parse(&["-j"]).is_err());
        assert!(parse(&["--cores", "x"]).is_err());
        assert_eq!(
            parse(&["--stdio", "--store", "daemon"])
                .unwrap()
                .store
                .as_deref(),
            Some("daemon")
        );
    }
}
