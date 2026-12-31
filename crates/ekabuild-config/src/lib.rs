//! Nix-compatible paths, `nix.conf` parsing and daemon settings.
//!
//! - [`paths`]: [`NixPaths::from_env`] resolves `NIX_STORE_DIR`,
//!   `NIX_STATE_DIR`, `NIX_LOG_DIR`, `NIX_CONF_DIR`,
//!   `NIX_DAEMON_SOCKET_PATH`, `NIX_CONFIG`, the user config files and
//!   `EKABUILD_STATE_DIR` exactly as upstream.
//! - [`parse`]: the `nix.conf` line format with `include`/`!include`.
//! - [`load`]: [`load_daemon_config`] applies `nix.conf`, user files and
//!   `NIX_CONFIG` in upstream order, collecting unknown-setting warnings.
//! - [`settings`]: typed [`DaemonSettings`] with upstream names, aliases,
//!   defaults and value parsing.
//! - [`auth`]: `trusted-users`/`allowed-users` matching on pre-resolved
//!   names.
//! - [`machines`]: the `builders` setting and machines files (upstream
//!   `Machine::parseConfig`), per-machine trust and keys, and reloading.
//! - [`client`]: per-session settings from `SetOptions`, with upstream's
//!   trusted/untrusted rules and Decision 22.

pub mod auth;
pub mod client;
pub mod external;
pub mod host;
pub mod load;
pub mod machines;
pub mod parse;
pub mod paths;
pub mod settings;

pub use auth::{NotAllowed, PeerIdentity, Trust};
pub use client::{
    ClientOptions, IgnoreReason, IgnoredOverride, SessionSettings, apply_client_options,
};
pub use external::{ExternalBuilder, find_external_builder};
pub use load::{
    ConfigError, ConfigLoader, ConfigWarning, EXPERIMENTAL_FEATURES, LoadOptions, LoadProfile,
    LoadedConfig, experimental_feature_warnings, load_daemon_config,
};
pub use machines::{
    BuilderPolicy, LoadedMachines, Machine, MachineKind, MachineTrust, MachinesCache,
    MachinesError, StoreReference, parse_config as parse_machines,
};
pub use parse::{ConfigEntry, ParseError, parse_config};
pub use paths::{NixPaths, PathsError};
pub use settings::{
    BuildUidSettings, DaemonSettings, DialinSettings, KeepIntermediates, PeerRelays, PeerRole,
    PeerSettings, RemoteBuildSettings, SandboxMode, Speculative, UidBrokerKind, ValueError,
};
