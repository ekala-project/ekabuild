//! Lines for the client being served, as upstream's `printMsg(lvl, …)`
//! (`printInfo`, `printError`, `debug`, …) reach a daemon client: a
//! `STDERR_NEXT` with the text, sent when `lvl` is at most the client's
//! verbosity (`TunnelLogger::log`, `nix:src/libstore/daemon.cc`).
//!
//! They are `tracing` events carrying the field [`FIELD`] (upstream's
//! verbosity, below), so the daemon's own log also has them at the
//! `tracing` level given. The daemon forwards them to the client whose
//! operation emitted them (`ekabuildd` `log` module); elsewhere they are
//! plain log events.

/// The field marking a client line; its value is the upstream verbosity.
pub const FIELD: &str = "nix_verbosity";

/// `lvlError`.
pub const LVL_ERROR: u64 = 0;
/// `lvlWarn`.
pub const LVL_WARN: u64 = 1;
/// `lvlNotice`.
pub const LVL_NOTICE: u64 = 2;
/// `lvlInfo`.
pub const LVL_INFO: u64 = 3;
/// `lvlTalkative`.
pub const LVL_TALKATIVE: u64 = 4;
/// `lvlChatty`.
pub const LVL_CHATTY: u64 = 5;
/// `lvlDebug`.
pub const LVL_DEBUG: u64 = 6;

/// `printMsg(lvl, fmt, …)`: a client line at upstream verbosity `lvl`
/// (one of the `LVL_*` constants), logged by the daemon at `tracing`
/// level `$level` (`ERROR`, `WARN`, `INFO`, `DEBUG`, `TRACE`).
#[macro_export]
macro_rules! client_log {
    ($level:ident, $lvl:expr, $($arg:tt)+) => {
        ::tracing::event!(
            ::tracing::Level::$level,
            nix_verbosity = ($lvl as u64),
            $($arg)+
        )
    };
}

/// `printInfo(…)`: [`client_log!`] at `lvlInfo`, `INFO` in the daemon's log.
#[macro_export]
macro_rules! print_info {
    ($($arg:tt)+) => {
        $crate::client_log!(INFO, $crate::clientlog::LVL_INFO, $($arg)+)
    };
}
