//! Serve protocol (`nix-store --serve`, used by `ssh://`): constants,
//! commands, handshake and `BuildOptions`.
//!
//! Mirrors `nix:src/libstore/include/nix/store/serve-protocol.hh`,
//! `nix:src/libstore/serve-protocol.cc` and
//! `nix:src/libstore/serve-protocol-connection.cc`.

use std::io::{Read, Write};

use crate::codec::{WireContext, WireDecode, WireEncode};
use crate::error::{Result, WireError};
use crate::primitives::{read_num_max, read_u32, write_bool, write_i64, write_u64};
use crate::version::{ServeVersion, VersionNumber};

/// Sent by the client first.
pub const SERVE_MAGIC_1: u64 = 0x390c_9deb;
/// Sent by the server in reply.
pub const SERVE_MAGIC_2: u64 = 0x5452_eecb;
/// `ServeProto::latest`: 2.8.
pub const SERVE_PROTOCOL_VERSION: ServeVersion = VersionNumber::new(2, 8);
/// The oldest server version a 2.37 client accepts.
pub const MINIMUM_SERVE_VERSION: ServeVersion = VersionNumber::new(2, 5);

/// Serve protocol commands (`ServeProto::Command`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum Command {
    QueryValidPaths = 1,
    QueryPathInfos = 2,
    DumpStorePath = 3,
    ImportPaths = 4,
    /// Removed upstream.
    ExportPaths = 5,
    BuildPaths = 6,
    QueryClosure = 7,
    BuildDerivation = 8,
    AddToStoreNar = 9,
}

impl Command {
    pub fn from_u64(n: u64) -> Option<Self> {
        Some(match n {
            1 => Self::QueryValidPaths,
            2 => Self::QueryPathInfos,
            3 => Self::DumpStorePath,
            4 => Self::ImportPaths,
            5 => Self::ExportPaths,
            6 => Self::BuildPaths,
            7 => Self::QueryClosure,
            8 => Self::BuildDerivation,
            9 => Self::AddToStoreNar,
            _ => return None,
        })
    }
}

/// Build settings sent with serve `BuildPaths` / `BuildDerivation`
/// (`ServeProto::BuildOptions`, `serve-protocol.cc`).
///
/// Fields absent at older versions keep upstream's defaults (all bits set:
/// `-1` / max / `true`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BuildOptions {
    pub max_silent_time: i64,
    pub build_timeout: i64,
    /// From 2.2.
    pub max_log_size: u64,
    /// From 2.3 (must be 0 in practice).
    pub nr_repeats: u64,
    /// From 2.3.
    pub enforce_determinism: bool,
    /// From 2.7.
    pub keep_failed: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            max_silent_time: -1,
            build_timeout: -1,
            max_log_size: u64::MAX,
            nr_repeats: u64::MAX,
            enforce_determinism: true,
            keep_failed: true,
        }
    }
}

impl WireEncode for BuildOptions {
    fn encode<W: Write + ?Sized>(&self, ctx: &WireContext, w: &mut W) -> Result<()> {
        let v = ctx
            .serve_version()
            .ok_or_else(|| ctx.unsupported("BuildOptions"))?;
        write_i64(w, self.max_silent_time)?;
        write_i64(w, self.build_timeout)?;
        if v >= VersionNumber::new(2, 2) {
            write_u64(w, self.max_log_size)?;
        }
        if v >= VersionNumber::new(2, 3) {
            write_u64(w, self.nr_repeats)?;
            write_bool(w, self.enforce_determinism)?;
        }
        if v >= VersionNumber::new(2, 7) {
            write_bool(w, self.keep_failed)?;
        }
        Ok(())
    }
}

/// Upstream reads most fields with `readInt` (`u32`); booleans are any
/// non-zero `u32`.
impl WireDecode for BuildOptions {
    fn decode<R: Read + ?Sized>(ctx: &WireContext, r: &mut R) -> Result<Self> {
        let v = ctx
            .serve_version()
            .ok_or_else(|| ctx.unsupported("BuildOptions"))?;
        let mut o = Self {
            max_silent_time: read_u32(r)?.into(),
            build_timeout: read_u32(r)?.into(),
            ..Self::default()
        };
        if v >= VersionNumber::new(2, 2) {
            o.max_log_size = read_num_max(r, u64::MAX, "unsigned long")?;
        }
        if v >= VersionNumber::new(2, 3) {
            o.nr_repeats = read_u32(r)?.into();
            o.enforce_determinism = read_u32(r)? != 0;
        }
        if v >= VersionNumber::new(2, 7) {
            o.keep_failed = read_u32(r)? != 0;
        }
        Ok(o)
    }
}

fn read_magic<R: Read + ?Sized>(r: &mut R, expected: u64) -> Result<()> {
    let got = read_u32(r)?.into();
    if got != expected {
        return Err(WireError::BadMagic { expected, got });
    }
    Ok(())
}

/// Client side of the serve handshake
/// (`ServeProto::BasicClientConnection::handshake`): requires server major
/// 2 and at least 2.5; returns the minimum of both versions.
pub fn client_handshake<R, W>(r: &mut R, w: &mut W, local: ServeVersion) -> Result<ServeVersion>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    write_u64(w, SERVE_MAGIC_1)?;
    write_u64(w, local.to_wire())?;
    w.flush()?;
    read_magic(r, SERVE_MAGIC_2)?;
    let remote = VersionNumber::from_wire(read_u32(r)?.into());
    if remote.major != 2 || remote < MINIMUM_SERVE_VERSION {
        return Err(WireError::UnsupportedVersion {
            major: remote.major,
            minor: remote.minor,
            reason: "unsupported 'nix-store --serve' protocol version",
        });
    }
    Ok(remote.min(local))
}

/// Server side of the serve handshake
/// (`ServeProto::BasicServerConnection::handshake`).
pub fn server_handshake<R, W>(r: &mut R, w: &mut W, local: ServeVersion) -> Result<ServeVersion>
where
    R: Read + ?Sized,
    W: Write + ?Sized,
{
    read_magic(r, SERVE_MAGIC_1)?;
    write_u64(w, SERVE_MAGIC_2)?;
    write_u64(w, local.to_wire())?;
    w.flush()?;
    let remote = VersionNumber::from_wire(read_u32(r)?.into());
    Ok(remote.min(local))
}
