//! The serve-protocol client (`LegacySSHStore`'s connection to
//! `nix-store --serve`).
//!
//! Upstream: `nix:src/libstore/serve-protocol-connection.cc`,
//! `nix:src/libstore/legacy-ssh-store.cc`, the server in
//! `nix:src/nix/nix-store/nix-store.cc` (`opServe`), and the export format
//! in `nix:src/libstore/export-import.cc`.
//!
//! The protocol has no error channel: a failing `nix-store --serve` prints
//! to its stderr and exits, which the client sees as end of input
//! ([`WireError::Truncated`]). Callers keep the child's stderr for the
//! message.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ekabuild_core::{
    BuildResult, HashFormat, StoreDir, StorePath, UnkeyedValidPathInfo, ValidPathInfo,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};

use super::worker::{CHUNK, ExactSource};
use super::{ClientError, ClientResult, copy_nar};
use crate::aio::{self, ReadLimits, Shape, shapes};
use crate::codec::{WireContext, WireEncode};
use crate::daemon::BasicDerivation;
use crate::error::WireError;
use crate::primitives::{write_bool, write_i64, write_string, write_u64};
use crate::serve::{
    BuildOptions, Command, MINIMUM_SERVE_VERSION, SERVE_MAGIC_1, SERVE_MAGIC_2,
    SERVE_PROTOCOL_VERSION,
};
use crate::version::{ServeVersion, VersionNumber};

/// `exportMagic` (`nix:src/libstore/include/nix/store/export-import.hh`).
const EXPORT_MAGIC: u64 = 0x4558_494e;

/// How a [`ServeClient`] connects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeClientConfig {
    /// The version offered (default 2.8, `ServeProto::latest`). The server
    /// must speak at least 2.5.
    pub version: ServeVersion,
    /// The remote store's directory.
    pub store_dir: StoreDir,
    /// Longest string accepted.
    pub max_string: u64,
    /// Limits for one response value.
    pub limits: ReadLimits,
    /// Largest NAR accepted from `DumpStorePath`.
    pub max_nar: u64,
}

impl Default for ServeClientConfig {
    fn default() -> Self {
        Self {
            version: SERVE_PROTOCOL_VERSION,
            store_dir: StoreDir::default(),
            max_string: crate::primitives::DEFAULT_MAX_STRING_LEN,
            limits: ReadLimits::default(),
            max_nar: u64::MAX,
        }
    }
}

impl ServeClientConfig {
    /// Defaults for a store in `store_dir`.
    pub fn new(store_dir: StoreDir) -> Self {
        Self {
            store_dir,
            ..Self::default()
        }
    }
}

/// One serve-protocol connection, past the handshake.
pub struct ServeClient<R, W> {
    r: BufReader<R>,
    w: BufWriter<W>,
    version: ServeVersion,
    ctx: WireContext,
    config: ServeClientConfig,
    broken: bool,
}

impl<R, W> fmt::Debug for ServeClient<R, W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeClient")
            .field("version", &self.version)
            .field("broken", &self.broken)
            .finish_non_exhaustive()
    }
}

/// `UnkeyedValidPathInfo` before serve 2.4.
const PATH_INFO_OLD: Shape = Shape::Tuple(&[Shape::Str, shapes::STRS, Shape::U64, Shape::U64]);
/// `UnkeyedValidPathInfo` from serve 2.4.
const PATH_INFO: Shape = Shape::Tuple(&[
    Shape::Str,
    shapes::STRS,
    Shape::U64,
    Shape::U64,
    Shape::Str,
    Shape::Str,
    shapes::STRS,
]);

impl<R, W> ServeClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// The client side of the handshake
    /// (`ServeProto::BasicClientConnection::handshake`,
    /// `serve-protocol-connection.cc:9-22`).
    pub async fn handshake(r: R, w: W, config: ServeClientConfig) -> ClientResult<Self> {
        let mut r = BufReader::new(r);
        let mut w = BufWriter::new(w);
        let mut out = Vec::new();
        write_u64(&mut out, SERVE_MAGIC_1)?;
        write_u64(&mut out, config.version.to_wire())?;
        aio::write_all_flush(&mut w, &out).await?;
        let magic = aio::read_u64(&mut r).await?;
        if magic != SERVE_MAGIC_2 {
            return Err(WireError::BadMagic {
                expected: SERVE_MAGIC_2,
                got: magic,
            }
            .into());
        }
        let remote = VersionNumber::from_wire(aio::read_u32(&mut r).await?.into());
        if remote.major != 2 || remote < MINIMUM_SERVE_VERSION {
            return Err(WireError::UnsupportedVersion {
                major: remote.major,
                minor: remote.minor,
                reason: "unsupported 'nix-store --serve' protocol version",
            }
            .into());
        }
        let version = remote.min(config.version);
        let mut ctx = WireContext::serve(version).with_store_dir(config.store_dir.clone());
        ctx.max_string_len = config.max_string;
        Ok(Self {
            r,
            w,
            version,
            ctx,
            config,
            broken: false,
        })
    }

    /// The negotiated version.
    pub fn version(&self) -> ServeVersion {
        self.version
    }

    /// The wire context: negotiated version and the remote store dir.
    pub fn wire_context(&self) -> &WireContext {
        &self.ctx
    }

    /// Whether an earlier error left the connection unusable.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    fn ready(&self) -> ClientResult<()> {
        if self.broken {
            Err(ClientError::Broken)
        } else {
            Ok(())
        }
    }

    fn track<T>(&mut self, res: ClientResult<T>) -> ClientResult<T> {
        if let Err(e) = &res
            && !e.is_recoverable()
        {
            self.broken = true;
        }
        res
    }

    fn encode<T: WireEncode + ?Sized>(&self, out: &mut Vec<u8>, v: &T) -> ClientResult<()> {
        v.encode(&self.ctx, out).map_err(ClientError::Encode)
    }

    /// `QueryValidPaths` (`serve-protocol-connection.cc:36-44`). With
    /// `lock` the server adds temp roots for its lifetime, with
    /// `substitute` it substitutes first (both only with `--write`).
    pub async fn query_valid_paths(
        &mut self,
        paths: &BTreeSet<StorePath>,
        lock: bool,
        substitute: bool,
    ) -> ClientResult<BTreeSet<StorePath>> {
        self.ready()?;
        let mut req = Vec::new();
        write_u64(&mut req, Command::QueryValidPaths as u64)?;
        write_bool(&mut req, lock)?;
        write_bool(&mut req, substitute)?;
        self.encode(&mut req, paths)?;
        let res = async {
            aio::write_all_flush(&mut self.w, &req).await?;
            Ok(aio::read_value(&mut self.r, &self.ctx, &shapes::STRS, self.config.limits).await?)
        }
        .await;
        self.track(res)
    }

    /// `QueryPathInfos` (`serve-protocol-connection.cc:46-67`): invalid
    /// paths are left out. Before 2.4 the NAR hash is unknown
    /// ([`UnkeyedValidPathInfo::dummy_hash`]).
    pub async fn query_path_infos(
        &mut self,
        paths: &BTreeSet<StorePath>,
    ) -> ClientResult<BTreeMap<StorePath, UnkeyedValidPathInfo>> {
        self.ready()?;
        let mut req = Vec::new();
        write_u64(&mut req, Command::QueryPathInfos as u64)?;
        self.encode(&mut req, paths)?;
        let res = async {
            aio::write_all_flush(&mut self.w, &req).await?;
            let shape = if self.version >= VersionNumber::new(2, 4) {
                &PATH_INFO
            } else {
                &PATH_INFO_OLD
            };
            let mut infos = BTreeMap::new();
            loop {
                let s = aio::read_string(&mut self.r, self.config.max_string).await?;
                if s.is_empty() {
                    break;
                }
                let path = self.ctx.store_dir.parse_path(&s).map_err(WireError::from)?;
                if !paths.contains(&path) {
                    return Err(ClientError::Protocol(format!(
                        "QueryPathInfos returned '{s}', which was not asked for"
                    )));
                }
                let info: UnkeyedValidPathInfo =
                    aio::read_value(&mut self.r, &self.ctx, shape, self.config.limits).await?;
                infos.insert(path, info);
            }
            Ok(infos)
        }
        .await;
        self.track(res)
    }

    /// `DumpStorePath` (`serve-protocol-connection.cc:87-94`): copy the
    /// path's NAR to `out` and return its size. An invalid path makes the
    /// server exit. If `out` fails, the rest of the NAR is still read and
    /// the error is [`ClientError::Local`].
    pub async fn nar_from_path<O>(&mut self, path: &StorePath, out: &mut O) -> ClientResult<u64>
    where
        O: AsyncWrite + Unpin + ?Sized,
    {
        self.ready()?;
        let mut req = Vec::new();
        write_u64(&mut req, Command::DumpStorePath as u64)?;
        self.encode(&mut req, path)?;
        let res = async {
            aio::write_all_flush(&mut self.w, &req).await?;
            copy_nar(&mut self.r, self.config.max_nar, out).await
        }
        .await;
        self.track(res)?.map_err(ClientError::Local)
    }

    /// `AddToStoreNar` (`legacy-ssh-store.cc:201-224`; needs `--write`):
    /// `nar` must yield exactly `info.info.nar_size` bytes (which must not
    /// be 0). The server does not check signatures.
    pub async fn add_to_store_nar<S>(&mut self, info: &ValidPathInfo, nar: S) -> ClientResult<()>
    where
        S: AsyncRead + Unpin + Send,
    {
        self.ready()?;
        let i = &info.info;
        let mut req = Vec::new();
        write_u64(&mut req, Command::AddToStoreNar as u64)?;
        self.encode(&mut req, &info.path)?;
        self.encode(&mut req, &i.deriver)?;
        write_string(
            &mut req,
            &i.nar_hash.to_string_as(HashFormat::Base16, false),
        )?;
        self.encode(&mut req, &i.references)?;
        write_i64(&mut req, i.registration_time)?;
        write_u64(&mut req, i.nar_size)?;
        write_bool(&mut req, i.ultimate)?;
        self.encode(&mut req, &i.sigs)?;
        self.encode(&mut req, &i.ca)?;
        let mut nar = ExactSource::new(nar, i.nar_size);
        let res = async {
            self.w.write_all(&req).await?;
            copy_exact(&mut self.w, &mut nar).await?;
            self.w.flush().await?;
            expect_one(&mut self.r, "AddToStoreNar").await
        }
        .await;
        self.track(res)
    }

    /// `ImportPaths` (`serve-protocol-connection.cc:96-104`; needs
    /// `--write`): the paths in `nix-store --export` format
    /// (`export-import.cc`), in the order given, which must put references
    /// first. Each NAR source must yield exactly `nar_size` bytes. The
    /// server recomputes the NAR hash and size, and does not check
    /// signatures; signatures and content addresses are not transferred.
    pub async fn import_paths<I, S>(&mut self, items: I) -> ClientResult<()>
    where
        I: IntoIterator<Item = (ValidPathInfo, S)>,
        I::IntoIter: Send,
        S: AsyncRead + Unpin + Send,
    {
        self.ready()?;
        let mut req = Vec::new();
        write_u64(&mut req, Command::ImportPaths as u64)?;
        let items = items.into_iter();
        let res = async {
            self.w.write_all(&req).await?;
            for (info, nar) in items {
                write_u64_async(&mut self.w, 1).await?;
                let mut nar = ExactSource::new(nar, info.info.nar_size);
                copy_exact(&mut self.w, &mut nar).await?;
                let mut trailer = Vec::new();
                write_u64(&mut trailer, EXPORT_MAGIC)?;
                info.path.encode(&self.ctx, &mut trailer)?;
                info.info.references.encode(&self.ctx, &mut trailer)?;
                info.info.deriver.encode(&self.ctx, &mut trailer)?;
                write_u64(&mut trailer, 0)?; // no legacy signature
                self.w.write_all(&trailer).await?;
            }
            write_u64_async(&mut self.w, 0).await?;
            self.w.flush().await?;
            expect_one(&mut self.r, "ImportPaths").await
        }
        .await;
        self.track(res)
    }

    /// `BuildDerivation` (`serve-protocol-connection.cc:69-85`; needs
    /// `--write`). Blocks until the build ends. The build log goes to the
    /// server's stderr, not to this stream.
    pub async fn build_derivation(
        &mut self,
        drv_path: &StorePath,
        drv: &BasicDerivation,
        options: &BuildOptions,
    ) -> ClientResult<BuildResult> {
        self.ready()?;
        let mut req = Vec::new();
        write_u64(&mut req, Command::BuildDerivation as u64)?;
        self.encode(&mut req, drv_path)?;
        self.encode(&mut req, drv)?;
        self.encode(&mut req, options)?;
        let res = async {
            aio::write_all_flush(&mut self.w, &req).await?;
            let mut raw = Vec::new();
            read_build_result_raw(&mut self.r, self.version, self.config.limits, &mut raw).await?;
            Ok(self.ctx.decode_exact(&raw)?)
        }
        .await;
        self.track(res)
    }
}

async fn write_u64_async<W: AsyncWrite + Unpin + ?Sized>(w: &mut W, n: u64) -> ClientResult<()> {
    w.write_all(&n.to_le_bytes()).await?;
    Ok(())
}

/// Copy all of `src` to `w`, unframed.
async fn copy_exact<W, S>(w: &mut W, src: &mut ExactSource<S>) -> ClientResult<()>
where
    W: AsyncWrite + Unpin + ?Sized,
    S: AsyncRead + Unpin,
{
    let mut tmp = vec![0u8; CHUNK];
    loop {
        let n = src.read(&mut tmp).await.map_err(ClientError::Local)?;
        if n == 0 {
            return Ok(());
        }
        w.write_all(&tmp[..n]).await?;
    }
}

/// The server's `1` acknowledging an import (`readInt(from) != 1`).
async fn expect_one<R: AsyncRead + Unpin + ?Sized>(r: &mut R, op: &str) -> ClientResult<()> {
    match aio::read_u32(r).await? {
        1 => Ok(()),
        n => Err(ClientError::Protocol(format!(
            "{op}: the remote reported failure ({n})"
        ))),
    }
}

/// The raw bytes of a serve `BuildResult`: status and error message;
/// timings from 2.3; built outputs from 2.6 (JSON map) or 2.8 (structured).
async fn read_build_result_raw<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    v: ServeVersion,
    limits: ReadLimits,
    out: &mut Vec<u8>,
) -> ClientResult<()> {
    aio::read_shaped(r, &Shape::Tuple(&[Shape::U64, Shape::Str]), limits, out).await?;
    if v >= VersionNumber::new(2, 3) {
        aio::read_shaped(r, &Shape::Tuple(&[Shape::U64; 4]), limits, out).await?;
    }
    if v >= VersionNumber::new(2, 8) {
        const OUTPUTS: Shape = Shape::Seq(&Shape::Tuple(&[Shape::Str, Shape::Str, shapes::STRS]));
        aio::read_shaped(r, &OUTPUTS, limits, out).await?;
    } else if v >= VersionNumber::new(2, 6) {
        aio::read_shaped(r, &shapes::STR_MAP, limits, out).await?;
    }
    Ok(())
}
