//! The nix-grpc-store `NixRemote` gRPC front-end (`docs/m7-design.md` §7
//! item 4, M7f WP16; `research/iets-inspiration.md` §2.3).
//!
//! ekabuildd serves the MIT proto vendored in `proto/nix_remote.proto`
//! (Mic92/nix-grpc-store at `b67b3697`) on `grpc-listen`, so a client of
//! that proto (iets, CppNix with the nix-grpc-store plugin) can use it
//! with no extra code. Every RPC maps onto the **same session code** as
//! the worker socket ([`crate::server::serve`]), over an in-process pipe:
//!
//! - `Connect` is that session itself, its bytes in a zstd stream each way;
//! - `QueryValidPaths`, `QueryPathInfos`, `QueryMissing`,
//!   `AddMultipleToStore` (its payload is already the worker framing),
//!   `FetchNars` (`NarFromPath`, one shared zstd stream) and
//!   `BuildDerivation` (with its log lines and phases streamed) are the
//!   worker operations of the same names;
//! - `StoreInfo` reports the connection's trust; `GetBuildLog` reads the
//!   log the session code stores.
//!
//! The `Scheduler` service is not served (gRPC `UNIMPLEMENTED`): mapping it
//! onto the orchestrator is a later step.
//!
//! **Trust** is never more than on the daemon socket. On a Unix socket
//! (`grpc-listen = unix:PATH`) each connection is authorised from its peer
//! credentials exactly as the daemon socket's (`allowed-users`,
//! `trusted-users`); one that is not allowed is closed. TCP is plaintext
//! and has no authentication here (no TLS or tokens), so it is accepted
//! only on a loopback address and every client is untrusted; anything
//! wider needs TLS and an authentication scheme first.

mod service;
mod zstd_stream;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

use crate::state::Daemon;

/// The generated `nix.remote` messages and services.
#[allow(
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used
)]
pub(crate) mod pb {
    tonic::include_proto!("nix.remote");
}

/// Largest gRPC message accepted or sent (a `BuildDerivation` request
/// carries a whole derivation; `QueryPathInfos` replies many infos).
pub(crate) const MAX_MESSAGE: usize = 64 << 20;

/// Where `grpc-listen` points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Listen {
    Unix(PathBuf),
    Tcp(SocketAddr),
}

/// Parses `grpc-listen`: `unix:PATH`, an absolute path, or a loopback
/// `HOST:PORT`.
pub(crate) fn parse_listen(v: &str) -> Result<Listen, String> {
    let v = v.trim();
    if let Some(p) = v.strip_prefix("unix:") {
        return Ok(Listen::Unix(PathBuf::from(p)));
    }
    if v.starts_with('/') {
        return Ok(Listen::Unix(PathBuf::from(v)));
    }
    let addr: SocketAddr = v
        .parse()
        .map_err(|e| format!("grpc-listen '{v}': not unix:PATH or HOST:PORT ({e})"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "grpc-listen '{v}': TCP is only served on a loopback address (it has no TLS \
             or authentication); use unix:PATH for trusted clients"
        ));
    }
    Ok(Listen::Tcp(addr))
}

/// The trust of a connection, decided when it was accepted; the service
/// finds it in each request's extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnTrust(pub(crate) bool);

/// An accepted connection and its trust.
#[derive(Debug)]
pub(crate) enum Conn {
    Unix(UnixStream, bool),
    Tcp(TcpStream),
}

impl tonic::transport::server::Connected for Conn {
    type ConnectInfo = ConnTrust;

    fn connect_info(&self) -> ConnTrust {
        match self {
            Conn::Unix(_, t) => ConnTrust(*t),
            Conn::Tcp(_) => ConnTrust(false),
        }
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Unix(s, _) => Pin::new(s).poll_read(cx, buf),
            Conn::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Unix(s, _) => Pin::new(s).poll_write(cx, buf),
            Conn::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Unix(s, _) => Pin::new(s).poll_flush(cx),
            Conn::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Unix(s, _) => Pin::new(s).poll_shutdown(cx),
            Conn::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// What the front-end listens on.
enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

/// Accepts the next connection that may use the store (Unix peers not in
/// `allowed-users` are closed and skipped).
async fn accept(daemon: &Daemon, l: &Listener) -> std::io::Result<Conn> {
    loop {
        match l {
            Listener::Tcp(l) => {
                let (s, peer) = l.accept().await?;
                tracing::debug!("gRPC connection from {peer} (untrusted)");
                return Ok(Conn::Tcp(s));
            }
            Listener::Unix(l) => {
                let (s, _) = l.accept().await?;
                let cred = match crate::peer::peer_cred(&s) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("gRPC: reading peer credentials: {e}");
                        continue;
                    }
                };
                let groups = crate::peer::listed_groups(&daemon.settings);
                let Ok(id) =
                    tokio::task::spawn_blocking(move || crate::peer::identity(&cred, &groups))
                        .await
                else {
                    continue;
                };
                match daemon.settings.authorize(&id) {
                    Ok(t) => {
                        let trusted = t == ekabuild_config::Trust::Trusted;
                        eprintln!(
                            "accepted gRPC connection from user {}{}",
                            id.user.as_deref().unwrap_or("<unknown>"),
                            if trusted { " (trusted)" } else { "" }
                        );
                        return Ok(Conn::Unix(s, trusted));
                    }
                    Err(e) => {
                        eprintln!("gRPC: {e}");
                    }
                }
            }
        }
    }
}

/// Starts the front-end if `grpc-listen` is set: binds (a Unix socket is
/// created mode 0666, as the daemon socket; its access control is
/// `allowed-users`) and serves until the task is aborted. Returns the task
/// and the bound address (for logs and tests).
pub(crate) async fn start(
    daemon: &Arc<Daemon>,
) -> Result<Option<(tokio::task::JoinHandle<()>, String)>, String> {
    let v = daemon.settings.grpc_listen.clone();
    if v.is_empty() {
        return Ok(None);
    }
    let (listener, shown) = match parse_listen(&v)? {
        Listen::Unix(p) => {
            if p.exists() {
                std::fs::remove_file(&p)
                    .map_err(|e| format!("grpc-listen: removing '{}': {e}", p.display()))?;
            }
            let l = UnixListener::bind(&p)
                .map_err(|e| format!("grpc-listen: binding '{}': {e}", p.display()))?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666))
                .map_err(|e| format!("grpc-listen: chmod '{}': {e}", p.display()))?;
            (Listener::Unix(l), format!("unix:{}", p.display()))
        }
        Listen::Tcp(a) => {
            let l = TcpListener::bind(a)
                .await
                .map_err(|e| format!("grpc-listen: binding {a}: {e}"))?;
            let a = l.local_addr().map_err(|e| e.to_string())?;
            (Listener::Tcp(l), a.to_string())
        }
    };
    let task = tokio::spawn(serve(Arc::clone(daemon), listener));
    eprintln!("ekabuildd: serving NixRemote gRPC on {shown}");
    Ok(Some((task, shown)))
}

async fn serve(daemon: Arc<Daemon>, listener: Listener) {
    let d = Arc::clone(&daemon);
    let incoming = futures::stream::unfold((d, listener), |(d, l)| async move {
        let c = accept(&d, &l).await;
        Some((c, (d, l)))
    });
    let svc = pb::nix_remote_server::NixRemoteServer::new(service::NixRemoteService::new(daemon))
        .max_decoding_message_size(MAX_MESSAGE)
        .max_encoding_message_size(MAX_MESSAGE);
    if let Err(e) = tonic::transport::Server::builder()
        .add_service(svc)
        .serve_with_incoming(incoming)
        .await
    {
        eprintln!("error: the gRPC front-end stopped: {e}");
    }
}
