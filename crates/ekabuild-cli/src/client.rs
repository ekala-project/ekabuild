//! The daemon connection of `ekabuild push`: a thin wrapper over
//! [`ekabuild_wire::client::WorkerClient`], which speaks the worker
//! protocol as the C++ `RemoteStore` does (`nix:src/libstore/remote-store.cc`).
//! Works against ekabuildd and a stock `nix-daemon` alike
//! (`docs/m4-design.md` D7).

use std::path::Path;

use ekabuild_core::path_info::UnkeyedValidPathInfo;
use ekabuild_core::store_path::{StoreDir, StorePath};
use ekabuild_wire::client::{ClientError, WorkerClient, WorkerClientConfig};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use crate::error::{Error, Result};

/// Longest `STDERR_*` string accepted from the daemon.
const MAX_STRING: u64 = 16 << 20;

/// One connection to a daemon socket.
#[derive(Debug)]
pub(crate) struct Client(WorkerClient<OwnedReadHalf, OwnedWriteHalf>);

fn error(e: ClientError) -> Error {
    match e {
        ClientError::Remote(e) => Error::new(format!("daemon: {}", e.msg)),
        e => Error::new(e.to_string()),
    }
}

impl Client {
    /// Connects to `socket` and runs the handshake.
    pub(crate) async fn connect(socket: &Path, store_dir: &StoreDir) -> Result<Self> {
        let mut config = WorkerClientConfig {
            max_string: MAX_STRING,
            ..WorkerClientConfig::new(store_dir.clone())
        };
        // Determinate's provenance, so `push` publishes the `Provenance`
        // the daemon recorded (an ekabuildd with `experimental-features =
        // provenance`; others don't offer it).
        config
            .version
            .features
            .insert(ekabuild_wire::version::FEATURE_PROVENANCE.to_owned());
        Ok(Self(
            WorkerClient::connect_unix(socket, config)
                .await
                .map_err(error)?,
        ))
    }

    /// `QueryPathInfo`: `None` if `path` is not valid.
    pub(crate) async fn query_path_info(
        &mut self,
        path: &StorePath,
    ) -> Result<Option<UnkeyedValidPathInfo>> {
        self.0.query_path_info(path).await.map_err(error)
    }

    /// `QueryDerivationOutputMap`: every output of `drv` with its path, if
    /// known.
    pub(crate) async fn query_derivation_output_map(
        &mut self,
        drv: &StorePath,
    ) -> Result<std::collections::BTreeMap<String, Option<StorePath>>> {
        self.0.query_derivation_output_map(drv).await.map_err(error)
    }
}
