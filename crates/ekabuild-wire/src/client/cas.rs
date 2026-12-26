//! Typed client calls of ekabuild's private CAS operations
//! ([`crate::cas`]).

use ekabuild_core::StorePath;
use tokio::io::{AsyncRead, AsyncWrite};

use super::{ClientError, ClientResult, WorkerClient};
use crate::cas::{self, InventoryDelta, MAX_RESPONSE, ObjectKey, PathManifestBody, Reader, Writer};
use crate::worker::Op;

fn decode<T>(r: crate::error::Result<T>) -> ClientResult<T> {
    r.map_err(|e| ClientError::Protocol(e.to_string()))
}

impl<R, W> WorkerClient<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// `CasMissing`: the keys of `keys` the remote lacks.
    pub async fn cas_missing(&mut self, keys: &[ObjectKey]) -> ClientResult<Vec<ObjectKey>> {
        let mut w = Writer::new();
        w.keys(keys);
        let b = self
            .private_call(Op::CasMissing, &w.finish(), MAX_RESPONSE)
            .await?;
        let mut r = Reader::new(&b);
        let out = decode(r.keys())?;
        decode(r.end())?;
        Ok(out)
    }

    /// `CasPushPack`: store the records of a published pack (pending until
    /// a path refers to them). Returns how many were new.
    pub async fn cas_push_pack(&mut self, pack: &[u8]) -> ClientResult<u64> {
        let b = self.private_call(Op::CasPushPack, pack, 64).await?;
        let mut r = Reader::new(&b);
        let n = decode(r.u64())?;
        decode(r.end())?;
        Ok(n)
    }

    /// `CasAdoptPaths`: make paths valid from their encoded manifests,
    /// references first. Per path: `None` if it is valid now, or why not.
    pub async fn cas_adopt_paths(
        &mut self,
        manifests: &[Vec<u8>],
    ) -> ClientResult<Vec<(StorePath, Option<String>)>> {
        let b = self
            .private_call(
                Op::CasAdoptPaths,
                &cas::encode_adopt(manifests),
                MAX_RESPONSE,
            )
            .await?;
        decode(cas::decode_adopted(&b))
    }

    /// `CasManifests`: the manifests and object keys of the valid paths
    /// among `paths`.
    pub async fn cas_manifests(
        &mut self,
        paths: &[StorePath],
    ) -> ClientResult<Vec<PathManifestBody>> {
        let mut w = Writer::new();
        w.paths(paths.iter());
        let b = self
            .private_call(Op::CasManifests, &w.finish(), MAX_RESPONSE)
            .await?;
        decode(cas::decode_manifests(&b))
    }

    /// `CasFetch`: a published pack holding the objects `keys`.
    pub async fn cas_fetch(&mut self, keys: &[ObjectKey]) -> ClientResult<Vec<u8>> {
        let mut w = Writer::new();
        w.keys(keys);
        self.private_call(Op::CasFetch, &w.finish(), MAX_RESPONSE)
            .await
    }

    /// `InventorySince`: the remote's valid paths changed since
    /// `(epoch, seq)`, or all of them (epoch 0 asks for everything).
    pub async fn inventory_since(&mut self, epoch: u64, seq: u64) -> ClientResult<InventoryDelta> {
        let mut w = Writer::new();
        w.u64(epoch).u64(seq);
        let b = self
            .private_call(Op::InventorySince, &w.finish(), MAX_RESPONSE)
            .await?;
        decode(InventoryDelta::decode(&b))
    }
}
