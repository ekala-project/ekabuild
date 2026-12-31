//! Push targets (`docs/m4-design.md` §4.3):
//!
//! - [`DirTarget`]: a directory holding the static layout (`file://`).
//!   Every file is written to a temporary file in its directory, fsynced,
//!   renamed into place, and the directory fsynced. For S3/R2 (D8), push
//!   into a directory and mirror it with `aws s3 sync` / `rclone sync`:
//!   every file except manifests, narinfos, listings and `nix-cache-info`
//!   is content-named and immutable.
//! - [`HttpTarget`]: the push endpoints of an ekapkgs-serve or ekabuildd
//!   cache (§3.2 item 4): `POST cas/v1/push/missing`, `PUT
//!   cas/v1/push/pack`, `PUT cas/v1/push/path/<hashpart>`, with `Bearer`
//!   token auth. The server fills in the layout, serves narinfos and NARs
//!   itself, and verifies everything before publishing.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use ekacas::Digest;
use ekacas::pack::ObjectKind;
use ekacas::store_path::is_hash_part;
use reqwest::StatusCode;

use crate::error::{Error, Result};

/// A directory cache.
#[derive(Debug)]
pub(crate) struct DirTarget {
    root: PathBuf,
}

impl DirTarget {
    pub(crate) fn new(root: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&root)
            .map_err(|e| Error::new(format!("creating '{}': {e}", root.display())))?;
        Ok(Self { root })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub(crate) fn exists(&self, rel: &str) -> bool {
        self.path(rel).exists()
    }

    pub(crate) fn read(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        match std::fs::read(self.path(rel)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::new(format!("reading '{rel}': {e}"))),
        }
    }

    /// Atomically creates or replaces `rel` with `bytes`.
    pub(crate) fn write(&self, rel: &str, bytes: &[u8]) -> Result<()> {
        self.publish(rel, |f| f.write_all(bytes))
    }

    /// Atomically creates or replaces `rel` with a copy of `src`.
    pub(crate) fn copy_from(&self, rel: &str, src: &Path) -> Result<()> {
        self.publish(rel, |f| std::io::copy(&mut File::open(src)?, f).map(|_| ()))
    }

    fn publish(
        &self,
        rel: &str,
        fill: impl FnOnce(&mut File) -> std::io::Result<()>,
    ) -> Result<()> {
        let dest = self.path(rel);
        let ctx = |e: std::io::Error| Error::new(format!("writing '{}': {e}", dest.display()));
        let dir = dest
            .parent()
            .ok_or_else(|| Error::new(format!("bad cache path '{rel}'")))?;
        std::fs::create_dir_all(dir).map_err(ctx)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".tmp-")
            .tempfile_in(dir)
            .map_err(ctx)?;
        fill(tmp.as_file_mut()).map_err(ctx)?;
        tmp.as_file().sync_all().map_err(ctx)?;
        tmp.persist(&dest).map_err(|e| ctx(e.error))?;
        File::open(dir).and_then(|d| d.sync_all()).map_err(ctx)?;
        Ok(())
    }
}

/// An HTTP cache with the push endpoints.
#[derive(Debug, Clone)]
pub(crate) struct HttpTarget {
    base: String,
    client: reqwest::Client,
    token: Option<String>,
}

/// Most `(kind, digest)` entries in one `missing` request (§3.2).
pub(crate) const MAX_MISSING_BATCH: usize = 1 << 20;

impl HttpTarget {
    pub(crate) fn new(base: &str, token: Option<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("ekabuild/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            base: base.trim_end_matches('/').to_owned(),
            client,
            token,
        })
    }

    fn url(&self, rel: &str) -> String {
        format!("{}/{rel}", self.base)
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.token {
            Some(t) => req.bearer_auth(t),
            None => req,
        }
    }

    /// `HEAD rel`: whether the file exists.
    pub(crate) async fn exists(&self, rel: &str) -> Result<bool> {
        let res = self.client.head(self.url(rel)).send().await?;
        match res.status() {
            s if s.is_success() => Ok(true),
            StatusCode::NOT_FOUND | StatusCode::FORBIDDEN => Ok(false),
            s => Err(Error::new(format!("HEAD {rel}: {s}"))),
        }
    }

    /// `POST cas/v1/push/missing`: the subset of `keys` the cache lacks.
    pub(crate) async fn missing(
        &self,
        keys: &[(ObjectKind, Digest)],
    ) -> Result<HashSet<(ObjectKind, Digest)>> {
        let mut out = HashSet::new();
        for batch in keys.chunks(MAX_MISSING_BATCH) {
            let body = encode_keys(batch);
            let res = self
                .auth(self.client.post(self.url("cas/v1/push/missing")))
                .header("content-type", "application/octet-stream")
                .body(body)
                .send()
                .await?;
            let status = res.status();
            if !status.is_success() {
                return Err(Error::new(format!("POST cas/v1/push/missing: {status}")));
            }
            let asked: HashSet<_> = batch.iter().copied().collect();
            for k in decode_keys(&res.bytes().await?)? {
                if !asked.contains(&k) {
                    return Err(Error::new("push/missing answered an object not asked for"));
                }
                out.insert(k);
            }
        }
        Ok(out)
    }

    /// `PUT cas/v1/push/pack` with one published pack.
    pub(crate) async fn put_pack(&self, pack: Vec<u8>) -> Result<()> {
        self.put("cas/v1/push/pack".to_owned(), pack).await
    }

    /// `PUT cas/v1/push/delta-pack` with one published delta pack (M7c
    /// WP10): the server keeps it and lists its deltas in the manifests of
    /// the paths whose files they produce.
    pub(crate) async fn put_delta_pack(&self, pack: Vec<u8>) -> Result<()> {
        self.put("cas/v1/push/delta-pack".to_owned(), pack).await
    }

    /// `PUT cas/v1/push/path/<hashpart>` with a manifest (empty layout).
    pub(crate) async fn put_path(&self, hash_part: &str, manifest: Vec<u8>) -> Result<()> {
        if !is_hash_part(hash_part) {
            return Err(Error::new(format!("bad hash part '{hash_part}'")));
        }
        self.put(format!("cas/v1/push/path/{hash_part}"), manifest)
            .await
    }

    async fn put(&self, rel: String, body: Vec<u8>) -> Result<()> {
        let res = self
            .auth(self.client.put(self.url(&rel)))
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await?;
        let status = res.status();
        if status.is_success() {
            return Ok(());
        }
        let text = res.text().await.unwrap_or_default();
        Err(Error::new(format!("PUT {rel}: {status}: {}", text.trim())))
    }
}

/// `(u8 kind, [32] digest) × n`, the body of `push/missing` and its reply.
pub(crate) fn encode_keys(keys: &[(ObjectKind, Digest)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(keys.len() * 33);
    for (k, d) in keys {
        out.push(*k as u8);
        out.extend_from_slice(d.as_bytes());
    }
    out
}

/// Parses [`encode_keys`]' encoding.
pub(crate) fn decode_keys(bytes: &[u8]) -> Result<Vec<(ObjectKind, Digest)>> {
    let (keys, rest) = bytes.as_chunks::<33>();
    if !rest.is_empty() {
        return Err(Error::new("push/missing: body is not a list of keys"));
    }
    keys.iter()
        .map(|c| {
            let kind = ObjectKind::from_u8(c[0])
                .ok_or_else(|| Error::new(format!("push/missing: bad kind {}", c[0])))?;
            let mut d = [0u8; 32];
            d.copy_from_slice(&c[1..]);
            Ok((kind, Digest::from_bytes(d)))
        })
        .collect()
}
