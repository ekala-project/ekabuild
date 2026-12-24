//! Shared test helpers: NAR builders, compressors, an in-memory sink, and
//! a binary-cache writer.

#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ekabuild_core::{
    ContentAddress, ContentAddressMethod, Hash, HashAlgo, StoreDir, StorePath,
    UnkeyedValidPathInfo, ValidPathInfo, nix32,
};
use ekabuild_subst::error::SinkError;
use ekabuild_subst::signing::{SecretKey, sign};
use ekabuild_subst::{
    Compression, NarInfo, NarIngest, NarSink, SubstConfig, SubstError, TransferSettings,
    VerifiedNar,
};
use parking_lot::Mutex;

// --- NARs -------------------------------------------------------------

fn s(out: &mut Vec<u8>, tok: &[u8]) {
    out.extend_from_slice(&(tok.len() as u64).to_le_bytes());
    out.extend_from_slice(tok);
    out.resize(out.len() + (8 - tok.len() % 8) % 8, 0);
}

fn regular(out: &mut Vec<u8>, contents: &[u8], exec: bool) {
    for t in [&b"("[..], b"type", b"regular"] {
        s(out, t);
    }
    if exec {
        s(out, b"executable");
        s(out, b"");
    }
    s(out, b"contents");
    s(out, contents);
    s(out, b")");
}

/// A NAR of one regular file.
pub fn nar_file(contents: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    s(&mut v, b"nix-archive-1");
    regular(&mut v, contents, false);
    v
}

/// A NAR of a directory of regular files (names must be sorted).
pub fn nar_dir(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut v = Vec::new();
    for t in [&b"nix-archive-1"[..], b"(", b"type", b"directory"] {
        s(&mut v, t);
    }
    for (name, contents) in entries {
        for t in [&b"entry"[..], b"(", b"name", name.as_bytes(), b"node"] {
            s(&mut v, t);
        }
        regular(&mut v, contents, false);
        s(&mut v, b")");
    }
    s(&mut v, b")");
    v
}

// --- compression ------------------------------------------------------

pub fn compress(c: Compression, data: &[u8]) -> Vec<u8> {
    match c {
        Compression::None => data.to_vec(),
        Compression::Xz => {
            let mut w =
                lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(6))
                    .unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        Compression::Bzip2 => {
            let mut w = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::default());
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        Compression::Gzip => {
            let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        Compression::Zstd => zstd::encode_all(data, 3).unwrap(),
        Compression::Brotli => {
            let mut out = Vec::new();
            {
                let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
                w.write_all(data).unwrap();
            }
            out
        }
        other => panic!("no encoder for {other}"),
    }
}

// --- store paths ------------------------------------------------------

pub fn dir() -> StoreDir {
    StoreDir::default()
}

/// An input-addressed-looking path `<nix32 of [n; 20]>-<name>`.
pub fn path(n: u8, name: &str) -> StorePath {
    StorePath::from_base_name(&format!("{}-{name}", nix32::encode(&[n; 20]))).unwrap()
}

pub fn sha256(data: &[u8]) -> Hash {
    Hash::compute(HashAlgo::Sha256, data)
}

pub fn key() -> SecretKey {
    SecretKey::from_seed("test-cache-1", &[42; 32])
}

pub fn info_for(p: &StorePath, nar: &[u8], refs: &[&StorePath]) -> ValidPathInfo {
    let mut i = UnkeyedValidPathInfo::new(sha256(nar));
    i.nar_size = nar.len() as u64;
    i.references = refs.iter().map(|r| (*r).clone()).collect();
    ValidPathInfo {
        path: p.clone(),
        info: i,
    }
}

/// A `nar`-method content-addressed path for `nar`.
pub fn ca_info(name: &str, nar: &[u8]) -> ValidPathInfo {
    let mut i = ValidPathInfo::make_from_ca(
        &dir(),
        name,
        ContentAddressMethod::NixArchive,
        sha256(nar),
        BTreeSet::new(),
        false,
        sha256(nar),
    )
    .unwrap();
    i.info.nar_size = nar.len() as u64;
    i
}

/// A `flat`-method content-addressed path for a single file.
pub fn flat_ca_info(name: &str, contents: &[u8]) -> (ValidPathInfo, Vec<u8>) {
    let nar = nar_file(contents);
    let hash = sha256(contents);
    let p = dir()
        .make_fixed_output_path(
            name,
            ContentAddressMethod::Flat,
            &hash,
            &BTreeSet::new(),
            false,
        )
        .unwrap();
    let mut i = info_for(&p, &nar, &[]);
    i.info.ca = Some(ContentAddress {
        method: ContentAddressMethod::Flat,
        hash,
    });
    (i, nar)
}

// --- binary cache writer ------------------------------------------------

/// One path to publish.
pub struct Entry {
    pub info: ValidPathInfo,
    pub nar: Vec<u8>,
    pub compression: Compression,
    pub sign: bool,
}

impl Entry {
    pub fn new(info: ValidPathInfo, nar: Vec<u8>) -> Self {
        Self {
            info,
            nar,
            compression: Compression::Xz,
            sign: true,
        }
    }
}

/// The narinfo and compressed file for an entry.
pub fn render(e: &Entry) -> (NarInfo, Vec<u8>) {
    let file = compress(e.compression, &e.nar);
    let mut info = e.info.clone();
    if e.sign {
        sign(&dir(), &mut info, &key()).unwrap();
    }
    let fh = sha256(&file);
    let url = format!(
        "nar/{}.nar{}",
        nix32::encode(fh.digest()),
        match e.compression {
            Compression::None => String::new(),
            Compression::Brotli => ".br".into(),
            Compression::Zstd => ".zst".into(),
            Compression::Gzip => ".gz".into(),
            Compression::Bzip2 => ".bz2".into(),
            c => format!(".{c}"),
        }
    );
    let mut ni = NarInfo::from_path_info(&info, url, e.compression);
    ni.file_hash = Some(fh);
    ni.file_size = file.len() as u64;
    (ni, file)
}

/// Write a binary cache at `root`.
pub fn write_cache(root: &Path, cache_info: &str, entries: &[Entry]) -> Vec<NarInfo> {
    std::fs::create_dir_all(root.join("nar")).unwrap();
    std::fs::write(root.join("nix-cache-info"), cache_info).unwrap();
    entries
        .iter()
        .map(|e| {
            let (ni, file) = render(e);
            std::fs::write(root.join(&ni.url), &file).unwrap();
            write_narinfo(root, &ni);
            ni
        })
        .collect()
}

pub fn write_narinfo(root: &Path, ni: &NarInfo) {
    std::fs::write(
        root.join(format!("{}.narinfo", ni.path.hash_part())),
        ni.to_string(&dir()),
    )
    .unwrap();
}

// --- config -------------------------------------------------------------

pub fn config(substituters: Vec<String>) -> SubstConfig {
    SubstConfig {
        substituters,
        trusted_public_keys: vec![key().to_public_key().unwrap().to_string_repr()],
        disable_after_error: Duration::ZERO,
        transfer: TransferSettings {
            connect_timeout: Duration::from_secs(5),
            stalled_download_timeout: Duration::from_millis(400),
            attempts: 3,
            retry_delay: Duration::from_millis(1),
            retry_delay_rate_limited: Duration::from_millis(1),
            retry_jitter: false,
            ..TransferSettings::default()
        },
        ..SubstConfig::default()
    }
}

pub fn file_uri(p: &Path) -> String {
    format!("file://{}", p.display())
}

// --- in-memory sink ------------------------------------------------------

#[derive(Debug, Default)]
pub struct SinkState {
    pub valid: BTreeMap<StorePath, (ValidPathInfo, Vec<u8>)>,
    /// (path, bytes received before abort, reason)
    pub aborted: Vec<(StorePath, usize, String)>,
    pub begins: usize,
    /// Order in which paths were committed.
    pub order: Vec<StorePath>,
}

/// A [`NarSink`] keeping everything in memory.
#[derive(Debug, Clone, Default)]
pub struct MemSink(pub Arc<Mutex<SinkState>>);

impl MemSink {
    pub fn arc(&self) -> Arc<dyn NarSink> {
        Arc::new(self.clone())
    }

    pub fn has(&self, p: &StorePath) -> bool {
        self.0.lock().valid.contains_key(p)
    }

    pub fn mark_valid(&self, info: &ValidPathInfo) {
        self.0
            .lock()
            .valid
            .insert(info.path.clone(), (info.clone(), Vec::new()));
    }
}

struct MemIngest {
    state: Arc<Mutex<SinkState>>,
    info: ValidPathInfo,
    data: Vec<u8>,
}

impl NarSink for MemSink {
    fn is_valid(&self, path: &StorePath) -> Result<bool, SinkError> {
        Ok(self.0.lock().valid.contains_key(path))
    }

    fn begin(&self, info: &ValidPathInfo) -> Result<Option<Box<dyn NarIngest>>, SinkError> {
        let mut st = self.0.lock();
        if st.valid.contains_key(&info.path) {
            return Ok(None);
        }
        st.begins += 1;
        Ok(Some(Box::new(MemIngest {
            state: self.0.clone(),
            info: info.clone(),
            data: Vec::new(),
        })))
    }
}

impl NarIngest for MemIngest {
    fn write(&mut self, data: &[u8]) -> Result<(), SinkError> {
        self.data.extend_from_slice(data);
        Ok(())
    }

    fn commit(self: Box<Self>, verified: &VerifiedNar) -> Result<(), SinkError> {
        assert_eq!(verified.nar_size, self.data.len() as u64);
        assert_eq!(verified.nar_hash, sha256(&self.data));
        let mut st = self.state.lock();
        // The closure invariant: references are valid first (the NAR may
        // have been downloaded while they were substituted).
        for r in &self.info.info.references {
            assert!(
                *r == self.info.path || st.valid.contains_key(r),
                "{} committed before its reference {r}",
                self.info.path
            );
        }
        st.order.push(self.info.path.clone());
        st.valid
            .insert(self.info.path.clone(), (self.info, self.data));
        Ok(())
    }

    fn abort(self: Box<Self>, reason: &SubstError) {
        self.state
            .lock()
            .aborted
            .push((self.info.path, self.data.len(), reason.to_string()));
    }
}
