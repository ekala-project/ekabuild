//! Adding paths: spooling dumps, verifying the claimed path against the
//! content, ingesting into the CAS and materialising before the reply.
//!
//! Upstream: `LocalStore::addToStore` (NAR with metadata) and
//! `LocalStore::addToStoreFromDump` (content-addressed dumps),
//! `nix:src/libstore/local-store.cc`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{
    ContentAddress, Hash, HashAlgo, HashFormat, StorePath, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_db::{Durability, NewPath, PathState};
use ekabuild_nar::{Event, NarReader};
use ekabuild_store::{AddNar, NarDigest, StoreError};
use ekabuild_wire::daemon::OpError;
use tokio::io::{AsyncRead, AsyncWriteExt, BufReader as AsyncBufReader};

use crate::drv;
use crate::state::{Daemon, op_err};

/// An incremental hash of any algorithm Nix knows.
pub(crate) enum Hasher {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Blake3(Box<blake3::Hasher>),
}

impl Hasher {
    pub(crate) fn new(algo: HashAlgo) -> Self {
        use sha2::Digest as _;
        match algo {
            HashAlgo::Md5 => Self::Md5(md5::Md5::new()),
            HashAlgo::Sha1 => Self::Sha1(sha1::Sha1::new()),
            HashAlgo::Sha256 => Self::Sha256(sha2::Sha256::new()),
            HashAlgo::Sha512 => Self::Sha512(sha2::Sha512::new()),
            HashAlgo::Blake3 => Self::Blake3(Box::default()),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        use sha2::Digest as _;
        match self {
            Self::Md5(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
            Self::Blake3(h) => {
                h.update(data);
            }
        }
    }

    pub(crate) fn finish(self) -> Hash {
        use sha2::Digest as _;
        let (algo, digest): (HashAlgo, Vec<u8>) = match self {
            Self::Md5(h) => (HashAlgo::Md5, h.finalize().to_vec()),
            Self::Sha1(h) => (HashAlgo::Sha1, h.finalize().to_vec()),
            Self::Sha256(h) => (HashAlgo::Sha256, h.finalize().to_vec()),
            Self::Sha512(h) => (HashAlgo::Sha512, h.finalize().to_vec()),
            Self::Blake3(h) => (HashAlgo::Blake3, h.finalize().as_bytes().to_vec()),
        };
        Hash::from_digest(algo, &digest).unwrap_or_else(|| Hash::compute(algo, b""))
    }
}

/// Hashes everything `r` yields with each of `algos`; returns the hashes
/// and the length.
fn hash_reader<R: Read>(mut r: R, algos: &[HashAlgo]) -> io::Result<(Vec<Hash>, u64)> {
    let mut hashers: Vec<Hasher> = algos.iter().map(|a| Hasher::new(*a)).collect();
    let mut buf = vec![0u8; 256 * 1024];
    let mut n = 0u64;
    loop {
        let k = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        for h in &mut hashers {
            h.update(&buf[..k]);
        }
        n += k as u64;
    }
    Ok((hashers.into_iter().map(Hasher::finish).collect(), n))
}

/// Copies an operation's payload into an anonymous file under `dir`
/// (created, then unlinked at once) and rewinds it.
pub(crate) async fn spool<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    dir: &Path,
    id: u64,
) -> io::Result<(File, u64)> {
    let file = anon_file(dir, id)?;
    let mut writer = tokio::fs::File::from_std(file.try_clone()?);
    let mut reader = AsyncBufReader::with_capacity(256 * 1024, r);
    let n = tokio::io::copy_buf(&mut reader, &mut writer).await?;
    writer.flush().await?;
    drop(writer);
    let mut file = file;
    file.seek(SeekFrom::Start(0))?;
    Ok((file, n))
}

/// A read-write file under `dir` that is already unlinked.
pub(crate) fn anon_file(dir: &Path, id: u64) -> io::Result<File> {
    let name = dir.join(format!("spool-{}-{id}", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&name)?;
    std::fs::remove_file(&name)?;
    Ok(file)
}

fn rewind(f: &mut File) -> Result<(), OpError> {
    f.seek(SeekFrom::Start(0)).map(|_| ()).map_err(op_err)
}

/// Writes a NAR string: length, bytes, zero padding to 8.
fn nar_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s);
    out.resize(out.len() + pad(s.len() as u64), 0);
}

fn pad(len: u64) -> usize {
    // `len % 8` < 8: lossless.
    ((8 - (len % 8)) % 8) as usize
}

/// The NAR of a single non-executable regular file of `size` bytes, as a
/// reader over `contents` (the flat dump).
pub(crate) fn flat_nar<R: Read>(contents: R, size: u64) -> impl Read {
    let mut prefix = Vec::with_capacity(128);
    for s in [
        &b"nix-archive-1"[..],
        b"(",
        b"type",
        b"regular",
        b"contents",
    ] {
        nar_str(&mut prefix, s);
    }
    prefix.extend_from_slice(&size.to_le_bytes());
    let mut suffix = vec![0u8; pad(size)];
    nar_str(&mut suffix, b")");
    Cursor::new(prefix)
        .chain(contents.take(size))
        .chain(Cursor::new(suffix))
}

/// The contents of a NAR holding a single regular file, for the flat and
/// text hashing methods.
fn with_flat_contents<R: Read, T>(
    nar: R,
    path: &str,
    f: impl FnOnce(&mut dyn Read) -> io::Result<T>,
) -> Result<T, OpError> {
    let mut r = NarReader::new(nar);
    match r.next_event().map_err(op_err)? {
        Some(Event::File { .. }) => f(&mut r.contents()).map_err(op_err),
        _ => Err(OpError::new(format!("file '{path}' is not a regular file"))),
    }
}

/// A Git tree being hashed: name (`/`-suffixed for trees) to mode and hash.
type GitTree = BTreeMap<Vec<u8>, (&'static str, Hash)>;

/// The Git object hash of the tree in a NAR (`git::dumpHash`,
/// `nix:src/libutil/git.cc`): blobs for files and symlinks, trees with
/// entries ordered as `std::map` orders names (directories with a
/// trailing `/`).
pub(crate) fn git_hash<R: Read>(nar: R, algo: HashAlgo) -> Result<Hash, OpError> {
    const DIR: &str = "40000";
    let blob = |size: u64, body: &mut dyn FnMut(&mut Hasher) -> io::Result<()>| {
        let mut h = Hasher::new(algo);
        h.update(format!("blob {size}\0").as_bytes());
        body(&mut h)?;
        Ok::<_, io::Error>(h.finish())
    };
    let tree = |entries: &GitTree| {
        let mut v = Vec::new();
        for (name, (mode, hash)) in entries {
            let name = if *mode == DIR {
                &name[..name.len() - 1]
            } else {
                &name[..]
            };
            v.extend_from_slice(mode.as_bytes());
            v.push(b' ');
            v.extend_from_slice(name);
            v.push(0);
            v.extend_from_slice(hash.digest());
        }
        let mut h = Hasher::new(algo);
        h.update(format!("tree {}\0", v.len()).as_bytes());
        h.update(&v);
        h.finish()
    };
    let mut r = NarReader::new(nar);
    let mut stack: Vec<(Option<Vec<u8>>, GitTree)> = Vec::new();
    let mut name: Option<Vec<u8>> = None;
    while let Some(ev) = r.next_event().map_err(op_err)? {
        let (entry_name, mode, hash) = match ev {
            Event::Directory => {
                stack.push((name.take(), BTreeMap::new()));
                continue;
            }
            Event::Entry { name: n } => {
                name = Some(n);
                continue;
            }
            Event::File { executable, size } => {
                let mut contents = r.contents();
                let h = blob(size, &mut |h| {
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let k = contents.read(&mut buf)?;
                        if k == 0 {
                            return Ok(());
                        }
                        h.update(&buf[..k]);
                    }
                })
                .map_err(op_err)?;
                (name.take(), if executable { "100755" } else { "100644" }, h)
            }
            Event::Symlink { target } => {
                let h = blob(target.len() as u64, &mut |h| {
                    h.update(&target);
                    Ok(())
                })
                .map_err(op_err)?;
                (name.take(), "120000", h)
            }
            Event::EndDirectory => {
                let (n, entries) = stack
                    .pop()
                    .ok_or_else(|| OpError::new("NAR: unbalanced directory"))?;
                (n, DIR, tree(&entries))
            }
        };
        match stack.last_mut() {
            None => return Ok(hash),
            Some((_, entries)) => {
                let mut n = entry_name.ok_or_else(|| OpError::new("NAR: entry without name"))?;
                if mode == DIR {
                    n.push(b'/');
                }
                entries.insert(n, (mode, hash));
            }
        }
    }
    Err(OpError::new("NAR: no root node"))
}

/// The content of a path to add.
pub(crate) enum Content {
    /// A NAR.
    Nar(File),
    /// A flat file's bytes (stored as a single-file NAR).
    Flat { file: File, size: u64 },
}

impl Content {
    fn reader(&mut self) -> Result<Box<dyn Read + '_>, OpError> {
        Ok(match self {
            Self::Nar(f) => {
                rewind(f)?;
                Box::new(BufReader::with_capacity(256 * 1024, &mut *f))
            }
            Self::Flat { file, size } => {
                rewind(file)?;
                Box::new(flat_nar(
                    BufReader::with_capacity(256 * 1024, &mut *file),
                    *size,
                ))
            }
        })
    }

    /// The text of a derivation being added.
    fn read_text(&mut self, path: &str) -> Result<String, OpError> {
        let mut out = Vec::new();
        match self {
            Self::Nar(f) => {
                rewind(f)?;
                with_flat_contents(BufReader::new(&mut *f), path, |r| r.read_to_end(&mut out))?;
            }
            Self::Flat { file, .. } => {
                rewind(file)?;
                file.read_to_end(&mut out).map_err(op_err)?;
            }
        }
        String::from_utf8(out)
            .map_err(|_| OpError::new(format!("derivation '{path}' is not valid UTF-8")))
    }
}

/// The content address of a dump (`addToStoreFromDump`): its hash under
/// `method`/`algo`, and its content for ingest.
pub(crate) fn hash_dump(
    file: File,
    size: u64,
    dump_is_nar: bool,
    method: ContentAddressMethod,
    algo: HashAlgo,
    name: &str,
    daemon: &Daemon,
) -> Result<(Hash, Content), OpError> {
    let mut file = file;
    match method {
        ContentAddressMethod::Git => {
            if !dump_is_nar {
                return Err(OpError::new("a Git-hashed dump must be a NAR"));
            }
            let h = git_hash(BufReader::new(&mut file), algo)?;
            Ok((h, Content::Nar(file)))
        }
        ContentAddressMethod::NixArchive => {
            if !dump_is_nar {
                return Err(OpError::new("a NAR-hashed dump must be a NAR"));
            }
            let (h, _) = hash_reader(BufReader::new(&mut file), &[algo]).map_err(op_err)?;
            Ok((first(h)?, Content::Nar(file)))
        }
        ContentAddressMethod::Flat | ContentAddressMethod::Text => {
            if dump_is_nar {
                // Protocol < 1.25 sends flat content wrapped in a NAR.
                let mut out = anon_file(&daemon.tmp_dir, daemon.next_spool_id()).map_err(op_err)?;
                let n =
                    with_flat_contents(BufReader::new(&mut file), name, |r| io::copy(r, &mut out))?;
                rewind(&mut out)?;
                return hash_dump(out, n, false, method, algo, name, daemon);
            }
            let (h, n) = hash_reader(BufReader::new(&mut file), &[algo]).map_err(op_err)?;
            debug_assert_eq!(n, size);
            Ok((first(h)?, Content::Flat { file, size: n }))
        }
    }
}

fn first(h: Vec<Hash>) -> Result<Hash, OpError> {
    h.into_iter()
        .next()
        .ok_or_else(|| OpError::new("internal error: no hash"))
}

/// Checks a spooled NAR against its claimed narHash, narSize and content
/// address, in upstream's order and with its messages (`addToStore`).
fn check_nar(daemon: &Daemon, file: &mut File, info: &ValidPathInfo) -> Result<(), OpError> {
    let p = daemon.print(&info.path);
    let i = &info.info;
    let mut algos = vec![HashAlgo::Sha256];
    let ca_nar_algo = match &i.ca {
        Some(ca) if ca.method == ContentAddressMethod::NixArchive => Some(ca.hash.algo()),
        _ => None,
    };
    algos.extend(ca_nar_algo);
    rewind(file)?;
    let (hashes, size) = hash_reader(BufReader::new(&mut *file), &algos).map_err(op_err)?;
    let nar_hash = &hashes[0];
    if *nar_hash != i.nar_hash {
        return Err(OpError::new(format!(
            "hash mismatch importing path '{p}';\n  specified: {}\n  got:       {}",
            i.nar_hash.to_string_as(HashFormat::Sri, true),
            nar_hash.to_string_as(HashFormat::Sri, true)
        )));
    }
    if size != i.nar_size {
        return Err(OpError::new(format!(
            "size mismatch importing path '{p}';\n  specified: {}\n  got:       {size}",
            i.nar_size
        )));
    }
    if let Some(ca) = &i.ca {
        let actual = match ca.method {
            ContentAddressMethod::NixArchive => hashes[1].clone(),
            ContentAddressMethod::Flat | ContentAddressMethod::Text => {
                rewind(file)?;
                let algo = ca.hash.algo();
                let (h, _) = with_flat_contents(BufReader::new(&mut *file), &p, |r| {
                    hash_reader(r, &[algo])
                })?;
                first(h)?
            }
            ContentAddressMethod::Git => {
                rewind(file)?;
                git_hash(BufReader::new(&mut *file), ca.hash.algo())?
            }
        };
        if actual != ca.hash {
            return Err(OpError::new(format!(
                "ca hash mismatch importing path '{p}';\n  specified: {}\n  got:       {}",
                ca.hash.to_string_as(HashFormat::Nix32, true),
                actual.to_string_as(HashFormat::Nix32, true)
            )));
        }
        // Stricter than upstream, which only warns from checkSignatures:
        // the path must be the one its content address names.
        if !crate::keys::is_content_addressed(daemon.store_dir(), info) {
            return Err(OpError::new(format!(
                "path '{p}' claims to be content-addressed but isn't"
            )));
        }
    }
    Ok(())
}

/// `addToStore(info, nar)`: verifies a NAR against its claimed metadata
/// (narHash, narSize, CA) and adds it. A valid path is left alone.
pub(crate) fn add_nar_with_info(
    daemon: &Daemon,
    info: ValidPathInfo,
    mut nar: File,
) -> Result<(), OpError> {
    let guard = daemon.path_lock(&info.path);
    guard.with(|| {
        if daemon.is_valid(&info.path)? {
            return Ok(());
        }
        check_nar(daemon, &mut nar, &info)?;
        register(daemon, info, Content::Nar(nar))?;
        Ok(())
    })
}

/// `addToStoreFromDump`: adds `content` as the path `info` computed from
/// it; returns the registered info (or the existing one if valid).
pub(crate) fn add_content_addressed(
    daemon: &Daemon,
    info: ValidPathInfo,
    content: Content,
) -> Result<ValidPathInfo, OpError> {
    let guard = daemon.path_lock(&info.path);
    guard.with(|| {
        if let Some(rec) = daemon.valid_record(&info.path)? {
            return Ok(rec.info);
        }
        register(daemon, info, content)
    })
}

/// Ingests `content` as `info.path`, registers it and materialises it.
/// The caller holds the path lock and has verified the content.
fn register(
    daemon: &Daemon,
    info: ValidPathInfo,
    mut content: Content,
) -> Result<ValidPathInfo, OpError> {
    let path = info.path.clone();
    let p = daemon.print(&path);
    // References must be valid (upstream: `queryValidPathId` throws).
    for r in &info.info.references {
        if *r != path && !daemon.is_valid(r)? {
            return Err(daemon.invalid_path(r));
        }
    }
    let drv_outputs = if path.is_derivation() {
        let text = content.read_text(&p)?;
        let d = drv::parse(daemon.store_dir(), &text)
            .map_err(|e| OpError::new(format!("error parsing derivation '{p}': {e}")))?;
        d.outputs
            .into_iter()
            .filter_map(|(name, o)| o.path.map(|op| (name, op)))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };

    let expected = NarDigest {
        hash: info.info.nar_hash.clone(),
        size: info.info.nar_size,
    };
    let req = AddNar {
        path: path.clone(),
        expected: (info.info.nar_size != 0).then_some(expected),
        info: Some(info.info.clone()),
    };
    let reader = content.reader()?;
    daemon
        .store
        .add_nar(reader, &req)
        .map_err(|e| store_err(daemon, &path, e))?;
    if !drv_outputs.is_empty() {
        let mut np = NewPath::new(info.clone(), PathState::CasOnly);
        np.drv_outputs = drv_outputs;
        // Re-registering updates nothing but the output mapping (and
        // metadata, which is the same).
        let rec = daemon
            .store
            .path_record(&path)
            .map_err(op_err)?
            .ok_or_else(|| daemon.invalid_path(&path))?;
        np.info = rec.info;
        daemon
            .store
            .db()
            .register_valid_paths(vec![np], Durability::Relaxed)
            .map_err(op_err)?;
    }
    let report = daemon
        .store
        .materialise(std::slice::from_ref(&path), &daemon.store_dir_path)
        .map_err(|e| store_err(daemon, &path, e))?;
    if let Some(f) = report.failed.first() {
        return Err(OpError::new(format!(
            "cannot materialise '{p}': {}",
            f.reason
        )));
    }
    daemon.query_path_info(&path)
}

fn store_err(daemon: &Daemon, path: &StorePath, e: StoreError) -> OpError {
    match e {
        StoreError::NarMismatch {
            expected, actual, ..
        } => OpError::new(format!(
            "hash mismatch importing path '{}';\n  specified: {}\n  got:       {}",
            daemon.print(path),
            expected.hash.to_string_as(HashFormat::Sri, true),
            actual.hash.to_string_as(HashFormat::Sri, true)
        )),
        e => OpError::new(format!("while adding '{}': {e}", daemon.print(path))),
    }
}

/// The info of a content-addressed path (`ValidPathInfo::makeFromCA`).
pub(crate) fn ca_info(
    daemon: &Daemon,
    name: &str,
    method: ContentAddressMethod,
    hash: Hash,
    references: std::collections::BTreeSet<StorePath>,
) -> Result<ValidPathInfo, OpError> {
    let path = daemon
        .store_dir()
        .make_fixed_output_path(name, method, &hash, &references, false)
        .map_err(op_err)?;
    // The NAR hash is computed at ingest (`nar_size == 0`: nothing expected).
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.references = references;
    info.ca = Some(ContentAddress { method, hash });
    Ok(ValidPathInfo { path, info })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use ekabuild_nar::NarWriter;
    use std::io::Write;

    #[test]
    fn flat_nar_matches_writer() {
        for len in [0usize, 1, 7, 8, 9, 1000] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut w = NarWriter::new(Vec::new()).unwrap();
            w.file(false, len as u64).unwrap();
            w.write_all(&data).unwrap();
            let want = w.finish().unwrap();
            let mut got = Vec::new();
            flat_nar(&data[..], len as u64)
                .read_to_end(&mut got)
                .unwrap();
            assert_eq!(got, want, "len {len}");
        }
    }

    #[test]
    fn git_hashes_match_git() {
        // `printf 'Hello World!\n' | git hash-object --stdin`
        let nar = {
            let mut w = NarWriter::new(Vec::new()).unwrap();
            w.file(false, 13).unwrap();
            w.write_all(b"Hello World!\n").unwrap();
            w.finish().unwrap()
        };
        let h = git_hash(&nar[..], HashAlgo::Sha1).unwrap();
        assert_eq!(
            h.to_string_as(HashFormat::Base16, false),
            "980a0d5f19a64b4b30a87d4206aade58726b60e3"
        );
        // A tree with that blob as `a`.
        let nar = {
            let mut w = NarWriter::new(Vec::new()).unwrap();
            w.directory().unwrap();
            w.entry(b"a").unwrap();
            w.file(false, 13).unwrap();
            w.write_all(b"Hello World!\n").unwrap();
            w.end_directory().unwrap();
            w.finish().unwrap()
        };
        let h = git_hash(&nar[..], HashAlgo::Sha1).unwrap();
        // `git mktree <<< "100644 blob 980a0d5f19a64b4b30a87d4206aade58726b60e3\ta"`
        assert_eq!(
            h.to_string_as(HashFormat::Base16, false),
            "352ba23c5179cd4c17119a3ab7d0a95dc397b14d"
        );
    }

    #[test]
    fn hashes_all_algos() {
        let (h, n) = hash_reader(
            &b"hello"[..],
            &[
                HashAlgo::Md5,
                HashAlgo::Sha1,
                HashAlgo::Sha256,
                HashAlgo::Sha512,
                HashAlgo::Blake3,
            ],
        )
        .unwrap();
        assert_eq!(n, 5);
        for h in h {
            assert_eq!(h, Hash::compute(h.algo(), b"hello"));
        }
    }
}
