//! Adding paths: streaming the payload into the CAS, verifying the claimed
//! path against the content, registering and materialising before the
//! reply.
//!
//! Every add is two-phase ([`Store::ingest_nar`], then
//! [`Store::register_ingested`]): the NAR is ingested while it arrives,
//! every check runs on the result (narHash, narSize, content address,
//! derivation outputs), and only then is the path registered and
//! materialised. A path is temp-rooted in its session before it is
//! registered, and a registration whose materialisation fails is rolled
//! back. Single adds are made durable behind the reply, a window of them
//! at a time (`ekabuild_store::writebehind`), unless `fsync-store-paths`
//! is set. Only flat dumps of unknown size (`AddToStore` with a flat method,
//! and protocol < 1.25 flat dumps wrapped in a NAR) are spooled first: the
//! NAR of a file starts with its size.
//!
//! Upstream: `LocalStore::addToStore` (NAR with metadata) and
//! `LocalStore::addToStoreFromDump` (content-addressed dumps),
//! `nix:src/libstore/local-store.cc`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{
    ContentAddress, Hash, HashAlgo, HashFormat, StorePath, UnkeyedValidPathInfo, ValidPathInfo,
};
use ekabuild_gc::TempRootSession;
use ekabuild_nar::{Event, NarReader};
use ekabuild_store::manifest::RootHashKind;
use ekabuild_store::{IngestedNar, Registration, Store, StoreError};
use ekabuild_wire::daemon::{OpError, OpResult};
use ekacas::Node;
use tokio::io::{AsyncRead, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::sync::mpsc;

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

/// The Git object hash of a tree in the CAS (`git::dumpHash`,
/// `nix:src/libutil/git.cc`): blobs for files and symlinks, trees with
/// entries ordered as `std::map` orders names (directories with a
/// trailing `/`).
pub(crate) fn git_hash(store: &Store, node: &Node, algo: HashAlgo) -> Result<Hash, OpError> {
    const DIR: &str = "40000";
    let blob_header = |size: u64| {
        let mut h = Hasher::new(algo);
        h.update(format!("blob {size}\0").as_bytes());
        h
    };
    Ok(match node {
        Node::File { digest, size, .. } => {
            let mut h = blob_header(*size);
            let r = store.objects().read_file(*digest).map_err(op_err)?;
            feed(&mut h, r).map_err(op_err)?;
            h.finish()
        }
        Node::Symlink { target } => {
            let t = target.as_bytes();
            let mut h = blob_header(t.len() as u64);
            h.update(t);
            h.finish()
        }
        Node::Directory { digest, .. } => {
            let dir = store.objects().get_directory(*digest).map_err(op_err)?;
            let mut entries = GitTree::new();
            for (name, child) in dir.iter() {
                let mut n = name.as_bytes().to_vec();
                let mode = match child {
                    Node::Directory { .. } => {
                        n.push(b'/');
                        DIR
                    }
                    Node::File {
                        executable: true, ..
                    } => "100755",
                    Node::File { .. } => "100644",
                    Node::Symlink { .. } => "120000",
                };
                entries.insert(n, (mode, git_hash(store, child, algo)?));
            }
            let mut v = Vec::new();
            for (name, (mode, hash)) in &entries {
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
        }
    })
}

fn feed<R: Read>(h: &mut Hasher, mut r: R) -> io::Result<()> {
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(k) => h.update(&buf[..k]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// A `Write` that hashes.
struct HashWriter(Hasher);

impl io::Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The hash of ingested content under a content-addressing method, read
/// back from the CAS. `nar` is the NAR's SHA-256, reused for `nar:sha256`;
/// the walks for other NAR hashes and for Git hashes go through the
/// store's `(root → hash)` cache ([`ekabuild_store::manifest::RootHashCache`]).
pub(crate) fn content_hash(
    store: &Store,
    node: &Node,
    nar: &Hash,
    method: ContentAddressMethod,
    algo: HashAlgo,
    shown: &str,
) -> Result<Hash, OpError> {
    // A tree hashed before (another name, a re-add) is not walked again.
    let kind = match method {
        ContentAddressMethod::NixArchive if algo != HashAlgo::Sha256 => {
            Some(RootHashKind::Nar(algo))
        }
        ContentAddressMethod::Git => Some(RootHashKind::Git(algo)),
        _ => None,
    };
    if let Some(h) = kind.and_then(|k| store.cached_root_hash(node, k)) {
        return Ok(h);
    }
    let hash = match method {
        ContentAddressMethod::NixArchive if algo == HashAlgo::Sha256 => Ok(nar.clone()),
        ContentAddressMethod::NixArchive => {
            let w = store
                .write_nar_node(node, HashWriter(Hasher::new(algo)))
                .map_err(op_err)?;
            Ok(w.0.finish())
        }
        ContentAddressMethod::Flat | ContentAddressMethod::Text => match node {
            Node::File { digest, .. } => {
                let mut h = Hasher::new(algo);
                let r = store.objects().read_file(*digest).map_err(op_err)?;
                feed(&mut h, r).map_err(op_err)?;
                Ok(h.finish())
            }
            _ => Err(OpError::new(format!(
                "file '{shown}' is not a regular file"
            ))),
        },
        ContentAddressMethod::Git => git_hash(store, node, algo),
    }?;
    if let Some(k) = kind {
        // Computed just now by walking the verified CAS tree.
        store.note_root_hash(node, k, hash.clone());
    }
    Ok(hash)
}

/// [`content_hash`] for `nar`, `flat` and `text` with every occurrence of
/// `modulus` masked (`MaskedHashSink`).
fn masked_content_hash(
    store: &Store,
    node: &Node,
    method: ContentAddressMethod,
    algo: HashAlgo,
    modulus: &str,
    shown: &str,
) -> Result<Hash, OpError> {
    use ekabuild_build::register::rewrite::MaskedHashSink;
    use ekabuild_nar::NarTap;
    struct Tap(MaskedHashSink);
    impl io::Write for Tap {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.tap(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let sink = MaskedHashSink::new(algo, modulus.as_bytes());
    match method {
        ContentAddressMethod::NixArchive => {
            let w = store.write_nar_node(node, Tap(sink)).map_err(op_err)?;
            Ok(w.0.finish().0)
        }
        _ => match node {
            Node::File { digest, .. } => {
                let mut t = Tap(sink);
                let mut r = store.objects().read_file(*digest).map_err(op_err)?;
                io::copy(&mut r, &mut t).map_err(op_err)?;
                Ok(t.0.finish().0)
            }
            _ => Err(OpError::new(format!(
                "file '{shown}' is not a regular file"
            ))),
        },
    }
}

/// Reads byte chunks sent from an async task (a payload) or from a
/// substitution's [`NarIngest`](ekabuild_subst::NarIngest) on a blocking
/// thread. A sent error fails the read; a closed channel is EOF.
pub(crate) struct ChanReader {
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    buf: Vec<u8>,
    pos: usize,
}

impl ChanReader {
    pub(crate) fn new(rx: mpsc::Receiver<io::Result<Vec<u8>>>) -> Self {
        Self {
            rx,
            buf: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.buf.len() {
            match self.rx.blocking_recv() {
                None => return Ok(0),
                Some(Err(e)) => return Err(e),
                Some(Ok(b)) => {
                    self.buf = b;
                    self.pos = 0;
                }
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Runs `f` on a blocking thread with a reader over `src`, which is pumped
/// from this task meanwhile. `f` may stop reading early (an error, or a
/// path already valid): whatever it leaves is skipped by the session.
pub(crate) async fn with_stream<R, T, F>(src: &mut R, f: F) -> OpResult<T>
where
    R: AsyncRead + Unpin + ?Sized,
    T: Send + 'static,
    F: FnOnce(ChanReader) -> OpResult<T> + Send + 'static,
{
    let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(8);
    let lines = crate::log::op_lines();
    let task = tokio::task::spawn_blocking(move || {
        crate::log::lines_into(lines.as_ref(), || f(ChanReader::new(rx)))
    });
    let pump = async move {
        use tokio::io::AsyncReadExt as _;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            match src.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    };
    let ((), r) = tokio::join!(pump, task);
    r.map_err(|e| OpError::new(format!("internal error: {e}")))?
}

/// Copies an operation's payload into an anonymous file under `dir`
/// (created, then unlinked at once) and rewinds it.
pub(crate) async fn spool<R: AsyncRead + Unpin + ?Sized>(
    r: &mut R,
    dir: &Path,
    id: u64,
) -> io::Result<(Spooled, u64)> {
    use tokio::io::AsyncReadExt as _;
    let mut reader = AsyncBufReader::with_capacity(256 * 1024, r);
    // Small payloads (a `.drv`, a text file) stay in memory: an evaluation
    // sends thousands of them, one at a time.
    let mut head = Vec::new();
    (&mut reader)
        .take(MEM_SPOOL + 1)
        .read_to_end(&mut head)
        .await?;
    if head.len() as u64 <= MEM_SPOOL {
        let n = head.len() as u64;
        return Ok((Spooled::Mem(Cursor::new(head)), n));
    }
    let file = anon_file(dir, id)?;
    let mut writer = tokio::fs::File::from_std(file.try_clone()?);
    writer.write_all(&head).await?;
    let n = head.len() as u64 + tokio::io::copy_buf(&mut reader, &mut writer).await?;
    writer.flush().await?;
    drop(writer);
    let mut file = file;
    file.seek(SeekFrom::Start(0))?;
    Ok((Spooled::File(file), n))
}

/// Largest payload [`spool`] keeps in memory.
const MEM_SPOOL: u64 = 1 << 20;

/// A spooled payload ([`spool`]): in memory or in an unlinked file.
pub(crate) enum Spooled {
    Mem(Cursor<Vec<u8>>),
    File(File),
}

impl Read for Spooled {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Spooled::Mem(c) => c.read(buf),
            Spooled::File(f) => f.read(buf),
        }
    }
}

impl Seek for Spooled {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Spooled::Mem(c) => c.seek(pos),
            Spooled::File(f) => f.seek(pos),
        }
    }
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

/// Checks ingested content against its claimed narHash, narSize and
/// content address, in upstream's order and with its messages
/// (`addToStore`).
pub(crate) fn check_ingested(
    daemon: &Daemon,
    ing: &IngestedNar,
    info: &ValidPathInfo,
) -> Result<(), OpError> {
    let p = daemon.print(&info.path);
    let i = &info.info;
    let nar = ing.nar();
    if nar.hash != i.nar_hash {
        return Err(OpError::new(format!(
            // Every argument in magenta, as upstream's `HintFmt` (concern 274).
            "hash mismatch importing path '{}';\n  specified: {}\n  got:       {}",
            ekabuild_wire::daemon::magenta(&p),
            ekabuild_wire::daemon::magenta(i.nar_hash.to_string_as(HashFormat::Sri, true)),
            ekabuild_wire::daemon::magenta(nar.hash.to_string_as(HashFormat::Sri, true))
        )));
    }
    if nar.size != i.nar_size {
        return Err(OpError::new(format!(
            "size mismatch importing path '{}';\n  specified: {}\n  got:       {}",
            ekabuild_wire::daemon::magenta(&p),
            ekabuild_wire::daemon::magenta(i.nar_size),
            ekabuild_wire::daemon::magenta(nar.size)
        )));
    }
    if let Some(ca) = &i.ca {
        check_ca(daemon, ing, info, ca)?;
    }
    Ok(())
}

/// The content address `ca` of `info` matches the ingested content, and
/// names `info.path`.
pub(crate) fn check_ca(
    daemon: &Daemon,
    ing: &IngestedNar,
    info: &ValidPathInfo,
    ca: &ContentAddress,
) -> Result<(), OpError> {
    check_ca_of(daemon, ing.root(), &ing.nar().hash, info, ca)
}

/// [`check_ca`] for the tree `root` in the CAS, whose NAR hashes
/// (SHA-256) to `nar`.
pub(crate) fn check_ca_of(
    daemon: &Daemon,
    root: &Node,
    nar: &Hash,
    info: &ValidPathInfo,
    ca: &ContentAddress,
) -> Result<(), OpError> {
    let p = daemon.print(&info.path);
    // A self-referencing path is hashed with its own hash part masked
    // (upstream's `HashModuloSink`, with the #15837 positions).
    let actual =
        if info.info.references.contains(&info.path) && ca.method != ContentAddressMethod::Git {
            masked_content_hash(
                &daemon.store,
                root,
                ca.method,
                ca.hash.algo(),
                info.path.hash_part(),
                &p,
            )?
        } else {
            content_hash(&daemon.store, root, nar, ca.method, ca.hash.algo(), &p)?
        };
    if actual != ca.hash {
        return Err(OpError::new(format!(
            "ca hash mismatch importing path '{}';\n  specified: {}\n  got:       {}",
            ekabuild_wire::daemon::magenta(&p),
            ekabuild_wire::daemon::magenta(ca.hash.to_string_as(HashFormat::Nix32, true)),
            ekabuild_wire::daemon::magenta(actual.to_string_as(HashFormat::Nix32, true))
        )));
    }
    // `LocalStore::addValidPath` (`nix:src/libstore/local-store.cc`): the
    // path must be the one its content address names; the check logs
    // `warning: path '…' claims to be content-addressed but isn't` first.
    if !crate::keys::is_content_addressed(daemon.store_dir(), info) {
        return Err(OpError::new(format!(
            "cannot add path '{p}' to the Nix store because it claims to be content-addressed but isn't"
        )));
    }
    Ok(())
}

/// What an add of a path with known metadata found.
pub(crate) enum Prepared {
    /// Already valid: nothing to read.
    Valid,
    /// Locked, temp-rooted and with valid references: ingest, then
    /// [`finish_add`].
    Go(crate::state::PathGuard),
}

/// The steps before ingesting a path with known metadata: temp-root it
/// (before anything else, as upstream's `addTempRoot`), lock it, and check
/// validity and references. Blocking.
pub(crate) fn prepare_add(
    daemon: &Daemon,
    roots: &TempRootSession,
    info: &ValidPathInfo,
) -> Result<Prepared, OpError> {
    let p = prepare_add_unchecked(daemon, roots, info)?;
    if matches!(p, Prepared::Go(_)) {
        check_references(daemon, info)?;
    }
    Ok(p)
}

/// [`prepare_add`] without the reference check, for a substitution that
/// downloads while its references are substituted: the caller checks them
/// ([`check_references`]) before it registers the path.
pub(crate) fn prepare_add_unchecked(
    daemon: &Daemon,
    roots: &TempRootSession,
    info: &ValidPathInfo,
) -> Result<Prepared, OpError> {
    prepare_locked(daemon, roots, info, Daemon::path_lock)
}

/// [`prepare_add_unchecked`] for an add a client asked for: also the
/// scheduler's lock, so it waits for a build of the same path
/// ([`Daemon::add_path_lock`], concern 165).
pub(crate) fn prepare_client_add(
    daemon: &Daemon,
    roots: &TempRootSession,
    info: &ValidPathInfo,
) -> Result<Prepared, OpError> {
    prepare_locked(daemon, roots, info, Daemon::add_path_lock)
}

fn prepare_locked(
    daemon: &Daemon,
    roots: &TempRootSession,
    info: &ValidPathInfo,
    lock: impl FnOnce(&Daemon, &StorePath) -> crate::state::PathGuard,
) -> Result<Prepared, OpError> {
    roots.add(&info.path);
    let guard = lock(daemon, &info.path).with_lock_file(&daemon.store_dir_path);
    if daemon.is_valid(&info.path)? {
        return Ok(Prepared::Valid);
    }
    daemon.check_writable()?;
    // `LocalStore::addToStore`: `autoGC()` before the path is written.
    crate::autogc::auto_gc_sync(daemon);
    Ok(Prepared::Go(guard))
}

/// References must be valid (upstream: `queryValidPathId` throws).
pub(crate) fn check_references(daemon: &Daemon, info: &ValidPathInfo) -> Result<(), OpError> {
    let refs: Vec<StorePath> = info
        .info
        .references
        .iter()
        .filter(|r| **r != info.path)
        .cloned()
        .collect();
    if refs.is_empty() {
        return Ok(());
    }
    // One count for all of them (a `.drv` can have hundreds); which one is
    // invalid only on failure.
    if daemon.store.db().all_valid(&refs).map_err(op_err)? {
        return Ok(());
    }
    let valid = daemon.valid_subset(&refs)?;
    match refs.iter().find(|r| !valid.contains(*r)) {
        Some(r) => Err(daemon.invalid_path(r)),
        None => Ok(()),
    }
}

/// `addToStore(info, nar)`: ingests a NAR from `reader`, verifies it
/// against its claimed metadata (narHash, narSize, CA) and adds it. A
/// valid path is left alone (and its NAR not read). Blocking.
pub(crate) fn add_nar_with_info(
    daemon: &Daemon,
    roots: &TempRootSession,
    info: ValidPathInfo,
    reader: impl Read,
    optimise: bool,
) -> Result<(), OpError> {
    let Prepared::Go(guard) = prepare_client_add(daemon, roots, &info)? else {
        return Ok(());
    };
    let ing = daemon
        .store
        .ingest_nar(
            BufReader::with_capacity(256 * 1024, reader),
            Some(info.info.nar_size),
        )
        .map_err(|e| store_err(daemon, &info.path, e))?;
    check_ingested(daemon, &ing, &info)?;
    // References after the NAR, as upstream: `addToStore` checks the
    // hash and size while reading, and an invalid reference fails only at
    // `registerValidPaths` (`nix:src/libstore/local-store.cc`, concern 275).
    check_references(daemon, &info)?;
    finish_add(daemon, &info, ing, optimise)?;
    drop(guard);
    Ok(())
}

/// [`add_nar_with_info`] with `repair` (`LocalStore::addToStore(info, nar,
/// Repair, …)`, `nix:src/libstore/local-store.cc`): a valid path is not
/// skipped but written again from the NAR, which must match `info`, and
/// re-registered with `info`'s narHash, narSize, signatures and content
/// address ([`repair_valid`]). An invalid path is added as usual. The NAR
/// is spooled, to be read twice. Blocking.
pub(crate) fn add_nar_repair(
    daemon: &Daemon,
    roots: &TempRootSession,
    info: ValidPathInfo,
    mut spooled: Spooled,
    optimise: bool,
) -> Result<(), OpError> {
    roots.add(&info.path);
    {
        let _guard = daemon
            .add_path_lock(&info.path)
            .with_lock_file(&daemon.store_dir_path);
        if daemon.is_valid(&info.path)? {
            daemon.check_writable()?;
            crate::autogc::auto_gc_sync(daemon);
            let ing = daemon
                .store
                .ingest_nar(
                    BufReader::with_capacity(256 * 1024, &mut spooled),
                    Some(info.info.nar_size),
                )
                .map_err(|e| store_err(daemon, &info.path, e))?;
            check_ingested(daemon, &ing, &info)?;
            spooled.seek(SeekFrom::Start(0)).map_err(op_err)?;
            return repair_valid(daemon, &info, ing, spooled, optimise);
        }
    }
    add_nar_with_info(daemon, roots, info, spooled, optimise)
}

/// Replaces the tree of the valid path `info.path`, whose new content
/// `ing` was checked against `info`, with the NAR `nar` (the same bytes):
/// restored into a temporary directory in the store dir, made canonical,
/// and exchanged with the old tree atomically, then the path is
/// re-registered with `info`'s narHash, narSize, `ultimate`, signatures and
/// content address, keeping its references and deriver (upstream deletes
/// the old tree and moves the new one in, then `registerValidPath` →
/// `updatePathInfo`). The caller holds the path lock. Blocking.
pub(crate) fn repair_valid(
    daemon: &Daemon,
    info: &ValidPathInfo,
    ing: IngestedNar,
    nar: impl Read,
    optimise: bool,
) -> Result<(), OpError> {
    let shown = daemon.print(&info.path);
    check_references(daemon, info)?;
    let tmp = ekabuild_store::tmpdir::StoreTmpDir::new(&daemon.store_dir_path)
        .map_err(|e| OpError::new(format!("creating a temporary directory: {e}")))?;
    ekabuild_build::register::restore_nar(
        BufReader::with_capacity(256 * 1024, nar),
        tmp.fd(),
        b"x",
    )
    .map_err(|e| OpError::new(format!("repairing '{shown}': {e}")))?;
    let x = tmp.path().join("x");
    let opts = ekabuild_build::register::CanonOptions {
        uid_range: None,
        ignored_acls: ekabuild_build::register::default_ignored_acls(),
    };
    ekabuild_build::register::canonicalise_path_meta_data(
        &x,
        &opts,
        &mut ekabuild_build::register::InodesSeen::new(),
    )
    .map_err(|e| OpError::new(format!("repairing '{shown}': {e}")))?;
    daemon
        .store
        .replace_valid_content(&daemon.store_dir_path, &info.path, ing, &info.info, || {
            ekabuild_store::swap::swap_path_into_place(
                &daemon.store_dir_path,
                &x,
                info.path.base_name(),
            )
            .map(drop)
            .map_err(|e| StoreError::Other(format!("replacing '{shown}': {e}")))
        })
        .map_err(|e| OpError::new(format!("repairing '{shown}': {e}")))?;
    tmp.remove()
        .map_err(|e| OpError::new(format!("removing a temporary directory: {e}")))?;
    crate::optimise::auto_optimise_path(daemon, optimise, &info.path);
    Ok(())
}

/// Most paths, and NAR bytes, held in one [`AddBatch`] before it commits.
const BATCH_MAX_PATHS: usize = 1024;
const BATCH_MAX_BYTES: u64 = 256 << 20;

/// One path of an [`AddBatch`]: ingested and verified, not registered.
struct BatchItem {
    info: ValidPathInfo,
    ing: IngestedNar,
    drv_outputs: BTreeMap<String, StorePath>,
    /// Held until the batch commits.
    guard: crate::state::PathGuard,
}

/// `AddMultipleToStore` with group commit: each path is ingested and
/// verified as it arrives, and every few hundred paths are registered,
/// materialised and made valid together, with one pack sync, one
/// `syncfs` pair and two durable DB writes for all of them, instead of
/// per path (`nix copy` of a drv closure sends thousands of small paths).
///
/// The durability order per path is unchanged (pack fsync, cas-only
/// registration, materialised tree synced, then valid), and no path becomes
/// valid before the paths of the batch it refers to (see
/// [`Store::materialise`]). A path may refer to an earlier path of the
/// batch. The path locks of a batch are held until it commits; to never
/// hold some while waiting for another, a path locked elsewhere commits
/// the batch first. Upstream adds the paths one by one
/// (`nix:src/libstore/store-api.cc`, `Store::addMultipleToStore`), so the
/// first failure leaves the earlier paths valid; so does this.
#[derive(Default)]
pub(crate) struct AddBatch {
    items: Vec<BatchItem>,
    names: std::collections::HashSet<StorePath>,
    /// The texts of the batch's `.drv` files, which later ones may need
    /// (their input derivations) before they are in the store dir.
    drvs: std::collections::HashMap<StorePath, Vec<u8>>,
    bytes: u64,
    optimise: bool,
}

impl AddBatch {
    pub(crate) fn new(optimise: bool) -> Self {
        Self {
            optimise,
            ..Self::default()
        }
    }

    /// Ingests and verifies one path (or skips it if valid); commits the
    /// batch when full. Blocking.
    pub(crate) fn add(
        &mut self,
        daemon: &Daemon,
        roots: &TempRootSession,
        info: ValidPathInfo,
        reader: impl Read,
    ) -> Result<(), OpError> {
        roots.add(&info.path);
        if self.names.contains(&info.path) {
            return Ok(());
        }
        // A client's add: the scheduler's lock too (concern 165).
        let guard = match daemon.try_add_path_lock(&info.path) {
            Some(g) => g,
            None => {
                self.commit(daemon)?;
                daemon.add_path_lock(&info.path)
            }
        }
        .with_lock_file(&daemon.store_dir_path);
        if daemon.is_valid(&info.path)? {
            return Ok(());
        }
        daemon.check_writable()?;
        crate::autogc::auto_gc_sync(daemon);
        let ing = daemon
            .store
            .ingest_nar(
                BufReader::with_capacity(256 * 1024, reader),
                Some(info.info.nar_size),
            )
            .map_err(|e| store_err(daemon, &info.path, e))?;
        check_ingested(daemon, &ing, &info)?;
        // References after the NAR's hash and size, as upstream's
        // per-path `addToStore` (concern 275).
        for r in &info.info.references {
            if *r != info.path && !self.names.contains(r) && !daemon.is_valid(r)? {
                return Err(daemon.invalid_path(r));
            }
        }
        let (drv_outputs, text) = drv_outputs_pending(daemon, &info.path, ing.root(), &self.drvs)?;
        if info.path.is_derivation() {
            self.drvs.insert(info.path.clone(), text);
        }
        self.bytes += info.info.nar_size;
        self.names.insert(info.path.clone());
        self.items.push(BatchItem {
            info,
            ing,
            drv_outputs,
            guard,
        });
        if self.items.len() >= BATCH_MAX_PATHS || self.bytes >= BATCH_MAX_BYTES {
            self.commit(daemon)?;
        }
        Ok(())
    }

    /// Registers, materialises and validates the pending paths; returns
    /// the first error, after committing what it could. Blocking.
    pub(crate) fn commit(&mut self, daemon: &Daemon) -> Result<(), OpError> {
        let items = std::mem::take(&mut self.items);
        self.names.clear();
        self.drvs.clear();
        self.bytes = 0;
        if items.is_empty() {
            return Ok(());
        }
        let started = std::time::Instant::now();
        let n = items.len();
        let res = self.commit_items(daemon, items);
        tracing::debug!(
            "added {n} paths in one batch: commit took {:.1} ms",
            started.elapsed().as_secs_f64() * 1000.0
        );
        res
    }

    fn commit_items(&self, daemon: &Daemon, items: Vec<BatchItem>) -> Result<(), OpError> {
        let mut regs = Vec::with_capacity(items.len());
        let mut rest = Vec::with_capacity(items.len());
        for it in items {
            regs.push((
                it.ing,
                Registration {
                    path: it.info.path.clone(),
                    info: Some(it.info.info.clone()),
                    drv_outputs: it.drv_outputs,
                },
            ));
            rest.push((it.info, it.guard));
        }
        let outcomes = daemon
            .store
            .register_ingested_batch(regs)
            .map_err(|e| OpError::new(format!("while adding paths: {e}")))?;
        // As upstream, which adds one path after the other, nothing after
        // the first path that fails to register is added.
        let mut reg_err = None;
        let mut ok = Vec::with_capacity(outcomes.len());
        for ((info, _), r) in rest.iter().zip(outcomes) {
            match r {
                Ok(_) => ok.push(true),
                Err(e) => {
                    reg_err.get_or_insert_with(|| store_err(daemon, &info.path, e));
                    ok.push(false);
                }
            }
        }
        // An earlier path's materialisation error comes first.
        let mut first_err = None;
        let cut = ok.iter().position(|o| !o).unwrap_or(ok.len());
        let registered: Vec<StorePath> = rest[..cut].iter().map(|(i, _)| i.path.clone()).collect();
        let report = daemon
            .store
            .materialise(&registered, &daemon.store_dir_path)
            .map_err(|e| OpError::new(format!("while adding paths: {e}")))?;
        let failed: std::collections::HashSet<&StorePath> =
            report.failed.iter().map(|f| &f.path).collect();
        // Retry failures one by one in stream order (references first), as
        // `finish_add` does: deleting an invalid tree in the way. A path
        // referring to one that stays invalid stays invalid too.
        let mut dead: Vec<StorePath> = Vec::new();
        for (i, (info, _)) in rest.iter().enumerate() {
            let p = &info.path;
            if i >= cut {
                if ok[i] {
                    dead.push(p.clone());
                }
                continue;
            }
            if failed.contains(p) {
                if info.info.references.iter().any(|r| dead.contains(r)) {
                    dead.push(p.clone());
                    continue;
                }
                if let Err(e) = materialise(daemon, p) {
                    first_err.get_or_insert(e);
                    dead.push(p.clone());
                    continue;
                }
            }
            crate::optimise::auto_optimise_path(daemon, self.optimise, p);
        }
        // Roll back the registrations that did not become valid, referrers
        // first.
        for p in dead.iter().rev() {
            if let Err(r) = daemon.store.unregister_cas_only(p) {
                eprintln!(
                    "warning: rolling back the registration of '{}': {r}",
                    daemon.print(p)
                );
            }
        }
        drop(rest);
        match first_err.or(reg_err) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// The content of a content-addressed add.
pub(crate) enum Dump {
    /// A NAR (methods `nar` and `git`), streamed.
    Nar,
    /// A flat file of known size (methods `flat` and `text`).
    Flat(u64),
}

/// `addToStoreFromDump`: ingests the dump from `reader`, computes its
/// content address and path, and adds it; returns the registered info (or
/// the existing one if valid). Blocking.
#[allow(clippy::too_many_arguments)]
pub(crate) fn add_dump(
    daemon: &Daemon,
    roots: &TempRootSession,
    reader: impl Read,
    dump: Dump,
    method: ContentAddressMethod,
    algo: HashAlgo,
    name: &str,
    references: BTreeSet<StorePath>,
    optimise: bool,
) -> Result<ValidPathInfo, OpError> {
    let (info, ing, drv_text) = ingest_dump(daemon, reader, dump, method, algo, name, references)?;
    roots.add(&info.path);
    let _guard = daemon
        .add_path_lock(&info.path)
        .with_lock_file(&daemon.store_dir_path);
    if daemon.is_valid(&info.path)?
        && let Some(rec) = daemon.valid_record(&info.path)?
    {
        return Ok(rec.info);
    }
    register_dump(daemon, info, ing, optimise, drv_text)
}

/// [`add_dump`] with `repair` (`addToStoreFromDump(…, Repair)`,
/// `nix:src/libstore/local-store.cc`): a valid path is written again from
/// the dump and re-registered ([`repair_valid`]). The dump is spooled, so
/// it can be read a second time to restore it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn add_dump_repair(
    daemon: &Daemon,
    roots: &TempRootSession,
    mut spooled: Spooled,
    dump: Dump,
    method: ContentAddressMethod,
    algo: HashAlgo,
    name: &str,
    references: BTreeSet<StorePath>,
    optimise: bool,
) -> Result<ValidPathInfo, OpError> {
    let flat_size = match dump {
        Dump::Flat(size) => Some(size),
        Dump::Nar => None,
    };
    let (mut info, ing, drv_text) =
        ingest_dump(daemon, &mut spooled, dump, method, algo, name, references)?;
    roots.add(&info.path);
    let _guard = daemon
        .add_path_lock(&info.path)
        .with_lock_file(&daemon.store_dir_path);
    if !daemon.is_valid(&info.path)? {
        return register_dump(daemon, info, ing, optimise, drv_text);
    }
    daemon.check_writable()?;
    crate::autogc::auto_gc_sync(daemon);
    info.info.nar_hash = ing.nar().hash.clone();
    info.info.nar_size = ing.nar().size;
    spooled.seek(SeekFrom::Start(0)).map_err(op_err)?;
    match flat_size {
        Some(size) => repair_valid(daemon, &info, ing, flat_nar(spooled, size), optimise)?,
        None => repair_valid(daemon, &info, ing, spooled, optimise)?,
    }
    match daemon.valid_record(&info.path)? {
        Some(rec) => Ok(rec.info),
        None => Err(daemon.invalid_path(&info.path)),
    }
}

/// The ingest of [`add_dump`]: the dump's content in the CAS, the info of
/// the path it makes (narHash not yet set), and a small `.drv`'s text.
fn ingest_dump(
    daemon: &Daemon,
    reader: impl Read,
    dump: Dump,
    method: ContentAddressMethod,
    algo: HashAlgo,
    name: &str,
    references: BTreeSet<StorePath>,
) -> Result<(ValidPathInfo, IngestedNar, Option<Vec<u8>>), OpError> {
    let mut reader = BufReader::with_capacity(256 * 1024, reader);
    let mut drv_text = None;
    let (ing, streamed) = match (dump, method) {
        (Dump::Nar, ContentAddressMethod::NixArchive | ContentAddressMethod::Git) => (
            daemon.store.ingest_nar(&mut reader, None).map_err(op_err)?,
            None,
        ),
        (Dump::Flat(size), ContentAddressMethod::Flat | ContentAddressMethod::Text) => {
            // Hash the file while it is ingested; keep a `.drv`'s text for
            // its invariant check (not read back from the CAS).
            let mut tee = HashingReader {
                inner: &mut reader,
                hasher: Some(Hasher::new(algo)),
                keep: (name.ends_with(ekabuild_core::derivation::DRV_EXTENSION)
                    && size <= KEEP_DRV_TEXT)
                    .then(|| Vec::with_capacity(size as usize)),
            };
            let ing = daemon
                .store
                .ingest_nar(flat_nar(&mut tee, size), Some(size))
                .map_err(op_err)?;
            drv_text = tee.keep.take();
            (ing, tee.hasher.take().map(Hasher::finish))
        }
        (Dump::Nar, _) => return Err(OpError::new("a flat dump must not be a NAR")),
        (Dump::Flat(_), _) => return Err(OpError::new("a NAR-hashed dump must be a NAR")),
    };
    let hash = match streamed {
        Some(h) => h,
        None => content_hash(
            &daemon.store,
            ing.root(),
            &ing.nar().hash,
            method,
            algo,
            name,
        )?,
    };
    let info = ca_info(daemon, name, method, hash, references)?;
    Ok((info, ing, drv_text))
}

/// The registration of [`add_dump`], with the path locked and not valid.
fn register_dump(
    daemon: &Daemon,
    mut info: ValidPathInfo,
    ing: IngestedNar,
    optimise: bool,
    drv_text: Option<Vec<u8>>,
) -> Result<ValidPathInfo, OpError> {
    daemon.check_writable()?;
    // `addToStoreFromDump`: `autoGC()` before the path is written.
    crate::autogc::auto_gc_sync(daemon);
    check_references(daemon, &info)?;
    info.info.nar_hash = ing.nar().hash.clone();
    info.info.nar_size = ing.nar().size;
    finish_add_text(daemon, &info, ing, optimise, drv_text)
}

/// What [`add_tree`] did.
#[derive(Debug)]
pub(crate) enum TreeAdded {
    /// The path is valid (added now, or already).
    Valid(ValidPathInfo),
    /// These objects of the tree are not in the CAS.
    Missing(Vec<ekabuild_store::objects::ObjectKey>),
}

/// Adds a content-addressed path from a tree already in the CAS: the
/// `TreesAdd` of the experimental `ekabuild-trees` feature
/// (`docs/m7-design.md` §7 item 5, `ekabuild_wire::trees`).
///
/// Nothing the client says is trusted but the root it names: the narHash
/// and the content address are computed here from the CAS (or taken from
/// the store's `(root → hash)` cache, which holds only hashes the daemon
/// computed), and the path follows from them. The path is then registered
/// as an ingested add is ([`finish_add`]), from the objects in the CAS.
///
/// An unchanged tree under a known name costs a cache lookup and a DB
/// read: the path is computed from the cached hash and found valid
/// before any object is touched (also after a restart: the cache's
/// persistent tier, concern 204). A new tree is staged while it is hashed
/// (concern 213). Blocking.
pub(crate) fn add_tree(
    daemon: &Daemon,
    roots: &TempRootSession,
    req: &ekabuild_wire::trees::TreeAddRequest,
    optimise: bool,
) -> Result<TreeAdded, OpError> {
    let (name, method, algo, root) = (req.name.as_str(), req.method, req.algo, &req.root);
    if name.ends_with(ekabuild_core::derivation::DRV_EXTENSION) {
        return Err(OpError::new(format!(
            "'{name}': derivations cannot be added as trees (use AddToStore)"
        )));
    }
    match (method, root) {
        (ContentAddressMethod::Text, _) => {
            return Err(OpError::new("the text method cannot add a tree"));
        }
        (ContentAddressMethod::Flat, Node::Directory { .. } | Node::Symlink { .. }) => {
            return Err(OpError::new(format!("file '{name}' is not a regular file")));
        }
        _ => {}
    }
    let store = &daemon.store;
    let valid = |info: &ValidPathInfo| -> Result<Option<ValidPathInfo>, OpError> {
        roots.add(&info.path);
        if daemon.is_valid(&info.path)?
            && let Some(rec) = daemon.valid_record(&info.path)?
        {
            return Ok(Some(rec.info));
        }
        Ok(None)
    };
    // The fast path: the hash is cached and the path valid.
    let cached = match method {
        ContentAddressMethod::NixArchive if algo == HashAlgo::Sha256 => {
            store.cached_root_hash(root, RootHashKind::Nar(HashAlgo::Sha256))
        }
        ContentAddressMethod::NixArchive => store.cached_root_hash(root, RootHashKind::Nar(algo)),
        ContentAddressMethod::Git => store.cached_root_hash(root, RootHashKind::Git(algo)),
        _ => None,
    };
    if let Some(hash) = cached {
        let info = ca_info(daemon, name, method, hash, req.references.clone())?;
        if let Some(v) = valid(&info)? {
            return Ok(TreeAdded::Valid(v));
        }
    }
    let t = std::time::Instant::now();
    // Every object present (pending ones held from here on), or the
    // client is told what to send.
    let tree = match store.tree_in_cas(root).map_err(op_err)? {
        Ok(tree) => tree,
        Err(missing) => return Ok(TreeAdded::Missing(missing)),
    };
    let checked = t.elapsed();
    // A tree no registered path has (a new tree, the common case after a
    // `TreesPush`) whose narHash is not cached is staged while it is hashed,
    // under a temporary name, then published under the path computed from
    // that hash: one render instead of two (concern 213). A tree the store
    // already has is likely valid under this name: it is hashed first, so
    // nothing is written for a re-add.
    let mut prestaged = None;
    let nar = match store.cached_root_nar(root) {
        Some(nar) => nar,
        None if write_behind(daemon) && !store.root_is_registered(root) => {
            crate::autogc::auto_gc_sync(daemon);
            match store.stage_tree_hashing(root, &daemon.store_dir_path) {
                Ok((stage, nar)) => {
                    prestaged = Some(stage);
                    nar
                }
                // Staging failed (e.g. the store dir is unusable): hash it
                // alone, and the usual add reports the problem.
                Err(e) => {
                    tracing::debug!("add_tree '{name}': staging while hashing failed: {e}");
                    store.root_nar_digest(root).map_err(op_err)?
                }
            }
        }
        None => store.root_nar_digest(root).map_err(op_err)?,
    };
    let hash = content_hash(store, root, &nar.hash, method, algo, name)?;
    let hashed = t.elapsed();
    let mut info = ca_info(daemon, name, method, hash, req.references.clone())?;
    if let Some(v) = valid(&info)? {
        return Ok(TreeAdded::Valid(v));
    }
    let _guard = daemon
        .add_path_lock(&info.path)
        .with_lock_file(&daemon.store_dir_path);
    if let Some(v) = valid(&info)? {
        return Ok(TreeAdded::Valid(v));
    }
    if prestaged.is_none() {
        crate::autogc::auto_gc_sync(daemon);
    }
    check_references(daemon, &info)?;
    info.info.nar_hash = nar.hash.clone();
    info.info.nar_size = nar.size;
    // The same registration as an ingested add (write-behind unless
    // `fsync-store-paths`), from the tree staged above if there is one;
    // otherwise staging reads every object again.
    let prestaged = match prestaged {
        Some(stage) => stage
            .name(&info.path)
            .map_err(|e| store_err(daemon, &info.path, e))?,
        None => None,
    };
    let added = finish_add_staged(
        daemon,
        &info,
        tree.into_ingested(nar),
        optimise,
        None,
        prestaged,
    )?;
    tracing::debug!(
        "add_tree '{name}': objects checked {:.0} ms, hashed {:.0} ms, added {:.0} ms",
        checked.as_secs_f64() * 1e3,
        (hashed - checked).as_secs_f64() * 1e3,
        (t.elapsed() - hashed).as_secs_f64() * 1e3
    );
    Ok(TreeAdded::Valid(added))
}

/// Largest `.drv` whose text an add keeps for its invariant check.
const KEEP_DRV_TEXT: u64 = 16 << 20;

/// Hashes (and optionally keeps) what passes through.
struct HashingReader<R> {
    inner: R,
    hasher: Option<Hasher>,
    keep: Option<Vec<u8>>,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Some(h) = &mut self.hasher {
            h.update(&buf[..n]);
        }
        if let Some(k) = &mut self.keep {
            k.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }
}

/// The flat contents of a NAR holding a single regular file (protocol
/// < 1.25 sends flat dumps that way), into an anonymous spool file.
pub(crate) fn unwrap_flat_nar<R: Read>(
    daemon: &Daemon,
    nar: R,
    name: &str,
) -> Result<(File, u64), OpError> {
    let mut out = anon_file(&daemon.tmp_dir, daemon.next_spool_id()).map_err(op_err)?;
    let n = with_flat_contents(BufReader::new(nar), name, |r| io::copy(r, &mut out))?;
    out.seek(SeekFrom::Start(0)).map_err(op_err)?;
    Ok((out, n))
}

/// The derivation outputs to register with a `.drv`, read back from the
/// CAS (with the derivation's invariants checked).
pub(crate) fn drv_outputs(
    daemon: &Daemon,
    path: &StorePath,
    root: &Node,
) -> Result<BTreeMap<String, StorePath>, OpError> {
    Ok(drv_outputs_pending(daemon, path, root, &std::collections::HashMap::new())?.0)
}

/// The text of the `.drv` `path` (tree `root`), read from the CAS.
fn drv_text(daemon: &Daemon, path: &StorePath, root: &Node) -> Result<Vec<u8>, OpError> {
    let p = daemon.print(path);
    let Node::File { digest, .. } = root else {
        return Err(OpError::new(format!("file '{p}' is not a regular file")));
    };
    let mut text = Vec::new();
    daemon
        .store
        .objects()
        .read_file(*digest)
        .map_err(op_err)?
        .read_to_end(&mut text)
        .map_err(op_err)?;
    Ok(text)
}

/// The statically known outputs of the derivation `text`.
fn parse_drv_outputs(
    daemon: &Daemon,
    path: &StorePath,
    text: &[u8],
) -> Result<BTreeMap<String, StorePath>, OpError> {
    let p = daemon.print(path);
    let s = std::str::from_utf8(text)
        .map_err(|_| OpError::new(format!("derivation '{p}' is not valid UTF-8")))?;
    let d = drv::parse(daemon.store_dir(), s)
        .map_err(|e| OpError::new(format!("error parsing derivation '{p}': {e}")))?;
    Ok(d.outputs
        .into_iter()
        .filter_map(|(name, o)| o.path.map(|op| (name, op)))
        .collect())
}

/// [`drv_outputs`] without the invariant check (which needs the input
/// derivations valid): for a `.drv` this store held valid before (the
/// cold tier), or to stage one whose invariants are checked at its commit.
/// Not a derivation: empty.
pub(crate) fn drv_outputs_unchecked(
    daemon: &Daemon,
    path: &StorePath,
    root: &Node,
) -> Result<BTreeMap<String, StorePath>, OpError> {
    if !path.is_derivation() {
        return Ok(BTreeMap::new());
    }
    parse_drv_outputs(daemon, path, &drv_text(daemon, path, root)?)
}

/// [`drv_outputs`], with the `.drv` files of an [`AddBatch`] not yet in
/// the store dir; also returns the `.drv`'s text.
fn drv_outputs_pending(
    daemon: &Daemon,
    path: &StorePath,
    root: &Node,
    pending: &std::collections::HashMap<StorePath, Vec<u8>>,
) -> Result<(BTreeMap<String, StorePath>, Vec<u8>), OpError> {
    if !path.is_derivation() {
        return Ok((BTreeMap::new(), Vec::new()));
    }
    let text = drv_text(daemon, path, root)?;
    let outs = drv_outputs_of_text(daemon, path, &text, pending)?;
    Ok((outs, text))
}

/// [`drv_outputs_pending`] of a `.drv` whose text the caller has.
fn drv_outputs_of_text(
    daemon: &Daemon,
    path: &StorePath,
    text: &[u8],
    pending: &std::collections::HashMap<StorePath, Vec<u8>>,
) -> Result<BTreeMap<String, StorePath>, OpError> {
    crate::build_ops::check_drv_invariants(daemon, path, text, pending)
}

/// Registers verified, ingested content as `info.path` (with its
/// derivation outputs, in the same write) and materialises it. The caller
/// holds the path lock, has temp-rooted the path, checked its references
/// and verified the content. A failed materialisation rolls the
/// registration back. With `optimise` (`auto-optimise-store`), the new
/// tree is hard-linked to `.links` as upstream's `optimisePath`.
/// Blocking.
pub(crate) fn finish_add(
    daemon: &Daemon,
    info: &ValidPathInfo,
    ing: IngestedNar,
    optimise: bool,
) -> Result<ValidPathInfo, OpError> {
    finish_add_staged(daemon, info, ing, optimise, None, None)
}

/// [`finish_add`], with the text of a `.drv` if the caller kept it.
fn finish_add_text(
    daemon: &Daemon,
    info: &ValidPathInfo,
    ing: IngestedNar,
    optimise: bool,
    drv_text: Option<Vec<u8>>,
) -> Result<ValidPathInfo, OpError> {
    finish_add_staged(daemon, info, ing, optimise, drv_text, None)
}

/// [`finish_add_text`], with the tree already staged for `info.path` if the
/// caller staged it while hashing ([`add_tree`], concern 213). A stage is
/// only used by a write-behind add; otherwise it is dropped (removed) and
/// the path is staged again.
fn finish_add_staged(
    daemon: &Daemon,
    info: &ValidPathInfo,
    ing: IngestedNar,
    optimise: bool,
    drv_text: Option<Vec<u8>>,
    prestaged: Option<ekabuild_store::DeferredStage>,
) -> Result<ValidPathInfo, OpError> {
    let path = &info.path;
    let p = daemon.print(path);
    let wb = write_behind(daemon);
    let outputs = || match &drv_text {
        Some(text) if path.is_derivation() => {
            drv_outputs_of_text(daemon, path, text, &std::collections::HashMap::new())
        }
        _ => drv_outputs(daemon, path, ing.root()),
    };
    let stage = || {
        daemon
            .store
            .stage_deferred(path, ing.root(), &daemon.store_dir_path)
            .map_err(|e| store_err(daemon, path, e))
    };
    let reg = Registration {
        path: path.clone(),
        info: Some(info.info.clone()),
        drv_outputs: outputs()?,
    };
    // Write-behind (`ekabuild_store::writebehind`): the add is
    // crash-consistent when it returns and durable after the flusher's
    // next window; `fsync-store-paths` makes it durable first.
    let staged = match prestaged {
        Some(st) if wb => Some(st),
        _ if wb => stage()?,
        _ => None,
    };
    let ticket = if wb {
        // One step when nothing is in the way (the common case).
        let ing = match staged {
            Some(st) => match daemon
                .store
                .commit_deferred(st, ing, &reg)
                .map_err(|e| store_err(daemon, path, e))?
            {
                Ok((_, ticket)) => {
                    drop(ticket);
                    crate::optimise::auto_optimise_path(daemon, optimise, path);
                    return daemon.query_path_info(path);
                }
                Err(ing) => ing,
            },
            None => ing,
        };
        daemon
            .store
            .register_ingested_deferred(ing, &reg, &daemon.store_dir_path)
            .map_err(|e| store_err(daemon, path, e))?
            .1
    } else {
        daemon
            .store
            .register_ingested(ing, &reg)
            .map_err(|e| store_err(daemon, path, e))?;
        None
    };
    if let Err(e) = materialise_as(daemon, path, ticket.is_some()) {
        if let Err(r) = daemon.store.unregister_cas_only(path) {
            eprintln!("warning: rolling back the registration of '{p}': {r}");
        }
        return Err(e);
    }
    drop(ticket);
    crate::optimise::auto_optimise_path(daemon, optimise, path);
    daemon.query_path_info(path)
}

/// Whether single adds are committed by the write-behind flusher rather
/// than synchronously (`fsync-store-paths`, `sync-before-registering`).
fn write_behind(daemon: &Daemon) -> bool {
    !(daemon.settings.fsync_store_paths || daemon.settings.sync_before_registering)
}

/// Materialises a registered path. Something already in the store dir
/// under its name that is not this content is invalid (we hold the path
/// lock): as upstream's `addToStore`, it is deleted and the path written
/// again.
fn materialise(daemon: &Daemon, path: &StorePath) -> Result<(), OpError> {
    materialise_as(daemon, path, false)
}

/// [`materialise`], for a deferred add with `deferred`.
fn materialise_as(daemon: &Daemon, path: &StorePath, deferred: bool) -> Result<(), OpError> {
    let p = daemon.print(path);
    let run = || {
        let paths = std::slice::from_ref(path);
        if deferred {
            daemon
                .store
                .materialise_deferred(paths, &daemon.store_dir_path)
        } else {
            daemon.store.materialise(paths, &daemon.store_dir_path)
        }
        .map_err(|e| store_err(daemon, path, e))
    };
    let report = run()?;
    let Some(f) = report.failed.first() else {
        return Ok(());
    };
    let real = daemon.store_dir_path.join(path.base_name());
    if std::fs::symlink_metadata(&real).is_err() {
        return Err(OpError::new(format!(
            "cannot materialise '{p}': {}",
            f.reason
        )));
    }
    ekabuild_gc::fsutil::delete_path(&real)
        .map_err(|e| OpError::new(format!("deleting invalid '{p}': {e}")))?;
    let report = run()?;
    match report.failed.first() {
        None => Ok(()),
        Some(f) => Err(OpError::new(format!(
            "cannot materialise '{p}': {}",
            f.reason
        ))),
    }
}

fn store_err(daemon: &Daemon, path: &StorePath, e: StoreError) -> OpError {
    match e {
        StoreError::NarMismatch {
            expected, actual, ..
        } => OpError::new(format!(
            "hash mismatch importing path '{}';\n  specified: {}\n  got:       {}",
            ekabuild_wire::daemon::magenta(daemon.print(path)),
            ekabuild_wire::daemon::magenta(expected.hash.to_string_as(HashFormat::Sri, true)),
            ekabuild_wire::daemon::magenta(actual.hash.to_string_as(HashFormat::Sri, true))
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
    references: BTreeSet<StorePath>,
) -> Result<ValidPathInfo, OpError> {
    let path = daemon
        .store_dir()
        .make_fixed_output_path(name, method, &hash, &references, false)
        .map_err(op_err)?;
    let mut info = UnkeyedValidPathInfo::new(UnkeyedValidPathInfo::dummy_hash());
    info.references = references;
    info.ca = Some(ContentAddress { method, hash });
    Ok(ValidPathInfo { path, info })
}

/// The session's temp roots, shared with its substitutions.
pub(crate) type Roots = Arc<TempRootSession>;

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

    /// The Git hash of `nar`'s root, after ingesting it into a fresh store.
    fn git_of(nar: &[u8]) -> Hash {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), ekabuild_store::StoreConfig::isolated()).unwrap();
        let ing = store.ingest_nar(nar, None).unwrap();
        git_hash(&store, ing.root(), HashAlgo::Sha1).unwrap()
    }

    /// The NAR of a directory holding one `len`-byte file.
    fn big_nar(len: usize) -> Vec<u8> {
        let mut w = NarWriter::new(Vec::new()).unwrap();
        w.directory().unwrap();
        w.entry(b"f").unwrap();
        w.file(false, len as u64).unwrap();
        w.write_all(&vec![7u8; len]).unwrap();
        w.end_directory().unwrap();
        w.finish().unwrap()
    }

    /// A Git or `nar:sha512` hash of a tree is computed once, then served
    /// by the store's `(root -> hash)` cache; the walk gives the same.
    #[test]
    fn content_hashes_are_cached_per_root() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), ekabuild_store::StoreConfig::isolated()).unwrap();
        let ing = store.ingest_nar(&big_nar(400 * 1024)[..], None).unwrap();
        let (root, nar) = (ing.root().clone(), ing.nar().hash.clone());
        for (method, algo, kind) in [
            (
                ContentAddressMethod::Git,
                HashAlgo::Sha1,
                RootHashKind::Git(HashAlgo::Sha1),
            ),
            (
                ContentAddressMethod::NixArchive,
                HashAlgo::Sha512,
                RootHashKind::Nar(HashAlgo::Sha512),
            ),
        ] {
            assert_eq!(store.cached_root_hash(&root, kind), None);
            let first = content_hash(&store, &root, &nar, method, algo, "t").unwrap();
            assert_eq!(store.cached_root_hash(&root, kind), Some(first.clone()));
            let hits = store.root_hash_stats().hits;
            let again = content_hash(&store, &root, &nar, method, algo, "t").unwrap();
            assert_eq!(again, first);
            assert_eq!(store.root_hash_stats().hits, hits + 1);
        }
        assert_eq!(
            content_hash(
                &store,
                &root,
                &nar,
                ContentAddressMethod::Git,
                HashAlgo::Sha1,
                "t"
            )
            .unwrap(),
            git_hash(&store, &root, HashAlgo::Sha1).unwrap()
        );
    }

    /// WP15 measurement (`docs/m7f-eval-results.md`): the Git hash of a
    /// real tree, walked and then from the cache.
    ///
    /// `EKABUILD_BENCH_TREE=<dir> cargo test --release -p ekabuildd --
    /// --ignored --nocapture git_hash_cache_timing`
    #[test]
    #[ignore]
    fn git_hash_cache_timing() {
        let Some(tree) = std::env::var_os("EKABUILD_BENCH_TREE") else {
            return;
        };
        let nar = ekabuild_nar::dump_path(Path::new(&tree), Vec::new()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), ekabuild_store::StoreConfig::default()).unwrap();
        let ing = store.ingest_nar(&nar[..], Some(nar.len() as u64)).unwrap();
        let (root, h) = (ing.root().clone(), ing.nar().hash.clone());
        for label in ["walk", "cache"] {
            let t = std::time::Instant::now();
            let g = content_hash(
                &store,
                &root,
                &h,
                ContentAddressMethod::Git,
                HashAlgo::Sha1,
                "t",
            )
            .unwrap();
            println!(
                "git:sha1 {label}: {:.3} ms ({})",
                t.elapsed().as_secs_f64() * 1e3,
                g.to_string_as(HashFormat::Base16, false)
            );
        }
    }

    #[test]
    fn git_hashes_match_git() {
        let hello = |w: &mut NarWriter<Vec<u8>>, exec: bool| {
            w.file(exec, 13).unwrap();
            w.write_all(b"Hello World!\n").unwrap();
        };
        // `printf 'Hello World!\n' | git hash-object --stdin`
        let nar = {
            let mut w = NarWriter::new(Vec::new()).unwrap();
            hello(&mut w, false);
            w.finish().unwrap()
        };
        assert_eq!(
            git_of(&nar).to_string_as(HashFormat::Base16, false),
            "980a0d5f19a64b4b30a87d4206aade58726b60e3"
        );
        // A tree with that blob as `a`:
        // `git mktree <<< "100644 blob 980a…\ta"`.
        let nar = {
            let mut w = NarWriter::new(Vec::new()).unwrap();
            w.directory().unwrap();
            w.entry(b"a").unwrap();
            hello(&mut w, false);
            w.end_directory().unwrap();
            w.finish().unwrap()
        };
        assert_eq!(
            git_of(&nar).to_string_as(HashFormat::Base16, false),
            "352ba23c5179cd4c17119a3ab7d0a95dc397b14d"
        );
        // Nested: `d` is that tree, `x` the blob, executable.
        let nar = {
            let mut w = NarWriter::new(Vec::new()).unwrap();
            w.directory().unwrap();
            w.entry(b"d").unwrap();
            w.directory().unwrap();
            w.entry(b"a").unwrap();
            hello(&mut w, false);
            w.end_directory().unwrap();
            w.entry(b"x").unwrap();
            hello(&mut w, true);
            w.end_directory().unwrap();
            w.finish().unwrap()
        };
        assert_eq!(
            git_of(&nar).to_string_as(HashFormat::Base16, false),
            "e0ef2f44d600263d3c8e95dee62c8fde22a5f1ee"
        );
    }

    #[test]
    fn hashes_all_algos() {
        for algo in [
            HashAlgo::Md5,
            HashAlgo::Sha1,
            HashAlgo::Sha256,
            HashAlgo::Sha512,
            HashAlgo::Blake3,
        ] {
            let mut h = Hasher::new(algo);
            h.update(b"hel");
            h.update(b"lo");
            assert_eq!(h.finish(), Hash::compute(algo, b"hello"));
        }
    }
}
