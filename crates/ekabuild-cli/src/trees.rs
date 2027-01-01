//! `ekabuild add-tree`: adds a file system tree to the store through the
//! experimental `ekabuild-trees-1` worker feature (`docs/m7-design.md` §7
//! item 5, M7f WP17; [`ekabuild_wire::trees`]): only the objects the
//! daemon lacks are sent. The feature is offered to trusted clients only
//! (Decision 42 (f)); without it, `AddToStore` is used. The test client for the feature and for
//! `conformance/bench/eval-upload/`; not something stock clients use.
//!
//! The walk follows `nix:src/libutil/archive.cc` `dumpPath` (regular files
//! with only the owner-executable bit, directories, symlinks); files are
//! hashed in parallel (BLAKE3, FastCDC chunks for files over 64 KiB, as
//! the daemon's ingest does), and the records of the objects the daemon
//! asks for are compressed in parallel.

use std::collections::{BTreeSet, HashMap};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ekabuild_core::content_address::ContentAddressMethod;
use ekabuild_core::{HashAlgo, StoreDir};
use ekabuild_wire::cas::ObjectKey;
use ekabuild_wire::client::{ClientError, WorkerClient, WorkerClientConfig};
use ekabuild_wire::daemon::{AddToStoreRequest, DumpFormat};
use ekabuild_wire::trees::{
    FileSource, LocalTree, RecordSource, TreeAddRequest, TreeAddResult, hash_file, upload_tree,
};
use ekabuild_wire::version::FEATURE_EKABUILD_TREES;
use ekacas::{BlobDigest, BlobIndex, Directory, Name, Node, SymlinkTarget};
use rayon::prelude::*;

use crate::error::{Error, Result};

/// What `ekabuild add-tree` adds.
#[derive(Debug)]
pub(crate) struct Options {
    pub(crate) socket: PathBuf,
    pub(crate) store_dir: StoreDir,
    pub(crate) path: PathBuf,
    pub(crate) name: Option<String>,
    pub(crate) method: ContentAddressMethod,
    pub(crate) algo: HashAlgo,
    pub(crate) json: bool,
}

/// A scanned file system object.
enum Entry {
    File { path: PathBuf, executable: bool },
    Link(Vec<u8>),
    Dir(Vec<(Vec<u8>, Entry)>),
}

fn scan(path: &Path, files: &mut Vec<PathBuf>) -> Result<Entry> {
    let ctx = |e: std::io::Error| Error::new(format!("reading '{}': {e}", path.display()));
    let meta = std::fs::symlink_metadata(path).map_err(ctx)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        let t = std::fs::read_link(path).map_err(ctx)?;
        Ok(Entry::Link(t.as_os_str().as_bytes().to_vec()))
    } else if ft.is_file() {
        files.push(path.to_path_buf());
        Ok(Entry::File {
            path: path.to_path_buf(),
            executable: meta.permissions().mode() & 0o100 != 0,
        })
    } else if ft.is_dir() {
        let mut names: Vec<(Vec<u8>, PathBuf)> = std::fs::read_dir(path)
            .map_err(ctx)?
            .map(|e| e.map(|e| (e.file_name().as_bytes().to_vec(), e.path())))
            .collect::<std::io::Result<_>>()
            .map_err(ctx)?;
        names.sort();
        let mut out = Vec::with_capacity(names.len());
        for (n, p) in names {
            out.push((n, scan(&p, files)?));
        }
        Ok(Entry::Dir(out))
    } else {
        Err(Error::new(format!(
            "'{}' has an unsupported file type",
            path.display()
        )))
    }
}

type Hashed = HashMap<PathBuf, (BlobDigest, u64, Option<BlobIndex>)>;

fn assemble(e: Entry, hashed: &mut Hashed, tree: &mut LocalTree) -> Result<Node> {
    Ok(match e {
        Entry::File { path, executable } => {
            let (digest, size, index) = hashed
                .remove(&path)
                .ok_or_else(|| Error::new("internal error: file not hashed"))?;
            tree.file(digest, size, index, executable, FileSource::Path(path))
        }
        Entry::Link(t) => Node::Symlink {
            target: SymlinkTarget::new(t)?,
        },
        Entry::Dir(entries) => {
            let mut dir = Directory::new();
            for (n, child) in entries {
                let node = assemble(child, hashed, tree)?;
                dir.insert(Name::new(n)?, node)?;
            }
            tree.directory(dir)
        }
    })
}

/// Describes the tree at `path` by its objects (files hashed in parallel).
pub(crate) fn walk(path: &Path) -> Result<(LocalTree, Node)> {
    let mut files = Vec::new();
    let entry = scan(path, &mut files)?;
    let mut hashed: Hashed = files
        .into_par_iter()
        .map(|p| {
            let data = std::fs::read(&p)
                .map_err(|e| Error::new(format!("reading '{}': {e}", p.display())))?;
            let (d, ix) = hash_file(&data);
            Ok((p, (d, data.len() as u64, ix)))
        })
        .collect::<Result<_>>()?;
    let mut tree = LocalTree::new();
    let root = assemble(entry, &mut hashed, &mut tree)?;
    Ok((tree, root))
}

/// Encodes records in parallel.
struct Parallel<'a>(&'a LocalTree);

impl RecordSource for Parallel<'_> {
    fn records(&self, keys: &[ObjectKey]) -> std::io::Result<Vec<Vec<u8>>> {
        keys.par_iter().map(|k| self.0.record(k)).collect()
    }
}

fn client_error(e: ClientError) -> Error {
    match e {
        ClientError::Remote(e) => Error::new(format!("daemon: {}", e.msg)),
        e => Error::new(e.to_string()),
    }
}

/// `ekabuild add-tree` without `ekabuild-trees-1`: the whole dump through
/// `AddToStore` (the file's bytes for `flat`, a NAR otherwise, as
/// `nix:src/libstore/daemon.cc` reads it from 1.25).
async fn add_to_store<R, W>(
    client: &mut WorkerClient<R, W>,
    o: &Options,
    abs: &Path,
    name: String,
    started: Instant,
) -> Result<String>
where
    R: tokio::io::AsyncRead + Unpin + Send,
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    let flat = o.method == ContentAddressMethod::Flat;
    let src = abs.to_path_buf();
    let dump = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        if flat {
            std::fs::read(&src).map_err(|e| Error::new(format!("reading '{}': {e}", src.display())))
        } else {
            ekabuild_nar::dump_path(&src, Vec::new())
                .map_err(|e| Error::new(format!("dumping '{}': {e}", src.display())))
        }
    })
    .await
    .map_err(|e| Error::new(format!("internal error: {e}")))??;
    let req = AddToStoreRequest {
        name,
        method: o.method,
        hash_algo: o.algo,
        references: BTreeSet::new(),
        repair: false,
        provenance: None,
        dump: if flat {
            DumpFormat::Flat
        } else {
            DumpFormat::Nar
        },
    };
    let info = client
        .add_to_store(req, &dump)
        .await
        .map_err(client_error)?;
    if o.json {
        let v = serde_json::json!({
            "path": o.store_dir.display(&info.path),
            "fallback": "AddToStore",
            "request_bytes": dump.len(),
            "total_s": started.elapsed().as_secs_f64(),
        });
        eprintln!("{v}");
    }
    Ok(format!("{}\n", o.store_dir.display(&info.path)))
}

/// Runs `ekabuild add-tree`: prints the store path (and with `json`, a
/// line of statistics on stderr).
pub(crate) async fn run(o: Options) -> Result<String> {
    let started = Instant::now();
    let abs = std::path::absolute(&o.path)?;
    let name = match &o.name {
        Some(n) => n.clone(),
        None => abs
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| Error::new("cannot name a path without a file name; use --name"))?,
    };
    let mut cfg = WorkerClientConfig::new(o.store_dir.clone());
    cfg.version = cfg.version.with_features([FEATURE_EKABUILD_TREES]);
    let mut client = WorkerClient::connect_unix(&o.socket, cfg)
        .await
        .map_err(client_error)?;
    if !client.has_trees() {
        // Not offered (not an ekabuildd with `experimental-features =
        // ekabuild-trees`, or an untrusted client: Decision 42 (f)):
        // plain `AddToStore`, which gives the same path.
        return add_to_store(&mut client, &o, &abs, name, started).await;
    }
    let walk_path = abs.clone();
    let (tree, root) = tokio::task::spawn_blocking(move || walk(&walk_path))
        .await
        .map_err(|e| Error::new(format!("internal error: {e}")))??;
    let walked = started.elapsed();
    let req = TreeAddRequest {
        name,
        method: o.method,
        algo: o.algo,
        root,
        references: BTreeSet::new(),
    };
    let up = Instant::now();
    let (res, stats) = upload_tree(&mut client, &tree, &Parallel(&tree), req)
        .await
        .map_err(client_error)?;
    let uploaded = up.elapsed();
    let path = match res {
        TreeAddResult::Valid { path, .. } => path,
        TreeAddResult::Missing(k) => {
            return Err(Error::new(format!(
                "the daemon still lacks {} objects after sending them",
                k.len()
            )));
        }
        TreeAddResult::Failed(e) => return Err(Error::new(format!("daemon: {e}"))),
    };
    if o.json {
        let (dirs, files, chunks) = tree.counts();
        let v = serde_json::json!({
            "path": o.store_dir.display(&path),
            "dirs": dirs, "files": files, "chunks": chunks,
            "rounds": stats.rounds,
            "keys_asked": stats.keys_asked,
            "objects_sent": stats.objects_sent,
            "dirs_sent": stats.dirs_sent,
            "record_bytes": stats.record_bytes,
            "request_bytes": stats.request_bytes,
            "adds": stats.adds,
            "walk_s": walked.as_secs_f64(),
            "upload_s": uploaded.as_secs_f64(),
            "total_s": started.elapsed().as_secs_f64(),
        });
        eprintln!("{v}");
    }
    Ok(format!("{}\n", o.store_dir.display(&path)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn walk_matches_the_object_model() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t");
        std::fs::create_dir_all(p.join("sub")).unwrap();
        std::fs::write(p.join("a"), b"x").unwrap();
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(p.join("sub/big"), &big).unwrap();
        std::fs::set_permissions(p.join("a"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("a", p.join("l")).unwrap();
        let (tree, root) = walk(&p).unwrap();
        assert_eq!(tree.counts().0, 2);
        let Node::Directory { size, .. } = root else {
            panic!()
        };
        assert_eq!(size, 4);
        // Every object the tree names can be encoded, chunks read back
        // from the file by offset.
        let k = ekabuild_wire::trees::node_key(&root).unwrap();
        assert!(Parallel(&tree).records(&[k]).is_ok());
    }
}
