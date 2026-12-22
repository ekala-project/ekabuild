//! NAR rendering: [`Store::write_nar`].

use std::io::{self, BufWriter, Write};

use ekabuild_core::StorePath;
use ekabuild_nar::{NarHasher, NarWriter};
use ekacas::Node;

use crate::error::{NarDigest, StoreError};
use crate::store::Store;

impl Store {
    /// Writes the NAR of `path` into `out` and returns `out`.
    ///
    /// Walks the CAS tree from the path's root node with [`NarWriter`] and
    /// streams file contents through
    /// [`ObjectStore::read_file`](crate::objects::ObjectStore::read_file),
    /// so every chunk and every whole blob is verified as it is read. The
    /// output is byte-identical to the NAR that was ingested.
    pub fn write_nar<W: Write>(&self, path: &StorePath, out: W) -> Result<W, StoreError> {
        let root = self
            .root_node(path)?
            .ok_or_else(|| StoreError::NoContent(path.to_string()))?;
        self.write_nar_node(&root, out)
    }

    /// Writes the NAR of the tree rooted at `root` into `out`.
    pub fn write_nar_node<W: Write>(&self, root: &Node, out: W) -> Result<W, StoreError> {
        let mut w = NarWriter::new(out)?;
        self.emit(&mut w, root)?;
        Ok(w.finish()?)
    }

    /// The narHash/narSize of `path` as rendered from the CAS.
    pub fn nar_digest(&self, path: &StorePath) -> Result<NarDigest, StoreError> {
        let sink = BufWriter::with_capacity(256 * 1024, NarHasher::new(io::sink()));
        let sink = self.write_nar(path, sink)?;
        let hasher = sink
            .into_inner()
            .map_err(|e| StoreError::io("hash", path.base_name())(e.into_error()))?;
        let (_, hash, size) = hasher.finish();
        Ok(NarDigest { hash, size })
    }

    fn emit<W: Write>(&self, w: &mut NarWriter<W>, node: &Node) -> Result<(), StoreError> {
        match node {
            Node::File {
                digest,
                size,
                executable,
            } => {
                let mut r = self.objects().read_file(*digest)?;
                if r.size() != *size {
                    return Err(StoreError::Other(format!(
                        "file {digest}: node says {size} bytes, stored blob has {}",
                        r.size()
                    )));
                }
                w.file(*executable, *size)?;
                io::copy(&mut r, w).map_err(|e| StoreError::io("render", digest.to_string())(e))?;
            }
            Node::Symlink { target } => w.symlink(target.as_bytes())?,
            Node::Directory { digest, size } => {
                let dir = self.objects().get_directory(*digest)?;
                if dir.size() != *size {
                    return Err(StoreError::Other(format!(
                        "directory {digest}: node says size {size}, object has {}",
                        dir.size()
                    )));
                }
                w.directory()?;
                for (name, child) in dir.iter() {
                    w.entry(name.as_bytes())?;
                    self.emit(w, child)?;
                }
                w.end_directory()?;
            }
        }
        Ok(())
    }
}
