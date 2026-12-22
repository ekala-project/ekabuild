//! narHash/narSize tee.

use std::io::{self, Read, Write};

use ekabuild_core::hash::{Hash, HashAlgo};
use sha2::{Digest, Sha256};

/// Wraps a reader or writer and hashes every byte that passes through it:
/// SHA-256 and byte count, i.e. a store path's `narHash` and `narSize`.
///
/// As a reader, only bytes actually returned to the caller are counted, so
/// with [`crate::NarReader`] (which never reads past the root node) the result
/// covers exactly the NAR.
#[derive(Debug)]
pub struct NarHasher<T> {
    inner: T,
    hasher: Sha256,
    size: u64,
}

impl<T> NarHasher<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            size: 0,
        }
    }

    /// Bytes seen so far.
    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// The hash and size of everything seen so far, without consuming.
    pub fn current(&self) -> (Hash, u64) {
        (to_hash(self.hasher.clone()), self.size)
    }

    /// Consume the tee: the inner value, the SHA-256 and the byte count.
    pub fn finish(self) -> (T, Hash, u64) {
        (self.inner, to_hash(self.hasher), self.size)
    }

    fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
        self.size += data.len() as u64;
    }
}

fn to_hash(hasher: Sha256) -> Hash {
    let digest = hasher.finalize();
    match Hash::from_digest(HashAlgo::Sha256, digest.as_slice()) {
        Some(h) => h,
        // SHA-256 always produces `HashAlgo::Sha256.size()` bytes.
        None => unreachable!("SHA-256 digest has the wrong length"),
    }
}

impl<R: Read> Read for NarHasher<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.update(&buf[..n]);
        Ok(n)
    }
}

impl<W: Write> Write for NarHasher<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
