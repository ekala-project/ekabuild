//! ekabuild's private CAS operations between ekabuildd peers
//! (`docs/m5-design.md` §2.4): the bodies of the `ekabuild-cas-1` opcodes.
//!
//! Negotiated as the worker feature
//! [`FEATURE_EKABUILD_CAS`](crate::version::FEATURE_EKABUILD_CAS) (1.38
//! feature sets; a stock daemon never advertises it, a C++ client never
//! offers it). Each operation sends no arguments after its opcode; its
//! request body follows as a **framed stream** (as `AddMultipleToStore`'s
//! payload), and its response body is a framed stream after `STDERR_LAST`.
//! Errors are ordinary recoverable `STDERR_ERROR`s. Only trusted clients may
//! use them.
//!
//! Bodies use a private, versioned-by-feature encoding: `u64` little-endian
//! integers, byte strings as a `u64` length then the bytes (no padding),
//! store paths as their base names, and object keys as 33 bytes (the
//! object kind, then its BLAKE3 digest; `ekacas::pack::ObjectKind`, the
//! same keys as M4's `cas/v1/push/missing`).
//!
//! | Op | Request | Response |
//! |---|---|---|
//! | [`CasMissing`](Op::CasMissing) | keys | the keys the store lacks (committed or pending objects count as present) |
//! | [`CasPushPack`](Op::CasPushPack) | a published pack (`ekacas::pack`, the M4 wire pack) | `u64` records newly stored |
//! | [`CasAdoptPaths`](Op::CasAdoptPaths) | `ekm.v1` manifests, references first | per path: name, error or none |
//! | [`CasManifests`](Op::CasManifests) | paths | per valid path: name, `ekm.v1` manifest (with `CASSig`s and signatures), its object keys |
//! | [`CasFetch`](Op::CasFetch) | keys | a published pack of those objects |
//! | [`InventorySince`](Op::InventorySince) | epoch, seq | epoch, seq, full flag, added paths, removed paths |

use ekabuild_core::StorePath;

use crate::error::{Result, WireError};
use crate::worker::Op;

/// An object key: the object kind (`1` chunk, `2` directory, `3` blob
/// index), then its 32-byte BLAKE3 digest.
pub type ObjectKey = [u8; 33];

/// Largest request body a server reads into memory (a pushed pack is at
/// most this; the client splits larger transfers).
pub const MAX_REQUEST: u64 = 256 << 20;
/// Largest response body a client reads into memory.
pub const MAX_RESPONSE: u64 = 1 << 30;
/// Target size of one pushed or fetched pack.
pub const PACK_TARGET: u64 = 64 << 20;

/// The private operations, in opcode order.
pub const OPS: [Op; 6] = [
    Op::CasMissing,
    Op::CasPushPack,
    Op::CasAdoptPaths,
    Op::CasManifests,
    Op::CasFetch,
    Op::InventorySince,
];

/// Builds a body.
#[derive(Debug, Default, Clone)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u64(&mut self, n: u64) -> &mut Self {
        self.0.extend_from_slice(&n.to_le_bytes());
        self
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }

    pub fn path(&mut self, p: &StorePath) -> &mut Self {
        self.bytes(p.base_name().as_bytes())
    }

    pub fn paths<'a>(&mut self, ps: impl ExactSizeIterator<Item = &'a StorePath>) -> &mut Self {
        self.u64(ps.len() as u64);
        for p in ps {
            self.path(p);
        }
        self
    }

    pub fn keys(&mut self, keys: &[ObjectKey]) -> &mut Self {
        self.u64(keys.len() as u64);
        for k in keys {
            self.0.extend_from_slice(k);
        }
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

/// Reads a body; every count is checked against what is left before it
/// drives an allocation.
#[derive(Debug, Clone)]
pub struct Reader<'a>(&'a [u8]);

fn bad(what: &str) -> WireError {
    WireError::NotSupported(format!("malformed ekabuild CAS body: {what}"))
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self(b)
    }

    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad(what));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8, "truncated integer")?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    /// A count of items of at least `min` bytes each.
    fn count(&mut self, min: usize) -> Result<usize> {
        let n = self.u64()?;
        if n > (self.0.len() / min.max(1)) as u64 {
            return Err(bad("count larger than the body"));
        }
        Ok(n as usize)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| bad("length"))?;
        self.take(n, "truncated bytes")
    }

    pub fn path(&mut self) -> Result<StorePath> {
        let b = self.bytes()?;
        let s = std::str::from_utf8(b).map_err(|_| bad("store path"))?;
        Ok(StorePath::from_base_name(s)?)
    }

    pub fn paths(&mut self) -> Result<Vec<StorePath>> {
        let n = self.count(8)?;
        (0..n).map(|_| self.path()).collect()
    }

    pub fn keys(&mut self) -> Result<Vec<ObjectKey>> {
        let n = self.count(33)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let mut k = [0u8; 33];
            k.copy_from_slice(self.take(33, "truncated key")?);
            out.push(k);
        }
        Ok(out)
    }

    /// The rest of the body.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    /// Fails unless the body was read to its end.
    pub fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes(self.0.len()))
        }
    }
}

/// One path of a `CasManifests` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathManifestBody {
    pub path: StorePath,
    /// The encoded `ekm.v1` manifest (empty layout).
    pub manifest: Vec<u8>,
    /// Every object of its tree (directories, blob indexes, chunks),
    /// sorted and unique.
    pub keys: Vec<ObjectKey>,
}

/// `CasManifests` response.
pub fn encode_manifests(ms: &[PathManifestBody]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(ms.len() as u64);
    for m in ms {
        w.path(&m.path).bytes(&m.manifest).keys(&m.keys);
    }
    w.finish()
}

/// `CasManifests` response.
pub fn decode_manifests(b: &[u8]) -> Result<Vec<PathManifestBody>> {
    let mut r = Reader::new(b);
    let n = r.count(24)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(PathManifestBody {
            path: r.path()?,
            manifest: r.bytes()?.to_vec(),
            keys: r.keys()?,
        });
    }
    r.end()?;
    Ok(out)
}

/// `CasAdoptPaths` request: encoded manifests, references first.
pub fn encode_adopt(manifests: &[Vec<u8>]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(manifests.len() as u64);
    for m in manifests {
        w.bytes(m);
    }
    w.finish()
}

/// `CasAdoptPaths` request.
pub fn decode_adopt(b: &[u8]) -> Result<Vec<&[u8]>> {
    let mut r = Reader::new(b);
    let n = r.count(8)?;
    let out = (0..n).map(|_| r.bytes()).collect::<Result<Vec<_>>>()?;
    r.end()?;
    Ok(out)
}

/// `CasAdoptPaths` response: per path, `None` if it is valid now.
pub fn encode_adopted(rs: &[(StorePath, Option<String>)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(rs.len() as u64);
    for (p, e) in rs {
        w.path(p);
        match e {
            None => w.u64(0),
            Some(e) => w.u64(1).bytes(e.as_bytes()),
        };
    }
    w.finish()
}

/// `CasAdoptPaths` response.
pub fn decode_adopted(b: &[u8]) -> Result<Vec<(StorePath, Option<String>)>> {
    let mut r = Reader::new(b);
    let n = r.count(16)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let p = r.path()?;
        let e = match r.u64()? {
            0 => None,
            1 => Some(String::from_utf8_lossy(r.bytes()?).into_owned()),
            _ => return Err(bad("adopt result tag")),
        };
        out.push((p, e));
    }
    r.end()?;
    Ok(out)
}

/// `InventorySince` response: what changed among the remote's valid paths
/// since `(epoch, seq)`, or, when the remote cannot say (another epoch, or
/// the journal no longer reaches back that far), every valid path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InventoryDelta {
    /// The remote journal's epoch (random; a new one means the journal
    /// was reset).
    pub epoch: u64,
    /// The last journal entry this answer includes: ask from here next.
    pub seq: u64,
    /// `added` is the whole set of valid paths, and `removed` empty.
    pub full: bool,
    pub added: Vec<StorePath>,
    pub removed: Vec<StorePath>,
}

impl InventoryDelta {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.epoch)
            .u64(self.seq)
            .u64(u64::from(self.full))
            .paths(self.added.iter())
            .paths(self.removed.iter());
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let d = Self {
            epoch: r.u64()?,
            seq: r.u64()?,
            full: r.u64()? != 0,
            added: r.paths()?,
            removed: r.paths()?,
        };
        r.end()?;
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn p(n: &str) -> StorePath {
        StorePath::from_base_name(&format!("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-{n}")).unwrap()
    }

    #[test]
    fn round_trips() {
        let ms = vec![PathManifestBody {
            path: p("a"),
            manifest: b"EKM".to_vec(),
            keys: vec![[1; 33], [2; 33]],
        }];
        assert_eq!(decode_manifests(&encode_manifests(&ms)).unwrap(), ms);
        let ad = vec![(p("a"), None), (p("b"), Some("no".into()))];
        assert_eq!(decode_adopted(&encode_adopted(&ad)).unwrap(), ad);
        let req = encode_adopt(&[b"x".to_vec(), b"yz".to_vec()]);
        assert_eq!(decode_adopt(&req).unwrap(), vec![&b"x"[..], &b"yz"[..]]);
        let d = InventoryDelta {
            epoch: 7,
            seq: 9,
            full: true,
            added: vec![p("a")],
            removed: vec![p("b")],
        };
        assert_eq!(InventoryDelta::decode(&d.encode()).unwrap(), d);
    }

    #[test]
    fn rejects_bad_counts_and_trailing_bytes() {
        let mut w = Writer::new();
        w.u64(u64::MAX);
        assert!(decode_manifests(&w.finish()).is_err());
        let mut b = InventoryDelta::default().encode();
        b.push(0);
        assert!(InventoryDelta::decode(&b).is_err());
        assert!(Reader::new(&[1, 2]).keys().is_err());
    }
}
