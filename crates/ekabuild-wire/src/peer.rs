//! The `ekabuild-peer-1` operations between ekabuildd peers
//! (`docs/m6-design.md` §2.3, M6 WP4): bodies of `PeerHello`, `Ping` and
//! `InventoryWatch`.
//!
//! Negotiated as the worker feature
//! [`FEATURE_EKABUILD_PEER`](crate::version::FEATURE_EKABUILD_PEER), framed
//! exactly as the `ekabuild-cas-1` operations ([`crate::cas`]): no
//! arguments after the opcode, a framed request body, a framed response
//! body after `STDERR_LAST`, the same integer and string encoding.
//!
//! | Op | Request | Response |
//! |---|---|---|
//! | [`PeerHello`](crate::worker::Op::PeerHello) | the caller's [`NodeInfo`] | the daemon's [`NodeInfo`], with the roles the caller holds there |
//! | [`Ping`](crate::worker::Op::Ping) | empty | [`PeerLoad`] |
//! | [`InventoryWatch`](crate::worker::Op::InventoryWatch) | [`WatchRequest`] | a record stream after `STDERR_LAST`, **open-ended**: one [`InventoryDelta`] per record entry |
//!
//! # `InventoryWatch` (§4.3)
//!
//! The push replacement for `InventorySince` polling. The first entry
//! answers `(epoch, seq)` as `InventorySince` would: a delta if the
//! daemon's journal still reaches back there in the same epoch, otherwise
//! a full snapshot (`full`). Each later entry is a delta from the previous
//! one's `seq`, sent as soon as the journal moves; with nothing to report
//! the daemon sends a heartbeat (an empty delta at the same `seq`) every
//! [`WATCH_HEARTBEAT`]. The stream ends only when either side closes the
//! session, so the session is dedicated to it (on iroh, one stream; the
//! design's server-opened unidirectional stream is a bidirectional stream
//! opened by the watcher, which works over every transport). A watcher
//! resumes after a lost session by sending the last `(epoch, seq)` it
//! applied. `samples` (M6c chunk samples) must be false for now.

use std::time::Duration;

use crate::cas::{InventoryDelta, Reader, Writer};
use crate::error::{Result, WireError};

/// With nothing to report, a watch sends an empty delta this often (so
/// a dead watcher is noticed by a failed write).
pub const WATCH_HEARTBEAT: Duration = Duration::from_secs(10);

/// The chunk sample divisor `k` (`docs/m6-design.md` §5): fixed.
pub const SAMPLE_DIVISOR: u64 = 64;

fn bad(what: &str) -> WireError {
    WireError::NotSupported(format!("malformed ekabuild peer body: {what}"))
}

fn put_strings(w: &mut Writer, ss: &[String]) {
    w.u64(ss.len() as u64);
    for s in ss {
        w.bytes(s.as_bytes());
    }
}

fn get_string(r: &mut Reader<'_>) -> Result<String> {
    String::from_utf8(r.bytes()?.to_vec()).map_err(|_| bad("string"))
}

fn get_strings(r: &mut Reader<'_>) -> Result<Vec<String>> {
    let n = r.u64()?;
    // Every string is at least its 8-byte length.
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(get_string(r)?);
    }
    Ok(out)
}

/// What a node says about itself in `PeerHello` (§2.3). Informational:
/// nothing here is trusted (key names in particular never feed the import
/// rule, §2.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeInfo {
    /// The daemon's version (`ekabuildd x.y.z`).
    pub version: String,
    /// `system` and `extra-platforms`.
    pub systems: Vec<String>,
    /// `system-features`.
    pub features: Vec<String>,
    /// Features every job here must require (none for ekabuildd today).
    pub mandatory_features: Vec<String>,
    pub cores: u64,
    /// Physical memory, bytes.
    pub memory: u64,
    /// FastCDC chunker parameters `(min, avg, max)`, bytes.
    pub chunker: (u64, u64, u64),
    /// Chunk sample divisor `k` ([`SAMPLE_DIVISOR`]).
    pub sample_divisor: u64,
    /// The logical store directory.
    pub store_dir: String,
    /// Names of the keys the node signs outputs with.
    pub signing_keys: Vec<String>,
    /// Names of the keys in its `trusted-public-keys`.
    pub trusted_keys: Vec<String>,
    /// In a response: the roles the caller holds on this node
    /// (`peer-allow`), or `trusted` for a trusted (non-peer) session. Empty
    /// in a request.
    pub roles: Vec<String>,
}

impl NodeInfo {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(self.version.as_bytes());
        put_strings(&mut w, &self.systems);
        put_strings(&mut w, &self.features);
        put_strings(&mut w, &self.mandatory_features);
        w.u64(self.cores)
            .u64(self.memory)
            .u64(self.chunker.0)
            .u64(self.chunker.1)
            .u64(self.chunker.2)
            .u64(self.sample_divisor)
            .bytes(self.store_dir.as_bytes());
        put_strings(&mut w, &self.signing_keys);
        put_strings(&mut w, &self.trusted_keys);
        put_strings(&mut w, &self.roles);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let n = Self {
            version: get_string(&mut r)?,
            systems: get_strings(&mut r)?,
            features: get_strings(&mut r)?,
            mandatory_features: get_strings(&mut r)?,
            cores: r.u64()?,
            memory: r.u64()?,
            chunker: (r.u64()?, r.u64()?, r.u64()?),
            sample_divisor: r.u64()?,
            store_dir: get_string(&mut r)?,
            signing_keys: get_strings(&mut r)?,
            trusted_keys: get_strings(&mut r)?,
            roles: get_strings(&mut r)?,
        };
        r.end()?;
        Ok(n)
    }

    /// Whether the response grants `role` (or the session is trusted).
    pub fn grants(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role || r == "trusted")
    }
}

/// A daemon's load (`Ping`, §2.3; feeds the cost model's `W`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerLoad {
    pub slots_free: u64,
    pub slots_total: u64,
    /// Builds holding a slot.
    pub running: u64,
    /// Builds waiting for a slot.
    pub queued: u64,
    /// PSI `some avg10` for cpu, memory and io, in hundredths of a
    /// percent (`/proc/pressure/*`; 0 where unavailable).
    pub psi_cpu: u64,
    pub psi_mem: u64,
    pub psi_io: u64,
    /// Free bytes on the store's and the build directory's file systems.
    pub free_store: u64,
    pub free_build: u64,
    /// CAS transfers being served now.
    pub transfers: u64,
}

impl PeerLoad {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        for v in [
            self.slots_free,
            self.slots_total,
            self.running,
            self.queued,
            self.psi_cpu,
            self.psi_mem,
            self.psi_io,
            self.free_store,
            self.free_build,
            self.transfers,
        ] {
            w.u64(v);
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let l = Self {
            slots_free: r.u64()?,
            slots_total: r.u64()?,
            running: r.u64()?,
            queued: r.u64()?,
            psi_cpu: r.u64()?,
            psi_mem: r.u64()?,
            psi_io: r.u64()?,
            free_store: r.u64()?,
            free_build: r.u64()?,
            transfers: r.u64()?,
        };
        r.end()?;
        Ok(l)
    }
}

/// `InventoryWatch` request: where the watcher is, and whether it wants
/// chunk samples (M6c; must be false).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchRequest {
    pub epoch: u64,
    pub seq: u64,
    pub samples: bool,
}

impl WatchRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.epoch).u64(self.seq).u64(u64::from(self.samples));
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let q = Self {
            epoch: r.u64()?,
            seq: r.u64()?,
            samples: match r.u64()? {
                0 => false,
                1 => true,
                _ => return Err(bad("samples flag")),
            },
        };
        r.end()?;
        Ok(q)
    }
}

/// One `InventoryWatch` entry (the content of a record entry).
pub fn decode_watch_entry(record: &[u8]) -> Result<InventoryDelta> {
    InventoryDelta::decode(record)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn round_trips() {
        let n = NodeInfo {
            version: "ekabuildd 0.1.0".into(),
            systems: vec!["x86_64-linux".into(), "i686-linux".into()],
            features: vec!["kvm".into()],
            mandatory_features: vec![],
            cores: 8,
            memory: 16 << 30,
            chunker: (4096, 16384, 65536),
            sample_divisor: SAMPLE_DIVISOR,
            store_dir: "/nix/store".into(),
            signing_keys: vec!["b-1".into()],
            trusted_keys: vec!["home-1".into(), "cache.nixos.org-1".into()],
            roles: vec!["build".into(), "serve".into()],
        };
        assert_eq!(NodeInfo::decode(&n.encode()).unwrap(), n);
        assert!(n.grants("serve") && !n.grants("orchestrate"));
        let l = PeerLoad {
            slots_free: 1,
            slots_total: 4,
            running: 3,
            queued: 7,
            psi_cpu: 1250,
            free_store: 1 << 40,
            ..PeerLoad::default()
        };
        assert_eq!(PeerLoad::decode(&l.encode()).unwrap(), l);
        let q = WatchRequest {
            epoch: 9,
            seq: 42,
            samples: false,
        };
        assert_eq!(WatchRequest::decode(&q.encode()).unwrap(), q);
        let mut bad = q.encode();
        bad[16] = 2;
        assert!(WatchRequest::decode(&bad).is_err());
        assert!(NodeInfo::decode(&n.encode()[..20]).is_err());
        let mut long = l.encode();
        long.push(0);
        assert!(PeerLoad::decode(&long).is_err());
    }
}
