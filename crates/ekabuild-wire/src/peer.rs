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
//! | [`PeerGrant`](crate::worker::Op::PeerGrant) | a [`SignedGrant`] | empty: the session may now read the granted paths and their objects |
//! | [`PeerFetch`](crate::worker::Op::PeerFetch) | [`PeerFetchRequest`] | [`PeerFetchReport`] |
//!
//! Under [`FEATURE_EKABUILD_RESERVE`](crate::version::FEATURE_EKABUILD_RESERVE)
//! (`docs/m7-design.md` §5.2, M7d), same framing:
//!
//! | Op | Request | Response |
//! |---|---|---|
//! | [`ReserveSlot`](crate::worker::Op::ReserveSlot) | [`ReserveRequest`] | [`ReserveAnswer`] |
//! | [`ReserveCancel`](crate::worker::Op::ReserveCancel) | [`ReserveToken`] | `u64` 1 if it existed |
//! | [`ReserveStatus`](crate::worker::Op::ReserveStatus) | [`ReserveStatusRequest`] | [`ReserveStatusReport`] |
//! | [`ReserveBind`](crate::worker::Op::ReserveBind) | [`ReserveToken`] | [`ReserveAnswer`]: `Bound`, `Queued` (bound when granted), or `Refused` |
//!
//! `ReserveBind` binds the **session's next build** (`BuildDerivation`,
//! `BuildPathsWithResults`, `BuildPaths`) to a reservation: the worker
//! protocol's `BuildDerivation` has no room for a token, so the token
//! rides on the session the build is sent on. Bound while granted, it
//! answers `Bound`; bound while queued, it answers `Queued` and the build
//! starts when the reservation is granted, with no round trip in between
//! (the build waits on the builder, keeping the reservation alive). Late
//! binding across several builders binds only on a grant.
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
//! applied.
//!
//! With `samples` (M6c, §5) each entry is a [`WatchEntry`]: the delta
//! followed by a [`SampleDelta`] (`±samples`, and the sampled chunk
//! digests of the `+paths`). The first entry carries the whole sample.

//!
//! # Grants and direct fetches (§4.2, M6 WP5)
//!
//! An orchestrator lets peer *e* (the subject) read some paths from peer
//! *e'* (the source) with a [`Grant`] signed by its node key. It sends *e*
//! `PeerFetch` with the grant, *e'*'s address and the paths' fingerprints
//! (path, narHash, narSize, references) with the orchestrator's
//! countersignatures ([`FetchItem`]). *e* dials *e'*, presents the grant
//! (`PeerGrant`), reads the manifests and objects (`CasManifests`,
//! `CasFetchStream`), and adopts the paths locally with the
//! countersignatures added; it answers with a per-path [`FetchStatus`]
//! and the bytes and time it took (the orchestrator's per-pair
//! throughput). Signing and checking grants is the caller's (the wire
//! crate has no keys): [`Grant::message`] is what is signed.

use std::collections::BTreeSet;
use std::time::Duration;

use ekabuild_core::{Hash, HashFormat, Signature, StorePath};

use crate::cas::{InventoryDelta, Reader, Writer};
use crate::error::{Result, WireError};

/// With nothing to report, a watch sends an empty delta this often (so
/// a dead watcher is noticed by a failed write).
pub const WATCH_HEARTBEAT: Duration = Duration::from_secs(10);

/// A `PeerHello` role a lender gives a lease session: it may watch the
/// inventory of its lease set (`InventoryWatch`, filtered), without the
/// `serve` role (concern 179 (c)).
pub const ROLE_LEASE_INVENTORY: &str = "lease-inventory";

/// The chunk sample divisor `k` (`docs/m6-design.md` §5): fixed
/// ([`ekacas::Digest::is_sampled`]).
pub const SAMPLE_DIVISOR: u64 = ekacas::SAMPLE_DIVISOR;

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
/// chunk samples (M6c, [`SampleDelta`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchRequest {
    pub epoch: u64,
    pub seq: u64,
    pub samples: bool,
    /// With `ekabuild-cas-sync-1`: every entry carries the root of each
    /// added path ([`InventoryDelta::roots`]). Encoded as a fourth `u64`
    /// only when set, so a watch without it is unchanged.
    pub roots: bool,
}

impl WatchRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.epoch).u64(self.seq).u64(u64::from(self.samples));
        if self.roots {
            w.u64(1);
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let flag = |r: &mut Reader<'_>, what: &str| match r.u64()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad(what)),
        };
        let epoch = r.u64()?;
        let seq = r.u64()?;
        let samples = flag(&mut r, "samples flag")?;
        let roots = if r.clone().end().is_ok() {
            false
        } else {
            match r.u64()? {
                1 => true,
                _ => return Err(bad("roots flag")),
            }
        };
        r.end()?;
        Ok(Self {
            epoch,
            seq,
            samples,
            roots,
        })
    }
}

/// One `InventoryWatch` entry (the content of a record entry) of a watch
/// without samples.
pub fn decode_watch_entry(record: &[u8]) -> Result<InventoryDelta> {
    InventoryDelta::decode(record)
}

/// One sampled chunk: its digest and its stored (compressed) size on the
/// sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sample {
    pub digest: [u8; 32],
    pub stored_len: u64,
}

/// The chunk samples of one `InventoryWatch` entry (M6c,
/// `docs/m6-design.md` §4.3, §5), when the watch asked for them.
///
/// - `added`/`removed` (`±samples`): changes of the sender's store-wide
///   sample (every sampled chunk object it holds, [`SAMPLE_DIVISOR`]);
///   with `full`, `added` is the whole sample and `removed` empty. The
///   first entry of a watch is always `full` (sample positions are not
///   part of the request).
/// - `paths`: the sampled chunk digests (`K_p`) of paths in the entry's
///   `+paths` (on a snapshot, of every valid path), each a subset of the
///   sample.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SampleDelta {
    pub full: bool,
    pub added: Vec<Sample>,
    pub removed: Vec<[u8; 32]>,
    pub paths: Vec<(StorePath, Vec<[u8; 32]>)>,
}

impl SampleDelta {
    pub fn is_empty(&self) -> bool {
        !self.full && self.added.is_empty() && self.removed.is_empty() && self.paths.is_empty()
    }
}

/// One `InventoryWatch` entry: the inventory delta and, for a watch with
/// `samples`, the chunk samples. Without samples it is encoded exactly as
/// an [`InventoryDelta`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchEntry {
    pub inventory: InventoryDelta,
    pub samples: Option<SampleDelta>,
    /// The watch asked for roots: the entry ends with the roots section of
    /// [`InventoryDelta::encode_with`], after the samples.
    pub roots: bool,
}

fn digests(b: &[u8]) -> Result<Vec<[u8; 32]>> {
    let (ds, rest) = b.as_chunks::<32>();
    if !rest.is_empty() {
        return Err(bad("sample digests"));
    }
    Ok(ds.to_vec())
}

impl WatchEntry {
    pub fn encode(&self) -> Vec<u8> {
        let i = &self.inventory;
        let mut w = Writer::new();
        w.u64(i.epoch)
            .u64(i.seq)
            .u64(u64::from(i.full))
            .paths(i.added.iter())
            .paths(i.removed.iter());
        if let Some(s) = &self.samples {
            let mut added = Vec::with_capacity(s.added.len() * 40);
            for a in &s.added {
                added.extend_from_slice(&a.digest);
                added.extend_from_slice(&a.stored_len.to_le_bytes());
            }
            w.u64(u64::from(s.full))
                .bytes(&added)
                .bytes(&s.removed.concat())
                .paths(s.paths.iter().map(|(p, _)| p));
            for (_, ks) in &s.paths {
                w.bytes(&ks.concat());
            }
        }
        if self.roots {
            crate::cas::write_roots(&mut w, &i.added, &i.roots);
        }
        w.finish()
    }

    /// Decodes an entry of a watch that asked for samples (`samples`) or
    /// not.
    pub fn decode(b: &[u8], samples: bool) -> Result<Self> {
        Self::decode_with(b, samples, false)
    }

    /// Decodes an entry of a watch that asked for samples and roots, or
    /// not.
    pub fn decode_with(b: &[u8], samples: bool, roots: bool) -> Result<Self> {
        if !samples {
            return Ok(Self {
                inventory: InventoryDelta::decode_with(b, roots)?,
                samples: None,
                roots,
            });
        }
        let mut r = Reader::new(b);
        let mut inventory = InventoryDelta {
            epoch: r.u64()?,
            seq: r.u64()?,
            full: r.u64()? != 0,
            added: r.paths()?,
            removed: r.paths()?,
            roots: Vec::new(),
        };
        let full = match r.u64()? {
            0 => false,
            1 => true,
            _ => return Err(bad("samples full flag")),
        };
        let raw = r.bytes()?;
        let (recs, rest) = raw.as_chunks::<40>();
        if !rest.is_empty() {
            return Err(bad("added samples"));
        }
        let added = recs
            .iter()
            .map(|c| {
                let mut digest = [0u8; 32];
                digest.copy_from_slice(&c[..32]);
                let mut n = [0u8; 8];
                n.copy_from_slice(&c[32..]);
                Sample {
                    digest,
                    stored_len: u64::from_le_bytes(n),
                }
            })
            .collect();
        let removed = digests(r.bytes()?)?;
        let ps = r.paths()?;
        let mut paths = Vec::with_capacity(ps.len());
        for p in ps {
            paths.push((p, digests(r.bytes()?)?));
        }
        if roots {
            inventory.roots = crate::cas::read_roots(&mut r, inventory.added.len())?;
        }
        r.end()?;
        Ok(Self {
            inventory,
            roots,
            samples: Some(SampleDelta {
                full,
                added,
                removed,
                paths,
            }),
        })
    }
}

/// A grant's longest life (`docs/m6-design.md` §4.2: expiry ≤ 1 h).
pub const GRANT_MAX_TTL: Duration = Duration::from_secs(3600);

/// The clock skew a grant's expiry tolerates (§8.1).
pub const GRANT_SKEW: Duration = Duration::from_secs(300);

/// What [`Grant::message`] starts with, so that a grant signature can never
/// be mistaken for any other signature by a node key.
const GRANT_DOMAIN: &[u8] = b"ekabuild-grant-1\0";

fn get_key(r: &mut Reader<'_>, what: &str) -> Result<[u8; 32]> {
    r.bytes()?.try_into().map_err(|_| bad(what))
}

/// An orchestrator's permission for `subject` to read `paths` from
/// `source` (`docs/m6-design.md` §4.2). Node ids are ed25519 public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The orchestrator that signs it.
    pub issuer: [u8; 32],
    /// The peer that may read (the authenticated node of the session that
    /// presents it).
    pub subject: [u8; 32],
    /// The peer that serves (the one the grant is presented to).
    pub source: [u8; 32],
    pub paths: Vec<StorePath>,
    /// Unix seconds.
    pub expiry: u64,
    pub nonce: [u8; 16],
}

impl Grant {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.issuer)
            .bytes(&self.subject)
            .bytes(&self.source)
            .paths(self.paths.iter())
            .u64(self.expiry)
            .bytes(&self.nonce);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let g = Self {
            issuer: get_key(&mut r, "grant issuer")?,
            subject: get_key(&mut r, "grant subject")?,
            source: get_key(&mut r, "grant source")?,
            paths: r.paths()?,
            expiry: r.u64()?,
            nonce: r.bytes()?.try_into().map_err(|_| bad("grant nonce"))?,
        };
        r.end()?;
        Ok(g)
    }

    /// The bytes the issuer signs.
    pub fn message(&self) -> Vec<u8> {
        let mut m = GRANT_DOMAIN.to_vec();
        m.extend(self.encode());
        m
    }

    /// Whether the grant has expired at `now` (unix seconds), with
    /// [`GRANT_SKEW`]; also refuses an expiry further away than
    /// [`GRANT_MAX_TTL`] (plus skew), which no honest issuer sets.
    pub fn check_time(&self, now: u64) -> std::result::Result<(), String> {
        let skew = GRANT_SKEW.as_secs();
        if self.expiry.saturating_add(skew) < now {
            return Err(format!("the grant expired {} s ago", now - self.expiry));
        }
        if self.expiry > now.saturating_add(GRANT_MAX_TTL.as_secs() + skew) {
            return Err("the grant's expiry is too far in the future".to_owned());
        }
        Ok(())
    }
}

/// A [`Grant`] with the issuer's ed25519 signature over [`Grant::message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedGrant {
    pub grant: Grant,
    pub signature: [u8; 64],
}

impl SignedGrant {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.grant.encode()).bytes(&self.signature);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let grant = Grant::decode(r.bytes()?)?;
        let signature = r.bytes()?.try_into().map_err(|_| bad("grant signature"))?;
        r.end()?;
        Ok(Self { grant, signature })
    }
}

/// Where the subject dials the source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchSource {
    pub node: [u8; 32],
    /// Direct addresses (`HOST:PORT`).
    pub addrs: Vec<String>,
    pub relay: Option<String>,
}

/// One path of a `PeerFetch`: the fields of its `1;` fingerprint, which
/// the orchestrator checked against its import rule, and the signatures
/// the subject adds to the source's own (the orchestrator's
/// countersignature, `docs/m6-design.md` §4.2 step 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchItem {
    pub path: StorePath,
    pub nar_hash: Hash,
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    pub sigs: BTreeSet<Signature>,
}

/// `PeerFetch` request: the paths in the order to adopt them (references
/// first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerFetchRequest {
    pub grant: SignedGrant,
    pub source: FetchSource,
    pub items: Vec<FetchItem>,
}

impl PeerFetchRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.grant.encode()).bytes(&self.source.node);
        w.u64(self.source.addrs.len() as u64);
        for a in &self.source.addrs {
            w.bytes(a.as_bytes());
        }
        match &self.source.relay {
            Some(r) => w.u64(1).bytes(r.as_bytes()),
            None => w.u64(0),
        };
        w.u64(self.items.len() as u64);
        for i in &self.items {
            w.path(&i.path)
                .bytes(i.nar_hash.to_string_as(HashFormat::Nix32, true).as_bytes())
                .u64(i.nar_size)
                .paths(i.references.iter());
            w.u64(i.sigs.len() as u64);
            for s in &i.sigs {
                w.bytes(s.to_string().as_bytes());
            }
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let grant = SignedGrant::decode(r.bytes()?)?;
        let node = get_key(&mut r, "source node")?;
        let addrs = get_strings(&mut r)?;
        let relay = match r.u64()? {
            0 => None,
            1 => Some(get_string(&mut r)?),
            _ => return Err(bad("relay flag")),
        };
        let n = r.u64()?;
        let mut items = Vec::new();
        for _ in 0..n {
            let path = r.path()?;
            let nar_hash =
                Hash::parse_any_prefixed(&get_string(&mut r)?).map_err(|_| bad("narHash"))?;
            let nar_size = r.u64()?;
            let references = r.paths()?.into_iter().collect();
            let mut sigs = BTreeSet::new();
            for s in get_strings(&mut r)? {
                sigs.insert(Signature::parse(&s).map_err(|_| bad("signature"))?);
            }
            items.push(FetchItem {
                path,
                nar_hash,
                nar_size,
                references,
                sigs,
            });
        }
        r.end()?;
        Ok(Self {
            grant,
            source: FetchSource { node, addrs, relay },
            items,
        })
    }
}

/// What became of one path of a `PeerFetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchStatus {
    /// Valid on the subject now (or already was).
    Done,
    /// The source could not be reached, refused the grant, or broke off:
    /// the orchestrator may relay the path instead.
    Unreachable(String),
    /// The source sent something that is not the path the orchestrator
    /// vouched for (another fingerprint, a tree that does not render to
    /// its narHash), or the subject's own import rule refused it.
    Rejected(String),
}

/// `PeerFetch` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerFetchReport {
    pub results: Vec<(StorePath, FetchStatus)>,
    /// Manifest, key and object bytes received from the source (every
    /// attempt).
    pub bytes: u64,
    /// Wall time of the transfer, microseconds.
    pub micros: u64,
    /// Reconnections to the source.
    pub resumes: u64,
}

impl PeerFetchReport {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.results.len() as u64);
        for (p, st) in &self.results {
            w.path(p);
            match st {
                FetchStatus::Done => w.u64(0).bytes(b""),
                FetchStatus::Unreachable(m) => w.u64(1).bytes(m.as_bytes()),
                FetchStatus::Rejected(m) => w.u64(2).bytes(m.as_bytes()),
            };
        }
        w.u64(self.bytes).u64(self.micros).u64(self.resumes);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let n = r.u64()?;
        let mut results = Vec::new();
        for _ in 0..n {
            let p = r.path()?;
            let tag = r.u64()?;
            let m = get_string(&mut r)?;
            results.push((
                p,
                match tag {
                    // `Done` is written with an empty message; one with text
                    // would be dropped here and re-encode differently
                    // (concern 380).
                    0 if m.is_empty() => FetchStatus::Done,
                    0 => return Err(bad("fetch status: message on success")),
                    1 => FetchStatus::Unreachable(m),
                    2 => FetchStatus::Rejected(m),
                    _ => return Err(bad("fetch status")),
                },
            ));
        }
        let rep = Self {
            results,
            bytes: r.u64()?,
            micros: r.u64()?,
            resumes: r.u64()?,
        };
        r.end()?;
        Ok(rep)
    }
}

// ---------------------------------------------------------------------------
// `ekabuild-reserve-1` (`docs/m7-design.md` §5.2, M7d WP13)

/// Largest reservation response a client accepts.
pub const RESERVE_MAX_RESPONSE: u64 = 1 << 20;

/// A reservation's handle: the builder's epoch (per daemon start) and a
/// sequence number. A token of another epoch is refused with
/// [`RefuseReason::Restarted`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ReserveToken {
    pub epoch: u64,
    pub id: u64,
}

impl ReserveToken {
    fn put(&self, w: &mut Writer) {
        w.u64(self.epoch).u64(self.id);
    }

    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            epoch: r.u64()?,
            id: r.u64()?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.put(&mut w);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let t = Self::get(&mut r)?;
        r.end()?;
        Ok(t)
    }
}

/// `ReserveSlot` request: the job shape and who asks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReserveRequest {
    pub system: String,
    /// `requiredSystemFeatures`.
    pub features: Vec<String>,
    /// Cores the job would like (informational).
    pub cpus: u64,
    /// Memory the job needs, bytes (0: not stated).
    pub memory: u64,
    /// Expected run time, milliseconds (0: unknown).
    pub est_ms: u64,
    /// The orchestrator's node id. Over iroh the builder uses the
    /// authenticated id instead; trusted sessions are taken at their word.
    pub orchestrator: String,
    /// How long an unused grant (or an unpolled queued reservation) is
    /// kept, milliseconds (0: the builder's default).
    pub ttl_ms: u64,
}

impl ReserveRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(self.system.as_bytes());
        put_strings(&mut w, &self.features);
        w.u64(self.cpus)
            .u64(self.memory)
            .u64(self.est_ms)
            .bytes(self.orchestrator.as_bytes())
            .u64(self.ttl_ms);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let q = Self {
            system: get_string(&mut r)?,
            features: get_strings(&mut r)?,
            cpus: r.u64()?,
            memory: r.u64()?,
            est_ms: r.u64()?,
            orchestrator: get_string(&mut r)?,
            ttl_ms: r.u64()?,
        };
        r.end()?;
        Ok(q)
    }
}

/// Why a reservation (or a bind) was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseReason {
    /// The builder restarted since the token was issued: reserve again.
    Restarted,
    /// The reservation expired or is unknown: reserve again.
    Expired,
    /// Not granted (reserved for later use).
    NotGranted,
    /// Too many queued reservations from this orchestrator.
    QueueFull,
    /// The builder cannot run this shape at all (system, features, size).
    Unsupported,
    /// Reservations are off on the builder.
    Disabled,
}

impl RefuseReason {
    fn tag(self) -> u64 {
        match self {
            Self::Restarted => 0,
            Self::Expired => 1,
            Self::NotGranted => 2,
            Self::QueueFull => 3,
            Self::Unsupported => 4,
            Self::Disabled => 5,
        }
    }

    fn from_tag(t: u64) -> Result<Self> {
        Ok(match t {
            0 => Self::Restarted,
            1 => Self::Expired,
            2 => Self::NotGranted,
            3 => Self::QueueFull,
            4 => Self::Unsupported,
            5 => Self::Disabled,
            _ => return Err(bad("refuse reason")),
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restarted => "restarted",
            Self::Expired => "expired",
            Self::NotGranted => "not granted",
            Self::QueueFull => "queue full",
            Self::Unsupported => "unsupported",
            Self::Disabled => "disabled",
        }
    }

    /// Whether reserving again may succeed.
    pub fn retry(self) -> bool {
        matches!(self, Self::Restarted | Self::Expired | Self::NotGranted)
    }
}

/// A reservation's state (`ReserveSlot`, `ReserveStatus`, `ReserveBind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveAnswer {
    /// The slot is held until `expires_ms` from now unless bound.
    Granted {
        token: ReserveToken,
        expires_ms: u64,
    },
    /// Waiting; poll with `ReserveStatus` within the ttl to stay queued.
    Queued {
        token: ReserveToken,
        position: u64,
        eta_ms: u64,
    },
    /// A job is bound to it.
    Bound { token: ReserveToken },
    Refused {
        reason: RefuseReason,
        message: String,
    },
}

impl ReserveAnswer {
    fn put(&self, w: &mut Writer) {
        match self {
            Self::Granted { token, expires_ms } => {
                w.u64(0);
                token.put(w);
                w.u64(*expires_ms);
            }
            Self::Queued {
                token,
                position,
                eta_ms,
            } => {
                w.u64(1);
                token.put(w);
                w.u64(*position).u64(*eta_ms);
            }
            Self::Bound { token } => {
                w.u64(2);
                token.put(w);
            }
            Self::Refused { reason, message } => {
                w.u64(3).u64(reason.tag()).bytes(message.as_bytes());
            }
        }
    }

    fn get(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u64()? {
            0 => Self::Granted {
                token: ReserveToken::get(r)?,
                expires_ms: r.u64()?,
            },
            1 => Self::Queued {
                token: ReserveToken::get(r)?,
                position: r.u64()?,
                eta_ms: r.u64()?,
            },
            2 => Self::Bound {
                token: ReserveToken::get(r)?,
            },
            3 => Self::Refused {
                reason: RefuseReason::from_tag(r.u64()?)?,
                message: get_string(r)?,
            },
            _ => return Err(bad("reserve answer")),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.put(&mut w);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let a = Self::get(&mut r)?;
        r.end()?;
        Ok(a)
    }

    /// The token, unless refused.
    pub fn token(&self) -> Option<ReserveToken> {
        match self {
            Self::Granted { token, .. } | Self::Queued { token, .. } | Self::Bound { token } => {
                Some(*token)
            }
            Self::Refused { .. } => None,
        }
    }
}

/// `ReserveStatus` request: a reservation to report (none: only the
/// shares), and how long the builder may wait for it to leave the queue
/// before answering (long poll).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReserveStatusRequest {
    pub token: Option<ReserveToken>,
    pub wait_ms: u64,
}

impl ReserveStatusRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match &self.token {
            Some(t) => {
                w.u64(1);
                t.put(&mut w);
            }
            None => {
                w.u64(0);
            }
        }
        w.u64(self.wait_ms);
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let token = match r.u64()? {
            0 => None,
            1 => Some(ReserveToken::get(&mut r)?),
            _ => return Err(bad("reserve status")),
        };
        let q = Self {
            token,
            wait_ms: r.u64()?,
        };
        r.end()?;
        Ok(q)
    }
}

/// One orchestrator's share on a builder (visibility, §5.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrchestratorShare {
    pub orchestrator: String,
    /// `peer-share` weight, thousandths.
    pub weight_milli: u64,
    pub granted: u64,
    pub bound: u64,
    pub queued: u64,
    /// Dominant share of the builder, thousandths.
    pub dominant_milli: u64,
}

/// `ReserveStatus` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReserveStatusReport {
    pub answer: Option<ReserveAnswer>,
    /// Slots the table grants from (after local clients' strict priority).
    pub slots: u64,
    pub free: u64,
    pub shares: Vec<OrchestratorShare>,
}

impl ReserveStatusReport {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match &self.answer {
            Some(a) => {
                w.u64(1);
                a.put(&mut w);
            }
            None => {
                w.u64(0);
            }
        }
        w.u64(self.slots)
            .u64(self.free)
            .u64(self.shares.len() as u64);
        for s in &self.shares {
            w.bytes(s.orchestrator.as_bytes())
                .u64(s.weight_milli)
                .u64(s.granted)
                .u64(s.bound)
                .u64(s.queued)
                .u64(s.dominant_milli);
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let answer = match r.u64()? {
            0 => None,
            1 => Some(ReserveAnswer::get(&mut r)?),
            _ => return Err(bad("reserve status report")),
        };
        let slots = r.u64()?;
        let free = r.u64()?;
        let n = r.u64()?;
        let mut shares = Vec::new();
        for _ in 0..n {
            shares.push(OrchestratorShare {
                orchestrator: get_string(&mut r)?,
                weight_milli: r.u64()?,
                granted: r.u64()?,
                bound: r.u64()?,
                queued: r.u64()?,
                dominant_milli: r.u64()?,
            });
        }
        r.end()?;
        Ok(Self {
            answer,
            slots,
            free,
            shares,
        })
    }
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
            roots: false,
        };
        assert_eq!(WatchRequest::decode(&q.encode()).unwrap(), q);
        assert_eq!(q.encode().len(), 24, "unchanged without roots");
        let mut bad = q.encode();
        bad[16] = 2;
        assert!(WatchRequest::decode(&bad).is_err());
        // With `ekabuild-cas-sync-1`: a fourth flag, which must be 1.
        let qr = WatchRequest { roots: true, ..q };
        assert_eq!(WatchRequest::decode(&qr.encode()).unwrap(), qr);
        let mut bad = qr.encode();
        bad[24] = 0;
        assert!(WatchRequest::decode(&bad).is_err());
        assert!(NodeInfo::decode(&n.encode()[..20]).is_err());
        let mut long = l.encode();
        long.push(0);
        assert!(PeerLoad::decode(&long).is_err());
    }

    #[test]
    fn watch_entries_round_trip() {
        let p = |n: &str| StorePath::from_base_name(&format!("{}-{n}", "b".repeat(32))).unwrap();
        let inventory = InventoryDelta {
            epoch: 3,
            seq: 9,
            full: false,
            added: vec![p("x")],
            removed: vec![p("y")],
            roots: Vec::new(),
        };
        let plain = WatchEntry {
            inventory: inventory.clone(),
            samples: None,
            roots: false,
        };
        // Without samples: exactly an `InventoryDelta`.
        assert_eq!(plain.encode(), inventory.encode());
        assert_eq!(WatchEntry::decode(&plain.encode(), false).unwrap(), plain);
        let e = WatchEntry {
            inventory,
            samples: Some(SampleDelta {
                full: true,
                added: vec![
                    Sample {
                        digest: [1; 32],
                        stored_len: 4000,
                    },
                    Sample {
                        digest: [2; 32],
                        stored_len: 7,
                    },
                ],
                removed: vec![[3; 32]],
                paths: vec![(p("x"), vec![[1; 32], [2; 32]]), (p("z"), vec![])],
            }),
            roots: false,
        };
        assert_eq!(WatchEntry::decode(&e.encode(), true).unwrap(), e);
        // Roots (`ekabuild-cas-sync-1`), with and without samples: one per
        // added path, after everything else.
        for samples in [false, true] {
            let mut r = e.clone();
            r.roots = true;
            r.inventory.roots = vec![[9; 32]];
            if !samples {
                r.samples = None;
            }
            let b = r.encode();
            assert_eq!(WatchEntry::decode_with(&b, samples, true).unwrap(), r);
            assert!(WatchEntry::decode_with(&b, samples, false).is_err());
            assert!(WatchEntry::decode_with(&b[..b.len() - 1], samples, true).is_err());
        }
        let empty = WatchEntry {
            samples: Some(SampleDelta::default()),
            ..WatchEntry::default()
        };
        assert!(empty.samples.as_ref().unwrap().is_empty());
        assert_eq!(WatchEntry::decode(&empty.encode(), true).unwrap(), empty);
        let mut long = e.encode();
        long.push(0);
        assert!(WatchEntry::decode(&long, true).is_err());
        assert!(WatchEntry::decode(&plain.encode(), true).is_err());
    }

    #[test]
    fn grants_and_fetches_round_trip() {
        let p = |n: &str| StorePath::from_base_name(&format!("{}-{n}", "a".repeat(32))).unwrap();
        let g = Grant {
            issuer: [1; 32],
            subject: [2; 32],
            source: [3; 32],
            paths: vec![p("x"), p("y")],
            expiry: 1_000_000,
            nonce: [7; 16],
        };
        assert_eq!(Grant::decode(&g.encode()).unwrap(), g);
        assert!(g.message().starts_with(b"ekabuild-grant-1\0"));
        let sg = SignedGrant {
            grant: g.clone(),
            signature: [9; 64],
        };
        assert_eq!(SignedGrant::decode(&sg.encode()).unwrap(), sg);
        // Expiry with skew, and an absurd expiry.
        assert!(g.check_time(1_000_000 + 299).is_ok());
        assert!(g.check_time(1_000_000 + 301).is_err());
        assert!(g.check_time(1_000_000 - 3600).is_ok());
        assert!(g.check_time(1_000_000 - 3600 - 301).is_err());

        let hash =
            Hash::parse_any_prefixed("sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s")
                .unwrap();
        let req = PeerFetchRequest {
            grant: sg,
            source: FetchSource {
                node: [3; 32],
                addrs: vec!["127.0.0.1:7461".into()],
                relay: Some("https://relay.example/".into()),
            },
            items: vec![FetchItem {
                path: p("y"),
                nar_hash: hash,
                nar_size: 120,
                references: [p("x"), p("y")].into(),
                sigs: [Signature::parse("home-1:AAAA").unwrap()].into(),
            }],
        };
        assert_eq!(PeerFetchRequest::decode(&req.encode()).unwrap(), req);
        let rep = PeerFetchReport {
            results: vec![
                (p("x"), FetchStatus::Done),
                (p("y"), FetchStatus::Unreachable("gone".into())),
                (p("y"), FetchStatus::Rejected("bad".into())),
            ],
            bytes: 10,
            micros: 20,
            resumes: 1,
        };
        assert_eq!(PeerFetchReport::decode(&rep.encode()).unwrap(), rep);
        let mut long = rep.encode();
        long.push(0);
        assert!(PeerFetchReport::decode(&long).is_err());
        // `Done` with a message is refused, not decoded lossily (concern 380,
        // found by the `private_ops` fuzz target).
        let mut w = Writer::new();
        w.u64(1).path(&p("x")).u64(0).bytes(b"timeout");
        w.u64(0).u64(0).u64(0);
        assert!(PeerFetchReport::decode(&w.finish()).is_err());
    }

    #[test]
    fn reservations_round_trip() {
        let t = ReserveToken { epoch: 5, id: 9 };
        assert_eq!(ReserveToken::decode(&t.encode()).unwrap(), t);
        let q = ReserveRequest {
            system: "x86_64-linux".into(),
            features: vec!["kvm".into()],
            cpus: 4,
            memory: 1 << 30,
            est_ms: 60_000,
            orchestrator: "ab".repeat(32),
            ttl_ms: 10_000,
        };
        assert_eq!(ReserveRequest::decode(&q.encode()).unwrap(), q);
        for a in [
            ReserveAnswer::Granted {
                token: t,
                expires_ms: 10_000,
            },
            ReserveAnswer::Queued {
                token: t,
                position: 3,
                eta_ms: 5,
            },
            ReserveAnswer::Bound { token: t },
            ReserveAnswer::Refused {
                reason: RefuseReason::Restarted,
                message: "the builder restarted".into(),
            },
        ] {
            assert_eq!(ReserveAnswer::decode(&a.encode()).unwrap(), a);
        }
        assert!(RefuseReason::Expired.retry() && !RefuseReason::Disabled.retry());
        let s = ReserveStatusRequest {
            token: Some(t),
            wait_ms: 1000,
        };
        assert_eq!(ReserveStatusRequest::decode(&s.encode()).unwrap(), s);
        let none = ReserveStatusRequest::default();
        assert_eq!(ReserveStatusRequest::decode(&none.encode()).unwrap(), none);
        let rep = ReserveStatusReport {
            answer: Some(ReserveAnswer::Bound { token: t }),
            slots: 4,
            free: 1,
            shares: vec![OrchestratorShare {
                orchestrator: "o1".into(),
                weight_milli: 2000,
                granted: 1,
                bound: 2,
                queued: 7,
                dominant_milli: 750,
            }],
        };
        assert_eq!(ReserveStatusReport::decode(&rep.encode()).unwrap(), rep);
        let mut long = rep.encode();
        long.push(0);
        assert!(ReserveStatusReport::decode(&long).is_err());
        let mut bad_tag = ReserveAnswer::Bound { token: t }.encode();
        bad_tag[0] = 9;
        assert!(ReserveAnswer::decode(&bad_tag).is_err());
    }
}
