//! `ekalease2` tickets (`docs/m6-design.md` §3.1): what a borrower needs
//! to redeem a lease from an ekabuildd lender.
//!
//! A ticket is `ekalease2` followed by base64url (no padding) of a
//! versioned binary record, signed with the lender's **node key**:
//!
//! ```text
//! u8      format (1)
//! [16]    lease id
//! [32]    lender node id (ed25519 public key)
//! [32]    redemption secret
//! u64 LE  expiry, Unix seconds
//! u32 LE  jobs, u32 LE cores per job (0: the lender's), u64 LE disk quota (0: none)
//! list    direct addresses ("HOST:PORT")
//! list    relay URLs
//! list    systems
//! list    features
//! u8 0|1, str   the lender's Nix signing public key (`name:base64`), if any
//! [64]    ed25519 signature by the node key over "ekalease2" ‖ everything above
//! ```
//!
//! (`list`: u16 LE count then strings; `str`: u16 LE length then UTF-8.)
//!
//! The signature makes tampering visible before anything is dialled: a
//! changed expiry, limit, address or key fails to verify, and replacing
//! the node id means a different lender, whom TLS then authenticates.
//! The secret is what redeems the lease, so whoever holds the ticket can;
//! the lender binds the first redeeming node (§8.3). Limits in the ticket
//! are informational: the lender enforces its own record, and the
//! redemption answer carries the authoritative expiry and limits.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use iroh::{EndpointId, SecretKey, Signature};

/// Prefix of every encoded ticket.
pub const PREFIX: &str = "ekalease2";

/// The record format inside the base64url.
const FORMAT: u8 = 1;

/// Length of the redemption secret.
pub const SECRET_LEN: usize = 32;

/// Longest string field.
const MAX_STR: usize = 1024;

/// Most entries in one list.
const MAX_LIST: usize = 64;

/// A lease's id: 16 random bytes, shown as 32 hex digits. The borrower's
/// executor is `lease:<id>`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LeaseId(pub [u8; 16]);

impl LeaseId {
    /// A new random id.
    pub fn generate() -> Self {
        let k = SecretKey::generate().to_bytes();
        let mut id = [0u8; 16];
        id.copy_from_slice(&k[..16]);
        Self(id)
    }
}

impl fmt::Display for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}

impl fmt::Debug for LeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LeaseId({self})")
    }
}

impl FromStr for LeaseId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim().strip_prefix("lease:").unwrap_or(s.trim());
        HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .ok()
            .and_then(|v| <[u8; 16]>::try_from(v).ok())
            .map(Self)
            .ok_or_else(|| format!("'{s}' is not a lease id (32 hexadecimal digits)"))
    }
}

/// A decoded `ekalease2` ticket.
#[derive(Clone, PartialEq, Eq)]
pub struct Ticket {
    pub id: LeaseId,
    /// The lender's node id.
    pub node: EndpointId,
    pub secret: [u8; SECRET_LEN],
    /// Unix seconds.
    pub expiry: u64,
    /// Concurrent builds.
    pub jobs: u32,
    /// Cores per build; 0: the lender's `cores`.
    pub cores: u32,
    /// Disk quota in bytes; 0: none.
    pub disk: u64,
    pub addrs: Vec<SocketAddr>,
    pub relays: Vec<String>,
    pub systems: Vec<String>,
    pub features: Vec<String>,
    /// The lender's Nix signing public key, for `--trust trusted`.
    pub signing_key: Option<String>,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("id", &self.id)
            .field("node", &self.node.fmt_short().to_string())
            .field("expiry", &self.expiry)
            .field("jobs", &self.jobs)
            .field("addrs", &self.addrs)
            .finish_non_exhaustive()
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<(), String> {
    if s.len() > MAX_STR {
        return Err(format!("ticket field too long ({} bytes)", s.len()));
    }
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_list<S: AsRef<str>>(out: &mut Vec<u8>, l: &[S]) -> Result<(), String> {
    if l.len() > MAX_LIST {
        return Err(format!("ticket list too long ({} entries)", l.len()));
    }
    out.extend_from_slice(&(l.len() as u16).to_le_bytes());
    for s in l {
        put_str(out, s.as_ref())?;
    }
    Ok(())
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("lease ticket is corrupt: truncated".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn str(&mut self) -> Result<String, String> {
        let n = usize::from(self.u16()?);
        if n > MAX_STR {
            return Err("lease ticket is corrupt: field too long".into());
        }
        String::from_utf8(self.take(n)?.to_vec())
            .map_err(|_| "lease ticket is corrupt: invalid UTF-8".to_owned())
    }

    fn list(&mut self) -> Result<Vec<String>, String> {
        let n = usize::from(self.u16()?);
        if n > MAX_LIST {
            return Err("lease ticket is corrupt: list too long".into());
        }
        (0..n).map(|_| self.str()).collect()
    }
}

impl Ticket {
    /// The signed record (without the signature).
    fn body(&self) -> Result<Vec<u8>, String> {
        let mut b = Vec::with_capacity(256);
        b.push(FORMAT);
        b.extend_from_slice(&self.id.0);
        b.extend_from_slice(self.node.as_bytes());
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&self.expiry.to_le_bytes());
        b.extend_from_slice(&self.jobs.to_le_bytes());
        b.extend_from_slice(&self.cores.to_le_bytes());
        b.extend_from_slice(&self.disk.to_le_bytes());
        let addrs: Vec<String> = self.addrs.iter().map(ToString::to_string).collect();
        put_list(&mut b, &addrs)?;
        put_list(&mut b, &self.relays)?;
        put_list(&mut b, &self.systems)?;
        put_list(&mut b, &self.features)?;
        match &self.signing_key {
            Some(k) => {
                b.push(1);
                put_str(&mut b, k)?;
            }
            None => b.push(0),
        }
        Ok(b)
    }

    fn signed_message(body: &[u8]) -> Vec<u8> {
        let mut m = PREFIX.as_bytes().to_vec();
        m.extend_from_slice(body);
        m
    }

    /// Encode, signed with `key` (the lender's node key, whose public key
    /// must be [`Ticket::node`]).
    pub fn encode(&self, key: &SecretKey) -> Result<String, String> {
        if key.public() != self.node {
            return Err("a ticket is signed by its lender's node key".into());
        }
        let mut b = self.body()?;
        let sig = key.sign(&Self::signed_message(&b));
        b.extend_from_slice(&sig.to_bytes());
        Ok(format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&b)))
    }

    /// Decode and verify the signature.
    pub fn decode(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let payload = s.strip_prefix(PREFIX).ok_or_else(|| {
            format!("not an ekabuild lease ticket (expected it to start with '{PREFIX}')")
        })?;
        let raw = BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .map_err(|e| format!("lease ticket is corrupt: {e}"))?;
        if raw.len() < Signature::LENGTH + 1 {
            return Err("lease ticket is corrupt: truncated".into());
        }
        let (body, sig) = raw.split_at(raw.len() - Signature::LENGTH);
        let mut c = Cursor(body);
        let format = c.array::<1>()?[0];
        if format != FORMAT {
            return Err(format!(
                "lease ticket format {format} is not supported (this ekabuild reads {FORMAT})"
            ));
        }
        let id = LeaseId(c.array()?);
        let node = EndpointId::from_bytes(&c.array()?)
            .map_err(|e| format!("lease ticket is corrupt: node id: {e}"))?;
        let secret = c.array()?;
        let expiry = c.u64()?;
        let jobs = c.u32()?;
        let cores = c.u32()?;
        let disk = c.u64()?;
        let addrs = c
            .list()?
            .iter()
            .map(|a| {
                a.parse()
                    .map_err(|_| format!("lease ticket is corrupt: address '{a}'"))
            })
            .collect::<Result<Vec<SocketAddr>, String>>()?;
        let relays = c.list()?;
        let systems = c.list()?;
        let features = c.list()?;
        let signing_key = match c.array::<1>()?[0] {
            0 => None,
            1 => Some(c.str()?),
            _ => return Err("lease ticket is corrupt: key flag".into()),
        };
        if !c.0.is_empty() {
            return Err("lease ticket is corrupt: trailing bytes".into());
        }
        let sig = Signature::from_bytes(
            sig.try_into()
                .map_err(|_| "lease ticket is corrupt: signature".to_owned())?,
        );
        node.verify(&Self::signed_message(body), &sig)
            .map_err(|_| {
                "lease ticket signature does not verify: it was altered or is not from its lender"
                    .to_owned()
            })?;
        Ok(Self {
            id,
            node,
            secret,
            expiry,
            jobs,
            cores,
            disk,
            addrs,
            relays,
            systems,
            features,
            signing_key,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sample(key: &SecretKey) -> Ticket {
        Ticket {
            id: LeaseId([0xab; 16]),
            node: key.public(),
            secret: [9u8; 32],
            expiry: 1_900_000_000,
            jobs: 4,
            cores: 2,
            disk: 20 << 30,
            addrs: vec![
                "127.0.0.1:7461".parse().unwrap(),
                "[::1]:7461".parse().unwrap(),
            ],
            relays: vec!["https://relay.example.com/".into()],
            systems: vec!["x86_64-linux".into(), "i686-linux".into()],
            features: vec!["big-parallel".into()],
            signing_key: Some("lender-1:AAAA".into()),
        }
    }

    #[test]
    fn round_trips() {
        let key = SecretKey::from_bytes(&[7u8; 32]);
        let t = sample(&key);
        let enc = t.encode(&key).unwrap();
        assert!(enc.starts_with(PREFIX));
        assert_eq!(Ticket::decode(&enc).unwrap(), t);
        assert_eq!(Ticket::decode(&format!("  {enc}\n")).unwrap(), t);
        let mut bare = t.clone();
        bare.signing_key = None;
        bare.addrs.clear();
        bare.relays.clear();
        assert_eq!(Ticket::decode(&bare.encode(&key).unwrap()).unwrap(), bare);
        // Only the lender's key signs its tickets.
        assert!(t.encode(&SecretKey::generate()).is_err());
        assert_eq!(
            "lease:abababababababababababababababab"
                .parse::<LeaseId>()
                .unwrap(),
            t.id
        );
        assert_eq!(
            t.id.to_string(),
            "abababababababababababababababab".to_owned()
        );
        assert!("abc".parse::<LeaseId>().is_err());
    }

    /// Every single-byte change of the record is refused: by the
    /// signature, or as corrupt.
    #[test]
    fn tampering_is_detected() {
        let key = SecretKey::from_bytes(&[3u8; 32]);
        let t = sample(&key);
        let enc = t.encode(&key).unwrap();
        let raw = BASE64URL_NOPAD
            .decode(&enc.as_bytes()[PREFIX.len()..])
            .unwrap();
        for i in 0..raw.len() {
            let mut r = raw.clone();
            r[i] ^= 0x01;
            let s = format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&r));
            assert!(Ticket::decode(&s).is_err(), "byte {i} changed unnoticed");
        }
        // A longer expiry, re-encoded with the same signature.
        let mut later = t.clone();
        later.expiry += 3600;
        let mut body = later.body().unwrap();
        body.extend_from_slice(&raw[raw.len() - 64..]);
        let e = Ticket::decode(&format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&body))).unwrap_err();
        assert!(e.contains("signature does not verify"), "{e}");
        // Truncated, foreign, garbage.
        assert!(Ticket::decode(&enc[..enc.len() - 10]).is_err());
        assert!(Ticket::decode("ekalease1abc").is_err());
        assert!(Ticket::decode("ekalease2!!!").is_err());
        assert!(Ticket::decode("ekalease2").is_err());
    }
}
