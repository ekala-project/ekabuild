//! `ekadialin1` join tokens (`docs/m8-dialin-design.md` §3): what a
//! dial-in builder needs to join an orchestrator.
//!
//! A token is `ekadialin1` followed by base64url (no padding) of a
//! versioned binary record, signed with the orchestrator's **node key**
//! (as `ekalease2` tickets, `crate::lease::ticket`):
//!
//! ```text
//! u8      format (1)
//! [16]    token id
//! [32]    orchestrator node id (ed25519 public key)
//! [32]    join secret
//! u64 LE  expiry, Unix seconds
//! list    direct addresses ("HOST:PORT")
//! list    relay URLs
//! [64]    ed25519 signature by the node key over "ekadialin1" ‖ everything above
//! ```
//!
//! (`list`: u16 LE count then strings, each u16 LE length then UTF-8.)
//!
//! The signature makes a changed address or expiry visible before
//! anything is dialled; replacing the node id means another orchestrator,
//! whom TLS then authenticates (and who does not know the secret's hash).
//! Unlike a lease ticket a token is **multi-use**: every builder of a
//! fleet joins with the same one, until it expires or is revoked.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER, HEXLOWER_PERMISSIVE};
use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey, Signature};

use crate::iroh::PeerTarget;

/// Prefix of every encoded token.
pub const PREFIX: &str = "ekadialin1";

/// The record format inside the base64url.
const FORMAT: u8 = 1;

/// Length of the join secret.
pub const SECRET_LEN: usize = 32;

const MAX_STR: usize = 1024;
const MAX_LIST: usize = 64;

/// A token's id: 16 random bytes, shown as 32 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenId(pub [u8; 16]);

impl TokenId {
    /// A new random id.
    pub fn generate() -> Self {
        let k = SecretKey::generate().to_bytes();
        let mut id = [0u8; 16];
        id.copy_from_slice(&k[..16]);
        Self(id)
    }
}

impl fmt::Display for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}

impl fmt::Debug for TokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenId({self})")
    }
}

impl FromStr for TokenId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .ok()
            .and_then(|v| <[u8; 16]>::try_from(v).ok())
            .map(Self)
            .ok_or_else(|| format!("'{s}' is not a token id (32 hexadecimal digits)"))
    }
}

/// A decoded `ekadialin1` token.
#[derive(Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub id: TokenId,
    /// The orchestrator's node id.
    pub node: EndpointId,
    pub secret: [u8; SECRET_LEN],
    /// Unix seconds.
    pub expiry: u64,
    pub addrs: Vec<SocketAddr>,
    pub relays: Vec<String>,
}

/// Never prints the secret.
impl fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinToken")
            .field("id", &self.id)
            .field("node", &self.node.fmt_short().to_string())
            .field("expiry", &self.expiry)
            .field("addrs", &self.addrs)
            .finish_non_exhaustive()
    }
}

fn put_list<S: AsRef<str>>(out: &mut Vec<u8>, l: &[S]) -> Result<(), String> {
    if l.len() > MAX_LIST {
        return Err(format!("token list too long ({} entries)", l.len()));
    }
    out.extend_from_slice(&(l.len() as u16).to_le_bytes());
    for s in l {
        let s = s.as_ref();
        if s.len() > MAX_STR {
            return Err(format!("token field too long ({} bytes)", s.len()));
        }
        out.extend_from_slice(&(s.len() as u16).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    Ok(())
}

const CORRUPT: &str = "join token is corrupt";

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err(format!("{CORRUPT}: truncated"));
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

    fn u16(&mut self) -> Result<usize, String> {
        Ok(usize::from(u16::from_le_bytes(self.array()?)))
    }

    fn list(&mut self) -> Result<Vec<String>, String> {
        let n = self.u16()?;
        if n > MAX_LIST {
            return Err(format!("{CORRUPT}: list too long"));
        }
        (0..n)
            .map(|_| {
                let len = self.u16()?;
                if len > MAX_STR {
                    return Err(format!("{CORRUPT}: field too long"));
                }
                String::from_utf8(self.take(len)?.to_vec())
                    .map_err(|_| format!("{CORRUPT}: invalid UTF-8"))
            })
            .collect()
    }
}

impl JoinToken {
    fn body(&self) -> Result<Vec<u8>, String> {
        let mut b = Vec::with_capacity(160);
        b.push(FORMAT);
        b.extend_from_slice(&self.id.0);
        b.extend_from_slice(self.node.as_bytes());
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&self.expiry.to_le_bytes());
        let addrs: Vec<String> = self.addrs.iter().map(ToString::to_string).collect();
        put_list(&mut b, &addrs)?;
        put_list(&mut b, &self.relays)?;
        Ok(b)
    }

    fn signed_message(body: &[u8]) -> Vec<u8> {
        let mut m = PREFIX.as_bytes().to_vec();
        m.extend_from_slice(body);
        m
    }

    /// Encode, signed with `key` (the orchestrator's node key, whose
    /// public key must be [`JoinToken::node`]).
    pub fn encode(&self, key: &SecretKey) -> Result<String, String> {
        if key.public() != self.node {
            return Err("a join token is signed by its orchestrator's node key".into());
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
            format!("not an ekabuild join token (expected it to start with '{PREFIX}')")
        })?;
        let raw = BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .map_err(|e| format!("{CORRUPT}: {e}"))?;
        if raw.len() < Signature::LENGTH + 1 {
            return Err(format!("{CORRUPT}: truncated"));
        }
        let (body, sig) = raw.split_at(raw.len() - Signature::LENGTH);
        let mut c = Cursor(body);
        let format = c.array::<1>()?[0];
        if format != FORMAT {
            return Err(format!(
                "join token format {format} is not supported (this ekabuild reads {FORMAT})"
            ));
        }
        let id = TokenId(c.array()?);
        let node =
            EndpointId::from_bytes(&c.array()?).map_err(|e| format!("{CORRUPT}: node id: {e}"))?;
        let secret = c.array()?;
        let expiry = u64::from_le_bytes(c.array()?);
        let addrs = c
            .list()?
            .iter()
            .map(|a| a.parse().map_err(|_| format!("{CORRUPT}: address '{a}'")))
            .collect::<Result<Vec<SocketAddr>, String>>()?;
        let relays = c.list()?;
        if !c.0.is_empty() {
            return Err(format!("{CORRUPT}: trailing bytes"));
        }
        let sig = Signature::from_bytes(
            sig.try_into()
                .map_err(|_| format!("{CORRUPT}: signature"))?,
        );
        node.verify(&Self::signed_message(body), &sig).map_err(|_| {
            "join token signature does not verify: it was altered or is not from its orchestrator"
                .to_owned()
        })?;
        Ok(Self {
            id,
            node,
            secret,
            expiry,
            addrs,
            relays,
        })
    }

    /// Where the orchestrator is dialled.
    pub fn target(&self) -> Result<PeerTarget, String> {
        Ok(PeerTarget {
            node: self.node,
            addrs: self.addrs.clone(),
            relay: self
                .relays
                .first()
                .map(|r| {
                    r.parse::<RelayUrl>()
                        .map_err(|e| format!("invalid relay URL '{r}' in the token: {e}"))
                })
                .transpose()?,
        })
    }

    /// The iroh address of the orchestrator (every address and relay).
    pub fn endpoint_addr(&self) -> EndpointAddr {
        let mut a = EndpointAddr::new(self.node);
        for s in &self.addrs {
            a = a.with_ip_addr(*s);
        }
        for r in &self.relays {
            if let Ok(u) = r.parse::<RelayUrl>() {
                a = a.with_relay_url(u);
            }
        }
        a
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn sample(key: &SecretKey) -> JoinToken {
        JoinToken {
            id: TokenId([0xcd; 16]),
            node: key.public(),
            secret: [5u8; 32],
            expiry: 1_900_000_000,
            addrs: vec![
                "10.0.0.1:7461".parse().unwrap(),
                "[fd00::1]:7461".parse().unwrap(),
            ],
            relays: vec!["https://relay.example.com/".into()],
        }
    }

    #[test]
    fn round_trips() {
        let key = SecretKey::from_bytes(&[7u8; 32]);
        let t = sample(&key);
        let enc = t.encode(&key).unwrap();
        assert!(enc.starts_with(PREFIX));
        assert_eq!(JoinToken::decode(&enc).unwrap(), t);
        assert_eq!(JoinToken::decode(&format!(" {enc}\n")).unwrap(), t);
        let target = t.target().unwrap();
        assert_eq!(target.node, key.public());
        assert_eq!(target.addrs.len(), 2);
        assert!(target.relay.is_some());
        let mut bare = t.clone();
        bare.addrs.clear();
        bare.relays.clear();
        assert_eq!(
            JoinToken::decode(&bare.encode(&key).unwrap()).unwrap(),
            bare
        );
        // Only the orchestrator's key signs its tokens.
        assert!(t.encode(&SecretKey::generate()).is_err());
        // The secret never shows in `Debug`.
        assert!(!format!("{t:?}").contains("[5, 5"));
        assert_eq!(
            "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
                .parse::<TokenId>()
                .unwrap(),
            t.id
        );
        assert!("cd".parse::<TokenId>().is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let key = SecretKey::from_bytes(&[3u8; 32]);
        let enc = sample(&key).encode(&key).unwrap();
        let raw = BASE64URL_NOPAD
            .decode(&enc.as_bytes()[PREFIX.len()..])
            .unwrap();
        for i in 0..raw.len() {
            let mut r = raw.clone();
            r[i] ^= 0x01;
            let s = format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&r));
            assert!(JoinToken::decode(&s).is_err(), "byte {i} changed unnoticed");
        }
        assert!(JoinToken::decode(&enc[..enc.len() - 8]).is_err());
        assert!(JoinToken::decode("ekalease2abc").is_err());
        assert!(JoinToken::decode("ekadialin1!!").is_err());
        assert!(JoinToken::decode("ekadialin1").is_err());
    }
}
