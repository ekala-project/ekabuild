//! ekapkgs-cli `ekalease1` leases (`docs/m6-design.md` §3.5, OR §1.6),
//! accepted by the borrower so that existing ekapkgs lenders join.
//!
//! Byte for byte as ekapkgs-cli (`crates/ekapkgs/src/commands/lease/`
//! `ticket.rs` and `wire.rs`, revision `c87de4a`):
//!
//! - **Ticket:** `ekalease1` followed by base64url (no padding) of a JSON
//!   document `{"addr", "secret", "expires_at", "systems", "features",
//!   "jobs"}` in that order; `addr` is iroh's `EndpointAddr` as serde
//!   writes it, `secret` base64url (no padding) of 32 bytes. Surrounding
//!   whitespace is ignored; a secret of another length is refused.
//! - **Redemption:** the borrower connects with ALPN [`ALPN`]; its first
//!   bidirectional stream carries [`MAGIC`] and the secret, then finishes;
//!   the lender answers a status byte ([`Status`]) and the expiry (u64
//!   little-endian), within [`HANDSHAKE_TIMEOUT`]. Every later stream is
//!   one worker-protocol session with `nix daemon --stdio
//!   --force-untrusted`. ekapkgs's lender expects the redemption on
//!   **every** connection, so the borrower's connector redeems on each
//!   ([`super::ekalease1_connector`]).
//!
//! The lender caps concurrent sessions at `2·jobs + 2` and blocks further
//! streams until one ends, so a borrower keeps its pooled connections
//! within that (`ekabuildd/src/lease.rs`).

use std::time::Duration;

use data_encoding::BASE64URL_NOPAD;
use iroh::EndpointAddr;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize};

/// Prefix of every encoded ticket; the digit is the format version.
pub const PREFIX: &str = "ekalease1";

/// Length of the redemption secret in bytes.
pub const SECRET_LEN: usize = 32;

/// The ALPN of ekapkgs leases.
pub const ALPN: &[u8] = b"ekapkgs/lease/1";

/// First bytes of the control stream.
pub const MAGIC: &[u8; 8] = b"EKLEASE1";

/// How long either side waits for the control exchange.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// QUIC close code of a refused redemption.
pub const CLOSE_DENIED: u32 = 403;

/// QUIC close code when the lease ends.
pub const CLOSE_ENDED: u32 = 0;

/// The lender's answer to a redemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = 0,
    BadSecret = 1,
    AlreadyRedeemed = 2,
    Expired = 3,
}

impl Status {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Ok),
            1 => Some(Self::BadSecret),
            2 => Some(Self::AlreadyRedeemed),
            3 => Some(Self::Expired),
            _ => None,
        }
    }
}

/// A decoded `ekalease1` ticket (field order is the JSON's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    /// The lender's iroh endpoint: its node id, relays and direct addresses.
    pub addr: EndpointAddr,
    /// The redemption secret, base64url without padding.
    pub secret: String,
    /// Unix seconds after which the lender stops serving the lease.
    pub expires_at: u64,
    /// Nix system types the lender builds.
    pub systems: Vec<String>,
    /// Nix system features the lender supports.
    pub features: Vec<String>,
    /// Builds the borrower should run on the lender at once.
    pub jobs: u32,
}

impl Ticket {
    pub fn encode(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!("{PREFIX}{}", BASE64URL_NOPAD.encode(&json)))
    }

    pub fn decode(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let payload = s.strip_prefix(PREFIX).ok_or_else(|| {
            format!("not an ekapkgs lease ticket (expected it to start with `{PREFIX}`)")
        })?;
        let json = BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .map_err(|e| format!("lease ticket is corrupt: {e}"))?;
        let ticket: Self =
            serde_json::from_slice(&json).map_err(|e| format!("lease ticket is corrupt: {e}"))?;
        ticket.secret_bytes()?;
        Ok(ticket)
    }

    pub fn secret_bytes(&self) -> Result<[u8; SECRET_LEN], String> {
        let bytes = BASE64URL_NOPAD
            .decode(self.secret.as_bytes())
            .map_err(|e| format!("lease ticket secret is corrupt: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| format!("lease ticket secret must be {SECRET_LEN} bytes"))
    }
}

/// Borrower side: redeem on `conn`. Returns the lender's expiry (Unix
/// seconds). The messages are ekapkgs-cli's.
pub async fn redeem(conn: &Connection, secret: &[u8; SECRET_LEN]) -> Result<u64, String> {
    let exchange = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        let mut hello = Vec::with_capacity(MAGIC.len() + SECRET_LEN);
        hello.extend_from_slice(MAGIC);
        hello.extend_from_slice(secret);
        send.write_all(&hello).await.map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let mut reply = [0u8; 9];
        recv.read_exact(&mut reply)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(reply)
    };
    let reply = tokio::time::timeout(HANDSHAKE_TIMEOUT, exchange)
        .await
        .map_err(|_| "lender did not answer the lease redemption in time".to_owned())??;
    let mut exp = [0u8; 8];
    exp.copy_from_slice(&reply[1..]);
    let expires_at = u64::from_le_bytes(exp);
    match Status::from_byte(reply[0]) {
        Some(Status::Ok) => Ok(expires_at),
        Some(Status::BadSecret) => Err("the lender rejected this ticket's secret".into()),
        Some(Status::AlreadyRedeemed) => {
            Err("this lease ticket was already redeemed by another machine".into())
        }
        Some(Status::Expired) => Err("this lease has expired".into()),
        None => Err(format!("lender sent an unknown lease status {}", reply[0])),
    }
}

/// Lender side (tests, and a reference for the format): read a
/// redemption from the control stream; the secret presented.
pub async fn read_redemption(recv: &mut RecvStream) -> Result<[u8; SECRET_LEN], String> {
    let mut hello = [0u8; MAGIC.len() + SECRET_LEN];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, recv.read_exact(&mut hello))
        .await
        .map_err(|_| "borrower did not send a redemption in time".to_owned())?
        .map_err(|e| e.to_string())?;
    if &hello[..MAGIC.len()] != MAGIC {
        return Err("borrower spoke an unknown lease protocol".into());
    }
    let mut secret = [0u8; SECRET_LEN];
    secret.copy_from_slice(&hello[MAGIC.len()..]);
    Ok(secret)
}

/// Lender side: answer a redemption.
pub async fn send_status(
    send: &mut SendStream,
    status: Status,
    expires_at: u64,
) -> Result<(), String> {
    let mut reply = [0u8; 9];
    reply[0] = status as u8;
    reply[1..].copy_from_slice(&expires_at.to_le_bytes());
    send.write_all(&reply).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use iroh::{RelayUrl, SecretKey};

    // Golden tickets made by ekapkgs-cli's own `ticket.rs` (revision
    // `c87de4a`, built offline in a scratch crate that includes the file
    // unmodified): `Ticket::encode` of the values below.

    /// ekapkgs's own test sample (`ticket.rs`, `sample()`).
    const GOLDEN_SAMPLE: &str = "ekalease1eyJhZGRyIjp7ImlkIjoiZWE0YTZjNjNlMjljNTIwYWJlZjU1MDdiMTMyZWM1Zjk5NTQ3NzZhZWJlYmU3YjkyNDIxZWVhNjkxNDQ2ZDIyYyIsImFkZHJzIjpbXX0sInNlY3JldCI6IkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUUiLCJleHBpcmVzX2F0IjoxODAwMDAwMDAwLCJzeXN0ZW1zIjpbIng4Nl82NC1saW51eCIsImk2ODYtbGludXgiXSwiZmVhdHVyZXMiOlsiYmlnLXBhcmFsbGVsIl0sImpvYnMiOjR9";

    /// Direct addresses and a relay.
    const GOLDEN_ADDRS: &str = "ekalease1eyJhZGRyIjp7ImlkIjoiODEzOTc3MGVhODdkMTc1ZjU2YTM1NDY2YzM0YzdlY2NjYjhkOGE5MWI0ZWUzN2EyNWRmNjBmNWI4ZmM5YjM5NCIsImFkZHJzIjpbeyJSZWxheSI6Imh0dHBzOi8vcmVsYXkuZXhhbXBsZS5jb20vIn0seyJJcCI6IjEyNy4wLjAuMTo3NDYxIn0seyJJcCI6Ils6OjFdOjc0NjEifV19LCJzZWNyZXQiOiJBQUVDQXdRRkJnY0lDUW9MREEwT0R4QVJFaE1VRlJZWEdCa2FHeHdkSGg4IiwiZXhwaXJlc19hdCI6MTkwMDAwMDAwMCwic3lzdGVtcyI6WyJhYXJjaDY0LWxpbnV4Il0sImZlYXR1cmVzIjpbXSwiam9icyI6MX0";

    /// The sample with an 8-byte secret: ekapkgs refuses it on decode.
    const GOLDEN_SHORT_SECRET: &str = "ekalease1eyJhZGRyIjp7ImlkIjoiZWE0YTZjNjNlMjljNTIwYWJlZjU1MDdiMTMyZWM1Zjk5NTQ3NzZhZWJlYmU3YjkyNDIxZWVhNjkxNDQ2ZDIyYyIsImFkZHJzIjpbXX0sInNlY3JldCI6IkFRRUJBUUVCQVFFIiwiZXhwaXJlc19hdCI6MTgwMDAwMDAwMCwic3lzdGVtcyI6WyJ4ODZfNjQtbGludXgiLCJpNjg2LWxpbnV4Il0sImZlYXR1cmVzIjpbImJpZy1wYXJhbGxlbCJdLCJqb2JzIjo0fQ";

    fn sample() -> Ticket {
        let key = SecretKey::from_bytes(&[7u8; 32]);
        Ticket {
            addr: EndpointAddr::new(key.public()),
            secret: BASE64URL_NOPAD.encode(&[1u8; SECRET_LEN]),
            expires_at: 1_800_000_000,
            systems: vec!["x86_64-linux".to_owned(), "i686-linux".to_owned()],
            features: vec!["big-parallel".to_owned()],
            jobs: 4,
        }
    }

    fn with_addrs() -> Ticket {
        let key = SecretKey::from_bytes(&[2u8; 32]);
        let url: RelayUrl = "https://relay.example.com".parse().unwrap();
        Ticket {
            addr: EndpointAddr::new(key.public())
                .with_ip_addr("127.0.0.1:7461".parse().unwrap())
                .with_ip_addr("[::1]:7461".parse().unwrap())
                .with_relay_url(url),
            secret: BASE64URL_NOPAD.encode(&(0u8..32).collect::<Vec<_>>()),
            expires_at: 1_900_000_000,
            systems: vec!["aarch64-linux".to_owned()],
            features: vec![],
            jobs: 1,
        }
    }

    #[test]
    fn golden_tickets_decode_and_encode_identically() {
        for (golden, want) in [(GOLDEN_SAMPLE, sample()), (GOLDEN_ADDRS, with_addrs())] {
            let t = Ticket::decode(golden).unwrap();
            assert_eq!(t, want);
            // The same bytes as ekapkgs-cli writes.
            assert_eq!(t.encode().unwrap(), golden);
            assert_eq!(Ticket::decode(&format!("  {golden}\n")).unwrap(), want);
        }
        let t = Ticket::decode(GOLDEN_ADDRS).unwrap();
        assert_eq!(
            t.secret_bytes().unwrap().to_vec(),
            (0u8..32).collect::<Vec<_>>()
        );
        assert_eq!(t.addr.ip_addrs().count(), 2);
        assert_eq!(
            t.addr.relay_urls().next().unwrap().to_string(),
            "https://relay.example.com/"
        );
    }

    #[test]
    fn refuses_what_ekapkgs_refuses() {
        let e = Ticket::decode(GOLDEN_SHORT_SECRET).unwrap_err();
        assert!(e.contains("must be 32 bytes"), "{e}");
        assert!(Ticket::decode("endpointabc").is_err());
        assert!(Ticket::decode("ekalease1!!!").is_err());
        // Tampered JSON is corrupt (ekalease1 has no signature: a changed
        // secret fails at the lender, a changed node id fails TLS).
        let mut b = GOLDEN_SAMPLE.as_bytes().to_vec();
        let i = b.len() - 3;
        b[i] = b'!';
        assert!(Ticket::decode(std::str::from_utf8(&b).unwrap()).is_err());
    }
}
