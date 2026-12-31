//! Leases (`docs/m6-design.md` §3, M6b WP6): a time-boxed,
//! capacity-bounded grant of build slots by a lender ekabuildd to one
//! borrower node, redeemed once (Decision 9).
//!
//! | Module | Content |
//! |---|---|
//! | [`ticket`] | `ekalease2` tickets: the lender's address, the secret, expiry and limits, signed with the lender's node key |
//! | [`ekalease1`] | ekapkgs-cli `ekalease1` tickets and their redemption protocol (ALPN `ekapkgs/lease/1`), byte for byte |
//! | [`wire`] | the bodies of `LeaseRedeem`, `LeaseStatus` and `LeaseAdmin` |
//! | `limits` | lender limits, the drain rule and quota accounting |
//! | `connect` | the borrower side: redeeming, polling the status, and the `ekalease1` connector |
//!
//! The daemon side (the lease book, the lender's checks, the borrower's
//! executor) is `ekabuildd/src/lease.rs`.

mod connect;
pub mod ekalease1;
mod limits;
pub mod ticket;
pub mod wire;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use self::connect::{ekalease1_connector, lease_status, lease_status_wait, redeem};
pub use self::limits::{DRAIN_FACTOR, ENDING_WINDOW, Limits, Quota, placeable};
pub use self::ticket::{LeaseId, Ticket};

/// Unix seconds now.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Time left until the Unix time `at`.
pub fn until(at: u64) -> Duration {
    Duration::from_secs(at.saturating_sub(unix_now()))
}

/// A duration like `90s`, `30m`, `4h` or `1d`; a bare number is minutes
/// (as ekapkgs `lease grant --ttl`).
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("invalid duration '{s}' (expected e.g. 30m, 4h, 1d)"))?;
    let secs = match unit {
        "s" => 1,
        "" | "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return Err(format!("invalid duration unit in '{s}' (use s, m, h or d)")),
    };
    Ok(Duration::from_secs(n.saturating_mul(secs)))
}

/// A size like `20G`, `512M`, `64K` or a number of bytes (binary units).
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(split);
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("invalid size '{s}' (expected e.g. 20G, 512M)"))?;
    let shift = match unit {
        "" => 0,
        "K" | "k" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return Err(format!("invalid size unit in '{s}' (use K, M, G or T)")),
    };
    n.checked_mul(1 << shift)
        .ok_or_else(|| format!("size '{s}' is too large"))
}

/// A ticket of either format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyTicket {
    /// An ekabuildd lender.
    V2(Ticket),
    /// An ekapkgs-cli lender (`nix daemon --stdio --force-untrusted`).
    V1(ekalease1::Ticket),
}

impl AnyTicket {
    /// Decode by prefix: `ekalease2…` or `ekalease1…`. An `ekalease2`
    /// ticket's signature is verified.
    pub fn decode(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.starts_with(ticket::PREFIX) {
            Ticket::decode(s).map(Self::V2)
        } else if s.starts_with(ekalease1::PREFIX) {
            ekalease1::Ticket::decode(s).map(Self::V1)
        } else {
            Err(format!(
                "not a lease ticket (expected it to start with '{}' or '{}')",
                ticket::PREFIX,
                ekalease1::PREFIX
            ))
        }
    }

    /// Unix seconds.
    pub fn expiry(&self) -> u64 {
        match self {
            Self::V2(t) => t.expiry,
            Self::V1(t) => t.expires_at,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn durations_and_sizes() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(parse_duration("45").unwrap(), Duration::from_secs(2700));
        assert_eq!(parse_duration("4h").unwrap(), Duration::from_secs(14400));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86400));
        assert!(parse_duration("h").is_err());
        assert!(parse_duration("2w").is_err());
        assert!(parse_duration("-1h").is_err());
        assert_eq!(parse_size("1024").unwrap(), 1024);
        assert_eq!(parse_size("4K").unwrap(), 4096);
        assert_eq!(parse_size("20G").unwrap(), 20 << 30);
        assert!(parse_size("1P").is_err());
        assert!(parse_size("G").is_err());
        assert!(parse_size("99999999999999T").is_err());
    }

    #[test]
    fn any_ticket_by_prefix() {
        let e = AnyTicket::decode("endpointabc").unwrap_err();
        assert!(e.contains("not a lease ticket"), "{e}");
    }
}
