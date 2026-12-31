//! The bodies of the lease operations (`ekabuild-peer-1`, framed as every
//! private operation): JSON, bounded by the private request limit.
//!
//! | Op | Request | Response | Who |
//! |---|---|---|---|
//! | `LeaseRedeem` | [`RedeemRequest`] | [`RedeemReply`] | any node admitted for redemption |
//! | `LeaseStatus` | — | [`StatusReply`] | the node bound to a lease |
//! | `LeaseAdmin` | [`AdminRequest`] | JSON (per request) | trusted socket clients (`ekabuild lease`) |

use serde::{Deserialize, Serialize};

use super::limits::Limits;

/// `LeaseRedeem` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemRequest {
    /// The lease id (hex).
    pub id: String,
    /// The secret, base64url without padding.
    pub secret: String,
}

/// Why a redemption was refused, or that it was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RedeemStatus {
    Ok,
    /// No such lease, or the secret does not match (indistinguishable).
    BadSecret,
    /// Another node redeemed it.
    AlreadyRedeemed,
    Expired,
    Revoked,
    /// The ticket was tried too often with a wrong secret (§8.3).
    TooManyAttempts,
    /// This node holds another live lease from this lender.
    NodeHasLease,
}

impl RedeemStatus {
    /// The borrower's message.
    pub fn message(self) -> &'static str {
        match self {
            Self::Ok => "redeemed",
            Self::BadSecret => "the lender rejected this ticket's secret",
            Self::AlreadyRedeemed => {
                "this lease ticket was already redeemed by another machine (revoke it on the lender \
                 if that was not you)"
            }
            Self::Expired => "this lease has expired",
            Self::Revoked => "this lease was revoked by the lender",
            Self::TooManyAttempts => "this lease ticket was tried too often and is locked",
            Self::NodeHasLease => {
                "this machine already holds another lease from this lender; revoke it first"
            }
        }
    }
}

/// `LeaseRedeem` response: the lender's authoritative terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemReply {
    pub status: RedeemStatus,
    /// Unix seconds.
    pub expiry: u64,
    pub limits: Limits,
    pub systems: Vec<String>,
    pub features: Vec<String>,
    /// The lender's Nix signing public keys (`name:base64`).
    pub signing_keys: Vec<String>,
}

/// A lease's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeaseState {
    /// Issued, not redeemed yet (lender side).
    Open,
    Active,
    /// No new builds; running ones and copy-back continue until expiry.
    Draining,
    Revoked,
    Expired,
}

impl LeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "open" => Self::Open,
            "active" => Self::Active,
            "draining" => Self::Draining,
            "revoked" => Self::Revoked,
            "expired" => Self::Expired,
            _ => return None,
        })
    }

    /// Whether the lease has ended for good.
    pub fn ended(self) -> bool {
        matches!(self, Self::Revoked | Self::Expired)
    }
}

/// Per-lease counters (no billing, §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Usage {
    /// Build requests served.
    pub builds: u64,
    /// Bytes the borrower added (imports and pushes).
    pub bytes_in: u64,
    /// Bytes the borrower read (NARs and CAS objects).
    pub bytes_out: u64,
    /// Bytes charged to the disk quota.
    pub disk: u64,
    /// CPU time of the lease's builds, microseconds (their cgroups'
    /// `cpu.stat` user + system; 0 without `use-cgroups`). Absent from
    /// older lenders' replies.
    #[serde(default)]
    pub cpu_usec: u64,
}

/// `LeaseStatus` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReply {
    pub id: String,
    pub state: LeaseState,
    /// Unix seconds.
    pub expiry: u64,
    pub usage: Usage,
    /// `LeaseEnding` (`docs/m6-design.md` §3.2): the lease is in its last
    /// [`ENDING_WINDOW`](super::ENDING_WINDOW), or used up its CPU time:
    /// the borrower places nothing new on it. Absent from older lenders.
    #[serde(default)]
    pub ending: bool,
}

/// A `LeaseStatus` request body (empty: answer at once). With `wait_ms`,
/// the lender answers when the lease's state or `ending` differs from
/// what the borrower knows (`state`, `ending`), or after `wait_ms`: the
/// borrower's long poll, so a revocation, drain or `LeaseEnding` reaches
/// it at once (pushed) rather than at its next poll. Older lenders ignore
/// it and answer at once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusRequest {
    /// End the lease (the borrower revokes it).
    #[serde(default)]
    pub release: bool,
    #[serde(default)]
    pub wait_ms: u64,
    #[serde(default)]
    pub state: Option<LeaseState>,
    #[serde(default)]
    pub ending: bool,
}

/// `LeaseAdmin` request (`ekabuild lease …`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum AdminRequest {
    /// Lend: print a ticket.
    Issue {
        /// Seconds.
        duration: u64,
        jobs: u32,
        #[serde(default)]
        cores: u32,
        #[serde(default)]
        disk: u64,
        #[serde(default)]
        systems: Vec<String>,
        #[serde(default)]
        features: Vec<String>,
        /// Direct addresses to put in the ticket (default: the
        /// endpoint's).
        #[serde(default)]
        addrs: Vec<String>,
        /// Caps of the borrower's `timeout` and `max-silent-time`
        /// (seconds) and `max-build-log-size` (bytes); 0: the lender's
        /// own settings apply.
        #[serde(default)]
        timeout: u64,
        #[serde(default)]
        max_silent_time: u64,
        #[serde(default)]
        max_log_size: u64,
        /// CPU seconds the lease's builds may use (0: none).
        #[serde(default)]
        cpu: u64,
    },
    /// Borrow: redeem a ticket and add the lease executor.
    Accept {
        ticket: String,
        /// `verified` (default), `untrusted`, `trusted` or
        /// `trusted-unsigned`.
        #[serde(default)]
        trust: Option<String>,
        /// The executor's speed factor (default 1).
        #[serde(default)]
        speed: Option<f32>,
        /// The lender's signing key for `trusted`, when the ticket has none.
        #[serde(default)]
        key: Option<String>,
    },
    List,
    /// End a lease now (either side).
    Revoke {
        id: String,
    },
    /// No new builds (either side); running ones finish.
    Drain {
        id: String,
    },
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn json_forms() {
        let r = AdminRequest::Issue {
            duration: 3600,
            jobs: 2,
            cores: 0,
            disk: 0,
            systems: vec![],
            features: vec![],
            addrs: vec![],
            timeout: 0,
            max_silent_time: 0,
            max_log_size: 0,
            cpu: 0,
        };
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.starts_with(r#"{"action":"issue","duration":3600"#), "{j}");
        assert_eq!(serde_json::from_str::<AdminRequest>(&j).unwrap(), r);
        let m: AdminRequest =
            serde_json::from_str(r#"{"action":"issue","duration":60,"jobs":1}"#).unwrap();
        assert!(matches!(
            m,
            AdminRequest::Issue {
                cores: 0,
                cpu: 0,
                ..
            }
        ));
        // `LeaseStatus`: an empty or older body asks at once; older
        // replies have no `ending`.
        let q: StatusRequest = serde_json::from_str(r#"{"release":true}"#).unwrap();
        assert!(q.release && q.wait_ms == 0 && q.state.is_none());
        let old: StatusReply = serde_json::from_str(
            r#"{"id":"x","state":"active","expiry":1,"usage":{"builds":0,"bytes_in":0,"bytes_out":0,"disk":0}}"#,
        )
        .unwrap();
        assert!(!old.ending);
        assert_eq!(
            serde_json::to_string(&RedeemStatus::AlreadyRedeemed).unwrap(),
            r#""already-redeemed""#
        );
        for s in [
            LeaseState::Open,
            LeaseState::Active,
            LeaseState::Draining,
            LeaseState::Revoked,
            LeaseState::Expired,
        ] {
            assert_eq!(LeaseState::parse(s.as_str()), Some(s));
        }
        assert!(serde_json::from_str::<AdminRequest>(r#"{"action":"steal"}"#).is_err());
    }
}
