//! The bodies of the dial-in operations (`ekabuild-peer-1`, framed as
//! every private operation): JSON, bounded by the private request limit.
//!
//! | Op | Request | Response | Who |
//! |---|---|---|---|
//! | `DialinJoin` | [`JoinRequest`] | [`JoinReply`] | any node admitted to join (orchestrator with `dialin = true`) |
//! | `DialinAdmin` | [`AdminRequest`] | JSON (per request) | trusted socket clients (`ekabuild dialin`) |

use serde::{Deserialize, Serialize};

/// `DialinJoin` request: join, drain or leave (`docs/m8-dialin-design.md`
/// §4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum JoinRequest {
    /// Join (or rejoin) with a token and announce what this builder
    /// offers.
    Join {
        /// The token id (hex).
        token: String,
        /// The secret, base64url without padding.
        secret: String,
        systems: Vec<String>,
        #[serde(default)]
        supported_features: Vec<String>,
        #[serde(default)]
        mandatory_features: Vec<String>,
        max_jobs: u32,
        speed_factor: f32,
    },
    /// Take no new builds; the reply says how many are running.
    Drain,
    /// Leave now.
    Leave,
}

/// Why a join was refused, or that it was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JoinStatus {
    Ok,
    /// No such token, or the secret does not match (indistinguishable).
    BadToken,
    Expired,
    Revoked,
    /// The token's `max-builders` are joined already.
    Full,
    /// The orchestrator does not accept dial-in builders (`dialin`).
    Disabled,
    /// Drain or leave from a node that is not a member.
    NotMember,
}

impl JoinStatus {
    /// The builder's message.
    pub fn message(self) -> &'static str {
        match self {
            Self::Ok => "joined",
            Self::BadToken => "the orchestrator rejected this join token",
            Self::Expired => "this join token has expired",
            Self::Revoked => "this join token was revoked by the orchestrator",
            Self::Full => "this join token's builder limit is reached",
            Self::Disabled => "the orchestrator does not accept dial-in builders",
            Self::NotMember => "this builder has not joined the orchestrator",
        }
    }

    /// Whether retrying with the same token cannot help.
    pub fn permanent(self) -> bool {
        matches!(
            self,
            Self::BadToken | Self::Expired | Self::Revoked | Self::Disabled
        )
    }
}

/// `DialinJoin` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinReply {
    pub status: JoinStatus,
    /// The member's state: `active`, `draining`, `left` (or empty).
    #[serde(default)]
    pub state: String,
    /// Builds the orchestrator runs on this builder now.
    #[serde(default)]
    pub running: u64,
    /// Outputs only this builder holds that the orchestrator is copying
    /// home while it drains; it leaves once this and `running` are 0
    /// (concern 462).
    #[serde(default)]
    pub held: u64,
    /// The orchestrator's ping interval, seconds.
    #[serde(default)]
    pub heartbeat: u64,
    /// The executor the orchestrator made of this builder.
    #[serde(default)]
    pub executor: String,
}

impl JoinReply {
    pub fn refused(status: JoinStatus) -> Self {
        Self {
            status,
            state: String::new(),
            running: 0,
            held: 0,
            heartbeat: 0,
            executor: String::new(),
        }
    }
}

/// `DialinAdmin` request (`ekabuild dialin …`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case")]
pub enum AdminRequest {
    /// Orchestrator: issue a token.
    IssueToken {
        /// Seconds.
        duration: u64,
        #[serde(default)]
        name: String,
        /// 0: any number.
        #[serde(default)]
        max_builders: u32,
        /// The builders' trust class (default `trusted`).
        #[serde(default)]
        trust: Option<String>,
        /// Signing keys the builders' outputs need (`builder-keys`).
        #[serde(default)]
        keys: Vec<String>,
        /// Direct addresses to put in the token (default: the endpoint's).
        #[serde(default)]
        addrs: Vec<String>,
    },
    /// Orchestrator: the tokens, with their members.
    ListTokens,
    /// Orchestrator: revoke a token and kick its builders.
    RevokeToken { id: String },
    /// Builder: join with a token now and after restarts.
    Join { token: String },
    /// Builder: drain, then leave (`wait`: answer once left).
    Leave {
        #[serde(default)]
        wait: bool,
    },
    /// Either side: members (orchestrator) and this builder's membership.
    Status,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn json_forms() {
        let j: JoinRequest = serde_json::from_str(
            r#"{"action":"join","token":"ab","secret":"cd","systems":["x86_64-linux"],"max_jobs":2,"speed_factor":1.5}"#,
        )
        .unwrap();
        assert!(matches!(j, JoinRequest::Join { max_jobs: 2, .. }));
        let d: JoinRequest = serde_json::from_str(r#"{"action":"drain"}"#).unwrap();
        assert_eq!(d, JoinRequest::Drain);
        assert_eq!(
            serde_json::to_string(&JoinReply::refused(JoinStatus::BadToken)).unwrap(),
            r#"{"status":"bad-token","state":"","running":0,"held":0,"heartbeat":0,"executor":""}"#
        );
        let a: AdminRequest =
            serde_json::from_str(r#"{"action":"issue-token","duration":60}"#).unwrap();
        assert!(matches!(a, AdminRequest::IssueToken { duration: 60, .. }));
        let l: AdminRequest = serde_json::from_str(r#"{"action":"leave"}"#).unwrap();
        assert_eq!(l, AdminRequest::Leave { wait: false });
        assert!(JoinStatus::Revoked.permanent());
        assert!(!JoinStatus::Full.permanent());
    }
}
