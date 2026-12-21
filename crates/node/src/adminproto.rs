//! The local administration channel of `outsy-control`: a Unix socket only the
//! user running the coordinator (and root) may open. One JSON object per line
//! in each direction.

use outsy_model::Role;
use outsy_trust::{MembershipProof, SignedPolicy};
use serde::{Deserialize, Serialize};

/// A request or reply longer than this is refused.
pub const MAX_LINE: usize = 4 << 20;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum AdminReq {
    Status,
    /// Redemptions accepted at or after `since` (unix seconds).
    Claims {
        since: u64,
    },
    /// Keep the connection open and send each redemption as it happens.
    WatchClaims,
    /// The policy in force, with its membership proofs.
    Current,
    Publish {
        signed: SignedPolicy,
    },
    /// Create an invite. Needs the coordinator to hold an operator key.
    Invite {
        name: String,
        role: Role,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        site: Option<String>,
        valid_secs: u64,
    },
    /// Remove a member for good. Needs an operator key.
    Revoke {
        node: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub tenant: String,
    pub generation: u64,
    pub root_generation: u64,
    pub lease_secs_left: u64,
    pub issuer_days_left: i64,
    pub certificate_days_left: i64,
    pub members: usize,
    pub invites_open: usize,
    /// Members holding a watch connection right now.
    pub watching: usize,
    /// Days left on the operator key, if the coordinator holds one.
    pub operator_days_left: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum AdminResp {
    Status(Status),
    Claims {
        claims: Vec<MembershipProof>,
    },
    Claim {
        claim: MembershipProof,
    },
    Current {
        signed: Option<SignedPolicy>,
    },
    /// The secret is shown once; the coordinator does not keep it.
    Invite {
        secret: String,
        expires_at: u64,
    },
    Ok {
        message: String,
    },
    Err {
        message: String,
    },
}
