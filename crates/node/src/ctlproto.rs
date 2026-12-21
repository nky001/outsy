//! Wire messages of the coordinator (ALPN outsy-ctl/1) and the relay
//! (ALPN outsy-relay/1). One request per QUIC stream, see `outsy_transport::ctl`.

use outsy_model::Code;
use outsy_trust::hybrid::PqRequest;
use outsy_trust::{MembershipProof, SignedPolicy};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum CtlReq {
    /// Redeem an invite. Anonymous: the invite signature is the credential.
    Enroll {
        invite: String,
        csr_pem: String,
        proof: MembershipProof,
        /// The device's ML-DSA-65 key, on a hybrid network. Older clients leave it out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq: Option<PqRequest>,
    },
    /// Newer policy (or newer membership proofs) than I hold? Needs a node certificate.
    Policy {
        have_generation: u64,
        have_memberships: usize,
        /// Root generation held. Older clients leave it out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        have_root: Option<u64>,
    },
    /// Like `Policy`, but the stream stays open and every newer policy is sent
    /// as soon as it exists. Needs a node certificate.
    Watch {
        have_root: u64,
        have_generation: u64,
        have_memberships: usize,
        /// Addresses this node listens on, for peers on the same network.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        candidates: Vec<String>,
    },
    /// Where can this member be reached? The member is told to open its
    /// firewall toward the caller at the same time. Needs a node certificate.
    Find { peer: String },
    /// Hand the coordinator a newly signed policy. The signature is the credential.
    Publish { signed: SignedPolicy },
    /// A fresh certificate for the key this node already authenticates with.
    Renew {
        csr_pem: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq: Option<PqRequest>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum CtlResp {
    Enrolled {
        chain_pem: String,
        signed: SignedPolicy,
        /// The coordinator's clock, so a wrong one can be named.
        #[serde(default)]
        now: u64,
    },
    Policy {
        signed: Option<SignedPolicy>,
        #[serde(default)]
        now: u64,
    },
    Renewed {
        chain_pem: String,
    },
    Ok {
        message: String,
    },
    /// Addresses to try: the peer's own first, then the one seen from here.
    Found {
        candidates: Vec<String>,
    },
    /// Sent down a watch stream: someone at these addresses is about to call.
    Punch {
        to: Vec<String>,
    },
    Err {
        code: Code,
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum RelayReq {
    /// Reserve a relay port that forwards opaque datagrams to this node.
    Allocate,
    /// Which relay port reaches `node`?
    Resolve { node: String },
    /// Keep this stream open and say which port each new caller got, so the
    /// node can open its firewall toward it.
    Listen,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum RelayResp {
    Allocated { port: u16 },
    Port { port: Option<u16> },
    Open { port: u16 },
    Err { code: Code, message: String },
}
