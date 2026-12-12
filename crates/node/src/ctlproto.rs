//! Wire messages of the coordinator (ALPN outsy-ctl/1) and the relay
//! (ALPN outsy-relay/1). One request per QUIC stream, see `outsy_transport::ctl`.

use outsy_model::Code;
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
    },
    /// Newer policy (or newer membership proofs) than I hold? Needs a node certificate.
    Policy {
        have_generation: u64,
        have_memberships: usize,
    },
    /// Hand the coordinator a newly signed policy. The signature is the credential.
    Publish { signed: SignedPolicy },
    /// A fresh certificate for the key this node already authenticates with.
    Renew { csr_pem: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum CtlResp {
    Enrolled {
        chain_pem: String,
        signed: SignedPolicy,
    },
    Policy {
        signed: Option<SignedPolicy>,
    },
    Renewed {
        chain_pem: String,
    },
    Ok {
        message: String,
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
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum RelayResp {
    Allocated { port: u16 },
    Port { port: Option<u16> },
    Err { code: Code, message: String },
}
