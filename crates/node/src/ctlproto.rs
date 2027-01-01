//! Wire messages of the coordinator (ALPN outsy-ctl/1) and the relay
//! (ALPN outsy-relay/1). One request per QUIC stream, see `outsy_transport::ctl`.

use outsy_model::Code;
use outsy_trust::hybrid::PqRequest;
use outsy_trust::{MembershipProof, SignedAsk, SignedPolicy, SignedReport, SignedVerdict};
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
        /// Verdicts held for the policy's trial.
        #[serde(default)]
        have_verdicts: usize,
        /// This node can follow a policy on trial. A coordinator publishes
        /// one only when every member has said so.
        #[serde(default)]
        trials: bool,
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
        #[serde(default)]
        have_verdicts: usize,
        #[serde(default)]
        trials: bool,
    },
    /// Where can this member be reached? The member is told to open its
    /// firewall toward the caller at the same time. Needs a node certificate.
    Find { peer: String },
    /// Hand the coordinator a newly signed policy. The signature is the credential.
    Publish { signed: SignedPolicy },
    /// The root key's `keep` or `drop` for the policy on trial. The signature
    /// is the credential.
    Verdict { verdict: SignedVerdict },
    /// What this node could still reach during a trial. Needs a node
    /// certificate for the key that signed it.
    Report { report: SignedReport },
    /// The held policy and how its trial is going, for the root key's holder.
    Trial { ask: SignedAsk },
    /// Have the members named in `ask` try those connections now, before a
    /// policy goes on trial, and report back.
    Probe { ask: SignedAsk },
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
    Trial {
        /// The held policy, with its base, verdicts and membership proofs.
        signed: Option<SignedPolicy>,
        /// Members that can follow a trial.
        capable: Vec<String>,
        /// Reports on the held policy's trial.
        reports: Vec<SignedReport>,
        /// Members that have not said they hold this policy and its verdicts.
        #[serde(default)]
        unconfirmed: Vec<String>,
    },
    Ok {
        message: String,
    },
    /// Addresses to try: the peer's own first, then the one seen from here.
    Found {
        candidates: Vec<String>,
    },
    /// Sent down a watch stream to a member that can follow trials: try the
    /// connections it is named in and report.
    Probe {
        ask: SignedAsk,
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
