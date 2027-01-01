//! Stable machine-readable outcome codes. Operators and scripts match on
//! these; the human text may change, the code string may not.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Ok,
    /// No observation of the service exists at the gateway.
    ServiceAbsent,
    /// Caller may not see the inventory entry.
    DiscoveryDenied,
    /// Caller may see it but no grant permits traffic.
    TrafficDenied,
    /// Policy expired, or the binding the decision relied on expired.
    PolicyExpired,
    /// Local route or alias block conflicts with another route.
    RouteConflict,
    /// Route to the alias is missing or points somewhere else.
    RouteMissing,
    /// No authorized path (direct or relay) to the site gateway.
    PathUnavailable,
    /// Path exists but the endpoint did not answer a bounded probe.
    EndpointUnreachable,
    /// Name did not resolve to the expected site-qualified alias.
    DnsMismatch,
    /// Control plane (coordinator) unreachable; policy still valid.
    ControlUnreachable,
    /// Device identity changed at the bound address.
    IdentityMismatch,
    /// Peer authentication or key agreement failed.
    AuthFailed,
    /// Request referenced something that does not exist.
    NotFound,
    /// Policy or state rejected as stale/replayed.
    Stale,
    /// Malformed input.
    Invalid,
    /// Operation needs privileges, hardware or infrastructure not available.
    Unsupported,
    /// A policy on trial was dropped: a connection that worked stopped working.
    TrialDropped,
    /// A policy on trial still needs `keep` or `drop`.
    TrialUndecided,
    /// A command waits for a person to approve it.
    ApprovalPending,
}

impl Code {
    pub fn as_str(&self) -> &'static str {
        match self {
            Code::Ok => "ok",
            Code::ServiceAbsent => "service_absent",
            Code::DiscoveryDenied => "discovery_denied",
            Code::TrafficDenied => "traffic_denied",
            Code::PolicyExpired => "policy_expired",
            Code::RouteConflict => "route_conflict",
            Code::RouteMissing => "route_missing",
            Code::PathUnavailable => "path_unavailable",
            Code::EndpointUnreachable => "endpoint_unreachable",
            Code::DnsMismatch => "dns_mismatch",
            Code::ControlUnreachable => "control_unreachable",
            Code::IdentityMismatch => "identity_mismatch",
            Code::AuthFailed => "auth_failed",
            Code::NotFound => "not_found",
            Code::Stale => "stale",
            Code::Invalid => "invalid",
            Code::Unsupported => "unsupported",
            Code::TrialDropped => "trial_dropped",
            Code::TrialUndecided => "trial_undecided",
            Code::ApprovalPending => "approval_pending",
        }
    }

    /// Process exit status used by the CLI. 0 is success; each failure class
    /// is distinct so shell scripts can branch without parsing text.
    pub fn exit_code(&self) -> i32 {
        match self {
            Code::Ok => 0,
            Code::Invalid => 2,
            Code::NotFound => 3,
            Code::DiscoveryDenied | Code::TrafficDenied => 10,
            Code::ServiceAbsent => 11,
            Code::PolicyExpired | Code::Stale => 12,
            Code::RouteConflict | Code::RouteMissing => 13,
            Code::PathUnavailable | Code::ControlUnreachable => 14,
            Code::EndpointUnreachable => 15,
            Code::DnsMismatch => 16,
            Code::IdentityMismatch | Code::AuthFailed => 17,
            Code::Unsupported => 18,
            Code::TrialDropped => 19,
            Code::TrialUndecided => 20,
            Code::ApprovalPending => 21,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub struct OutsyError {
    pub code: Code,
    pub message: String,
}

impl OutsyError {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
