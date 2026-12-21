//! Embed Outsy in an application.
//!
//! Where the tunnel gives every program on a machine a route to a remote
//! network, this gives one program a direct, authenticated connection to one
//! peer, with no system interface, no privileges and no firewall changes:
//!
//! * **Reliable streams** for requests, commands and files, with a priority
//!   per class.
//! * **Datagram flows** for media and live state. Each flow has a class, an
//!   optional deadline and an optional latest-only rule, and a scheduler keeps
//!   the transport's queue to about two milliseconds, so what waits is ordered
//!   and can expire instead of piling up in a buffer.
//! * **Path metrics** (round-trip time, loss, capacity estimate, queue age)
//!   for the application to adapt to: lowering a bitrate before video freezes.
//! * **Authorization**, by service name, checked by the side that offers the
//!   service. A node must say what it offers; there is no default.
//!
//! The handshake is the tunnel's: TLS 1.3 with X25519MLKEM768 only, device
//! certificates under the tenant root, no 0-RTT and no resumption.
//!
//! ```no_run
//! # use outsy_sdk::*; use std::sync::Arc; use std::time::Duration;
//! # async fn demo(cfg: Config, peer_addr: std::net::SocketAddr, peer_id: &str) -> Result<(), Box<dyn std::error::Error>> {
//! let node = Node::bind("0.0.0.0:0".parse()?, cfg)?;
//! let session = node.connect(peer_addr, peer_id).await?;
//!
//! // Video: late frames are dropped, never queued behind newer ones.
//! let video = session.open_flow(FlowSpec::realtime("display.cast", Duration::from_millis(40))).await?;
//! video.send(b"frame")?;
//!
//! // Pointer position: only the newest matters.
//! let pointer = session.open_flow(FlowSpec::interactive("display.input").latest_only()).await?;
//! pointer.send(&[1, 2, 3, 4])?;
//!
//! // Adapt to the network.
//! let mut m = session.subscribe_metrics(Duration::from_millis(250));
//! m.changed().await?;
//! println!("rtt {:?}", m.borrow().rtt);
//! # Ok(()) }
//! ```

use outsy_transport::quinn;

pub mod files;
mod link;
mod member;
mod metrics;
mod node;
mod policy;
mod session;
pub mod tcp;
pub mod wire;

pub use link::Link;
pub use member::{
    Event, Member, MemberConfig, MemberError, Offer, RelayAt, Request, Route, ServiceStream,
};
pub use metrics::PathMetrics;
pub use node::{Config, Error, Node, Path, REVOKED};
pub use outsy_qos::{Budget, Class, ClassStats};
pub use policy::PolicyAuthorizer;
pub use session::{Authorizer, Datagram, Flow, FlowSpec, Incoming, SendError, Session, DENIED};
pub use wire::{FLOW_HEADER, MAX_SERVICE};

/// Why a flow or stream could not be opened.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    #[error("the peer does not allow this service")]
    Denied,
    #[error("service names are 1 to 64 characters of letters, digits and . - _ /")]
    BadService,
    #[error("the peer does not accept datagrams")]
    NoDatagrams,
    #[error("too many flows are open")]
    TooManyFlows,
    #[error("the peer did not answer in time")]
    Timeout,
    #[error("connection: {0}")]
    Connection(String),
}

impl From<quinn::ConnectionError> for OpenError {
    fn from(e: quinn::ConnectionError) -> Self {
        OpenError::Connection(e.to_string())
    }
}
