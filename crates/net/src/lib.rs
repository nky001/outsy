//! Packet validation, address translation and per-peer flow state.
//! No sockets and no OS calls: everything here is unit-testable.

pub mod engine;
pub mod flow;
pub mod icmp;
pub mod packet;

pub use engine::{DropReason, Dropped, Engine, PeerFlows, Stats};
pub use flow::{FlowTable, Timeouts, Tuple};

#[cfg(test)]
mod tests;
