//! Node-local configuration, persistent state and the CLI<->daemon protocol.
//! Shared by `outsy` (viewer/operator) and `outsyd` (daemon).

pub mod adminproto;
pub mod config;
pub mod ctlproto;
pub mod ipc;
pub mod state;

pub use config::{validate_config, ConfigIssue, NodeConfig};
pub use state::{Paths, Store};
