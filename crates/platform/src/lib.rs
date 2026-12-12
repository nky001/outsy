//! Linux host integration: TUN, routes, firewall, DNS and sysctl changes,
//! applied from a typed `Plan` by the privileged helper.

pub mod apply;
pub mod exec;
pub mod nft;
pub mod plan;
pub mod proto;
#[cfg(target_os = "linux")]
pub mod tun;

#[cfg(test)]
mod tests;
