//! Strict hybrid key-exchange group with observation.
//!
//! Quinn does not expose the negotiated group, so the only group installed in
//! the provider is a thin wrapper around rustls's X25519MLKEM768 that counts
//! completed exchanges. Because it is the *only* group configured, a
//! handshake that completes necessarily used it; the counters make that
//! visible in `outsy status` and testable.

use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup};
use std::sync::atomic::{AtomicU64, Ordering};

static HYBRID_DONE: AtomicU64 = AtomicU64::new(0);
static OTHER_DONE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KxStats {
    pub hybrid_completed: u64,
    pub other_completed: u64,
}

pub fn kx_stats() -> KxStats {
    KxStats {
        hybrid_completed: HYBRID_DONE.load(Ordering::Relaxed),
        other_completed: OTHER_DONE.load(Ordering::Relaxed),
    }
}

fn record(g: NamedGroup) {
    if g == NamedGroup::X25519MLKEM768 {
        HYBRID_DONE.fetch_add(1, Ordering::Relaxed);
    } else {
        OTHER_DONE.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct Observed(&'static dyn SupportedKxGroup);

struct ObservedKx(Box<dyn ActiveKeyExchange>);

impl SupportedKxGroup for Observed {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ObservedKx(self.0.start()?)))
    }
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let r = self.0.start_and_complete(peer)?;
        record(r.group);
        Ok(r)
    }
    fn name(&self) -> NamedGroup {
        self.0.name()
    }
    fn fips(&self) -> bool {
        self.0.fips()
    }
}

impl ActiveKeyExchange for ObservedKx {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let g = self.0.group();
        let s = self.0.complete(peer)?;
        record(g);
        Ok(s)
    }
    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }
    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

static OBSERVED: Observed = Observed(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);

/// The single permitted group. `observe` is kept for symmetry with tests that
/// want the bare group.
pub fn strict_group(observe: bool) -> &'static dyn SupportedKxGroup {
    if observe {
        &OBSERVED
    } else {
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
    }
}
