//! A connection that comes back by itself.
//!
//! A session ends when the path is lost for long enough or the peer restarts.
//! A [`Link`] connects again, waiting longer between attempts while they fail,
//! and hands out each new session. What lived on the old one (flows, streams, a
//! media peer) is gone with it: start them again on the new one.

use crate::{Node, Session};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const FIRST_WAIT: Duration = Duration::from_millis(250);
const LONGEST_WAIT: Duration = Duration::from_secs(10);
/// A session that lasted this long was healthy: retry quickly again.
const HEALTHY: Duration = Duration::from_secs(10);

/// Keeps one peer connected for as long as this value lives.
pub struct Link {
    current: watch::Receiver<Option<Arc<Session>>>,
    task: JoinHandle<()>,
}

impl Node {
    /// Stay connected to `peer`, over `relay` when UDP gets no answer.
    pub fn keep_connected(
        self: &Arc<Self>,
        addr: SocketAddr,
        relay: Option<SocketAddr>,
        peer: &str,
    ) -> Link {
        let (tx, current) = watch::channel(None);
        let (node, peer) = (self.clone(), peer.to_owned());
        let task = tokio::spawn(async move {
            let mut wait = FIRST_WAIT;
            loop {
                let attempt = match relay {
                    Some(r) => node.connect_or_relay(addr, r, &peer).await.map(|s| s.0),
                    None => node.connect(addr, &peer).await,
                };
                match attempt {
                    Ok(session) => {
                        let session = Arc::new(session);
                        let since = Instant::now();
                        if tx.send(Some(session.clone())).is_err() {
                            session.close();
                            return;
                        }
                        session.closed().await;
                        let _ = tx.send(None);
                        if since.elapsed() >= HEALTHY {
                            wait = FIRST_WAIT;
                        }
                    }
                    Err(e) => tracing::debug!(%peer, error = %e, "connect failed"),
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(LONGEST_WAIT);
            }
        });
        Link { current, task }
    }
}

impl Link {
    /// The session in use, if connected now.
    pub fn session(&self) -> Option<Arc<Session>> {
        self.current.borrow().clone()
    }

    /// The next session: the current one if it has not been handed out yet,
    /// otherwise wait for a new one.
    pub async fn next(&mut self) -> Option<Arc<Session>> {
        loop {
            if self.current.has_changed().ok()? {
                if let Some(s) = self.current.borrow_and_update().clone() {
                    return Some(s);
                }
            }
            self.current.changed().await.ok()?;
            // `changed` marks the value seen; read it here.
            if let Some(s) = self.current.borrow().clone() {
                return Some(s);
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(s) = self.current.borrow().as_ref() {
            s.close();
        }
    }
}
