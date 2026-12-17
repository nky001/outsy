use crate::metrics::PathMetrics;
use crate::wire::{self, Preface, FLOW_HEADER};
use crate::OpenError;
use bytes::Bytes;
use outsy_qos::{Budget, Class, FlowConfig, FlowId, Reject, Scheduler, MAX_FLOWS};
use outsy_transport::quinn;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Notify};

/// Reset code on a stream the peer was not allowed to open.
pub const DENIED: u32 = 403;
const PREFACE_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_WHEN_BACKED_UP: Duration = Duration::from_micros(500);
/// How much the transport may hold ahead of the wire, in time.
const TRANSPORT_QUEUE_TIME: f64 = 0.002;
const MTU: usize = 1500;
/// How often open flows are checked against the authorizer again.
const REVALIDATE: Duration = Duration::from_secs(1);

/// Decides, per service name, what a connected peer may open. The check runs
/// where the service lives, so a peer cannot grant itself access.
pub trait Authorizer: Send + Sync + 'static {
    fn allow(&self, peer: &str, service: &str) -> bool;
}

impl<F> Authorizer for F
where
    F: Fn(&str, &str) -> bool + Send + Sync + 'static,
{
    fn allow(&self, peer: &str, service: &str) -> bool {
        self(peer, service)
    }
}

/// How a flow should be treated on the way out.
#[derive(Clone, Debug)]
pub struct FlowSpec {
    pub service: String,
    pub class: Class,
    /// Drop a datagram that has waited longer than this.
    pub deadline: Option<Duration>,
    /// Keep only the newest datagram: pointer position, sensor state.
    pub latest_only: bool,
}

impl FlowSpec {
    /// Input events and commands: small, urgent, never behind media.
    pub fn interactive(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            class: Class::Interactive,
            deadline: Some(Duration::from_millis(100)),
            latest_only: false,
        }
    }

    /// Media: a datagram that is late is useless, so it is dropped.
    pub fn realtime(service: impl Into<String>, deadline: Duration) -> Self {
        Self {
            service: service.into(),
            class: Class::Realtime,
            deadline: Some(deadline),
            latest_only: false,
        }
    }

    /// Anything that can wait and should never delay the rest.
    pub fn bulk(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            class: Class::Bulk,
            deadline: Some(Duration::from_secs(2)),
            latest_only: false,
        }
    }

    pub fn latest_only(mut self) -> Self {
        self.latest_only = true;
        self
    }

    fn config(&self, max_packet: usize) -> FlowConfig {
        let mut c = match self.class {
            Class::Interactive => FlowConfig::interactive(),
            Class::Realtime => {
                FlowConfig::realtime(self.deadline.unwrap_or(Duration::from_millis(100)))
            }
            Class::Bulk => FlowConfig::bulk(),
        };
        c.deadline = self.deadline;
        c.latest_only = self.latest_only;
        c.max_packet = max_packet;
        c
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SendError {
    #[error("the session is closed")]
    Closed,
    #[error("the peer does not accept datagrams")]
    NoDatagrams,
    #[error("datagram of {len} bytes exceeds the {max} the path carries")]
    TooLarge { len: usize, max: usize },
    #[error("the flow's queue is full; slow down")]
    Full,
}

/// A datagram received on a flow the peer was allowed to open.
#[derive(Debug)]
pub struct Datagram {
    pub flow: u16,
    pub service: Arc<str>,
    pub payload: Bytes,
    pub received: Instant,
}

/// A stream the peer opened and was allowed to open.
pub struct Incoming {
    pub service: String,
    pub class: Class,
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

#[derive(Default)]
struct Counters {
    rx: AtomicU64,
    unauthorized: AtomicU64,
    overrun: AtomicU64,
    refused: AtomicU64,
}

struct Shared {
    conn: quinn::Connection,
    peer: String,
    sched: Mutex<Scheduler<Bytes>>,
    wake: Notify,
    buffer_limit: usize,
    rx_flows: RwLock<Vec<Option<Arc<str>>>>,
    n: Counters,
}

impl Shared {
    fn sched(&self) -> std::sync::MutexGuard<'_, Scheduler<Bytes>> {
        self.sched.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn max_flow_payload(&self) -> Option<usize> {
        self.conn
            .max_datagram_size()
            .map(|m| m.saturating_sub(FLOW_HEADER))
    }

    /// How much the transport may hold: about two milliseconds at the rate the
    /// path currently sustains. Whatever queues beyond that waits in the
    /// scheduler, where it is ordered and can expire.
    fn transport_allowance(&self) -> usize {
        let p = self.conn.stats().path;
        let rate = p.cwnd as f64 / p.rtt.max(Duration::from_millis(1)).as_secs_f64();
        let lo = 3 * MTU;
        let hi = self.buffer_limit.saturating_sub(2 * MTU).max(lo);
        ((rate * TRANSPORT_QUEUE_TIME) as usize).clamp(lo, hi)
    }

    fn occupancy(&self) -> usize {
        self.buffer_limit
            .saturating_sub(self.conn.datagram_send_buffer_space())
    }

    /// Move datagrams from the scheduler into the transport while it has room.
    /// Returns true when more is waiting.
    fn pump(&self) -> bool {
        let allowance = self.transport_allowance();
        let now = Instant::now();
        let mut s = self.sched();
        while self.occupancy() < allowance {
            let Some(p) = s.dequeue(now) else {
                return false;
            };
            if self.conn.send_datagram(p.item).is_err() {
                self.n.refused.fetch_add(1, Relaxed);
            }
        }
        !s.is_empty()
    }

    fn metrics(&self) -> PathMetrics {
        let st = self.conn.stats();
        let q = self.sched().stats();
        let p = st.path;
        PathMetrics {
            rtt: p.rtt,
            congestion_window: p.cwnd,
            congestion_events: p.congestion_events,
            lost_packets: p.lost_packets,
            lost_bytes: p.lost_bytes,
            sent_packets: p.sent_packets,
            mtu: p.current_mtu,
            max_datagram: self.conn.max_datagram_size(),
            capacity_estimate_bps: (p.rtt > Duration::ZERO)
                .then(|| (p.cwnd as f64 * 8.0 / p.rtt.as_secs_f64()) as u64),
            send_queue_age: q.last_sojourn,
            max_send_queue_age: q.max_sojourn,
            transport_queue_bytes: self.occupancy(),
            classes: q.class,
            rx_datagrams: self.n.rx.load(Relaxed),
            rx_unauthorized: self.n.unauthorized.load(Relaxed),
            rx_overrun: self.n.overrun.load(Relaxed),
            tx_refused: self.n.refused.load(Relaxed),
        }
    }
}

/// An authenticated connection to one peer.
pub struct Session {
    shared: Arc<Shared>,
    datagrams: tokio::sync::Mutex<mpsc::Receiver<Datagram>>,
    streams: tokio::sync::Mutex<mpsc::Receiver<Incoming>>,
}

/// One outgoing datagram flow. Dropping it releases its queue.
pub struct Flow {
    shared: Arc<Shared>,
    id: u16,
}

fn priority(c: Class) -> i32 {
    match c {
        Class::Interactive => 100,
        Class::Realtime => 50,
        Class::Bulk => -50,
    }
}

impl Session {
    pub(crate) fn start(
        conn: quinn::Connection,
        peer: String,
        buffer_limit: usize,
        interactive_budget: Option<Budget>,
        authorizer: Arc<dyn Authorizer>,
    ) -> Session {
        let mut sched = Scheduler::new();
        sched.set_budget(Class::Interactive, interactive_budget);
        let shared = Arc::new(Shared {
            conn,
            peer,
            sched: Mutex::new(sched),
            wake: Notify::new(),
            buffer_limit,
            rx_flows: RwLock::new(vec![None; MAX_FLOWS]),
            n: Counters::default(),
        });
        let (dtx, drx) = mpsc::channel(1024);
        let (stx, srx) = mpsc::channel(64);
        tokio::spawn(pump_task(shared.clone()));
        tokio::spawn(datagram_task(shared.clone(), dtx));
        tokio::spawn(revalidate_task(shared.clone(), authorizer.clone()));
        tokio::spawn(accept_task(shared.clone(), authorizer, stx));
        Session {
            shared,
            datagrams: tokio::sync::Mutex::new(drx),
            streams: tokio::sync::Mutex::new(srx),
        }
    }

    /// The node id the peer proved at the handshake.
    pub fn peer(&self) -> &str {
        &self.shared.peer
    }

    /// The underlying connection, for anything this API does not cover.
    pub fn connection(&self) -> &quinn::Connection {
        &self.shared.conn
    }

    pub fn metrics(&self) -> PathMetrics {
        self.shared.metrics()
    }

    /// Metrics refreshed every `period` until the session ends.
    pub fn subscribe_metrics(&self, period: Duration) -> watch::Receiver<PathMetrics> {
        let (tx, rx) = watch::channel(self.shared.metrics());
        let s = self.shared.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(period.max(Duration::from_millis(10)));
            loop {
                tokio::select! {
                    _ = t.tick() => { if tx.send(s.metrics()).is_err() { break } }
                    _ = s.conn.closed() => break,
                }
            }
        });
        rx
    }

    pub fn close(&self) {
        self.shared.conn.close(0u32.into(), b"closed");
    }

    pub async fn closed(&self) {
        self.shared.conn.closed().await;
    }

    /// Ask the peer for a datagram flow to `spec.service`. Fails with
    /// `OpenError::Denied` unless the peer's authorizer allows it.
    pub async fn open_flow(&self, spec: FlowSpec) -> Result<Flow, OpenError> {
        if !wire::valid_service(&spec.service) {
            return Err(OpenError::BadService);
        }
        self.shared
            .max_flow_payload()
            .ok_or(OpenError::NoDatagrams)?;
        // The size limit is checked against the live path in `Flow::send`. The
        // path's limit grows after a flow is opened (MTU discovery), so a limit
        // frozen here would refuse packets the path now carries.
        let id = self
            .shared
            .sched()
            .add_flow(spec.config(usize::from(u16::MAX)))
            .ok_or(OpenError::TooManyFlows)?;
        let flow = Flow {
            shared: self.shared.clone(),
            id: id.0 as u16,
        };
        let (mut tx, mut rx) = self.shared.conn.open_bi().await.map_err(OpenError::from)?;
        tx.write_all(&wire::encode_flow(flow.id, &spec.service))
            .await
            .map_err(|e| OpenError::Connection(e.to_string()))?;
        let _ = tx.finish();
        let mut ack = [0u8; 1];
        match tokio::time::timeout(PREFACE_TIMEOUT, rx.read_exact(&mut ack)).await {
            Ok(Ok(())) if ack[0] == 1 => Ok(flow),
            Ok(Ok(())) => Err(OpenError::Denied),
            Ok(Err(_)) => Err(OpenError::Denied),
            Err(_) => Err(OpenError::Timeout),
        }
    }

    /// Open a reliable stream to `service`. If the peer refuses, reading from
    /// it fails with a reset carrying [`DENIED`].
    pub async fn open_stream(
        &self,
        service: &str,
        class: Class,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), OpenError> {
        if !wire::valid_service(service) {
            return Err(OpenError::BadService);
        }
        let (mut tx, rx) = self.shared.conn.open_bi().await.map_err(OpenError::from)?;
        let _ = tx.set_priority(priority(class));
        tx.write_all(&wire::encode_stream(class, service))
            .await
            .map_err(|e| OpenError::Connection(e.to_string()))?;
        Ok((tx, rx))
    }

    /// The next datagram from any flow the peer opened. `None` once the
    /// session has ended.
    pub async fn recv(&self) -> Option<Datagram> {
        self.datagrams.lock().await.recv().await
    }

    /// The next stream the peer opened and was allowed to.
    pub async fn accept_stream(&self) -> Option<Incoming> {
        self.streams.lock().await.recv().await
    }
}

impl Flow {
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Queue one datagram. Returns at once. When the path cannot keep up, the
    /// flow's own rules decide what is lost: late or old datagrams are dropped
    /// (media, state), or `Full` is returned so the caller can slow down.
    pub fn send(&self, payload: &[u8]) -> Result<(), SendError> {
        let c = &self.shared.conn;
        if c.close_reason().is_some() {
            return Err(SendError::Closed);
        }
        let max = c.max_datagram_size().ok_or(SendError::NoDatagrams)?;
        let len = payload.len() + FLOW_HEADER;
        if len > max {
            return Err(SendError::TooLarge { len, max });
        }
        let framed = wire::frame(self.id, payload);
        let r =
            self.shared
                .sched()
                .enqueue(Instant::now(), FlowId(u32::from(self.id)), framed, len);
        match r {
            Ok(()) => {
                self.shared.wake.notify_one();
                Ok(())
            }
            Err(Reject::TooLarge(_)) => Err(SendError::TooLarge { len, max }),
            Err(Reject::Full(_)) => Err(SendError::Full),
            Err(Reject::UnknownFlow(_)) => Err(SendError::Closed),
        }
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        self.shared.sched().remove_flow(FlowId(u32::from(self.id)));
    }
}

async fn pump_task(s: Arc<Shared>) {
    loop {
        let wake = s.wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if s.conn.close_reason().is_some() {
            return;
        }
        if s.pump() {
            tokio::select! {
                _ = tokio::time::sleep(POLL_WHEN_BACKED_UP) => {}
                _ = s.conn.closed() => return,
            }
        } else {
            tokio::select! {
                _ = &mut wake => {}
                _ = s.conn.closed() => return,
            }
        }
    }
}

async fn datagram_task(s: Arc<Shared>, tx: mpsc::Sender<Datagram>) {
    while let Ok(d) = s.conn.read_datagram().await {
        s.n.rx.fetch_add(1, Relaxed);
        let Some((flow, payload)) = wire::parse_frame(&d) else {
            continue;
        };
        let service = s
            .rx_flows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(usize::from(flow))
            .cloned()
            .flatten();
        let Some(service) = service else {
            s.n.unauthorized.fetch_add(1, Relaxed);
            continue;
        };
        let d = Datagram {
            flow,
            service,
            payload,
            received: Instant::now(),
        };
        if tx.try_send(d).is_err() {
            s.n.overrun.fetch_add(1, Relaxed);
        }
    }
}

async fn accept_task(s: Arc<Shared>, auth: Arc<dyn Authorizer>, streams: mpsc::Sender<Incoming>) {
    while let Ok((tx, rx)) = s.conn.accept_bi().await {
        let (s, auth, streams) = (s.clone(), auth.clone(), streams.clone());
        tokio::spawn(async move {
            let _ = handle_open(s, auth, streams, tx, rx).await;
        });
    }
}

/// Access can be withdrawn while a flow is open. The datagram path only looks
/// at a table, so this task keeps the table honest: a flow the authorizer no
/// longer allows stops being delivered within one period.
async fn revalidate_task(s: Arc<Shared>, auth: Arc<dyn Authorizer>) {
    let mut tick = tokio::time::interval(REVALIDATE);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if s.conn.close_reason().is_some() {
            return;
        }
        let open: Vec<(usize, Arc<str>)> = s
            .rx_flows
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .enumerate()
            .filter_map(|(i, f)| f.clone().map(|f| (i, f)))
            .collect();
        for (i, service) in open {
            if !auth.allow(&s.peer, &service) {
                s.rx_flows.write().unwrap_or_else(|e| e.into_inner())[i] = None;
                tracing::info!(peer = %s.peer, %service, "access withdrawn, flow closed");
            }
        }
    }
}

async fn read_preface(rx: &mut quinn::RecvStream) -> Option<Preface> {
    let mut head = [0u8; 4];
    rx.read_exact(&mut head).await.ok()?;
    let total = wire::preface_len(&head).ok()?;
    if !(4..=4 + wire::MAX_SERVICE).contains(&total) {
        return None;
    }
    let mut buf = vec![0u8; total];
    buf[..4].copy_from_slice(&head);
    rx.read_exact(&mut buf[4..]).await.ok()?;
    wire::decode_preface(&buf).ok()
}

async fn handle_open(
    s: Arc<Shared>,
    auth: Arc<dyn Authorizer>,
    streams: mpsc::Sender<Incoming>,
    mut tx: quinn::SendStream,
    mut rx: quinn::RecvStream,
) -> Option<()> {
    let refuse = |tx: &mut quinn::SendStream, rx: &mut quinn::RecvStream| {
        let _ = tx.reset(DENIED.into());
        let _ = rx.stop(DENIED.into());
    };
    let pre = tokio::time::timeout(PREFACE_TIMEOUT, read_preface(&mut rx))
        .await
        .ok()
        .flatten();
    match pre {
        None => refuse(&mut tx, &mut rx),
        Some(Preface::Flow { id, service }) => {
            let ok = usize::from(id) < MAX_FLOWS && auth.allow(&s.peer, &service);
            if ok {
                s.rx_flows.write().unwrap_or_else(|e| e.into_inner())[usize::from(id)] =
                    Some(Arc::from(service));
            }
            tx.write_all(&[u8::from(ok)]).await.ok()?;
            let _ = tx.finish();
        }
        Some(Preface::Stream { class, service }) => {
            if !auth.allow(&s.peer, &service) {
                refuse(&mut tx, &mut rx);
                return None;
            }
            let _ = tx.set_priority(priority(class));
            let inc = Incoming {
                service,
                class,
                send: tx,
                recv: rx,
            };
            let _ = streams.try_send(inc);
        }
    }
    Some(())
}
