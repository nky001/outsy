//! A media connection on top of an SDK session: send frames, get frames back
//! on time, and a bitrate to encode at.
//!
//! Services used (the side that receives them must allow them):
//! `media.audio`, `media.video`, `media.data`, `media.ctl` (feedback),
//! `media.input`, `media.input.ack`, `media.surface` and `media.surface.ack`.
//! Allowing `media.input` lets the peer
//! type and click on this machine; grant it on its own.

use crate::input::{InputError, InputEvent, InputReceiver, InputSender};
use crate::jitter::{align, JitterBuffer, JitterConfig};
use crate::rate::{fec_group_for, RateConfig, RateController, Signal};
use crate::reassemble::{Reassembler, Stats};
use crate::surface::{SurfaceError, SurfaceReceiver, SurfaceSender, Tile, TileId};
use crate::wire::{packetize, Feedback, Frame, Kind, MAX_FRAGMENTS, MAX_FRAME};
use bytes::Bytes;
use outsy_sdk::{Flow, FlowSpec, OpenError, SendError, Session, FLOW_HEADER};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify};

pub const AUDIO: &str = "media.audio";
pub const VIDEO: &str = "media.video";
pub const DATA: &str = "media.data";
pub const CTL: &str = "media.ctl";
pub const INPUT: &str = "media.input";
pub const INPUT_ACK: &str = "media.input.ack";
pub const SURFACE: &str = "media.surface";
pub const SURFACE_ACK: &str = "media.surface.ack";

/// Never build a packet larger than this, whatever the path allows: very large
/// datagrams are the first thing a lossy path drops.
const MAX_PACKET: usize = 1280;

#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error(transparent)]
    Send(#[from] SendError),
    #[error("frame of {0} bytes is larger than the limit")]
    TooLarge(usize),
    #[error(transparent)]
    Input(#[from] InputError),
    #[error(transparent)]
    Surface(#[from] SurfaceError),
}

#[derive(Clone, Debug)]
pub struct MediaConfig {
    pub audio_deadline: Duration,
    pub video_deadline: Duration,
    pub jitter: JitterConfig,
    pub rate: RateConfig,
    /// How often the receiver reports to the sender.
    pub feedback_every: Duration,
    /// A frame still incomplete after this long is given up on.
    pub give_up_after: Duration,
    /// How many earlier audio packets to repeat beside each new one. Audio is
    /// small, so this is cheap; it covers that many losses in a row.
    pub audio_repeats: usize,
}

impl MediaConfig {
    /// Calls, remote desktops, game streaming.
    pub fn interactive() -> Self {
        Self {
            audio_deadline: Duration::from_millis(80),
            video_deadline: Duration::from_millis(120),
            jitter: JitterConfig::interactive(),
            rate: RateConfig {
                min_bps: 150_000,
                max_bps: 50_000_000,
                start_bps: 1_500_000,
            },
            feedback_every: Duration::from_millis(100),
            give_up_after: Duration::from_millis(150),
            audio_repeats: 2,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MediaStats {
    pub sent_frames: u64,
    pub sent_packets: u64,
    pub dropped_frames: u64,
    pub fec_group: u8,
    pub target_bps: u64,
    pub audio: Stats,
    pub video: Stats,
    pub audio_delay: Duration,
    pub video_delay: Duration,
    pub late_frames: u64,
    pub cuts: crate::rate::Cuts,
}

struct Shared {
    session: Arc<Session>,
    cfg: MediaConfig,
    flows: [AsyncMutex<Option<Arc<Flow>>>; 8],
    surface: Mutex<SurfaceSender>,
    surface_wake: Notify,
    recent_audio: Mutex<VecDeque<Bytes>>,
    /// When the peer last refused each flow.
    refused: Mutex<[Option<Instant>; 8]>,
    input: Mutex<InputSender>,
    input_wake: Notify,
    seq: [AtomicU32; 3],
    fec: AtomicU8,
    keyframe: AtomicBool,
    feedback: Mutex<Option<Feedback>>,
    sent_frames: AtomicU64,
    sent_packets: AtomicU64,
    dropped: AtomicU64,
    rx: Mutex<RxStats>,
    diag: Mutex<Diag>,
}

#[derive(Default)]
struct RxStats {
    audio: Stats,
    video: Stats,
    audio_delay: Duration,
    video_delay: Duration,
    late: u64,
}

#[derive(Default)]
struct Diag {
    cuts: crate::rate::Cuts,
}

/// Frames received, ready to decode, in order and at the time they should be played.
pub struct Playback {
    rx: mpsc::Receiver<Frame>,
    input: Option<mpsc::Receiver<InputEvent>>,
    surface: Option<mpsc::Receiver<Tile>>,
}

impl Playback {
    /// The next frame to play. `None` when the connection has ended.
    pub async fn next(&mut self) -> Option<Frame> {
        self.rx.recv().await
    }

    /// The peer's screen tiles, to be drawn over whatever else is shown.
    /// Once only.
    pub fn take_surface(&mut self) -> Option<mpsc::Receiver<Tile>> {
        self.surface.take()
    }

    /// The peer's keyboard and mouse, to be read beside the frames. Once only.
    /// If it is never read, input stops being acknowledged once 256 events wait.
    pub fn take_input(&mut self) -> Option<mpsc::Receiver<InputEvent>> {
        self.input.take()
    }
}

#[derive(Clone)]
pub struct MediaPeer {
    s: Arc<Shared>,
    rate: watch::Receiver<u64>,
}

impl MediaPeer {
    pub fn start(session: Arc<Session>, cfg: MediaConfig) -> (MediaPeer, Playback) {
        let (tx, rx) = mpsc::channel(512);
        let (rate_tx, rate_rx) = watch::channel(cfg.rate.start_bps);
        let s = Arc::new(Shared {
            session,
            cfg,
            flows: Default::default(),
            recent_audio: Mutex::default(),
            refused: Mutex::default(),
            input: Mutex::default(),
            input_wake: Notify::new(),
            surface: Mutex::default(),
            surface_wake: Notify::new(),
            seq: Default::default(),
            fec: AtomicU8::new(0),
            keyframe: AtomicBool::new(false),
            feedback: Mutex::new(None),
            sent_frames: AtomicU64::new(0),
            sent_packets: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            rx: Mutex::new(RxStats::default()),
            diag: Mutex::new(Diag::default()),
        });
        let (input_tx, input_rx) = mpsc::channel(256);
        let (tile_tx, tile_rx) = mpsc::channel(1024);
        tokio::spawn(receive_task(s.clone(), tx, input_tx, tile_tx));
        tokio::spawn(surface_task(s.clone(), rate_rx.clone()));
        tokio::spawn(input_task(s.clone()));
        tokio::spawn(rate_task(s.clone(), rate_tx));
        let playback = Playback {
            rx,
            input: Some(input_rx),
            surface: Some(tile_rx),
        };
        (MediaPeer { s, rate: rate_rx }, playback)
    }

    /// Send one frame. `pts_us` is the capture time; only differences between
    /// frames matter. A frame the sender cannot place in time is dropped and
    /// reported as `Send(Full)`: encode smaller or skip, do not queue.
    pub async fn send(
        &self,
        kind: Kind,
        pts_us: u64,
        key: bool,
        data: &[u8],
    ) -> Result<u32, MediaError> {
        if data.len() > MAX_FRAME {
            return Err(MediaError::TooLarge(data.len()));
        }
        let max = self
            .s
            .session
            .metrics()
            .max_datagram
            .ok_or(OpenError::NoDatagrams)?;
        let packet = max.saturating_sub(FLOW_HEADER).min(MAX_PACKET);
        let seq = self.s.seq[kind as usize].fetch_add(1, Relaxed);
        let frame = Frame {
            kind,
            seq,
            pts_us,
            key,
            data: Bytes::copy_from_slice(data),
        };
        // Audio frames are one packet; parity on one packet is a copy, so skip it.
        let group = if kind == Kind::Audio || data.len() + 24 <= packet {
            0
        } else {
            self.s.fec.load(Relaxed)
        };
        if data.len().div_ceil(packet.saturating_sub(24).max(1)) > MAX_FRAGMENTS {
            return Err(MediaError::TooLarge(data.len()));
        }
        let flow = self.flow(kind as usize).await?;
        let packets = packetize(&frame, packet, group);
        let n = packets.len() as u64;
        // Earlier audio goes first, so a repaired gap is filled in order.
        if kind == Kind::Audio && n == 1 {
            let mut recent = self
                .s
                .recent_audio
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for p in recent.iter() {
                // A repeat that does not fit is only lost insurance.
                let _ = flow.send(p);
            }
            recent.push_back(packets[0].clone());
            while recent.len() > self.s.cfg.audio_repeats {
                recent.pop_front();
            }
        }
        // A frame of one packet gets no parity, and losing it costs a key
        // frame: a small screen update is cheap enough to send twice instead.
        let spare = (kind == Kind::Video && n == 1 && self.s.fec.load(Relaxed) > 0)
            .then(|| packets[0].clone());
        for p in packets.into_iter().chain(spare) {
            if let Err(e) = flow.send(&p) {
                self.s.dropped.fetch_add(1, Relaxed);
                return Err(e.into());
            }
        }
        self.s.sent_frames.fetch_add(1, Relaxed);
        self.s.sent_packets.fetch_add(n, Relaxed);
        Ok(seq)
    }

    /// Send a key, button, scroll or relative motion event. It is delivered
    /// once and in order, or the session ends.
    pub async fn send_input(&self, event: InputEvent) -> Result<(), MediaError> {
        self.flow(INPUT_FLOW).await?;
        self.input().push(event)?;
        self.s.input_wake.notify_one();
        Ok(())
    }

    /// Move the remote pointer. Only the newest position is delivered.
    pub async fn move_pointer(&self, x: i32, y: i32) -> Result<(), MediaError> {
        self.flow(INPUT_FLOW).await?;
        self.input().pointer(x, y);
        self.s.input_wake.notify_one();
        Ok(())
    }

    /// Set a gamepad stick or trigger; zero is rest. Only the newest value is
    /// delivered.
    pub async fn set_axis(&self, pad: u8, axis: u8, value: i16) -> Result<(), MediaError> {
        self.flow(INPUT_FLOW).await?;
        self.input().axis(pad, axis, value)?;
        self.s.input_wake.notify_one();
        Ok(())
    }

    fn input(&self) -> std::sync::MutexGuard<'_, InputSender> {
        self.s.input.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Set the content of one screen tile. Only the newest content of each
    /// tile is delivered. See [`crate::surface`].
    pub async fn send_tile(&self, id: TileId, data: Bytes) -> Result<(), MediaError> {
        self.flow(SURFACE_FLOW).await?;
        self.surface().update(id, data, Instant::now())?;
        self.s.surface_wake.notify_one();
        Ok(())
    }

    /// As [`MediaPeer::send_tile`] without waiting: the channel is opened in
    /// the background, so a refusal goes unreported.
    pub fn set_tile(&self, id: TileId, data: Bytes) -> Result<(), MediaError> {
        self.surface().update(id, data, Instant::now())?;
        self.s.surface_wake.notify_one();
        Ok(())
    }

    /// Where the user is working: tiles near it are sent first.
    pub fn focus_tile(&self, id: TileId) {
        self.surface().focus(id);
    }

    /// Whether the peer, having seen `version` of this tile, saw what is in it
    /// now. Ask before acting on a click.
    pub fn tile_is_current(&self, id: TileId, version: u32) -> bool {
        self.surface().is_current(id, version)
    }

    fn surface(&self) -> std::sync::MutexGuard<'_, SurfaceSender> {
        self.s.surface.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn flow(&self, i: usize) -> Result<Arc<Flow>, OpenError> {
        flow_for(&self.s, i).await
    }

    /// What to encode at, in bits per second. Changes as the network does.
    pub fn target_bitrate(&self) -> u64 {
        *self.rate.borrow()
    }

    pub fn bitrate_changes(&self) -> watch::Receiver<u64> {
        self.rate.clone()
    }

    /// True once if the receiver lost the reference picture: encode a key frame.
    pub fn take_keyframe_request(&self) -> bool {
        self.s.keyframe.swap(false, Relaxed)
    }

    pub fn stats(&self) -> MediaStats {
        let rx = self.s.rx.lock().unwrap_or_else(|e| e.into_inner());
        MediaStats {
            sent_frames: self.s.sent_frames.load(Relaxed),
            sent_packets: self.s.sent_packets.load(Relaxed),
            dropped_frames: self.s.dropped.load(Relaxed),
            fec_group: self.s.fec.load(Relaxed),
            target_bps: self.target_bitrate(),
            audio: rx.audio,
            video: rx.video,
            audio_delay: rx.audio_delay,
            video_delay: rx.video_delay,
            late_frames: rx.late,
            cuts: self.s.diag.lock().unwrap_or_else(|e| e.into_inner()).cuts,
        }
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.s.session
    }
}

const ASK_AGAIN: Duration = Duration::from_secs(2);
const CTL_FLOW: usize = 3;
const INPUT_FLOW: usize = 4;
const INPUT_ACK_FLOW: usize = 5;
const SURFACE_FLOW: usize = 6;
const SURFACE_ACK_FLOW: usize = 7;

async fn flow_for(s: &Shared, i: usize) -> Result<Arc<Flow>, OpenError> {
    let mut slot = s.flows[i].lock().await;
    if let Some(f) = slot.as_ref() {
        return Ok(f.clone());
    }
    let spec = match i {
        0 => {
            let mut f = FlowSpec::interactive(AUDIO);
            f.deadline = Some(s.cfg.audio_deadline);
            f
        }
        1 => FlowSpec::realtime(VIDEO, s.cfg.video_deadline),
        2 => FlowSpec::interactive(DATA),
        3 => FlowSpec::interactive(CTL).latest_only(),
        INPUT_FLOW => FlowSpec::interactive(INPUT),
        INPUT_ACK_FLOW => FlowSpec::interactive(INPUT_ACK).latest_only(),
        SURFACE_FLOW => FlowSpec::realtime(SURFACE, Duration::from_millis(500)),
        // Each acknowledges a different tile, so none replaces another.
        _ => FlowSpec::interactive(SURFACE_ACK),
    };
    // A refusal may be lifted later, but asking again at once is no use.
    let refused = |s: &Shared| s.refused.lock().unwrap_or_else(|e| e.into_inner())[i];
    if refused(s).is_some_and(|t| t.elapsed() < ASK_AGAIN) {
        return Err(OpenError::Denied);
    }
    let f = match s.session.open_flow(spec).await {
        Ok(f) => Arc::new(f),
        Err(e) => {
            if e == OpenError::Denied {
                s.refused.lock().unwrap_or_else(|e| e.into_inner())[i] = Some(Instant::now());
            }
            return Err(e);
        }
    };
    *slot = Some(f.clone());
    Ok(f)
}

/// Whether the video the application has been given still decodes.
#[derive(Default)]
struct Picture {
    last: Option<u32>,
    broken: bool,
}

impl Picture {
    /// A frame whose packets were all lost leaves no trace but the gap in the
    /// numbers, so this is where it is noticed.
    fn played(&mut self, seq: u32, key: bool) {
        if key {
            self.broken = false;
        } else if self.last.is_none_or(|l| seq != l.wrapping_add(1)) {
            // Including a stream that begins without its key frame.
            self.broken = true;
        }
        self.last = Some(seq);
    }
}

/// A way to answer the peer that never makes the receive loop wait. Opening a
/// flow takes a round trip, longer when a packet is lost, and nothing else is
/// received meanwhile if the loop does it itself.
fn replier(s: &Arc<Shared>, flow: usize) -> mpsc::Sender<Bytes> {
    let (tx, mut rx) = mpsc::channel::<Bytes>(256);
    let s = s.clone();
    tokio::spawn(async move {
        while let Some(packet) = rx.recv().await {
            if let Ok(f) = flow_for(&s, flow).await {
                let _ = f.send(&packet);
            }
        }
    });
    tx
}

/// Sender of screen tiles: what is new at once, what is unacknowledged again,
/// no faster than the path is thought to carry.
async fn surface_task(s: Arc<Shared>, rate: watch::Receiver<u64>) {
    const TICK: Duration = Duration::from_millis(8);
    let mut last = Instant::now() - TICK;
    loop {
        let wake = s.surface_wake.notified();
        let rtt = s.session.connection().rtt();
        let now = Instant::now();
        // What the rate allows since the last round, a tick's worth at least.
        let elapsed = now.saturating_duration_since(last).clamp(TICK, TICK * 4);
        let budget = (*rate.borrow() as f64 / 8.0 * elapsed.as_secs_f64()) as usize;
        let (packets, next) = {
            let mut tiles = s.surface.lock().unwrap_or_else(|e| e.into_inner());
            let packets = tiles.poll(now, rtt, budget);
            (packets, tiles.deadline(now, rtt))
        };
        if !packets.is_empty() {
            last = now;
            if let Ok(f) = flow_for(&s, SURFACE_FLOW).await {
                for p in &packets {
                    // Dropped here means unacknowledged, so it is sent again.
                    let _ = f.send(p);
                }
            }
        }
        let next = next.map(|n| n.max(now + TICK));
        tokio::select! {
            _ = wake => {}
            _ = tokio::time::sleep_until(next.unwrap_or(now).into()), if next.is_some() => {}
            _ = s.session.closed() => return,
        }
    }
}

/// Sender of input: transmit at once, repeat until acknowledged.
async fn input_task(s: Arc<Shared>) {
    loop {
        let wake = s.input_wake.notified();
        let rtt = s.session.connection().rtt();
        let now = Instant::now();
        let (packet, next) = {
            let mut i = s.input.lock().unwrap_or_else(|e| e.into_inner());
            let packet = i.poll(now, rtt);
            (packet, i.deadline(now, rtt))
        };
        if let Some(p) = packet {
            // Opened by whoever queued the first event. A packet that cannot
            // be queued is repeated with the next one.
            if let Ok(f) = flow_for(&s, INPUT_FLOW).await {
                let _ = f.send(&p);
            }
        }
        tokio::select! {
            _ = wake => {}
            _ = tokio::time::sleep_until(next.unwrap_or(now).into()), if next.is_some() => {}
            _ = s.session.closed() => return,
        }
    }
}

/// Receiver: reassemble, buffer, play on time, report back.
async fn receive_task(
    s: Arc<Shared>,
    out: mpsc::Sender<Frame>,
    input_out: mpsc::Sender<InputEvent>,
    tiles_out: mpsc::Sender<Tile>,
) {
    let mut surface = SurfaceReceiver::new();
    let tile_acks = replier(&s, SURFACE_ACK_FLOW);
    let now = Instant::now();
    let mut input = InputReceiver::new();
    let reports = replier(&s, CTL_FLOW);
    let acks = replier(&s, INPUT_ACK_FLOW);
    let mut audio_r = Reassembler::new();
    let mut video_r = Reassembler::new();
    let mut data_r = Reassembler::new();
    let mut audio_j = JitterBuffer::new(s.cfg.jitter, now);
    let mut video_j = JitterBuffer::new(s.cfg.jitter, now);
    let mut last_report = now;
    let mut last_align = now;
    let mut last_key_ask = now - Duration::from_secs(1);
    let mut prev = (Stats::default(), Stats::default());
    let mut prev_video_lost = 0;
    let mut picture = Picture::default();

    loop {
        let now = Instant::now();
        let wake = [audio_j.next_due(), video_j.next_due()]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now + Duration::from_millis(20))
            .min(now + Duration::from_millis(20));
        let datagram = tokio::select! {
            d = s.session.recv() => match d {
                Some(d) => Some(d),
                None => {
                    for e in input.release_all() {
                        let _ = input_out.send(e).await;
                    }
                    return;
                }
            },
            _ = tokio::time::sleep_until(wake.into()) => None,
        };
        let now = Instant::now();
        if let Some(d) = datagram {
            match &*d.service {
                CTL => {
                    if let Some(f) = Feedback::decode(&d.payload) {
                        if f.keyframe {
                            s.keyframe.store(true, Relaxed);
                        }
                        *s.feedback.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
                    }
                }
                DATA => {
                    if let Some(f) = data_r.push(&d.payload, d.received) {
                        let _ = out.try_send(f);
                    }
                }
                AUDIO => {
                    if let Some(f) = audio_r.push(&d.payload, d.received) {
                        audio_j.push(f, d.received);
                    }
                }
                VIDEO => {
                    if let Some(f) = video_r.push(&d.payload, d.received) {
                        video_j.push(f, d.received);
                    }
                }
                INPUT => {
                    // Only as much as the application has room for; the
                    // rest is repeated by the sender.
                    let room = if input_out.is_closed() {
                        0
                    } else {
                        input_out.capacity()
                    };
                    if let Some((events, ack)) = input.on_packet(&d.payload, d.received, room) {
                        for e in events {
                            let _ = input_out.try_send(e);
                        }
                        let _ = acks.try_send(ack);
                    }
                }
                INPUT_ACK => {
                    s.input
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .on_ack(&d.payload);
                }
                SURFACE => {
                    let room = tiles_out.capacity() > 0;
                    let (tile, ack) = surface.on_packet(&d.payload, room);
                    if let Some(t) = tile {
                        let _ = tiles_out.try_send(t);
                    }
                    if let Some(a) = ack {
                        let _ = tile_acks.try_send(a);
                    }
                }
                SURFACE_ACK => {
                    s.surface
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .on_ack(&d.payload, d.received);
                    s.surface_wake.notify_one();
                }
                _ => {}
            }
        }
        // Releasing a key matters more than the channel being full: try again
        // on the next turn if there is no room.
        if input_out.capacity() == input_out.max_capacity() {
            for e in input.expire(now) {
                let _ = input_out.try_send(e);
            }
        }
        audio_r.expire(now, s.cfg.give_up_after);
        video_r.expire(now, s.cfg.give_up_after);
        data_r.expire(now, s.cfg.give_up_after);
        for f in audio_j.pop_due(now).into_iter().chain(video_j.pop_due(now)) {
            if f.kind == Kind::Video {
                picture.played(f.seq, f.key);
            }
            if out.try_send(f).is_err() && out.is_closed() {
                return;
            }
        }
        if now.saturating_duration_since(last_align) > Duration::from_millis(250) {
            last_align = now;
            align(&mut [&mut audio_j, &mut video_j]);
        }
        if now.saturating_duration_since(last_report) >= s.cfg.feedback_every {
            let period = now.saturating_duration_since(last_report);
            last_report = now;
            let (a, v) = (audio_r.stats, video_r.stats);
            let frames = (a.frames - prev.0.frames + v.frames - prev.1.frames) as u32;
            let lost = (a.lost - prev.0.lost + v.lost - prev.1.lost) as u32;
            let recovered =
                (a.recovered - prev.0.recovered + v.recovered - prev.1.recovered) as u32;
            let bytes = (a.bytes - prev.0.bytes + v.bytes - prev.1.bytes) as u32;
            prev = (a, v);
            // A lost video frame breaks the decoder's reference: ask for a key
            // frame until one is played, since the request or the key frame
            // itself may be lost too. Two round trips is long enough to have
            // seen the answer to the last request.
            let ask_again = (s.session.connection().rtt() * 2)
                .clamp(Duration::from_millis(150), Duration::from_millis(500));
            if v.lost > prev_video_lost {
                picture.broken = true;
            }
            prev_video_lost = v.lost;
            let want_key =
                picture.broken && now.saturating_duration_since(last_key_ask) > ask_again;
            if want_key {
                last_key_ask = now;
            }
            {
                let mut rx = s.rx.lock().unwrap_or_else(|e| e.into_inner());
                rx.audio = a;
                rx.video = v;
                rx.audio_delay = audio_j.delay();
                rx.video_delay = video_j.delay();
                rx.late = audio_j.late + video_j.late;
            }
            let fb = Feedback {
                keyframe: want_key,
                highest_seq: video_r.highest_seq().or(audio_r.highest_seq()).unwrap_or(0),
                received_frames: frames,
                lost_frames: lost,
                recovered_frames: recovered,
                received_bytes: bytes,
                period_ms: period.as_millis().min(60_000) as u16,
                jitter_us: video_j.jitter().max(audio_j.jitter()).as_micros() as u32,
            };
            // A report that cannot be sent is not worth waiting for: the next
            // one replaces it.
            let _ = reports.try_send(fb.encode());
        }
    }
}

/// Sender: read the path, set the encoder's rate and the parity level.
async fn rate_task(s: Arc<Shared>, out: watch::Sender<u64>) {
    let mut ctl = RateController::new(s.cfg.rate);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut loss = 0.0f64;
    let (mut prev_sent, mut prev_lost) = (0u64, 0u64);
    loop {
        tick.tick().await;
        if s.session.connection().close_reason().is_some() {
            return;
        }
        let m = s.session.metrics();
        let fb = s.feedback.lock().unwrap_or_else(|e| e.into_inner()).take();
        let (sent, lost) = (
            m.sent_packets.saturating_sub(prev_sent),
            m.lost_packets.saturating_sub(prev_lost),
        );
        (prev_sent, prev_lost) = (m.sent_packets, m.lost_packets);
        if sent > 0 {
            let l = lost as f64 / sent as f64;
            // Rise quickly, fall slowly: parity is cheap insurance.
            loss = if l > loss { l } else { loss * 0.9 + l * 0.1 };
        }
        // Parity should follow what the viewer loses, as well as what the
        // transport reports.
        if let Some(f) = fb {
            let total = f.received_frames + f.lost_frames;
            if total > 5 {
                let fl = f64::from(f.lost_frames) / f64::from(total);
                loss = loss.max(fl);
            }
        }
        let signal = Signal {
            rtt: m.rtt,
            send_queue_age: m.send_queue_age,
            sent_packets: m.sent_packets,
            lost_packets: m.lost_packets,
            capacity_bps: m.capacity_estimate_bps,
            receiver_lost_frames: fb.map_or(0, |f| f.lost_frames),
            receiver_frames: fb.map_or(0, |f| f.received_frames),
        };
        let target = ctl.update(Instant::now(), &signal);
        s.fec.store(fec_group_for(loss), Relaxed);
        s.diag.lock().unwrap_or_else(|e| e.into_inner()).cuts = ctl.cuts;
        if *out.borrow() != target && out.send(target).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Picture;

    #[test]
    fn a_wholly_lost_frame_breaks_the_picture_until_a_key_frame() {
        let mut late = Picture::default();
        late.played(1, false);
        assert!(late.broken, "the key frame before this one never arrived");

        let mut p = Picture::default();
        p.played(0, true);
        p.played(1, false);
        assert!(!p.broken);
        p.played(3, false);
        assert!(p.broken);
        p.played(4, false);
        assert!(p.broken, "later frames do not repair it");
        p.played(7, true);
        assert!(!p.broken);
    }
}
