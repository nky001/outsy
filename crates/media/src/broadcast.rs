//! One screen to many viewers.
//!
//! Each viewer has its own session, its own pace and its own record of what
//! has arrived, so one on a poor link falls behind alone. Tiles need no queue:
//! each viewer's surface holds only the newest content, and a viewer who joins
//! late is given the whole screen. A video stream is queued briefly per viewer;
//! one that cannot keep up skips to the next key frame.
//!
//! This is one copy per viewer, not network multicast, which the internet does
//! not carry. Who may watch and who may also type is each session's
//! authorizer's decision: grant [`crate::INPUT`] separately.

use crate::surface::{SurfaceError, TileId, MAX_TILE};
use crate::wire::Kind;
use crate::{MediaError, MediaPeer};
use bytes::Bytes;
use outsy_sdk::OpenError;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Video and audio frames a viewer may be behind before frames are skipped.
const QUEUE: usize = 16;
/// How often one viewer that has fallen behind may cost everyone a key frame.
const KEY_EVERY: Duration = Duration::from_secs(1);

pub type ViewerId = u64;

struct Queued {
    kind: Kind,
    pts_us: u64,
    key: bool,
    data: Bytes,
}

struct Viewer {
    peer: MediaPeer,
    frames: mpsc::Sender<Queued>,
    /// Missed a video frame: give it nothing until a key frame.
    need_key: Arc<AtomicBool>,
    /// Does not accept video: never ask for key frames on its behalf.
    no_video: Arc<AtomicBool>,
    /// When a key frame was last asked for because it was behind.
    asked: Option<Instant>,
}

#[derive(Default)]
struct Inner {
    viewers: BTreeMap<ViewerId, Viewer>,
    screen: BTreeMap<TileId, Bytes>,
    next: ViewerId,
}

#[derive(Default)]
pub struct Broadcast {
    inner: Mutex<Inner>,
}

impl Broadcast {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        let mut i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        i.viewers
            .retain(|_, v| v.peer.session().connection().close_reason().is_none());
        i
    }

    /// Add a viewer. It is sent the screen as it is now, then what changes.
    pub fn add(&self, peer: MediaPeer) -> ViewerId {
        let (tx, mut rx) = mpsc::channel::<Queued>(QUEUE);
        let need_key = Arc::new(AtomicBool::new(true));
        let no_video = Arc::new(AtomicBool::new(false));
        {
            let (peer, need_key) = (peer.clone(), need_key.clone());
            let no_video = no_video.clone();
            tokio::spawn(async move {
                while let Some(f) = rx.recv().await {
                    let sent = peer.send(f.kind, f.pts_us, f.key, &f.data).await;
                    if let (Err(e), Kind::Video) = (sent, f.kind) {
                        if matches!(e, MediaError::Open(OpenError::Denied)) {
                            no_video.store(true, Relaxed);
                        }
                        need_key.store(true, Relaxed);
                    }
                }
            });
        }
        let mut i = self.lock();
        for (&id, data) in &i.screen {
            // Already checked when it was stored.
            let _ = peer.set_tile(id, data.clone());
        }
        i.next += 1;
        let id = i.next;
        i.viewers.insert(
            id,
            Viewer {
                peer,
                frames: tx,
                need_key,
                no_video,
                asked: None,
            },
        );
        id
    }

    pub fn remove(&self, id: ViewerId) {
        self.lock().viewers.remove(&id);
    }

    pub fn viewers(&self) -> usize {
        self.lock().viewers.len()
    }

    /// Set the content of one screen tile for everyone.
    pub fn send_tile(&self, id: TileId, data: Bytes) -> Result<(), crate::MediaError> {
        // Checked here too: with no viewer yet, nothing else would.
        if !id.valid() {
            return Err(SurfaceError::BadTile.into());
        }
        if data.len() > MAX_TILE {
            return Err(SurfaceError::TooLarge(data.len()).into());
        }
        let mut i = self.lock();
        for v in i.viewers.values() {
            v.peer.set_tile(id, data.clone())?;
        }
        i.screen.insert(id, data);
        Ok(())
    }

    /// Queue one encoded frame for everyone. Never waits.
    pub fn send(&self, kind: Kind, pts_us: u64, key: bool, data: Bytes) {
        for v in self.lock().viewers.values() {
            let video = kind == Kind::Video;
            if video && !key && v.need_key.load(Relaxed) {
                continue;
            }
            if video && key {
                v.need_key.store(false, Relaxed);
            }
            let f = Queued {
                kind,
                pts_us,
                key,
                data: data.clone(),
            };
            if v.frames.try_send(f).is_err() && video {
                v.need_key.store(true, Relaxed);
            }
        }
    }

    /// True if any viewer needs a key frame: encode one.
    pub fn take_keyframe_request(&self) -> bool {
        let mut wanted = false;
        let now = Instant::now();
        for v in self.lock().viewers.values_mut() {
            // Every viewer's request is taken, not only the first.
            wanted |= v.peer.take_keyframe_request();
            let behind = v.need_key.load(Relaxed) && !v.no_video.load(Relaxed);
            if behind && v.asked.is_none_or(|t| now - t >= KEY_EVERY) {
                v.asked = Some(now);
                wanted = true;
            }
        }
        wanted
    }

    /// The lowest rate any viewer's path carries: what one shared video
    /// encoding must fit. `None` without viewers.
    pub fn target_bitrate(&self) -> Option<u64> {
        self.lock()
            .viewers
            .values()
            .map(|v| v.peer.target_bitrate())
            .min()
    }

    /// Whether this viewer, having seen `version` of a tile, saw what is in it
    /// now. Ask before acting on their click.
    pub fn tile_is_current(&self, viewer: ViewerId, tile: TileId, version: u32) -> bool {
        self.lock()
            .viewers
            .get(&viewer)
            .is_some_and(|v| v.peer.tile_is_current(tile, version))
    }
}
