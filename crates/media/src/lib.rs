//! Real-time audio, video and data over an Outsy session.
//!
//! Codec-agnostic: the application hands over encoded frames and gets encoded
//! frames back, in order and on time. What this crate adds on top of the
//! transport is what a call or a remote screen needs and a plain connection
//! does not give:
//!
//! * frames split into datagrams, with one parity packet per group so a single
//!   lost packet is rebuilt at the receiver instead of waiting a round trip;
//! * a jitter buffer whose delay follows the measured network, and that holds
//!   audio and video to the same delay so they stay in sync;
//! * a bitrate controller that reads delay and loss and tells the encoder how
//!   much it may send, before the queue grows and the picture freezes;
//! * a quality ladder that turns the bitrate into a resolution and frame rate
//!   suited to what is being shown (text or motion);
//! * a feedback channel for key-frame requests and receiver statistics;
//! * each audio packet sent again beside the ones after it, so a short burst of
//!   loss leaves no gap;
//! * keyboard and mouse input that is repaired by the next packet instead of
//!   waiting a round trip, and never leaves a key stuck;
//! * a guard that refuses a click whose target changed while it was in flight;
//! * one screen to many viewers, each at its own pace;
//! * a tiled surface for screens, where a lost tile is resent alone and only
//!   in its newest form.

pub mod broadcast;
pub mod guard;
pub mod input;
pub mod jitter;
pub mod ladder;
pub mod peer;
pub mod rate;
pub mod reassemble;
pub mod surface;
pub mod wire;

pub use broadcast::{Broadcast, ViewerId};
pub use guard::{Rect, ScreenGuard, Verdict};
pub use input::{InputError, InputEvent, InputReceiver, InputSender};
pub use jitter::{align, JitterBuffer, JitterConfig};
pub use ladder::{tiers, Content, Ladder, Tier};
pub use peer::{
    MediaConfig, MediaError, MediaPeer, MediaStats, Playback, AUDIO, CTL, DATA, INPUT, INPUT_ACK,
    SURFACE, SURFACE_ACK, VIDEO,
};
pub use rate::{fec_group_for, Cuts, RateConfig, RateController, Signal};
pub use reassemble::{Reassembler, Stats};
pub use surface::{SurfaceError, SurfaceReceiver, SurfaceSender, Tile, TileId};
pub use wire::{packetize, Feedback, Frame, Kind};

#[cfg(test)]
mod tests;
