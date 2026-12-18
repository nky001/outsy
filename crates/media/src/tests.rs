use super::*;
use bytes::Bytes;
use std::time::{Duration, Instant};

fn frame(seq: u32, len: usize, key: bool) -> Frame {
    Frame {
        kind: Kind::Video,
        seq,
        pts_us: u64::from(seq) * 16_667,
        key,
        data: Bytes::from(
            (0..len)
                .map(|i| (i * 7 + seq as usize) as u8)
                .collect::<Vec<_>>(),
        ),
    }
}

/// Small deterministic generator so failures reproduce.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn chance(&mut self, p: f64) -> bool {
        (self.next() % 1_000_000) as f64 / 1e6 < p
    }
}

#[test]
fn frames_of_every_size_round_trip() {
    let now = Instant::now();
    for len in [0, 1, 1175, 1176, 1177, 5000, 70_000, 400_000] {
        for group in [0u8, 1, 4, 8] {
            let f = frame(9, len, len % 2 == 0);
            let mut r = Reassembler::new();
            let mut got = None;
            for p in packetize(&f, 1200, group) {
                assert!(p.len() <= 1200, "packet over the limit");
                if let Some(x) = r.push(&p, now) {
                    got = Some(x);
                }
            }
            assert_eq!(got.as_ref(), Some(&f), "len {len} group {group}");
            assert_eq!(r.stats.recovered, 0);
        }
    }
}

#[test]
fn one_lost_packet_per_group_is_rebuilt() {
    let now = Instant::now();
    let f = frame(1, 30_000, true);
    let packets = packetize(&f, 1200, 5);
    // Drop the first data packet of every group (each group is 5 data + 1 parity).
    let mut r = Reassembler::new();
    let mut got = None;
    for (i, p) in packets.iter().enumerate() {
        if i % 6 == 0 {
            continue;
        }
        if let Some(x) = r.push(p, now) {
            got = Some(x);
        }
    }
    assert_eq!(got.as_ref(), Some(&f));
    assert_eq!(r.stats.recovered, 1);
}

#[test]
fn the_short_last_packet_is_rebuilt_to_its_true_length() {
    let now = Instant::now();
    let f = frame(2, 1176 * 3 + 100, false);
    let packets = packetize(&f, 1200, 8);
    let mut r = Reassembler::new();
    let mut got = None;
    // packets: d0 d1 d2 d3 parity — lose the short one (d3)
    for (i, p) in packets.iter().enumerate() {
        if i == 3 {
            continue;
        }
        if let Some(x) = r.push(p, now) {
            got = Some(x);
        }
    }
    assert_eq!(got.as_ref(), Some(&f));
}

#[test]
fn two_losses_in_one_group_cannot_be_rebuilt_and_expire() {
    let now = Instant::now();
    let f = frame(3, 20_000, false);
    let packets = packetize(&f, 1200, 8);
    let mut r = Reassembler::new();
    for (i, p) in packets.iter().enumerate() {
        if i == 1 || i == 2 {
            continue;
        }
        assert!(r.push(p, now).is_none());
    }
    assert_eq!(r.pending(), 1);
    assert_eq!(
        r.expire(now + Duration::from_millis(50), Duration::from_millis(100)),
        0
    );
    assert_eq!(
        r.expire(now + Duration::from_millis(150), Duration::from_millis(100)),
        1
    );
    assert_eq!(r.stats.lost, 1);
    // a straggler for an abandoned frame is not resurrected
    assert!(r.push(&packets[1], now).is_none());
    assert_eq!(r.pending(), 0);
}

#[test]
fn duplicates_and_reordering_are_harmless() {
    let now = Instant::now();
    let f = frame(4, 12_000, true);
    let mut packets = packetize(&f, 1200, 4);
    packets.reverse();
    let mut r = Reassembler::new();
    let mut frames = Vec::new();
    for p in packets.iter().chain(packets.iter()) {
        if let Some(x) = r.push(p, now) {
            frames.push(x);
        }
    }
    assert_eq!(frames, vec![f]);
    assert!(r.stats.duplicates > 0);
}

#[test]
fn random_loss_recovery_matches_the_arithmetic() {
    let now = Instant::now();
    let mut rng = Lcg(7);
    let mut r = Reassembler::new();
    let (mut sent, mut got) = (0, 0);
    for seq in 0..400u32 {
        let f = frame(seq, 6000, false);
        sent += 1;
        for p in packetize(&f, 1200, 4) {
            if rng.chance(0.02) {
                continue;
            }
            if let Some(x) = r.push(&p, now) {
                assert_eq!(x, f);
                got += 1;
            }
        }
        r.expire(now + Duration::from_secs(1), Duration::from_millis(100));
    }
    // 2% packet loss, 6 packets (5 data+... 2 groups) per frame: without FEC about
    // 10% of frames are lost; with it, well under 2%.
    assert!(got * 100 >= sent * 97, "{got}/{sent}");
    assert!(r.stats.recovered > 0);
}

#[test]
fn hostile_bytes_never_panic_or_allocate_wildly() {
    let now = Instant::now();
    let mut rng = Lcg(99);
    let mut r = Reassembler::new();
    let valid = packetize(&frame(1, 3000, true), 1200, 4);
    for i in 0..20_000 {
        let mut p = if i % 3 == 0 {
            valid[(rng.next() % valid.len() as u64) as usize].to_vec()
        } else {
            (0..(rng.next() % 60)).map(|_| rng.next() as u8).collect()
        };
        if !p.is_empty() && i % 3 == 0 {
            let k = (rng.next() % p.len() as u64) as usize;
            p[k] ^= rng.next() as u8;
        }
        let _ = r.push(&p, now);
        assert!(r.pending() <= 64);
    }
}

#[test]
fn a_flood_of_frames_cannot_grow_memory() {
    let now = Instant::now();
    let mut r = Reassembler::new();
    for seq in 0..1000u32 {
        let p = packetize(&frame(seq, 5000, false), 1200, 0);
        r.push(&p[0], now);
        assert!(r.pending() <= 64);
    }
    assert!(r.stats.lost >= 900);
}

#[test]
fn feedback_round_trips_and_rejects_garbage() {
    let f = Feedback {
        keyframe: true,
        highest_seq: 42,
        received_frames: 100,
        lost_frames: 3,
        recovered_frames: 5,
        received_bytes: 123_456,
        period_ms: 100,
        jitter_us: 800,
    };
    assert_eq!(Feedback::decode(&f.encode()), Some(f));
    assert_eq!(Feedback::decode(&[0; 5]), None);
    let mut bad = f.encode().to_vec();
    bad[0] = 7;
    assert_eq!(Feedback::decode(&bad), None);
}

// ---------------------------------------------------------------- jitter

fn audio(seq: u32) -> Frame {
    Frame {
        kind: Kind::Audio,
        seq,
        pts_us: u64::from(seq) * 20_000,
        key: true,
        data: Bytes::from_static(&[1; 80]),
    }
}

#[test]
fn a_steady_stream_plays_with_the_minimum_delay() {
    let t0 = Instant::now();
    let mut j = JitterBuffer::new(JitterConfig::interactive(), t0);
    let mut played = 0;
    for seq in 0..200u32 {
        let arrive =
            t0 + Duration::from_millis(30) + Duration::from_micros(u64::from(seq) * 20_000);
        j.push(audio(seq), arrive);
        played += j.pop_due(arrive + Duration::from_millis(6)).len();
    }
    assert!(played >= 198, "{played}");
    assert!(j.delay() <= Duration::from_millis(8), "{:?}", j.delay());
    assert_eq!(j.late, 0);
}

#[test]
fn the_delay_grows_with_jitter_and_shrinks_after_it() {
    let t0 = Instant::now();
    let mut j = JitterBuffer::new(JitterConfig::interactive(), t0);
    let mut rng = Lcg(5);
    for seq in 0..300u32 {
        let wobble = rng.next() % 30_000; // up to 30 ms of arrival noise
        let arrive = t0 + Duration::from_micros(u64::from(seq) * 20_000 + wobble);
        j.push(audio(seq), arrive);
        j.pop_due(arrive + Duration::from_millis(100));
    }
    let rough = j.delay();
    assert!(rough > Duration::from_millis(20), "{rough:?}");
    for seq in 300..1500u32 {
        let arrive = t0 + Duration::from_micros(u64::from(seq) * 20_000);
        j.push(audio(seq), arrive);
        j.pop_due(arrive + Duration::from_millis(100));
    }
    assert!(j.delay() < rough / 2, "{:?} vs {rough:?}", j.delay());
}

#[test]
fn frames_come_out_in_order_and_late_ones_are_dropped() {
    let t0 = Instant::now();
    let mut j = JitterBuffer::new(JitterConfig::interactive(), t0);
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    j.push(audio(1), at(20));
    j.push(audio(3), at(60));
    j.push(audio(2), at(65)); // overtaken
    let out = j.pop_due(at(200));
    assert_eq!(out.iter().map(|f| f.seq).collect::<Vec<_>>(), vec![1, 2, 3]);
    j.push(audio(2), at(210));
    assert_eq!(j.late, 1);
    assert!(j.pop_due(at(400)).is_empty());
}

#[test]
fn audio_and_video_are_held_to_the_same_delay() {
    let t0 = Instant::now();
    let mut a = JitterBuffer::new(JitterConfig::interactive(), t0);
    let mut v = JitterBuffer::new(JitterConfig::interactive(), t0);
    let mut rng = Lcg(1);
    for seq in 0..200u32 {
        let arrive = t0 + Duration::from_micros(u64::from(seq) * 20_000 + rng.next() % 25_000);
        v.push(
            Frame {
                kind: Kind::Video,
                ..audio(seq)
            },
            arrive,
        );
        a.push(
            audio(seq),
            t0 + Duration::from_micros(u64::from(seq) * 20_000),
        );
    }
    assert!(v.delay() > a.delay());
    align(&mut [&mut a, &mut v]);
    assert_eq!(a.delay(), v.delay());
}

// ---------------------------------------------------------------- rate

fn cfg() -> RateConfig {
    RateConfig {
        min_bps: 200_000,
        max_bps: 20_000_000,
        start_bps: 1_000_000,
    }
}

fn quiet(rtt_ms: u64) -> Signal {
    Signal {
        rtt: Duration::from_millis(rtt_ms),
        ..Default::default()
    }
}

#[test]
fn a_clean_path_lets_the_rate_climb_to_the_limit() {
    let t0 = Instant::now();
    let mut c = RateController::new(cfg());
    let mut now = t0;
    for _ in 0..600 {
        now += Duration::from_millis(100);
        c.update(now, &quiet(40));
    }
    assert_eq!(c.target_bps(), 20_000_000);
}

#[test]
fn a_growing_queue_makes_it_back_off_early() {
    let t0 = Instant::now();
    let mut c = RateController::new(cfg());
    let mut now = t0;
    for _ in 0..50 {
        now += Duration::from_millis(100);
        c.update(now, &quiet(40));
    }
    let before = c.target_bps();
    now += Duration::from_millis(100);
    c.update(now, &quiet(90)); // 50 ms of queue, no loss at all
    assert_eq!(
        c.target_bps(),
        before,
        "a single reading may be our own burst"
    );
    now += Duration::from_millis(100);
    c.update(now, &quiet(90));
    assert!(c.target_bps() < before);
    assert_eq!(c.decreases, 1);
}

#[test]
fn it_waits_after_a_cut_instead_of_cutting_again() {
    let t0 = Instant::now();
    let mut c = RateController::new(cfg());
    let mut now = t0;
    for _ in 0..50 {
        now += Duration::from_millis(100);
        c.update(now, &quiet(40));
    }
    for _ in 0..4 {
        now += Duration::from_millis(100);
        c.update(now, &quiet(90));
    }
    assert!(c.decreases <= 2, "{}", c.decreases);
}

#[test]
fn heavy_loss_cuts_hard_and_the_floor_holds() {
    let t0 = Instant::now();
    let mut c = RateController::new(cfg());
    let mut now = t0;
    let mut s = quiet(40);
    for _ in 0..200 {
        now += Duration::from_millis(100);
        s.sent_packets += 100;
        s.lost_packets += 30;
        c.update(now, &s);
    }
    assert_eq!(c.target_bps(), 200_000);
}

#[test]
fn it_does_not_run_far_ahead_of_the_estimated_capacity() {
    let t0 = Instant::now();
    let mut c = RateController::new(cfg());
    let mut now = t0;
    let mut s = quiet(40);
    s.capacity_bps = Some(4_000_000);
    for _ in 0..600 {
        now += Duration::from_millis(100);
        c.update(now, &s);
    }
    assert!(c.target_bps() <= 5_000_000, "{}", c.target_bps());
    assert!(c.target_bps() >= 4_000_000, "{}", c.target_bps());
}

#[test]
fn parity_is_added_only_as_loss_appears() {
    assert_eq!(fec_group_for(0.0), 0);
    assert!(fec_group_for(0.005) > fec_group_for(0.02));
    assert!(fec_group_for(0.02) > fec_group_for(0.2));
    assert_eq!(fec_group_for(0.5), 3);
}

// ---------------------------------------------------------------- end to end

mod end_to_end {
    use crate::{InputEvent, Kind, MediaConfig, MediaError, MediaPeer, Playback};
    use outsy_sdk::{Config, Node, OpenError};
    use outsy_transport::{Admit, Identity};
    use outsy_trust::{DeviceKey, TenantSecrets};
    use std::sync::Arc;
    use std::time::Duration;

    /// Two peers over real sessions. The second accepts what `allow` says.
    pub(super) async fn pair(
        allow: fn(&str) -> bool,
    ) -> ((MediaPeer, Playback), (MediaPeer, Playback)) {
        let secrets = TenantSecrets::generate().unwrap();
        let issuer = secrets.issue_issuer(30).unwrap();
        let root = secrets.bundle().root_der().unwrap();
        let admit: Admit = Arc::new(|_| Ok(()));
        let node = |allow: fn(&str) -> bool| {
            let key = DeviceKey::generate().unwrap();
            let cert = issuer.sign_csr(&key.csr_pem().unwrap(), 30).unwrap();
            let chain = format!("{cert}{}", issuer.cert_pem);
            let identity = Identity::from_pem(&chain, &key.to_pem()).unwrap();
            let cfg = Config::new(
                identity,
                root.clone(),
                admit.clone(),
                Arc::new(move |_: &str, s: &str| allow(s)),
            );
            let node = Node::bind("127.0.0.1:0".parse().unwrap(), cfg).unwrap();
            (node, key.node_id())
        };
        let (server, id) = node(allow);
        let (client, _) = node(|_| true);
        let addr = server.local_addr().unwrap();
        let (c, s) = tokio::join!(client.connect(addr, &id), server.accept());
        // The nodes must outlive their sessions.
        std::mem::forget((server, client));
        let start = |s| MediaPeer::start(Arc::new(s), MediaConfig::interactive());
        (start(c.unwrap()), start(s.unwrap()))
    }

    async fn next<T>(rx: &mut tokio::sync::mpsc::Receiver<T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out")
            .expect("ended")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn input_audio_and_disconnect_reach_the_other_side() {
        let ((tx, _play), (_viewer, mut play)) = pair(|_| true).await;
        let mut input = play.take_input().unwrap();
        assert!(play.take_input().is_none());

        let down = InputEvent::Key {
            code: 30,
            down: true,
        };
        tx.send_input(down).await.unwrap();
        assert_eq!(next(&mut input).await, down);
        tx.move_pointer(7, 8).await.unwrap();
        assert_eq!(next(&mut input).await, InputEvent::Pointer { x: 7, y: 8 });

        for i in 0..10u64 {
            tx.send(Kind::Audio, i * 20_000, false, &[i as u8; 80])
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for i in 0..10u32 {
            let f = tokio::time::timeout(Duration::from_secs(5), play.next())
                .await
                .unwrap()
                .unwrap();
            // Every packet was sent up to three times and played once.
            assert_eq!((f.seq, f.data[0]), (i, i as u8));
        }

        // The key is still held when the connection goes: it must come up.
        tx.session().close();
        assert_eq!(
            next(&mut input).await,
            InputEvent::Key {
                code: 30,
                down: false
            }
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn input_is_refused_unless_granted() {
        let ((tx, _p), _viewer) = pair(|s| s != crate::INPUT).await;
        let r = tx.send_input(InputEvent::Scroll { dx: 0, dy: 1 }).await;
        assert!(
            matches!(r, Err(MediaError::Open(OpenError::Denied))),
            "{r:?}"
        );
    }
}

mod many_viewers {
    use super::end_to_end::pair;
    use crate::{Broadcast, Kind, Tile, TileId};
    use bytes::Bytes;
    use std::time::Duration;

    async fn tile(rx: &mut tokio::sync::mpsc::Receiver<Tile>) -> (TileId, Bytes) {
        let t = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out")
            .expect("ended");
        (t.id, t.data)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn everyone_sees_the_screen_however_late_they_join() {
        let screen = Broadcast::new();
        let t = |col| TileId { col, row: 0 };
        assert!(screen.send_tile(t(9999), Bytes::new()).is_err());

        let ((a, _ap), (_av, mut a_play)) = pair(|_| true).await;
        let mut a_tiles = a_play.take_surface().unwrap();
        screen.add(a);
        screen.send_tile(t(0), Bytes::from_static(b"one")).unwrap();
        assert_eq!(tile(&mut a_tiles).await, (t(0), "one".into()));

        // a viewer who refuses tiles holds nobody up
        let ((deaf, _dp), _deaf_side) = pair(|s| s != crate::SURFACE).await;
        screen.add(deaf);

        let ((b, _bp), (_bv, mut b_play)) = pair(|_| true).await;
        let mut b_tiles = b_play.take_surface().unwrap();
        let b_id = screen.add(b.clone());
        assert_eq!(tile(&mut b_tiles).await, (t(0), "one".into()));
        assert!(screen.tile_is_current(b_id, t(0), 1));

        screen.send_tile(t(1), Bytes::from_static(b"two")).unwrap();
        assert_eq!(tile(&mut a_tiles).await, (t(1), "two".into()));
        assert_eq!(tile(&mut b_tiles).await, (t(1), "two".into()));

        // video starts at a key frame for each
        assert!(screen.take_keyframe_request());
        screen.send(Kind::Video, 0, false, Bytes::from_static(b"delta"));
        screen.send(Kind::Video, 1, true, Bytes::from_static(b"key"));
        for play in [&mut a_play, &mut b_play] {
            let f = tokio::time::timeout(Duration::from_secs(5), play.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(f.data, "key");
        }
        assert!(screen.target_bitrate().is_some());

        assert_eq!(screen.viewers(), 3);
        b.session().close();
        assert_eq!(screen.viewers(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_viewer_without_video_does_not_force_key_frames_on_the_rest() {
        let screen = Broadcast::new();
        let ((peer, _p), _other) = pair(|s| s != crate::VIDEO).await;
        screen.add(peer);
        assert!(screen.take_keyframe_request(), "a new viewer needs one");
        screen.send(Kind::Video, 0, true, Bytes::from_static(b"key"));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!screen.take_keyframe_request());
    }
}
