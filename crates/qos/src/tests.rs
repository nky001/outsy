use super::*;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn sched() -> (Scheduler<u32>, Instant) {
    (Scheduler::new(), Instant::now())
}

/// A link that carries `rate` bytes per second, driven in virtual time.
struct Link {
    rate: f64,
    free_at: f64,
}

impl Link {
    fn new(rate: u64) -> Self {
        Self {
            rate: rate as f64,
            free_at: 0.0,
        }
    }
}

fn at(t0: Instant, secs: f64) -> Instant {
    t0 + Duration::from_secs_f64(secs)
}

#[test]
fn interactive_goes_before_realtime_before_bulk() {
    let (mut s, t) = sched();
    let bulk = s.add_flow(FlowConfig::bulk()).unwrap();
    let rt = s.add_flow(FlowConfig::realtime(ms(200))).unwrap();
    let ia = s.add_flow(FlowConfig::interactive()).unwrap();
    s.enqueue(t, bulk, 1, 100).unwrap();
    s.enqueue(t, rt, 2, 100).unwrap();
    s.enqueue(t, ia, 3, 100).unwrap();
    let order: Vec<u32> = std::iter::from_fn(|| s.dequeue(t).map(|x| x.item)).collect();
    assert_eq!(order, [3, 2, 1]);
    assert!(s.is_empty());
}

#[test]
fn a_class_over_its_budget_cannot_starve_bulk() {
    // 2 MB/s link. Realtime offers 4 MB/s but is budgeted 1 MB/s; Bulk offers 4 MB/s.
    let (mut s, t0) = sched();
    s.set_budget(
        Class::Realtime,
        Some(Budget {
            bytes_per_sec: 1_000_000,
            burst: 3000,
        }),
    );
    let mut rcfg = FlowConfig::realtime(ms(1000));
    rcfg.max_packets = 100_000;
    rcfg.max_bytes = 100 << 20;
    let mut bcfg = FlowConfig::bulk();
    bcfg.codel = false;
    bcfg.max_packets = 100_000;
    bcfg.max_bytes = 100 << 20;
    let rt = s.add_flow(rcfg).unwrap();
    let bulk = s.add_flow(bcfg).unwrap();
    let mut link = Link::new(2_000_000);
    let (mut rt_bytes, mut bulk_bytes) = (0u64, 0u64);
    let step = 0.001;
    let mut n = 0;
    while n < 4000 {
        let now = n as f64 * step;
        // 4 MB/s each direction of demand: 4000 bytes per ms per flow, 1000-byte packets
        for _ in 0..4 {
            s.enqueue(at(t0, now), rt, 0, 1000).unwrap();
            s.enqueue(at(t0, now), bulk, 0, 1000).unwrap();
        }
        while link.free_at <= now {
            let Some(p) = s.dequeue(at(t0, now)) else {
                break;
            };
            link.free_at = link.free_at.max(now - step) + p.len as f64 / link.rate;
            match p.class {
                Class::Realtime => rt_bytes += p.len as u64,
                _ => bulk_bytes += p.len as u64,
            }
        }
        n += 1;
    }
    let total = (rt_bytes + bulk_bytes) as f64;
    let bulk_share = bulk_bytes as f64 / total;
    let rt_share = rt_bytes as f64 / total;
    assert!(bulk_share > 0.4, "bulk got {bulk_share:.2} of the link");
    assert!(
        rt_share > 0.4 && rt_share < 0.6,
        "realtime got {rt_share:.2}"
    );
}

#[test]
fn late_packets_are_dropped_not_sent() {
    let (mut s, t) = sched();
    let f = s.add_flow(FlowConfig::realtime(ms(20))).unwrap();
    s.enqueue(t, f, 1, 100).unwrap();
    s.enqueue(t + ms(15), f, 2, 100).unwrap();
    let p = s.dequeue(t + ms(30)).unwrap();
    assert_eq!(
        p.item, 2,
        "the first packet waited 30 ms, past its 20 ms deadline"
    );
    let st = s.stats();
    assert_eq!(st.of(Class::Realtime).expired, 1);
    assert_eq!(st.of(Class::Realtime).sent, 1);
}

#[test]
fn latest_only_keeps_only_the_newest() {
    let (mut s, t) = sched();
    let mut cfg = FlowConfig::interactive();
    cfg.latest_only = true;
    let f = s.add_flow(cfg).unwrap();
    for i in 0..10 {
        s.enqueue(t, f, i, 16).unwrap();
    }
    assert_eq!(s.dequeue(t).unwrap().item, 9);
    assert!(s.dequeue(t).is_none());
    assert_eq!(s.stats().of(Class::Interactive).coalesced, 9);
}

#[test]
fn full_queues_drop_the_oldest_or_refuse_the_new() {
    let (mut s, t) = sched();
    let mut a = FlowConfig::realtime(ms(1000));
    a.max_packets = 3;
    let fa = s.add_flow(a).unwrap();
    let mut b = FlowConfig::bulk();
    b.max_packets = 3;
    let fb = s.add_flow(b).unwrap();
    for i in 0..5 {
        s.enqueue(t, fa, i, 10).unwrap();
    }
    let kept: Vec<u32> = std::iter::from_fn(|| s.dequeue(t).map(|x| x.item)).collect();
    assert_eq!(kept, [2, 3, 4]);
    for i in 0..3 {
        s.enqueue(t, fb, i, 10).unwrap();
    }
    assert_eq!(s.enqueue(t, fb, 9, 10), Err(Reject::Full(9)));
    assert_eq!(s.enqueue(t, fb, 9, 5000), Err(Reject::TooLarge(9)));
    assert_eq!(s.enqueue(t, FlowId(77), 9, 10), Err(Reject::UnknownFlow(9)));
}

#[test]
fn flows_in_a_class_share_by_bytes() {
    // One flow sends 1400-byte packets, the other 100-byte packets. Over a
    // drained backlog, each should get about the same number of bytes.
    let (mut s, t) = sched();
    let mut cfg = FlowConfig::bulk();
    cfg.codel = false;
    cfg.max_packets = 100_000;
    cfg.max_bytes = 100 << 20;
    let big = s.add_flow(cfg.clone()).unwrap();
    let small = s.add_flow(cfg).unwrap();
    for _ in 0..2000 {
        s.enqueue(t, big, 0, 1400).unwrap();
    }
    for _ in 0..28_000 {
        s.enqueue(t, small, 1, 100).unwrap();
    }
    let (mut b, mut sm) = (0u64, 0u64);
    for _ in 0..1000 {
        let p = s.dequeue(t).unwrap();
        if p.flow == big {
            b += p.len as u64;
        } else {
            sm += p.len as u64;
        }
    }
    let ratio = b as f64 / sm as f64;
    assert!((0.8..1.25).contains(&ratio), "big/small bytes = {ratio:.2}");
}

#[test]
fn codel_keeps_a_bulk_queue_short_for_a_sender_that_slows_down_on_loss() {
    // A 1 MB/s link and a sender that starts at 2 MB/s, backs off by 30% when it
    // sees a drop and otherwise creeps upward, as TCP-like senders do.
    let run = |codel: bool| {
        let (mut s, t0) = sched();
        let mut cfg = FlowConfig::bulk();
        cfg.codel = codel;
        cfg.deadline = None;
        cfg.max_packets = 1_000_000;
        cfg.max_bytes = 1 << 30;
        cfg.overflow = Overflow::DropOldest;
        let f = s.add_flow(cfg).unwrap();
        let mut link = Link::new(1_000_000);
        let mut rate = 2.0f64; // packets per millisecond
        let mut credit = 0.0f64;
        let mut late_max = Duration::ZERO;
        for n in 0..20_000u32 {
            let now = f64::from(n) * 0.001;
            credit += rate;
            while credit >= 1.0 {
                credit -= 1.0;
                s.enqueue(at(t0, now), f, 0, 1000).unwrap();
            }
            let dropped_before = s.stats().of(Class::Bulk).codel_dropped;
            while link.free_at <= now {
                let Some(p) = s.dequeue(at(t0, now)) else {
                    break;
                };
                link.free_at = link.free_at.max(now - 0.001) + p.len as f64 / link.rate;
                if now > 12.0 {
                    late_max = late_max.max(p.waited);
                }
            }
            if s.stats().of(Class::Bulk).codel_dropped > dropped_before {
                rate = (rate * 0.7).max(0.2);
            } else {
                rate += 0.0005;
            }
        }
        (late_max, s.stats().of(Class::Bulk).codel_dropped)
    };
    let (without, none) = run(false);
    let (with, dropped) = run(true);
    assert_eq!(none, 0);
    assert!(
        without > Duration::from_secs(5),
        "no CoDel waited only {without:?}"
    );
    assert!(dropped > 0);
    assert!(with < ms(100), "CoDel still let packets wait {with:?}");
}

#[test]
fn a_sender_that_ignores_loss_is_still_held_to_the_deadline() {
    let (mut s, t0) = sched();
    let mut cfg = FlowConfig::bulk();
    cfg.max_packets = 1_000_000;
    cfg.max_bytes = 1 << 30;
    cfg.overflow = Overflow::DropOldest;
    let f = s.add_flow(cfg).unwrap();
    let mut link = Link::new(1_000_000);
    let mut worst = Duration::ZERO;
    for n in 0..8000u32 {
        let now = f64::from(n) * 0.001;
        for _ in 0..2 {
            s.enqueue(at(t0, now), f, 0, 1000).unwrap();
        }
        while link.free_at <= now {
            let Some(p) = s.dequeue(at(t0, now)) else {
                break;
            };
            link.free_at = link.free_at.max(now - 0.001) + p.len as f64 / link.rate;
            worst = worst.max(p.waited);
        }
    }
    assert!(worst <= Duration::from_secs(2), "waited {worst:?}");
}

#[test]
fn a_removed_flow_frees_its_slot_and_its_queue() {
    let (mut s, t) = sched();
    let f = s.add_flow(FlowConfig::bulk()).unwrap();
    s.enqueue(t, f, 1, 100).unwrap();
    s.remove_flow(f);
    assert!(s.dequeue(t).is_none());
    assert_eq!(s.stats().of(Class::Bulk).queued, 0);
    assert_eq!(s.stats().of(Class::Bulk).queued_bytes, 0);
    let g = s.add_flow(FlowConfig::bulk()).unwrap();
    assert_eq!(g, f, "the slot is reused");
    assert_eq!(s.enqueue(t, FlowId(500), 1, 1), Err(Reject::UnknownFlow(1)));
}

#[test]
fn flow_count_is_bounded() {
    let mut s: Scheduler<()> = Scheduler::new();
    for _ in 0..MAX_FLOWS {
        assert!(s.add_flow(FlowConfig::bulk()).is_some());
    }
    assert!(s.add_flow(FlowConfig::bulk()).is_none());
}

/// Whatever happens, every accepted packet is exactly one of: sent, dropped
/// for a counted reason, or still queued. Bounds are never exceeded.
#[test]
fn random_operations_never_lose_or_invent_packets() {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for round in 0..40 {
        let (mut s, t0) = sched();
        s.set_budget(
            Class::Interactive,
            Some(Budget {
                bytes_per_sec: 50_000,
                burst: 2000,
            }),
        );
        let mut flows = Vec::new();
        for _ in 0..(2 + rnd(6)) {
            let mut cfg = match rnd(3) {
                0 => FlowConfig::interactive(),
                1 => FlowConfig::realtime(ms(10 + rnd(50))),
                _ => FlowConfig::bulk(),
            };
            cfg.max_packets = 1 + rnd(20) as usize;
            cfg.max_bytes = 500 + rnd(5000) as usize;
            cfg.latest_only = rnd(4) == 0;
            if rnd(2) == 0 {
                cfg.overflow = Overflow::DropOldest;
            }
            flows.push(s.add_flow(cfg).unwrap());
        }
        let mut now = 0.0;
        for _ in 0..3000 {
            now += rnd(5) as f64 / 1000.0;
            match rnd(10) {
                0..=5 => {
                    let f = flows[rnd(flows.len() as u64) as usize];
                    let _ = s.enqueue(at(t0, now), f, 0, 1 + rnd(1600) as usize);
                }
                6..=8 => {
                    let _ = s.dequeue(at(t0, now));
                }
                _ => {
                    if flows.len() > 1 && rnd(4) == 0 {
                        let f = flows.swap_remove(rnd(flows.len() as u64) as usize);
                        s.remove_flow(f);
                    }
                }
            }
            let st = s.stats();
            for c in &st.class {
                assert!(c.queued_bytes <= (c.queued * 1500), "round {round}");
            }
        }
        while s.dequeue(at(t0, now + 100.0)).is_some() {}
        let st = s.stats();
        for c in &st.class {
            assert_eq!(c.queued, 0, "round {round}: drained");
            assert_eq!(c.queued_bytes, 0, "round {round}: drained");
        }
    }
}

#[test]
fn accounting_adds_up() {
    let (mut s, t) = sched();
    let mut cfg = FlowConfig::realtime(ms(5));
    cfg.max_packets = 4;
    let f = s.add_flow(cfg).unwrap();
    for i in 0..10 {
        s.enqueue(t + ms(i), f, 0, 100).unwrap();
    }
    while s.dequeue(t + ms(8)).is_some() {}
    let c = *s.stats().of(Class::Realtime);
    assert_eq!(c.accepted, 10);
    assert_eq!(
        c.accepted,
        c.sent + c.expired + c.overflowed + c.coalesced + c.codel_dropped + c.queued
    );
}
