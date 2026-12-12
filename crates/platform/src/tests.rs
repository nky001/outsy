use crate::apply::*;
use crate::exec::*;
use crate::plan::*;
use std::sync::Mutex;

fn plan() -> Plan {
    Plan {
        id: "p1".into(),
        generation: 3,
        valid_until: u64::MAX / 2,
        tun: TunSpec {
            name: "outsy0".into(),
            mtu: 1380,
            addrs: vec!["198.18.0.1/32".parse().unwrap()],
            owner_uid: None,
        },
        routes: vec![RouteSpec {
            dst: "198.19.2.0/24".parse().unwrap(),
            src: Some("198.18.0.1".parse().unwrap()),
        }],
        gateway: Some(GatewaySpec {
            lan_iface: "lan0".into(),
            exports: vec![ExportSpec {
                cidr: "192.168.51.0/24".parse().unwrap(),
                nat: true,
            }],
            lan_allows: vec![LanAllow {
                daddr: "198.19.2.50/32".parse().unwrap(),
                proto: Some(outsy_model::Proto::Tcp),
                ports: vec![(631, 631)],
            }],
        }),
        dns: None,
    }
}

#[test]
fn plan_validation_rejects_dangerous_input() {
    let mut p = plan();
    p.tun.name = "out sy;rm".into();
    assert!(matches!(p.validate(), Err(PlanError::IfName(_))));
    let mut p = plan();
    p.routes.push(RouteSpec {
        dst: "0.0.0.0/0".parse().unwrap(),
        src: None,
    });
    assert!(matches!(p.validate(), Err(PlanError::TooBroad(_))));
    let mut p = plan();
    p.tun.mtu = 500;
    assert!(matches!(p.validate(), Err(PlanError::Mtu(_))));
    assert!(plan().validate().is_ok());
}

#[test]
fn ruleset_denies_by_default_and_is_scoped_to_the_table() {
    let r = crate::nft::ruleset(&plan());
    assert!(
        r.starts_with("add table inet outsy\ndelete table inet outsy\n"),
        "atomic replace, never flush"
    );
    assert!(r.contains("iifname \"outsy0\" counter drop"));
    assert!(r.contains("iifname \"lan0\" ip saddr { 192.168.51.0/24 } ip daddr 198.19.2.50/32 tcp dport { 631 } accept"));
    assert!(r.contains("oifname \"outsy0\" ip saddr { 192.168.51.0/24 } masquerade"));
    assert!(!r.contains("flush ruleset"));
    let c = crate::nft::closed_ruleset("outsy0");
    assert!(c.contains("drop"));
}

#[derive(Default)]
struct Fake {
    log: Mutex<Vec<String>>,
    own_namespace: bool,
}
impl Runner for Fake {
    fn shares_host_links(&self) -> bool {
        !self.own_namespace
    }
    fn run(&self, prog: &str, args: &[&str], _stdin: Option<&str>) -> Result<String, ExecError> {
        self.log
            .lock()
            .unwrap()
            .push(format!("{prog} {}", args.join(" ")));
        if prog == "ip" && args.contains(&"show") {
            return Ok("[]".into());
        }
        Ok(String::new())
    }
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("outsy-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn unreadable_journal_keeps_forwarding_closed() {
    let d = tmpdir("j1");
    let p = d.join("journal.json");
    std::fs::write(&p, "{ not json").unwrap();
    let a = Applier::open(Fake::default(), &p);
    assert!(a.j.closed);
    assert!(a.j.repair.is_some());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn expired_or_below_floor_plans_are_refused() {
    let d = tmpdir("j2");
    let mut a = Applier::open(Fake::default(), d.join("journal.json"));
    let mut p = plan();
    p.valid_until = 5;
    assert!(matches!(
        a.apply(&p, None, None),
        Err(ApplyError::NotCurrent(_))
    ));
    a.raise_floor(10).unwrap();
    assert!(matches!(
        a.apply(&plan(), None, None),
        Err(ApplyError::NotCurrent(_))
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_compromised_daemon_cannot_widen_beyond_the_helper_limits() {
    for domain in [".", "", "a..b", ".internal", "internal."] {
        let mut p = plan();
        p.dns = Some(DnsSpec {
            server: "127.0.0.1:53".parse().unwrap(),
            domain: domain.into(),
        });
        assert!(p.validate().is_err(), "domain {domain:?} accepted");
    }
    let everything: ipnet::IpNet = "0.0.0.0/0".parse().unwrap();
    let mut p = plan();
    p.gateway = Some(GatewaySpec {
        lan_iface: "lan0".into(),
        exports: vec![ExportSpec {
            cidr: everything,
            nat: true,
        }],
        lan_allows: vec![],
    });
    assert!(matches!(p.validate(), Err(PlanError::TooBroad(_))));
    let mut p = plan();
    p.gateway = Some(GatewaySpec {
        lan_iface: "lan0".into(),
        exports: vec![],
        lan_allows: vec![LanAllow {
            daddr: everything,
            proto: None,
            ports: vec![],
        }],
    });
    assert!(matches!(p.validate(), Err(PlanError::TooBroad(_))));
}

#[test]
fn public_destinations_need_an_explicit_opt_in() {
    assert!(plan().check_scope(false).is_ok());
    let mut p = plan();
    p.routes.push(RouteSpec {
        dst: "8.8.8.0/24".parse().unwrap(),
        src: None,
    });
    assert!(matches!(p.check_scope(false), Err(PlanError::Public(_))));
    assert!(p.check_scope(true).is_ok());
    let mut p = plan();
    p.dns = Some(DnsSpec {
        server: "1.1.1.1:53".parse().unwrap(),
        domain: "outsy.internal".into(),
    });
    assert!(matches!(p.check_scope(false), Err(PlanError::Public(_))));
    let mut p = plan();
    p.tun.addrs = vec!["10.0.0.1/8".parse().unwrap()];
    assert!(matches!(p.check_scope(true), Err(PlanError::TunAddr(_))));
}

#[test]
fn an_allow_list_limits_routes_and_exports() {
    assert!(plan().check_allowed(&[]).is_ok());
    let both = [
        "198.19.0.0/16".parse().unwrap(),
        "192.168.51.0/24".parse().unwrap(),
    ];
    assert!(plan().check_allowed(&both).is_ok());
    assert!(matches!(
        plan().check_allowed(&both[..1]),
        Err(PlanError::NotAllowed(_))
    ));
}

#[test]
fn the_host_resolver_is_untouched_from_another_network_namespace() {
    let d = tmpdir("dns");
    let mut p = plan();
    p.dns = Some(DnsSpec {
        server: "127.0.0.1:5354".parse().unwrap(),
        domain: "outsy.internal".into(),
    });
    for own_namespace in [false, true] {
        let fake = Fake {
            own_namespace,
            ..Fake::default()
        };
        let mut a = Applier::open(fake, d.join("journal.json"));
        let step = a.set_dns(&p).unwrap();
        a.j.dns_link = Some("outsy0".into());
        a.revert_dns().unwrap();
        let calls = a.run.log.lock().unwrap().join("\n");
        assert_eq!(calls.contains("resolvectl"), !own_namespace, "{calls}");
        assert_eq!(matches!(step, StepStatus::Skipped(_)), own_namespace);
    }
    let _ = std::fs::remove_dir_all(&d);
}
