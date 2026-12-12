//! Pure rendering of daemon answers. Every function takes a `Theme` so tests
//! can assert on exact text with and without color.

use console::Style;
use outsy_model::Code;
use outsy_node::ipc::{Check, DiscoverEntry, Explain, Status};

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub color: bool,
}

impl Theme {
    /// Color only on a real terminal and when NO_COLOR/CLICOLOR allow it.
    pub fn auto() -> Self {
        Theme {
            color: super::fancy(),
        }
    }
    #[cfg(test)]
    pub fn plain() -> Self {
        Theme { color: false }
    }
    fn paint(&self, st: Style, s: &str) -> String {
        st.force_styling(self.color).apply_to(s).to_string()
    }
    pub fn green(&self, s: &str) -> String {
        self.paint(Style::new().green(), s)
    }
    pub fn red(&self, s: &str) -> String {
        self.paint(Style::new().red().bold(), s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.paint(Style::new().yellow(), s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint(Style::new().dim(), s)
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint(Style::new().bold(), s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.paint(Style::new().cyan(), s)
    }
    pub fn mark(&self, ok: bool) -> String {
        match (self.color, ok) {
            (true, true) => self.green("✓"),
            (true, false) => self.red("✗"),
            (false, true) => "ok  ".into(),
            (false, false) => "FAIL".into(),
        }
    }
}

/// 3725 -> "1h 02m", 59 -> "59s".
pub fn fmt_secs(s: u64) -> String {
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m {:02}s", s / 60, s % 60),
        3600..=86399 => format!("{}h {:02}m", s / 3600, (s % 3600) / 60),
        _ => format!("{}d {:02}h", s / 86400, (s % 86400) / 3600),
    }
}

/// Lease countdown, colored by urgency: red under 5 minutes, yellow under an hour.
pub fn lease_label(th: &Theme, remaining: u64) -> String {
    let t = format!("{} left", fmt_secs(remaining));
    if remaining == 0 {
        th.red("EXPIRED (fail-closed)")
    } else if remaining < 300 {
        th.red(&t)
    } else if remaining < 3600 {
        th.yellow(&t)
    } else {
        th.green(&t)
    }
}

fn check_line(th: &Theme, c: &Check) -> String {
    format!(
        "  {} {:<16} {}",
        th.mark(c.ok),
        c.name,
        if c.ok {
            c.detail.clone()
        } else {
            th.red(&c.detail)
        }
    )
}

pub fn render_explain(e: &Explain, th: &Theme) -> String {
    let mut out = String::new();
    let head = if e.result == Code::Ok {
        th.green("reachable")
    } else {
        th.red(&format!("NOT reachable ({})", e.result))
    };
    out.push_str(&format!(
        "{}  {}\n",
        th.bold(&format!("{}.{}", e.service, e.site)),
        head
    ));
    for c in &e.checks {
        out.push_str(&check_line(th, c));
        out.push('\n');
    }
    if e.result != Code::Ok {
        out.push_str(&format!("{} {}\n", th.bold("cause:"), e.summary));
        if let Some(f) = &e.fix {
            out.push_str(&format!("{} {}\n", th.cyan("fix:  "), f));
        }
    }
    out
}

pub fn render_status(s: &Status, th: &Theme) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "{}  {} ({})\n",
        th.bold(&s.name),
        th.dim(&s.node_id),
        s.role
    ));
    o.push_str(&format!(
        "tenant   {}   site {}\n",
        s.tenant,
        s.site.as_deref().unwrap_or("-")
    ));
    o.push_str(&format!(
        "policy   generation {}  {}  [{}]\n",
        s.policy_generation,
        lease_label(th, s.policy_lease_remaining_secs),
        s.state
    ));
    o.push_str(&format!(
        "crypto   {} ({} hybrid, {} other)  auth {}\n",
        s.kx_group, s.kx_hybrid_handshakes, s.kx_other_handshakes, s.auth_profile
    ));
    let host_ok = s.helper == "ok";
    o.push_str(&format!("host     {} {}\n", th.mark(host_ok), s.helper));
    o.push_str(&format!("dns      {}\n", s.resolver));
    o.push_str(&format!(
        "traffic  out {}  in {}\n",
        s.forwarded_out, s.forwarded_in
    ));
    for (k, n) in &s.drops {
        o.push_str(&format!("  {}\n", th.yellow(&format!("dropped {n} ({k})"))));
    }
    if s.peers.is_empty() {
        o.push_str(&format!("peers    {}\n", th.yellow("none connected")));
    }
    for p in &s.peers {
        let path = if p.path == "relay" {
            th.yellow("relay")
        } else {
            th.green("direct")
        };
        o.push_str(&format!(
            "peer     {:<14} {:<7} {:<22} rtt {:>5.1}ms  ipv6 {}\n",
            p.name, path, p.remote, p.rtt_ms, p.ipv6
        ));
    }
    for n in &s.notes {
        o.push_str(&format!("{} {}\n", th.yellow("note"), n));
    }
    o
}

pub fn render_discover(entries: &[DiscoverEntry], th: &Theme) -> String {
    if entries.is_empty() {
        return format!("{}\n", th.dim("nothing visible to this node"));
    }
    let mut o = String::new();
    for e in entries {
        let c = if e.connect == "allowed" {
            th.green(&e.connect)
        } else {
            th.yellow(&e.connect)
        };
        o.push_str(&format!(
            "{:<34} {:<15} :{:<5} {:<4} {}\n",
            e.fqdn, e.alias, e.port, e.proto, c
        ));
        o.push_str(&format!(
            "    {}\n",
            th.dim(&format!("{}   [{}]", e.binding, e.source))
        ));
    }
    o
}

/// One-sentence description of a grant, shown before it is created.
pub fn grant_sentence(
    effect_allow: bool,
    who: &str,
    action_connect: bool,
    service: Option<&str>,
    site: &str,
    proto_port: Option<&str>,
) -> String {
    let what = service
        .map(|s| format!("the service '{s}'"))
        .unwrap_or_else(|| "anything shared".into());
    let verb = match (effect_allow, action_connect) {
        (true, true) => "connect to",
        (true, false) => "see",
        (false, true) => "NOT connect to",
        (false, false) => "NOT see",
    };
    let extra = proto_port.map(|p| format!(" ({p})")).unwrap_or_default();
    format!("{} can {} {} at site '{}'{}", who, verb, what, site, extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use outsy_node::ipc::JSON_SCHEMA;

    fn explain(ok: bool) -> Explain {
        Explain {
            schema: JSON_SCHEMA,
            site: "home".into(),
            service: "printer".into(),
            result: if ok { Code::Ok } else { Code::DiscoveryDenied },
            summary: "discovery.read: denied".into(),
            checks: vec![
                Check {
                    name: "policy".into(),
                    ok: true,
                    code: Code::Ok,
                    detail: "generation 2".into(),
                },
                Check {
                    name: "discovery.read".into(),
                    ok,
                    code: Code::DiscoveryDenied,
                    detail: "denied".into(),
                },
            ],
            fix: if ok {
                None
            } else {
                Some("ask the site administrator".into())
            },
        }
    }

    #[test]
    fn explain_plain_snapshot() {
        let s = render_explain(&explain(false), &Theme::plain());
        let want = "printer.home  NOT reachable (discovery_denied)\n  ok   policy           generation 2\n  FAIL discovery.read   denied\ncause: discovery.read: denied\nfix:   ask the site administrator\n";
        assert_eq!(s, want);
    }

    #[test]
    fn explain_color_uses_marks() {
        let s = render_explain(&explain(true), &Theme { color: true });
        assert!(s.contains('✓') && !s.contains('✗'));
        assert!(s.contains("\u{1b}["));
        let plain = render_explain(&explain(true), &Theme::plain());
        assert!(!plain.contains("\u{1b}["));
        assert!(plain.contains("reachable"));
    }

    #[test]
    fn durations() {
        assert_eq!(fmt_secs(59), "59s");
        assert_eq!(fmt_secs(125), "2m 05s");
        assert_eq!(fmt_secs(3725), "1h 02m");
        assert_eq!(fmt_secs(90000), "1d 01h");
    }

    #[test]
    fn lease_urgency() {
        let th = Theme::plain();
        assert!(lease_label(&th, 0).contains("EXPIRED"));
        assert_eq!(lease_label(&th, 120), "2m 00s left");
        let c = Theme { color: true };
        assert!(lease_label(&c, 120).contains("\u{1b}[31m"));
        assert!(lease_label(&c, 1800).contains("\u{1b}[33m"));
        assert!(lease_label(&c, 7200).contains("\u{1b}[32m"));
    }

    #[test]
    fn grant_sentences() {
        assert_eq!(
            grant_sentence(
                true,
                "group 'operators'",
                true,
                Some("printer"),
                "workshop",
                Some("tcp 9100")
            ),
            "group 'operators' can connect to the service 'printer' at site 'workshop' (tcp 9100)"
        );
        assert_eq!(
            grant_sentence(true, "laptop", false, None, "home", None),
            "laptop can see anything shared at site 'home'"
        );
    }
}
