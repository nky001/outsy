//! Publishing a policy on trial: check on paper, see what works now, publish,
//! see what still works, and keep or drop it. Never prompts, so a person and an
//! agent run the same command and read the same exit code.

use crate::admin::{parse_duration, print_impact, Admin};
use crate::{fail, remote};
use outsy_model::*;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_node::ipc::JSON_SCHEMA;
use outsy_node::state::write_atomic;
use outsy_policy::{
    impact, trial_refusal, validate, wall_secs, Compiled, TrialStatus, MAX_TRIAL_CHECKS,
    MAX_TRIAL_SECS,
};
use outsy_trust::{SignedPolicy, SignedReport, TenantSecrets, TrustBundle};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

/// How long sources get to say what works before the change.
const PROBE_WAIT_SECS: u64 = 40;
/// Left at the end of the window for the verdict to reach everyone.
const VERDICT_MARGIN_SECS: u64 = 10;
const MIN_WINDOW_SECS: u64 = 30;

pub struct Coordinator {
    pub bundle: TrustBundle,
    pub addr: SocketAddr,
    pub server_name: String,
}

struct State {
    held: Option<SignedPolicy>,
    capable: Vec<String>,
    reports: Vec<SignedReport>,
    /// Members that have not said they hold what the coordinator holds.
    unconfirmed: Vec<String>,
}

impl Coordinator {
    fn send(&self, req: &CtlReq) -> CtlResp {
        match remote::call(&self.bundle, self.addr, &self.server_name, req) {
            CtlResp::Err { code, message } => fail(code, &message),
            other => other,
        }
    }

    fn state(&self, secrets: &TenantSecrets) -> Result<State, String> {
        let ask = secrets
            .sign_ask(wall_secs(), &[])
            .map_err(|e| e.to_string())?;
        match remote::try_call(
            &self.bundle,
            self.addr,
            &self.server_name,
            &CtlReq::Trial { ask },
        ) {
            Ok(CtlResp::Trial {
                signed,
                capable,
                reports,
                unconfirmed,
            }) => Ok(State {
                held: signed,
                capable,
                reports,
                unconfirmed,
            }),
            Ok(CtlResp::Err { code, message }) => fail(code, &message),
            Ok(_) => Err("the coordinator is too old for trials: upgrade it".into()),
            Err((_, e)) => Err(e),
        }
    }

    fn held(&self, secrets: &TenantSecrets) -> (SignedPolicy, State) {
        let state = self
            .state(secrets)
            .unwrap_or_else(|e| fail(Code::ControlUnreachable, &e));
        let held = state.held.clone().unwrap_or_else(|| {
            fail(
                Code::NotFound,
                "the coordinator holds no policy yet: publish one first",
            )
        });
        (held, state)
    }

    /// The verdicts reports on `subject` that are signed by the node they name.
    fn reports(state: &State, subject: &str) -> BTreeMap<String, TrialReport> {
        state
            .reports
            .iter()
            .filter_map(|r| r.verify::<TrialReport>().ok())
            .filter(|(_, r)| r.policy == subject)
            .collect()
    }
}

fn resolve(signed: &SignedPolicy, bundle: &TrustBundle, now: u64) -> Compiled {
    Compiled::resolve(signed, bundle, now)
        .unwrap_or_else(|e| fail(e.code, &format!("the policy: {}", e.reason)))
}

fn payload(signed: &SignedPolicy, bundle: &TrustBundle) -> Policy {
    signed
        .verify(bundle)
        .unwrap_or_else(|e| fail(Code::AuthFailed, &format!("the held policy: {e}")))
}

/// `site/service`, for messages and `--lose`.
fn service_label(p: &Policy, id: &str) -> String {
    p.services.iter().find(|s| s.id == id).map_or_else(
        || id.to_string(),
        |s| {
            let site = p.site(&s.site).map_or(s.site.as_str(), |x| x.name.as_str());
            format!("{site}/{}", s.name)
        },
    )
}

fn node_name(c: &Compiled, id: &str) -> String {
    c.nodes
        .get(id)
        .map_or_else(|| id.to_string(), |n| n.name.clone())
}

pub struct Publish<'a> {
    pub window: &'a str,
    pub lease: &'a str,
    /// Paths given up on purpose, `site/service`.
    pub lose: &'a [String],
    /// The device whose own connections must survive.
    pub me: Option<String>,
    /// Leave the verdict to `policy keep` or `policy drop`.
    pub manual: bool,
    pub json: bool,
}

pub fn publish(a: &Admin, co: &Coordinator, o: Publish<'_>) {
    let window = parse_duration(o.window);
    if !(MIN_WINDOW_SECS..=MAX_TRIAL_SECS).contains(&window) {
        fail(Code::Invalid, "--confirm must be between 30s and 24h");
    }
    let secrets = a.secrets();
    let bundle = &co.bundle;
    let (held, state) = co.held(&secrets);
    let now = wall_secs();
    let current = resolve(&held, bundle, now);
    // What a trial falls back to: the last policy that was kept.
    let kept = match current.trial.as_ref().map(|t| t.status) {
        Some(TrialStatus::OnTrial) => fail(
            Code::Stale,
            "a trial is already open: `outsy policy keep` or `drop` it first",
        ),
        Some(TrialStatus::Reverted) => held
            .base
            .as_deref()
            .cloned()
            .unwrap_or_else(|| fail(Code::Invalid, "the held trial has no base")),
        _ => held.clone(),
    };
    let kept_policy = payload(&kept, bundle);
    let memberships: Vec<_> = held
        .memberships
        .iter()
        .chain(&kept.memberships)
        .cloned()
        .collect();

    let mut p = a.draft();
    p.generation = p.generation.max(payload(&held, bundle).generation) + 1;
    p.issued_at = now;
    p.expires_at = now + parse_duration(o.lease);
    p.trial = None;
    p.pq_signer = secrets.bundle().pq_signer;
    if p.expires_at <= now + window {
        fail(Code::Invalid, "--lease must outlast --confirm");
    }
    if let Some(issue) = validate(&p, now).first() {
        fail(Code::Invalid, &format!("policy is not valid: {issue}"));
    }
    p.grants
        .retain(|g| g.expires_at.is_none_or(|e| e > p.issued_at));
    if let Some(why) = trial_refusal(&kept_policy, &p) {
        fail(Code::Invalid, &why);
    }
    let new = Compiled::from_policy(p.clone(), &memberships, now);
    let guards = a.guards();
    let broken = impact::violations(&new, &guards);
    if !broken.is_empty() {
        fail(
            Code::Invalid,
            &format!("this policy breaks a guard:\n  {}", broken.join("\n  ")),
        );
    }

    let sign = |p: &Policy, checks: Vec<TrialCheck>, confirm_by: u64| -> SignedPolicy {
        let mut p = p.clone();
        p.trial = Some(Trial {
            base: kept.full_digest(),
            confirm_by,
            checks,
        });
        let mut signed = secrets
            .sign_policy(&p)
            .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
        signed.attach_base(&kept);
        signed.memberships = memberships.clone();
        signed
    };
    let mut fallback = resolve(&sign(&p, vec![], now + window), bundle, now);
    fallback.end_trial();

    // On paper: a rule that takes a needed path away is never undone by the
    // fallback, so it is refused here.
    let kept_compiled = Compiled::from_policy(kept_policy.clone(), &memberships, now);
    let me = o.me.as_deref().filter(|me| kept_compiled.is_member(me));
    let must = impact::must_reach(&kept_compiled, &new, &fallback, &guards, me);
    let lost: Vec<String> = must
        .lost
        .iter()
        .map(|(service, why)| (service_label(&kept_policy, service), why))
        .filter(|(label, _)| !o.lose.contains(label))
        .map(|(label, why)| format!("{label}: {why}"))
        .collect();
    if !lost.is_empty() {
        fail(
            Code::Invalid,
            &format!(
                "not published: this would lock someone out, and the fallback cannot give it back:\n  {}\nFix the rules, or name what you mean to give up with --lose <site/service>",
                lost.join("\n  ")
            ),
        );
    }

    let wanted: Vec<TrialCheck> = must
        .paths
        .iter()
        .filter(|x| !o.lose.contains(&service_label(&p, &x.service)))
        .take(MAX_TRIAL_CHECKS)
        .map(|x| TrialCheck {
            from: x.node.clone(),
            service: x.service.clone(),
        })
        .collect();
    let checks = probe(
        co,
        &secrets,
        &kept_compiled,
        &wanted,
        &state.capable,
        o.json,
    );

    let confirm_by = wall_secs() + window;
    p.issued_at = wall_secs();
    let signed = sign(&p, checks.clone(), confirm_by);
    let subject = signed.trial_subject();
    co.send(&CtlReq::Publish {
        signed: signed.clone(),
    });
    p.trial = None;
    a.save_draft(&p);
    let history = serde_json::to_string_pretty(&signed).unwrap_or_default();
    write_atomic(&a.history_file(p.generation), history.as_bytes(), false)
        .unwrap_or_else(|e| fail(Code::Invalid, &format!("history: {e}")));
    if !o.json {
        println!(
            "generation {} is on trial for {window}s, testing {} connection(s)",
            p.generation,
            checks.len()
        );
        print_impact(&impact::impact(&kept_compiled, &new));
    }

    if o.manual || checks.is_empty() {
        let why = if o.manual {
            "--manual was given"
        } else {
            "no connection could be tested"
        };
        finish(
            o.json,
            p.generation,
            "undecided",
            &format!("{why}: run `outsy policy keep` or `outsy policy drop`; without either the nodes fall back in {window}s"),
            &[],
        );
        std::process::exit(Code::TrialUndecided.exit_code());
    }

    let sources: BTreeSet<&str> = checks.iter().map(|c| c.from.as_str()).collect();
    let hosts = new.policy.trial_hosts(&checks);
    let deadline = confirm_by.saturating_sub(VERDICT_MARGIN_SECS);
    let mut reports = BTreeMap::new();
    while wall_secs() < deadline {
        std::thread::sleep(Duration::from_secs(1));
        if let Ok(state) = co.state(&secrets) {
            reports = Coordinator::reports(&state, &subject);
        }
        if sources.iter().all(|s| reports.contains_key(*s))
            && hosts.iter().all(|h| answered(&reports, h))
        {
            break;
        }
    }
    // A host that cannot apply the rules says so a moment after receiving them:
    // look once more before deciding.
    std::thread::sleep(Duration::from_secs(2));
    if let Ok(state) = co.state(&secrets) {
        reports = Coordinator::reports(&state, &subject);
    }
    let failed = failures(
        &checks,
        &hosts,
        &reports,
        |id| node_name(&new, id),
        |id| service_label(&p, id),
    );
    let keep = failed.is_empty();
    send_verdict(co, &secrets, &subject, keep);
    if keep {
        finish(
            o.json,
            p.generation,
            "kept",
            "every connection that worked before still works: kept",
            &[],
        );
    } else {
        finish(
            o.json,
            p.generation,
            "dropped",
            "dropped: the network is back on what it could do before, and what this policy took away stays taken away",
            &failed,
        );
        std::process::exit(Code::TrialDropped.exit_code());
    }
}

/// Whether a device has said how applying the new rules went.
fn answered(reports: &BTreeMap<String, TrialReport>, id: &str) -> bool {
    reports
        .get(id)
        .is_some_and(|r| r.checks.iter().any(|x| x.service == HOST_CHECK))
}

/// Why a trial must be dropped: every tested connection that did not come back,
/// every gateway on the way that did not answer, and every device that could
/// not apply the new rules.
fn failures(
    checks: &[TrialCheck],
    hosts: &BTreeSet<&str>,
    reports: &BTreeMap<String, TrialReport>,
    node: impl Fn(&str) -> String,
    service: impl Fn(&str) -> String,
) -> Vec<String> {
    let mut out: Vec<String> = checks
        .iter()
        .filter_map(|c| {
            let why = match reports.get(&c.from) {
                None => "no report".to_string(),
                Some(r) => match r.checks.iter().find(|x| x.service == c.service) {
                    Some(x) if x.ok => return None,
                    Some(x) => x.detail.clone(),
                    None => "not reported".to_string(),
                },
            };
            Some(format!(
                "{} -> {}: {why}",
                node(&c.from),
                service(&c.service)
            ))
        })
        .collect();
    for id in hosts.iter().filter(|id| !answered(reports, id)) {
        out.push(format!(
            "{}: did not say it applied the new rules",
            node(id)
        ));
    }
    for (id, report) in reports {
        for x in report.checks.iter().filter(|x| !x.ok) {
            if x.service == HOST_CHECK {
                out.push(format!(
                    "{}: host rules not applied: {}",
                    node(id),
                    x.detail
                ));
            }
        }
    }
    out
}

/// Ask the sources which of `wanted` work now. Only those can be broken by the
/// change, so only those go into the trial.
fn probe(
    co: &Coordinator,
    secrets: &TenantSecrets,
    kept: &Compiled,
    wanted: &[TrialCheck],
    capable: &[String],
    json: bool,
) -> Vec<TrialCheck> {
    if wanted.is_empty() {
        return vec![];
    }
    let ask = secrets
        .sign_ask(wall_secs(), wanted)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    let id = ask.id();
    co.send(&CtlReq::Probe { ask });
    let sources: BTreeSet<&str> = wanted
        .iter()
        .map(|c| c.from.as_str())
        .filter(|s| capable.iter().any(|c| c == s))
        .collect();
    let deadline = wall_secs() + PROBE_WAIT_SECS;
    let mut reports = BTreeMap::new();
    while wall_secs() < deadline && !sources.iter().all(|s| reports.contains_key(*s)) {
        std::thread::sleep(Duration::from_secs(1));
        if let Ok(state) = co.state(secrets) {
            reports = Coordinator::reports(&state, &id);
        }
    }
    wanted
        .iter()
        .filter(|c| {
            let found = reports
                .get(&c.from)
                .and_then(|r| r.checks.iter().find(|x| x.service == c.service));
            let works = found.is_some_and(|x| x.ok);
            if !works && !json {
                println!(
                    "not counted: {} -> {} does not work now ({})",
                    node_name(kept, &c.from),
                    service_label(&kept.policy, &c.service),
                    found.map_or("the device did not answer", |x| x.detail.as_str())
                );
            }
            works
        })
        .cloned()
        .collect()
}

fn send_verdict(co: &Coordinator, secrets: &TenantSecrets, subject: &str, keep: bool) {
    let verdict = secrets
        .sign_verdict(subject, keep)
        .unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
    co.send(&CtlReq::Verdict { verdict });
}

fn finish(json: bool, generation: u64, outcome: &str, message: &str, failed: &[String]) {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": JSON_SCHEMA,
                "generation": generation,
                "outcome": outcome,
                "message": message,
                "failed": failed,
            })
        );
    } else {
        println!("{message}");
        for f in failed {
            println!("  {f}");
        }
    }
}

/// `outsy policy keep` and `drop`.
pub fn verdict(a: &Admin, co: &Coordinator, keep: bool, json: bool) {
    let secrets = a.secrets();
    let (held, _) = co.held(&secrets);
    let p = payload(&held, &co.bundle);
    if p.trial.is_none() {
        fail(Code::NotFound, "the held policy is not on trial");
    }
    send_verdict(co, &secrets, &held.trial_subject(), keep);
    let (outcome, message) = if keep {
        ("kept", "kept")
    } else {
        (
            "dropped",
            "dropped: nodes are back on what both policies allow",
        )
    };
    finish(json, p.generation, outcome, message, &[]);
}

/// `outsy policy status`.
pub fn status(a: &Admin, co: &Coordinator, json: bool) {
    let secrets = a.secrets();
    let (held, state) = co.held(&secrets);
    let now = wall_secs();
    let c = resolve(&held, &co.bundle, now);
    let (word, confirm_by) = match &c.trial {
        None => ("not_on_trial", None),
        Some(t) => (
            match t.status {
                TrialStatus::OnTrial => "on_trial",
                TrialStatus::Kept => "kept",
                TrialStatus::Reverted => "dropped",
            },
            Some(t.confirm_by),
        ),
    };
    let reports = Coordinator::reports(&state, &held.trial_subject());
    let checks = c.trial.as_ref().map(|t| t.checks.as_slice()).unwrap_or(&[]);
    let refused = reports.iter().flat_map(|(id, r)| {
        r.checks
            .iter()
            .filter(|x| x.service == HOST_CHECK && !x.ok)
            .map(|x| {
                (
                    node_name(&c, id),
                    HOST_CHECK.to_string(),
                    "failed",
                    x.detail.clone(),
                )
            })
    });
    let rows: Vec<_> = checks
        .iter()
        .map(|check| {
            let found = reports
                .get(&check.from)
                .and_then(|r| r.checks.iter().find(|x| x.service == check.service));
            let result = match found {
                Some(x) if x.ok => "ok",
                Some(_) => "failed",
                None => "waiting",
            };
            (
                node_name(&c, &check.from),
                service_label(&c.policy, &check.service),
                result,
                found.map_or(String::new(), |x| x.detail.clone()),
            )
        })
        .chain(refused)
        .collect();
    let unconfirmed: Vec<String> = match c.trial {
        None => Vec::new(),
        Some(_) => state
            .unconfirmed
            .iter()
            .map(|id| node_name(&c, id))
            .collect(),
    };
    if json {
        let checks: Vec<_> = rows
            .iter()
            .map(|(from, to, result, detail)| {
                serde_json::json!({"from": from, "to": to, "result": result, "detail": detail})
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "schema": JSON_SCHEMA,
                "generation": c.policy.generation,
                "trial": word,
                "confirm_by": confirm_by,
                "seconds_left": confirm_by.map(|t| t.saturating_sub(now)),
                "checks": checks,
                "unconfirmed": unconfirmed,
            })
        );
        return;
    }
    println!("generation {}: {word}", c.policy.generation);
    if let (Some(t), "on_trial") = (confirm_by, word) {
        println!("falls back in {}s unless kept", t.saturating_sub(now));
    }
    for (from, to, result, detail) in rows {
        println!("  {from} -> {to}: {result} {detail}");
    }
    if !unconfirmed.is_empty() {
        println!("not confirmed by: {}", unconfirmed.join(", "));
    }
}

/// The trust bundle for a coordinator, from the admin directory unless given.
pub fn coordinator(
    admin_dir: &Path,
    control: SocketAddr,
    server_name: String,
    bundle: Option<std::path::PathBuf>,
) -> Coordinator {
    Coordinator {
        bundle: remote::load_bundle(&bundle.unwrap_or_else(|| admin_dir.join("trust.json"))),
        addr: control,
        server_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(service: &str, ok: bool) -> CheckResult {
        CheckResult {
            service: service.into(),
            ok,
            detail: "why".into(),
        }
    }

    fn report(checks: Vec<CheckResult>) -> TrialReport {
        TrialReport {
            policy: "p".into(),
            checks,
        }
    }

    #[test]
    fn a_silent_source_or_a_host_that_cannot_apply_drops_the_trial() {
        let checks = vec![TrialCheck {
            from: "laptop".into(),
            service: "ssh".into(),
        }];
        let same = |id: &str| id.to_string();
        let none = BTreeSet::new();
        let mut reports = BTreeMap::new();
        assert_eq!(
            failures(&checks, &none, &reports, same, same),
            ["laptop -> ssh: no report"]
        );
        reports.insert("laptop".into(), report(vec![result("ssh", true)]));
        assert!(failures(&checks, &none, &reports, same, same).is_empty());
        // A gateway on the way has to say it took the rules.
        let hosts = BTreeSet::from(["gw"]);
        assert_eq!(
            failures(&checks, &hosts, &reports, same, same),
            ["gw: did not say it applied the new rules"]
        );
        reports.insert("gw".into(), report(vec![result(HOST_CHECK, true)]));
        assert!(failures(&checks, &hosts, &reports, same, same).is_empty());
        // A device with nothing to test of its own still gets a say.
        reports.insert("other".into(), report(vec![result(HOST_CHECK, false)]));
        assert_eq!(
            failures(&checks, &hosts, &reports, same, same),
            ["other: host rules not applied: why"]
        );
    }
}
