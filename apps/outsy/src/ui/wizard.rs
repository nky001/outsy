//! Guided setup: one menu, plain-language prompts, every step calls the same
//! functions as the scripted subcommands.

use super::render::{grant_sentence, Theme};
use crate::admin::{self, Admin};
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Select};
use outsy_model::*;
use outsy_node::ipc::{Request, Response};
use outsy_node::{Paths, Store};
use std::path::PathBuf;

type R<T> = Result<T, dialoguer::Error>;

fn has_tenant(a: &Admin) -> bool {
    a.dir.join("tenant.json").exists()
}

fn draft(a: &Admin) -> Option<Policy> {
    has_tenant(a).then(|| a.draft())
}

fn input(ct: &ColorfulTheme, prompt: &str, default: Option<&str>) -> R<String> {
    let mut i = Input::<String>::with_theme(ct).with_prompt(prompt);
    if let Some(d) = default {
        i = i.default(d.to_string());
    }
    i.interact_text()
}

fn pick(ct: &ColorfulTheme, prompt: &str, items: &[String]) -> R<usize> {
    Select::with_theme(ct)
        .with_prompt(prompt)
        .items(items)
        .default(0)
        .interact()
}

fn need_tenant(th: &Theme, a: &Admin) -> bool {
    if has_tenant(a) {
        return true;
    }
    println!(
        "{}",
        th.yellow("There is no network yet: choose \"Create a network\" first.")
    );
    false
}

/// The step the operator most likely wants next, for the menu default.
fn next_step(p: Option<&Policy>) -> usize {
    match p {
        None => 0,
        Some(p) if p.sites.is_empty() => 1,
        Some(p) if p.sites.iter().all(|s| s.exports.is_empty()) => 2,
        Some(p) if p.services.is_empty() => 3,
        Some(p) if p.nodes.is_empty() => 4,
        Some(p) if p.grants.is_empty() => 5,
        _ => 6,
    }
}

pub fn run(a: &Admin, paths: &Paths) {
    let th = Theme::auto();
    let ct = ColorfulTheme::default();
    println!("{}", th.bold("Outsy setup"));
    println!(
        "{}\n",
        th.dim(&format!(
            "operator files live in {} (keep tenant.json offline)",
            a.dir.display()
        ))
    );
    let items: Vec<String> = [
        "Create a network",
        "Add a site (a physical place with a gateway)",
        "Share a LAN from a site",
        "Add a service (printer, camera, ...)",
        "Enroll a device on this machine",
        "Allow someone to use a service",
        "Sign and install the policy",
        "Live dashboard",
        "Explain why a service works or not",
        "Quit",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    loop {
        let p = draft(a);
        if let Some(p) = &p {
            println!(
                "{}",
                th.dim(&format!(
                    "{} sites, {} services, {} devices, {} grants",
                    p.sites.len(),
                    p.services.len(),
                    p.nodes.len(),
                    p.grants.len()
                ))
            );
        }
        let choice = Select::with_theme(&ct)
            .with_prompt("What would you like to do?")
            .items(&items)
            .default(next_step(p.as_ref()))
            .interact();
        let Ok(c) = choice else { return };
        let r = match c {
            0 => create_network(&th, &ct, a),
            1 => add_site(&th, &ct, a),
            2 => share_lan(&th, &ct, a),
            3 => add_service(&th, &ct, a),
            4 => enroll_here(&th, &ct, a, paths),
            5 => grant(&th, &ct, a),
            6 => sign_install(&th, &ct, a, paths),
            7 => {
                super::dash::watch(paths);
                Ok(())
            }
            8 => {
                super::dash::explain_picker(paths);
                Ok(())
            }
            _ => return,
        };
        if r.is_err() {
            return; // Ctrl-C in a prompt
        }
        println!();
    }
}

fn create_network(th: &Theme, ct: &ColorfulTheme, a: &Admin) -> R<()> {
    if has_tenant(a) {
        println!("{}", th.yellow("A network already exists here; it cannot be recreated (that would replace its keys)."));
        return Ok(());
    }
    let suffix = input(
        ct,
        "Private DNS suffix for site-qualified names",
        Some("outsy.internal"),
    )?;
    admin::network_init(a, &suffix, "198.18.0.0/16", "198.19.0.0/16", None, false);
    Ok(())
}

fn add_site(th: &Theme, ct: &ColorfulTheme, a: &Admin) -> R<()> {
    if !need_tenant(th, a) {
        return Ok(());
    }
    let name = input(ct, "Site name (lowercase, e.g. workshop)", None)?;
    if !valid_label(&name) {
        println!("{}", th.red("Use lowercase letters, digits and '-' only."));
        return Ok(());
    }
    let ep = input(
        ct,
        "Gateway address others dial, host:port (empty if it only dials out)",
        Some(""),
    )?;
    let mut eps = vec![];
    if !ep.trim().is_empty() {
        match ep.trim().parse() {
            Ok(e) => eps.push(e),
            Err(_) => {
                println!(
                    "{}",
                    th.red("That is not an address like 203.0.113.5:7443.")
                );
                return Ok(());
            }
        }
    }
    admin::site_create(a, &name, &eps);
    Ok(())
}

fn site_names(p: &Policy) -> Vec<String> {
    p.sites.iter().map(|s| s.name.clone()).collect()
}

fn share_lan(th: &Theme, ct: &ColorfulTheme, a: &Admin) -> R<()> {
    let Some(p) = draft(a) else {
        need_tenant(th, a);
        return Ok(());
    };
    if p.sites.is_empty() {
        println!("{}", th.yellow("Add a site first."));
        return Ok(());
    }
    let sites = site_names(&p);
    let i = pick(ct, "Which site's LAN?", &sites)?;
    let cidr = input(ct, "LAN subnet (e.g. 192.168.1.0/24)", None)?;
    if cidr.parse::<ipnet::IpNet>().is_err() {
        println!("{}", th.red("That is not a subnet like 192.168.1.0/24."));
        return Ok(());
    }
    let iface = input(ct, "Gateway interface facing that LAN", Some("eth1"))?;
    let id = input(ct, "Name for this share", Some("lan"))?;
    admin::export_add(a, &sites[i], &cidr, &iface, &id, true);
    println!(
        "{}",
        th.dim("Two sites may use the same subnet; each share gets its own alias range.")
    );
    Ok(())
}

fn add_service(th: &Theme, ct: &ColorfulTheme, a: &Admin) -> R<()> {
    let Some(p) = draft(a) else {
        need_tenant(th, a);
        return Ok(());
    };
    let with_exports: Vec<&Site> = p.sites.iter().filter(|s| !s.exports.is_empty()).collect();
    if with_exports.is_empty() {
        println!("{}", th.yellow("Share a LAN from a site first."));
        return Ok(());
    }
    let names: Vec<String> = with_exports.iter().map(|s| s.name.clone()).collect();
    let i = pick(ct, "Which site is the service in?", &names)?;
    let site = with_exports[i];
    let exports: Vec<String> = site
        .exports
        .iter()
        .map(|e| format!("{} ({})", e.id, e.cidr))
        .collect();
    let j = if exports.len() == 1 {
        0
    } else {
        pick(ct, "Which shared LAN?", &exports)?
    };
    let name = input(ct, "Service name (e.g. printer)", None)?;
    if !valid_label(&name) {
        println!("{}", th.red("Use lowercase letters, digits and '-' only."));
        return Ok(());
    }
    let addr = input(ct, "Its address on that LAN", None)?;
    if addr.parse::<std::net::IpAddr>().is_err() {
        println!("{}", th.red("That is not an IP address."));
        return Ok(());
    }
    let port: String = input(ct, "Port", Some("9100"))?;
    let Ok(port) = port.parse::<u16>() else {
        println!("{}", th.red("Port must be a number."));
        return Ok(());
    };
    let protos = vec!["tcp".to_string(), "udp".to_string()];
    let pi = pick(ct, "Protocol", &protos)?;
    let proto = if pi == 0 { Proto::Tcp } else { Proto::Udp };
    admin::service_add(
        a,
        &site.name,
        &site.exports[j].id,
        &name,
        &addr,
        port,
        proto,
        None,
        None,
    );
    println!(
        "{}",
        th.dim(&format!(
            "People will reach it as {name}.{}.{}",
            site.name, p.dns_suffix
        ))
    );
    Ok(())
}

fn enroll_here(th: &Theme, ct: &ColorfulTheme, a: &Admin, paths: &Paths) -> R<()> {
    let Some(p) = draft(a) else {
        need_tenant(th, a);
        return Ok(());
    };
    let store = Store::new(&paths.state);
    if store.identity().is_ok() {
        println!("{}", th.yellow("This machine is already enrolled."));
        return Ok(());
    }
    let name = input(ct, "Name for this device (lowercase)", None)?;
    if !valid_label(&name) {
        println!("{}", th.red("Use lowercase letters, digits and '-' only."));
        return Ok(());
    }
    let roles = vec![
        "Roaming device (laptop/phone: reaches sites)".to_string(),
        "Site gateway (shares a LAN)".to_string(),
    ];
    let r = pick(ct, "What is this machine?", &roles)?;
    let (role, site) = if r == 0 {
        (Role::Roaming, None)
    } else {
        let sites = site_names(&p);
        if sites.is_empty() {
            println!("{}", th.yellow("Add a site first."));
            return Ok(());
        }
        let i = pick(ct, "Gateway of which site?", &sites)?;
        (Role::Gateway, Some(sites[i].clone()))
    };
    let groups: String = input(
        ct,
        "Groups it belongs to, comma separated (e.g. operators)",
        Some(""),
    )?;
    let groups: Vec<String> = groups
        .split(',')
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();
    let key = outsy_trust::DeviceKey::generate()
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    let hybrid = a.secrets().pq_seed.is_some();
    let (key_pem, csr, pq) = outsy_trust::hybrid::request(&key.to_pem(), hybrid)
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    let chain: PathBuf = paths.state.join("identity/chain.issued.pem");
    admin::node_issue(
        a,
        &csr,
        pq.as_ref(),
        &name,
        role,
        site.as_deref(),
        groups,
        Some(&chain),
    );
    let chain_pem = std::fs::read_to_string(&chain)
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    let leaf = outsy_trust::pem_to_der(&chain_pem)
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    let id = outsy_trust::node_id_from_cert(&leaf)
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    store
        .save_trust(&a.secrets().bundle())
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    store
        .save_identity(&key_pem, &chain_pem, &id)
        .unwrap_or_else(|e| crate::fail(Code::Invalid, &e.to_string()));
    let _ = std::fs::remove_file(&chain);
    println!(
        "{}",
        th.green(&format!(
            "Enrolled as {id}. Next: allow it to use a service, then sign the policy."
        ))
    );
    Ok(())
}

fn grant(th: &Theme, ct: &ColorfulTheme, a: &Admin) -> R<()> {
    let Some(p) = draft(a) else {
        need_tenant(th, a);
        return Ok(());
    };
    if p.sites.is_empty() {
        println!("{}", th.yellow("Add a site first."));
        return Ok(());
    }
    // Who: a group, a device, or everything on a site's LAN.
    let mut who_items: Vec<(String, String)> = vec![];
    let mut groups: Vec<String> = p
        .nodes
        .iter()
        .flat_map(|n| n.groups.iter().cloned())
        .collect();
    groups.sort();
    groups.dedup();
    for g in groups {
        who_items.push((format!("everyone in group '{g}'"), format!("group:{g}")));
    }
    for n in &p.nodes {
        who_items.push((
            format!("the device '{}'", n.name),
            format!("node:{}", n.name),
        ));
    }
    for s in &p.sites {
        who_items.push((
            format!("anything on the LAN at site '{}'", s.name),
            format!("site-lan:{}", s.name),
        ));
    }
    let labels: Vec<String> = who_items.iter().map(|w| w.0.clone()).collect();
    let w = pick(ct, "Who should get access?", &labels)?;
    let sites = site_names(&p);
    let si = pick(ct, "To something at which site?", &sites)?;
    let site = &p.sites[si];
    let mut svc_items = vec!["anything shared at this site".to_string()];
    let svcs: Vec<&Service> = p.services.iter().filter(|s| s.site == site.id).collect();
    svc_items.extend(
        svcs.iter()
            .map(|s| format!("only '{}' ({}:{})", s.name, s.addr, s.port)),
    );
    let sv = pick(ct, "Which service?", &svc_items)?;
    let service = if sv == 0 { None } else { Some(svcs[sv - 1]) };
    let (proto, port) = match service {
        Some(s) => (Some(s.proto), Some(s.port)),
        None => (None, None),
    };
    let pp = service.map(|s| format!("{:?} {}", s.proto, s.port).to_lowercase());
    let who = &who_items[w];
    let sentence = grant_sentence(
        true,
        &who.0,
        true,
        service.map(|s| s.name.as_str()),
        &site.name,
        pp.as_deref(),
    );
    println!("\n  {}\n", th.bold(&sentence));
    if !Confirm::with_theme(ct)
        .with_prompt("Create this rule?")
        .default(true)
        .interact()?
    {
        return Ok(());
    }
    let length = input(
        ct,
        "For how long? (e.g. 2h, 7d, or 'always')",
        Some("always"),
    )?;
    let valid_for = (length != "always").then_some(length.as_str());
    let protos: Vec<Proto> = proto.into_iter().collect();
    let ports: Vec<PortRange> = port
        .map(|p| PortRange { from: p, to: p })
        .into_iter()
        .collect();
    admin::grant_add(
        a,
        Effect::Allow,
        std::slice::from_ref(&who.1),
        Action::Connect,
        &site.name,
        service.map(|s| s.name.as_str()),
        None,
        protos,
        ports,
        valid_for,
    );
    if Confirm::with_theme(ct)
        .with_prompt("Also let them see it when they browse (recommended)?")
        .default(true)
        .interact()?
    {
        admin::grant_add(
            a,
            Effect::Allow,
            std::slice::from_ref(&who.1),
            Action::Discover,
            &site.name,
            service.map(|s| s.name.as_str()),
            None,
            vec![],
            vec![],
            valid_for,
        );
    }
    Ok(())
}

fn sign_install(th: &Theme, ct: &ColorfulTheme, a: &Admin, paths: &Paths) -> R<()> {
    if !need_tenant(th, a) {
        return Ok(());
    }
    let lease = input(
        ct,
        "How long should this policy stay valid? (nodes fail closed after it)",
        Some("24h"),
    )?;
    let out = PathBuf::from("policy.signed.json");
    admin::policy_sign(a, &lease, &out);
    if !Confirm::with_theme(ct)
        .with_prompt("Install it on this machine now?")
        .default(true)
        .interact()?
    {
        println!(
            "{}",
            th.dim("Deliver it elsewhere with: outsy policy install policy.signed.json")
        );
        return Ok(());
    }
    let signed = admin::read_signed("policy.signed.json");
    match crate::client::try_call(
        paths,
        &Request::InstallPolicy {
            signed: signed.clone(),
        },
    ) {
        Some(Response::Ok { message }) => println!("{}", th.green(&message)),
        Some(Response::Err { message, .. }) => println!("{}", th.red(&message)),
        _ => match Store::new(&paths.state).accept_policy(&signed) {
            Ok(c) => println!(
                "{}",
                th.green(&format!(
                    "daemon not running: generation {} stored for the next start",
                    c.policy.generation
                ))
            ),
            Err(e) => println!("{}", th.red(&e.to_string())),
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_default_follows_progress() {
        assert_eq!(next_step(None), 0);
        let mut p = outsy_policy::fixture::base_policy("t-1");
        p.sites.clear();
        assert_eq!(next_step(Some(&p)), 1);
    }
}
