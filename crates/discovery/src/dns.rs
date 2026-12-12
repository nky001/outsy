//! Minimal bounded DNS wire handling: one question per query, no compression
//! in questions, A/AAAA/PTR/SRV/TXT answers, truncation on UDP.

use crate::{fqdn, lookup, reverse, Lookup};
use outsy_model::*;
use outsy_policy::Compiled;
use std::net::IpAddr;

pub const T_A: u16 = 1;
pub const T_PTR: u16 = 12;
pub const T_TXT: u16 = 16;
pub const T_AAAA: u16 = 28;
pub const T_SRV: u16 = 33;
pub const T_ANY: u16 = 255;

pub const RC_OK: u8 = 0;
pub const RC_FORMERR: u8 = 1;
pub const RC_NXDOMAIN: u8 = 3;
pub const RC_NOTIMP: u8 = 4;
pub const RC_REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    /// Raw question section (name+type+class) to echo back.
    raw: Vec<u8>,
    pub rd: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Short,
    NotAQuery,
    BadCount,
    BadName,
    Compression,
}

pub fn parse_question(b: &[u8]) -> Result<Question, ParseError> {
    if b.len() < 12 {
        return Err(ParseError::Short);
    }
    let flags = u16::from_be_bytes([b[2], b[3]]);
    if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 {
        return Err(ParseError::NotAQuery);
    }
    if u16::from_be_bytes([b[4], b[5]]) != 1 {
        return Err(ParseError::BadCount);
    }
    let mut i = 12;
    let mut name = String::new();
    loop {
        let l = *b.get(i).ok_or(ParseError::Short)? as usize;
        if l == 0 {
            i += 1;
            break;
        }
        if l & 0xc0 != 0 {
            return Err(ParseError::Compression);
        }
        if l > 63 || name.len() + l + 1 > 253 {
            return Err(ParseError::BadName);
        }
        let label = b.get(i + 1..i + 1 + l).ok_or(ParseError::Short)?;
        if !label
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
        {
            return Err(ParseError::BadName);
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        i += 1 + l;
    }
    let tail = b.get(i..i + 4).ok_or(ParseError::Short)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    Ok(Question {
        id: u16::from_be_bytes([b[0], b[1]]),
        name,
        qtype,
        raw: b[12..i + 4].to_vec(),
        rd: flags & 0x0100 != 0,
    })
}

struct Rr {
    rtype: u16,
    ttl: u32,
    data: Vec<u8>,
    name: Option<String>,
}

fn encode_name(n: &str, out: &mut Vec<u8>) {
    for l in n.trim_end_matches('.').split('.') {
        if l.is_empty() {
            continue;
        }
        out.push(l.len().min(63) as u8);
        out.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
    }
    out.push(0);
}

fn build(q: &Question, rcode: u8, aa: bool, answers: &[Rr], max: Option<usize>) -> Vec<u8> {
    let mut o = Vec::with_capacity(128);
    o.extend_from_slice(&q.id.to_be_bytes());
    let mut flags = 0x8000u16 | (rcode as u16);
    if aa {
        flags |= 0x0400;
    }
    if q.rd {
        flags |= 0x0100;
    }
    o.extend_from_slice(&flags.to_be_bytes());
    o.extend_from_slice(&1u16.to_be_bytes());
    o.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    o.extend_from_slice(&[0, 0, 0, 0]);
    o.extend_from_slice(&q.raw);
    for a in answers {
        match &a.name {
            None => o.extend_from_slice(&[0xc0, 0x0c]),
            Some(n) => encode_name(n, &mut o),
        }
        o.extend_from_slice(&a.rtype.to_be_bytes());
        o.extend_from_slice(&1u16.to_be_bytes());
        o.extend_from_slice(&a.ttl.to_be_bytes());
        o.extend_from_slice(&(a.data.len() as u16).to_be_bytes());
        o.extend_from_slice(&a.data);
    }
    if let Some(m) = max {
        if o.len() > m {
            // Truncated: header + question only, TC bit set; client retries over TCP.
            let mut t = o[..12 + q.raw.len()].to_vec();
            t[2] |= 0x02;
            t[6] = 0;
            t[7] = 0;
            return t;
        }
    }
    o
}

pub fn ptr_name(ip: &str) -> Option<IpAddr> {
    let lower = ip.to_ascii_lowercase();
    let v4 = lower.strip_suffix(".in-addr.arpa")?;
    let parts: Vec<&str> = v4.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let o: Vec<u8> = parts
        .iter()
        .rev()
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    Some(IpAddr::from([o[0], o[1], o[2], o[3]]))
}

/// Answer one query for the given principals. `ttl_cap` bounds record TTLs by
/// the remaining policy lease. `max_udp` is `Some` for UDP transport.
pub fn answer(
    c: &Compiled,
    who: &[Principal],
    q: &Question,
    ttl_cap: u32,
    max_udp: Option<usize>,
) -> Vec<u8> {
    let ttl = ttl_cap.clamp(1, 60);
    let name = q.name.to_ascii_lowercase();
    let mut rrs: Vec<Rr> = vec![];

    // Reverse (PTR) for aliases the asker may see.
    if q.qtype == T_PTR || q.qtype == T_ANY {
        if let Some(ip) = ptr_name(&name) {
            if let Some(f) = reverse(c, who, ip) {
                let mut d = vec![];
                encode_name(&f, &mut d);
                rrs.push(Rr {
                    rtype: T_PTR,
                    ttl,
                    data: d,
                    name: None,
                });
                return build(q, RC_OK, true, &rrs, max_udp);
            }
            return build(q, RC_NXDOMAIN, true, &[], max_udp);
        }
    }

    // DNS-SD browse: _type._proto.<site>.<suffix> -> PTR instances
    let suffix = c.policy.dns_suffix.clone();
    if let Some(head) = name.strip_suffix(&format!(".{suffix}")) {
        let labels: Vec<&str> = head.split('.').collect();
        if labels.len() == 3 && labels[0].starts_with('_') && labels[1].starts_with('_') {
            let ty = format!("{}.{}", labels[0], labels[1]);
            if let Some(site) = c.policy.site_by_name(labels[2]) {
                if q.qtype == T_PTR || q.qtype == T_ANY {
                    for s in c.visible_services(who) {
                        if s.site == site.id && s.dns_sd.as_deref() == Some(ty.as_str()) {
                            let inst = format!("{}.{ty}.{}.{suffix}", s.name, site.name);
                            let mut d = vec![];
                            encode_name(&inst, &mut d);
                            rrs.push(Rr {
                                rtype: T_PTR,
                                ttl,
                                data: d,
                                name: None,
                            });
                        }
                    }
                }
                return build(q, RC_OK, true, &rrs, max_udp);
            }
            return build(q, RC_NXDOMAIN, true, &[], max_udp);
        }
        // instance records: <name>._type._proto.<site>.<suffix> -> SRV/TXT
        if labels.len() == 4 && labels[1].starts_with('_') && labels[2].starts_with('_') {
            let ty = format!("{}.{}", labels[1], labels[2]);
            if let Some(site) = c.policy.site_by_name(labels[3]) {
                let svc = c.visible_services(who).into_iter().find(|s| {
                    s.site == site.id
                        && s.name == labels[0]
                        && s.dns_sd.as_deref() == Some(ty.as_str())
                });
                match svc {
                    Some(s) => {
                        if q.qtype == T_SRV || q.qtype == T_ANY {
                            let mut d = vec![0, 0, 0, 0];
                            d.extend_from_slice(&s.port.to_be_bytes());
                            encode_name(&fqdn(&c.policy, &site.name, &s.name), &mut d);
                            rrs.push(Rr {
                                rtype: T_SRV,
                                ttl,
                                data: d,
                                name: None,
                            });
                        }
                        if q.qtype == T_TXT || q.qtype == T_ANY {
                            rrs.push(Rr {
                                rtype: T_TXT,
                                ttl,
                                data: vec![0],
                                name: None,
                            });
                        }
                        return build(q, RC_OK, true, &rrs, max_udp);
                    }
                    None => return build(q, RC_NXDOMAIN, true, &[], max_udp),
                }
            }
        }
    }

    match lookup(c, who, &name) {
        Lookup::Found { alias, .. } => {
            match (q.qtype, alias) {
                (T_A | T_ANY, IpAddr::V4(a)) => rrs.push(Rr {
                    rtype: T_A,
                    ttl,
                    data: a.octets().to_vec(),
                    name: None,
                }),
                (T_AAAA | T_ANY, IpAddr::V6(a)) => rrs.push(Rr {
                    rtype: T_AAAA,
                    ttl,
                    data: a.octets().to_vec(),
                    name: None,
                }),
                _ => {}
            }
            // NODATA (RC_OK with no answers) when the type does not match
            build(q, RC_OK, true, &rrs, max_udp)
        }
        Lookup::NotOurs => build(q, RC_REFUSED, false, &[], max_udp),
        _ => build(q, RC_NXDOMAIN, true, &[], max_udp),
    }
}

/// Response for a malformed query.
pub fn formerr(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 12 {
        return None;
    }
    let mut o = raw[..12].to_vec();
    o[2] = 0x80;
    o[3] = RC_FORMERR;
    o[4..12].fill(0);
    Some(o)
}

pub fn notimp(q: &Question) -> Vec<u8> {
    build(q, RC_NOTIMP, false, &[], None)
}

/// Parse a response well enough for the CLI: rcode and the first A/AAAA/PTR answer.
pub fn summarize_response(b: &[u8]) -> Option<(u8, Vec<String>)> {
    if b.len() < 12 {
        return None;
    }
    let rcode = b[3] & 0x0f;
    let an = u16::from_be_bytes([b[6], b[7]]) as usize;
    let mut i = 12;
    // skip question
    loop {
        let l = *b.get(i)? as usize;
        i += 1;
        if l == 0 {
            break;
        }
        i += l;
    }
    i += 4;
    let mut out = vec![];
    for _ in 0..an {
        // name (pointer or labels)
        if b.get(i)? & 0xc0 == 0xc0 {
            i += 2;
        } else {
            loop {
                let l = *b.get(i)? as usize;
                i += 1;
                if l == 0 {
                    break;
                }
                i += l;
            }
        }
        let t = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]);
        let dl = u16::from_be_bytes([*b.get(i + 8)?, *b.get(i + 9)?]) as usize;
        let d = b.get(i + 10..i + 10 + dl)?;
        match t {
            T_A if dl == 4 => out.push(format!("{}.{}.{}.{}", d[0], d[1], d[2], d[3])),
            T_AAAA if dl == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(d);
                out.push(std::net::Ipv6Addr::from(a).to_string())
            }
            _ => out.push(format!("type{t}")),
        }
        i += 10 + dl;
    }
    Some((rcode, out))
}

/// Build a query packet (CLI and tests).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut o = vec![];
    o.extend_from_slice(&id.to_be_bytes());
    o.extend_from_slice(&0x0100u16.to_be_bytes());
    o.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    encode_name(name, &mut o);
    o.extend_from_slice(&qtype.to_be_bytes());
    o.extend_from_slice(&1u16.to_be_bytes());
    o
}
