//! A network member in one small program.
//!
//! ```sh
//! member join  <state-dir>                 # reads the join token from stdin
//! member listen <state-dir> <listen-addr>
//! member connect <state-dir> <peer-name>
//! member serve <state-dir>              echo service, by `Member::serve`
//! member call <state-dir> <peer> <text> one request to it
//! member hammer <coordinator-addr> <trust.json> <seconds>
//! ```
//!
//! `RENEW_BEFORE_DAYS` and `CHECK_SECS` override the renewal defaults;
//! `RELAY` and `RELAY_TCP` name an `outsy-relay`; `TPM` makes `join` keep the
//! device key in that TPM.

use outsy_sdk::{Event, Member, MemberConfig, Node, RelayAt};
use std::time::Duration;

type Fallible = Result<(), Box<dyn std::error::Error>>;

fn config() -> MemberConfig {
    let number = |name: &str| std::env::var(name).ok().and_then(|v| v.parse().ok());
    let mut cfg = MemberConfig::default();
    if let Ok(address) = std::env::var("RELAY") {
        let mut relay = RelayAt::new(address);
        relay.tcp = std::env::var("RELAY_TCP").ok();
        cfg.relay = Some(relay);
    }
    if let Some(days) = number("RENEW_BEFORE_DAYS") {
        cfg.renew_before_days = days as i64;
    }
    if let Some(secs) = number("CHECK_SECS") {
        cfg.check_every = Duration::from_secs(secs);
    }
    cfg
}

fn report(event: Event) {
    match event {
        Event::PolicyChanged {
            generation,
            added,
            removed,
        } => println!("policy {generation} added={added:?} removed={removed:?}"),
        Event::IdentityRenewed { not_after } => println!("identity renewed until {not_after}"),
        Event::Revoked => println!("revoked"),
        Event::ControlLost { reason } => println!("control lost: {reason}"),
    }
}

/// The first flight of `count` handshakes, caught on a loopback socket. Each
/// is one or more datagrams sharing a connection id.
async fn capture(
    ep: &outsy_transport::quinn::Endpoint,
    cfg: outsy_transport::quinn::ClientConfig,
    count: usize,
) -> Result<Vec<Vec<Vec<u8>>>, Box<dyn std::error::Error>> {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let at = sink.local_addr()?;
    let mut flights: Vec<Vec<Vec<u8>>> = Vec::with_capacity(count);
    let mut buf = vec![0u8; 2048];
    for _ in 0..count {
        let attempt = ep.connect_with(cfg.clone(), at, "control.outsy.internal")?;
        let waiting = tokio::spawn(attempt);
        let mut flight = vec![];
        while let Ok(read) =
            tokio::time::timeout(Duration::from_millis(2), sink.recv(&mut buf)).await
        {
            let datagram = buf[..read?].to_vec();
            // Long header: the destination id's length is byte 5.
            let id = |d: &[u8]| d.get(6..6 + usize::from(*d.get(5)?)).map(<[u8]>::to_vec);
            if flight
                .first()
                .is_none_or(|f: &Vec<u8>| id(f) == id(&datagram))
            {
                flight.push(datagram);
            }
        }
        waiting.abort();
        if !flight.is_empty() {
            flights.push(flight);
        }
    }
    if flights.is_empty() {
        return Err("captured nothing".into());
    }
    Ok(flights)
}

#[tokio::main]
async fn main() -> Fallible {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["join", dir] => {
            let mut token = String::new();
            std::io::stdin().read_line(&mut token)?;
            let id = match std::env::var("TPM") {
                Ok(device) => Member::join_tpm(dir.as_ref(), &token, &device).await?,
                Err(_) => Member::join(dir.as_ref(), &token).await?,
            };
            println!("joined as {id}");
        }
        ["listen", dir, addr] => {
            let mut cfg = config();
            cfg.listen = addr.parse()?;
            let member = Member::open(dir.as_ref(), cfg).await?;
            let mut events = member.events();
            println!("listening");
            loop {
                tokio::select! {
                    Ok(e) = events.recv() => report(e),
                    Some(session) = member.accept() => {
                        println!("session from {}", session.peer());
                        tokio::spawn(async move {
                            session.closed().await;
                            println!("session closed");
                        });
                    }
                    else => break,
                }
            }
        }
        ["connect", dir, peer] => {
            let member = Member::open(dir.as_ref(), config()).await?;
            let mut events = member.events();
            // The listener may still be registering.
            let mut connected = member.connect(peer).await;
            for _ in 0..5 {
                if connected.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                connected = member.connect(peer).await;
            }
            let (session, route) = connected?;
            println!("connected to {peer} via {route:?}");
            if let Some(der) = outsy_transport::peer_certificate(session.connection()) {
                use std::hash::{Hash, Hasher};
                let mut h = std::hash::DefaultHasher::new();
                der.hash(&mut h);
                println!("peer certificate {:016x}", h.finish());
            }
            loop {
                tokio::select! {
                    Ok(e) = events.recv() => report(e),
                    _ = session.closed() => break,
                }
            }
            println!("session closed");
        }
        ["serve", dir] => {
            let member = Node::open(dir.as_ref()).await?;
            member.serve("echo", |mut r| async move {
                let caller = r.name.unwrap_or(r.peer);
                if let Ok(body) = r.incoming.recv.read_to_end(4096).await {
                    let _ = r
                        .incoming
                        .send
                        .write_all(format!("{caller} said ").as_bytes())
                        .await;
                    let _ = r.incoming.send.write_all(&body).await;
                    let _ = r.incoming.send.finish();
                }
            });
            println!("serving");
            std::future::pending::<()>().await;
        }
        ["call", dir, peer, text] => {
            let member = Node::open(dir.as_ref()).await?;
            // The server may still be registering.
            let mut answer = member.stream(peer, "echo").await;
            for _ in 0..5 {
                if answer.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                answer = member.stream(peer, "echo").await;
            }
            let mut s = answer?;
            s.send.write_all(text.as_bytes()).await?;
            s.send.finish()?;
            println!(
                "{}",
                String::from_utf8_lossy(&s.recv.read_to_end(4096).await?)
            );
        }
        // Load test: valid handshake openings, made in advance and then sent
        // far faster than a client that answers could make them.
        ["hammer", addr, bundle, seconds] => {
            let bundle: outsy_trust::TrustBundle =
                serde_json::from_str(&std::fs::read_to_string(bundle)?)?;
            let cfg = outsy_transport::enroll_client(&bundle.root_der()?, &Default::default())?;
            let ep = outsy_transport::endpoint("127.0.0.1:0".parse()?, None, None)?;
            let openings = capture(&ep, cfg, 8_000).await?;
            let out = std::net::UdpSocket::bind("0.0.0.0:0")?;
            out.connect(addr.parse::<std::net::SocketAddr>()?)?;
            let length = Duration::from_secs(seconds.parse()?);
            let begun = std::time::Instant::now();
            let mut sent = 0usize;
            while begun.elapsed() < length {
                while sent < begun.elapsed().as_millis() as usize * 12 {
                    for datagram in &openings[sent % openings.len()] {
                        let _ = out.send(datagram);
                    }
                    sent += 1;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            println!("started {sent} handshakes");
        }
        _ => return Err("usage: member join|listen|connect <state-dir> ...".into()),
    }
    Ok(())
}
