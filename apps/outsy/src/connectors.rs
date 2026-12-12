//! Connector prerequisites. No Matter, Thread or BLE connector is built yet;
//! this reports exactly which prerequisite is missing so an operator is never
//! left guessing and tests can tell "needs hardware" from "broken".

use outsy_model::Code;
use std::path::Path;

pub struct Row {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
}

fn bluetooth() -> Row {
    let adapters: Vec<String> = std::fs::read_dir("/sys/class/bluetooth")
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("hci"))
                .collect()
        })
        .unwrap_or_default();
    let mut rfkill_blocked = false;
    if let Ok(d) = std::fs::read_dir("/sys/class/rfkill") {
        for e in d.flatten() {
            let p = e.path();
            let ty = std::fs::read_to_string(p.join("type")).unwrap_or_default();
            let blocked = ["soft", "hard"].iter().any(|k| {
                std::fs::read_to_string(p.join(k))
                    .map(|v| v.trim() == "1")
                    .unwrap_or(false)
            });
            if ty.trim() == "bluetooth" && blocked {
                rfkill_blocked = true;
            }
        }
    }
    let (status, detail) = match (adapters.is_empty(), rfkill_blocked) {
        (true, _) => (
            "blocked",
            "no Bluetooth adapter present; scanning needs a supported radio".to_string(),
        ),
        (false, true) => (
            "blocked",
            format!(
                "adapter {} is blocked by rfkill; unblock it with `rfkill unblock bluetooth`",
                adapters[0]
            ),
        ),
        (false, false) => (
            "not implemented",
            format!(
                "adapter {} present, but the BLE connector is not part of this build",
                adapters[0]
            ),
        ),
    };
    Row {
        name: "ble",
        status,
        detail,
    }
}

pub fn rows() -> Vec<Row> {
    let matter = std::env::var("OUTSY_MATTER_CONTROLLER")
        .ok()
        .filter(|p| Path::new(p).exists());
    vec![
        Row { name: "mdns", status: "not implemented", detail: "catalog is operator-pinned (`outsy service add`); live mDNS observation is not part of this build".into() },
        bluetooth(),
        Row {
            name: "matter",
            status: if matter.is_some() { "not implemented" } else { "blocked" },
            detail: match matter {
                Some(p) => format!("controller socket {p} found, but the Matter connector is not part of this build"),
                None => "needs an authorized local Matter controller (set OUTSY_MATTER_CONTROLLER to its socket); no fabric authority is held by Outsy".into(),
            },
        },
        Row { name: "thread", status: "blocked", detail: "needs a Thread Border Router reachable from this site; none is configured".into() },
    ]
}

pub fn run(json: bool) {
    let rows = rows();
    if json {
        let v: Vec<_> = rows.iter().map(|r| serde_json::json!({"connector": r.name, "status": r.status, "detail": r.detail})).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({"schema": 1, "connectors": v}))
                .unwrap_or_default()
        );
    } else {
        for r in &rows {
            println!("{:<7} {:<16} {}", r.name, r.status, r.detail);
        }
    }
    std::process::exit(Code::Unsupported.exit_code());
}
