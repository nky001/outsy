//! Commands that talk to the coordinator: enrollment and policy publication.

use crate::fail;
use outsy_model::Code;
use outsy_node::ctlproto::{CtlReq, CtlResp};
use outsy_transport::{ctl, enroll_client_pq, Tuning};
use outsy_trust::TrustBundle;
use std::net::SocketAddr;
use std::path::Path;

pub fn load_bundle(path: &Path) -> TrustBundle {
    let s = std::fs::read_to_string(path)
        .unwrap_or_else(|e| fail(Code::NotFound, &format!("{}: {e}", path.display())));
    serde_json::from_str(&s).unwrap_or_else(|e| fail(Code::Invalid, &format!("trust bundle: {e}")))
}

pub fn call(bundle: &TrustBundle, addr: SocketAddr, server_name: &str, req: &CtlReq) -> CtlResp {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| fail(Code::Unsupported, &e.to_string()));
    rt.block_on(async {
        let root = bundle.root_der().unwrap_or_else(|e| fail(Code::Invalid, &e.to_string()));
        // A hybrid coordinator certificate is checked with ML-DSA too.
        let pq = bundle.pq_signer.as_deref().and_then(|k| {
            outsy_transport::PqTrust::from_hex(k, std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)))
        });
        let cfg = enroll_client_pq(&root, pq, &Tuning::default()).unwrap_or_else(|e| fail(Code::AuthFailed, &e.to_string()));
        let bind: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap_or_else(|_| fail(Code::Invalid, "bind"));
        let ep = outsy_transport::endpoint(bind, None, Some(cfg)).unwrap_or_else(|e| fail(Code::Unsupported, &e.to_string()));
        let connecting = ep.connect(addr, server_name).unwrap_or_else(|e| fail(Code::ControlUnreachable, &e.to_string()));
        let conn = match tokio::time::timeout(std::time::Duration::from_secs(8), connecting).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => fail(Code::ControlUnreachable, &format!("coordinator {addr}: {e} (is the fingerprint/trust bundle right, and is outsy-control running?)")),
            Err(_) => fail(Code::ControlUnreachable, &format!("coordinator {addr} did not answer within 8s")),
        };
        let r: Result<CtlResp, _> = ctl::call(&conn, req).await;
        conn.close(0u32.into(), b"done");
        r.unwrap_or_else(|e| fail(Code::ControlUnreachable, &e.to_string()))
    })
}
