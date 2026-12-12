//! Certificate verification: chain to the tenant root (webpki) plus an
//! admission callback evaluated against the *current* policy.

use crate::TransportError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{DigitallySignedStruct, DistinguishedName, Error, RootCertStore, SignatureScheme};
use std::sync::Arc;

/// Returns `Err(reason)` when the node id must not be admitted right now
/// (unknown, revoked, policy expired).
pub type Admit = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

fn tls(e: impl std::fmt::Display) -> TransportError {
    TransportError::Tls(e.to_string())
}

#[derive(Debug)]
struct PeerServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    admit: Option<AdmitDbg>,
}

#[derive(Clone)]
struct AdmitDbg(Admit);
impl std::fmt::Debug for AdmitDbg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Admit")
    }
}

pub fn server_verifier(
    roots: Arc<RootCertStore>,
    prov: Arc<CryptoProvider>,
    admit: Admit,
) -> Result<Arc<dyn ServerCertVerifier>, TransportError> {
    let inner = WebPkiServerVerifier::builder_with_provider(roots, prov)
        .build()
        .map_err(tls)?;
    Ok(Arc::new(PeerServerVerifier {
        inner,
        admit: Some(AdmitDbg(admit)),
    }))
}

/// Verifier for coordinator/relay leaves when we hold no admit policy yet.
pub fn service_verifier(
    roots: Arc<RootCertStore>,
    prov: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, TransportError> {
    let inner = WebPkiServerVerifier::builder_with_provider(roots, prov)
        .build()
        .map_err(tls)?;
    Ok(Arc::new(PeerServerVerifier { inner, admit: None }))
}

impl ServerCertVerifier for PeerServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let ok =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        // A node certificate must also pass admission; a service certificate
        // (coordinator, relay) is identified by the name the caller dialed.
        if let (Some(admit), Ok(id)) = (
            &self.admit,
            outsy_trust::node_id_from_cert(end_entity.as_ref()),
        ) {
            (admit.0)(&id).map_err(|r| Error::General(format!("peer {id} refused: {r}")))?;
        }
        Ok(ok)
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct PeerClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    admit: AdmitDbg,
}

pub fn client_verifier(
    roots: Arc<RootCertStore>,
    prov: Arc<CryptoProvider>,
    admit: Admit,
) -> Result<Arc<dyn ClientCertVerifier>, TransportError> {
    // Anonymous clients are allowed at the TLS layer so the coordinator can
    // serve enrollment; every service decides per request whether it needs a
    // verified identity (`peer_node_id`).
    let inner = WebPkiClientVerifier::builder_with_provider(roots, prov)
        .allow_unauthenticated()
        .build()
        .map_err(tls)?;
    Ok(Arc::new(PeerClientVerifier {
        inner,
        admit: AdmitDbg(admit),
    }))
}

impl ClientCertVerifier for PeerClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let ok = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let id = outsy_trust::node_id_from_cert(end_entity.as_ref())
            .map_err(|e| Error::General(e.to_string()))?;
        (self.admit.0)(&id).map_err(|r| Error::General(format!("peer {id} refused: {r}")))?;
        Ok(ok)
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
}
