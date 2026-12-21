//! A join token: everything a new device needs, in one string that is safe to
//! copy and paste. It carries the invite secret, so treat it like a password
//! and send it over a channel you trust.
//!
//! `outsy1_` + base64url( JSON body || first 4 bytes of SHA-256(body) )

use crate::{InviteSecret, TrustBundle, TrustError};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const TOKEN_PREFIX: &str = "outsy1_";
const MAX_TOKEN: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinToken {
    /// The pinned root: what the coordinator is checked against.
    pub trust: TrustBundle,
    /// Coordinator addresses, `host:port`, tried in order.
    pub control: Vec<String>,
    /// TLS name of the coordinator certificate.
    pub server_name: String,
    /// `<invite id>.<hex seed>`.
    pub invite: String,
    pub expires_at: u64,
    /// Room for the application that issued the token; Outsy ignores it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub app: BTreeMap<String, String>,
}

fn bad(what: &str) -> TrustError {
    TrustError::Encoding(format!("join token: {what}"))
}

fn checksum(body: &[u8]) -> [u8; 4] {
    let d = Sha256::digest(body);
    [d[0], d[1], d[2], d[3]]
}

impl JoinToken {
    pub fn encode(&self) -> Result<String, TrustError> {
        let mut bytes = serde_json::to_vec(self).map_err(|e| bad(&e.to_string()))?;
        let sum = checksum(&bytes);
        bytes.extend_from_slice(&sum);
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        Ok(format!("{TOKEN_PREFIX}{text}"))
    }

    /// Check the form, the checksum and the expiry. Nothing is sent anywhere.
    pub fn parse(s: &str, now: u64) -> Result<Self, TrustError> {
        let s = s.trim();
        if s.len() > MAX_TOKEN {
            return Err(bad("too long"));
        }
        let text = s
            .strip_prefix(TOKEN_PREFIX)
            .ok_or_else(|| bad("it should start with outsy1_"))?;
        let damaged = || bad("damaged or incomplete; copy it again");
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| damaged())?;
        let split = bytes.len().checked_sub(4).ok_or_else(damaged)?;
        let (body, sum) = bytes.split_at(split);
        if checksum(body) != sum {
            return Err(damaged());
        }
        let t: JoinToken = serde_json::from_slice(body).map_err(|_| damaged())?;
        InviteSecret::parse(&t.invite)?;
        if t.control.is_empty() {
            return Err(bad("it names no coordinator"));
        }
        if t.expires_at <= now {
            return Err(bad("expired; ask for a new one"));
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TenantSecrets;

    fn token() -> JoinToken {
        JoinToken {
            trust: TenantSecrets::generate().unwrap().bundle(),
            control: vec!["control.example:7444".into()],
            server_name: "control.outsy.internal".into(),
            invite: InviteSecret::generate().encode(),
            expires_at: 1_000,
            app: BTreeMap::from([("desk".to_string(), "7".to_string())]),
        }
    }

    #[test]
    fn round_trips_and_expires() {
        let t = token();
        let s = t.encode().unwrap();
        assert_eq!(JoinToken::parse(&format!("  {s}\n"), 999).unwrap(), t);
        let e = JoinToken::parse(&s, 1_000).unwrap_err();
        assert!(e.to_string().contains("expired"), "{e}");
    }

    #[test]
    fn any_changed_character_is_refused() {
        let s = token().encode().unwrap();
        for at in (TOKEN_PREFIX.len()..s.len())
            .step_by(7)
            .chain([s.len() - 1])
        {
            let mut b = s.clone().into_bytes();
            b[at] = if b[at] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(b).unwrap();
            assert!(JoinToken::parse(&changed, 0).is_err(), "position {at}");
        }
        assert!(JoinToken::parse(&s[..s.len() - 1], 0).is_err());
    }
}
