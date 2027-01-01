//! Control streams: one bidirectional QUIC stream per request, each message a
//! 4-byte big-endian length followed by JSON. Hard size cap on every read.

use serde::{de::DeserializeOwned, Serialize};

pub const MAX_MSG: usize = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum CtlError {
    #[error("stream: {0}")]
    Stream(String),
    #[error("message too large ({0} bytes)")]
    TooLarge(usize),
    #[error("decode: {0}")]
    Decode(String),
}

/// A stream error with what caused it. quinn says only "connection lost"; why
/// it was lost, such as being refused, is in the source.
fn lost(e: impl std::error::Error) -> CtlError {
    let mut said = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        said = format!("{said}: {c}");
        cause = c.source();
    }
    CtlError::Stream(said)
}

pub async fn write_msg<T: Serialize>(s: &mut quinn::SendStream, m: &T) -> Result<(), CtlError> {
    let body = serde_json::to_vec(m).map_err(|e| CtlError::Decode(e.to_string()))?;
    if body.len() > MAX_MSG {
        return Err(CtlError::TooLarge(body.len()));
    }
    s.write_all(&(body.len() as u32).to_be_bytes())
        .await
        .map_err(lost)?;
    s.write_all(&body).await.map_err(lost)?;
    Ok(())
}

pub async fn read_msg<T: DeserializeOwned>(r: &mut quinn::RecvStream) -> Result<T, CtlError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.map_err(lost)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_MSG {
        return Err(CtlError::TooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await.map_err(lost)?;
    serde_json::from_slice(&buf).map_err(|e| CtlError::Decode(e.to_string()))
}

/// One request/response round trip on a fresh stream.
pub async fn call<Q: Serialize, R: DeserializeOwned>(
    c: &quinn::Connection,
    q: &Q,
) -> Result<R, CtlError> {
    let (mut tx, mut rx) = c.open_bi().await.map_err(lost)?;
    write_msg(&mut tx, q).await?;
    let _ = tx.finish();
    read_msg(&mut rx).await
}
