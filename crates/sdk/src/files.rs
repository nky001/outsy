//! Sending a file or a clipboard to a peer over a session stream: verified by
//! its hash, resumed where an interrupted copy stopped.
//!
//! The receiving side decides which service may do this (its authorizer),
//! where files land, and how large they may be.

use crate::{Class, Incoming, OpenError, Session};
use sha2::{Digest, Sha256};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

const MAX_NAME: usize = 200;
const CHUNK: usize = 64 << 10;

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error(transparent)]
    Open(#[from] OpenError),
    #[error("file: {0}")]
    Io(#[from] std::io::Error),
    #[error("stream: {0}")]
    Stream(String),
    #[error("a file name must be one plain path component")]
    BadName,
    #[error("{0} bytes is more than is accepted")]
    TooLarge(u64),
    #[error("a different file of this name is already there")]
    Exists,
    #[error("what arrived does not match what was announced")]
    Corrupt,
    #[error("the receiver refused the transfer")]
    Refused,
}

fn stream(e: impl std::fmt::Display) -> TransferError {
    TransferError::Stream(e.to_string())
}

/// Whether `name` can only ever mean a file directly inside a directory, on
/// any system.
fn plain_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.ends_with(|c: char| c.is_ascii_digit()));
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !matches!(name, "." | "..")
        && !name.ends_with(['.', ' '])
        && !name.contains(|c: char| c.is_control() || "/\\:*?\"<>|".contains(c))
        && !device
}

async fn hash_file(path: &Path) -> std::io::Result<(u64, [u8; 32])> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; CHUNK];
    let mut size = 0;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            return Ok((size, hash.finalize().into()));
        }
        hash.update(&buf[..n]);
        size += n as u64;
    }
}

/// Send the file at `path` to the peer's `service` under `name`. Runs in the
/// bulk class, behind everything interactive.
pub async fn send_file(
    session: &Session,
    service: &str,
    name: &str,
    path: &Path,
) -> Result<(), TransferError> {
    if !plain_name(name) {
        return Err(TransferError::BadName);
    }
    let (size, digest) = hash_file(path).await?;
    let (mut tx, mut rx) = session.open_stream(service, Class::Bulk).await?;
    let mut head = Vec::with_capacity(42 + name.len());
    head.extend_from_slice(&(name.len() as u16).to_be_bytes());
    head.extend_from_slice(name.as_bytes());
    head.extend_from_slice(&size.to_be_bytes());
    head.extend_from_slice(&digest);
    tx.write_all(&head).await.map_err(stream)?;

    let mut offset = [0; 8];
    rx.read_exact(&mut offset)
        .await
        .map_err(|_| TransferError::Refused)?;
    let offset = u64::from_be_bytes(offset).min(size);
    let mut f = tokio::fs::File::open(path).await?;
    f.seek(SeekFrom::Start(offset)).await?;
    let mut buf = vec![0; CHUNK];
    let mut left = size - offset;
    while left > 0 {
        let want = buf.len().min(usize::try_from(left).unwrap_or(CHUNK));
        let n = f.read(&mut buf[..want]).await?;
        if n == 0 {
            // The file shrank while being sent.
            return Err(TransferError::Corrupt);
        }
        tx.write_all(&buf[..n]).await.map_err(stream)?;
        left -= n as u64;
    }
    tx.finish().map_err(stream)?;
    let mut status = [0];
    rx.read_exact(&mut status).await.map_err(stream)?;
    match status[0] {
        1 => Ok(()),
        _ => Err(TransferError::Corrupt),
    }
}

/// Take a file offered on `incoming` into `dir`. An existing file is never
/// overwritten. A partial copy is kept and continued by the next attempt.
pub async fn receive_file(
    incoming: Incoming,
    dir: &Path,
    max_size: u64,
) -> Result<PathBuf, TransferError> {
    let Incoming {
        send: mut tx,
        recv: mut rx,
        ..
    } = incoming;
    let mut n = [0; 2];
    rx.read_exact(&mut n).await.map_err(stream)?;
    let n = usize::from(u16::from_be_bytes(n));
    if n > MAX_NAME {
        return Err(TransferError::BadName);
    }
    let mut name = vec![0; n];
    rx.read_exact(&mut name).await.map_err(stream)?;
    let name = String::from_utf8(name).map_err(|_| TransferError::BadName)?;
    if !plain_name(&name) {
        return Err(TransferError::BadName);
    }
    let mut size = [0; 8];
    rx.read_exact(&mut size).await.map_err(stream)?;
    let size = u64::from_be_bytes(size);
    if size > max_size {
        return Err(TransferError::TooLarge(size));
    }
    let mut digest = [0; 32];
    rx.read_exact(&mut digest).await.map_err(stream)?;

    let target = dir.join(&name);
    let tag: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    // Named by content, so only the same file is ever continued.
    let part = dir.join(format!(".{tag}.part"));
    let there = tokio::fs::try_exists(&target).await?;
    if there && hash_file(&target).await? != (size, digest) {
        return Err(TransferError::Exists);
    }
    let have = if there {
        size
    } else {
        match tokio::fs::metadata(&part).await {
            Ok(m) if m.len() <= size => m.len(),
            _ => 0,
        }
    };
    tx.write_all(&have.to_be_bytes()).await.map_err(stream)?;
    if !there {
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&part)
            .await?;
        f.set_len(have).await?;
        f.seek(SeekFrom::Start(have)).await?;
        let mut buf = vec![0; CHUNK];
        let mut left = size - have;
        while left > 0 {
            let want = buf.len().min(usize::try_from(left).unwrap_or(CHUNK));
            let got = match rx.read(&mut buf[..want]).await {
                Ok(Some(got)) => got,
                Ok(None) | Err(_) => {
                    f.flush().await?;
                    return Err(stream("ended early; the part received is kept"));
                }
            };
            f.write_all(&buf[..got]).await?;
            left -= got as u64;
        }
        f.flush().await?;
        drop(f);
        if hash_file(&part).await? != (size, digest) {
            tokio::fs::remove_file(&part).await?;
            tx.write_all(&[0]).await.map_err(stream)?;
            let _ = tx.finish();
            return Err(TransferError::Corrupt);
        }
        tokio::fs::rename(&part, &target).await?;
    }
    tx.write_all(&[1]).await.map_err(stream)?;
    let _ = tx.finish();
    Ok(target)
}

/// Send a small value, such as the clipboard, to the peer's `service`.
pub async fn send_bytes(
    session: &Session,
    service: &str,
    data: &[u8],
) -> Result<(), TransferError> {
    let (mut tx, mut rx) = session.open_stream(service, Class::Interactive).await?;
    tx.write_all(data).await.map_err(stream)?;
    tx.finish().map_err(stream)?;
    let mut status = [0];
    rx.read_exact(&mut status)
        .await
        .map_err(|_| TransferError::Refused)?;
    Ok(())
}

/// Take a value sent with [`send_bytes`], of at most `max` bytes.
pub async fn receive_bytes(incoming: Incoming, max: usize) -> Result<Vec<u8>, TransferError> {
    let Incoming {
        send: mut tx,
        recv: mut rx,
        ..
    } = incoming;
    let data = rx.read_to_end(max).await.map_err(stream)?;
    tx.write_all(&[1]).await.map_err(stream)?;
    let _ = tx.finish();
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::plain_name;

    #[test]
    fn only_plain_names_are_accepted() {
        for good in ["a.txt", ".profile", "report (2).pdf", "संदेश.txt", "console"] {
            assert!(plain_name(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../x",
            "a/b",
            "a\\b",
            "C:x",
            "nul",
            "COM1.txt",
            "x\n",
            "trailing.",
            "space ",
            &"n".repeat(201),
        ] {
            assert!(!plain_name(bad), "{bad:?}");
        }
    }
}
