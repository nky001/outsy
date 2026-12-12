//! Client for the privileged helper. Blocking calls on a short-lived
//! connection per request, run via `spawn_blocking` where needed.

use outsy_platform::plan::Plan;
use outsy_platform::proto::{Request, Response};
use outsy_platform::tun::recv_fd;
use std::io::{BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

pub struct HelperClient {
    path: PathBuf,
}

impl HelperClient {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn connect(&self) -> Result<UnixStream, String> {
        let s = UnixStream::connect(&self.path)
            .map_err(|e| format!("helper {}: {e}", self.path.display()))?;
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
        Ok(s)
    }

    pub fn call(&self, req: &Request) -> Result<Response, String> {
        let mut s = self.connect()?;
        let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        line.push('\n');
        s.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        let mut r = BufReader::new(s);
        let mut out = String::new();
        r.read_line(&mut out).map_err(|e| e.to_string())?;
        serde_json::from_str(&out).map_err(|e| format!("bad helper response: {e}"))
    }

    pub fn open_tun(&self, name: &str) -> Result<OwnedFd, String> {
        let mut s = self.connect()?;
        let mut line = serde_json::to_string(&Request::OpenTun {
            name: name.to_string(),
        })
        .map_err(|e| e.to_string())?;
        line.push('\n');
        s.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        let (n, fd) = recv_fd(s.as_raw_fd(), &mut buf).map_err(|e| e.to_string())?;
        match fd {
            Some(fd) => Ok(fd),
            None => {
                let resp: Result<Response, _> = serde_json::from_slice(&buf[..n]);
                match resp {
                    Ok(Response::Err { message, .. }) => Err(message),
                    _ => Err("helper did not return a descriptor".into()),
                }
            }
        }
    }

    pub fn apply(
        &self,
        plan: Plan,
        expect_digest: Option<String>,
        confirm_within: Option<u64>,
    ) -> Result<Response, String> {
        self.call(&Request::Apply {
            plan,
            expect_digest,
            confirm_within,
        })
    }

    pub fn floor(&self, generation: u64) -> Result<(), String> {
        match self.call(&Request::Floor { generation })? {
            Response::Err { message, .. } => Err(message),
            _ => Ok(()),
        }
    }

    pub fn close(&self) -> Result<(), String> {
        match self.call(&Request::Close)? {
            Response::Err { message, .. } => Err(message),
            _ => Ok(()),
        }
    }

    pub fn status(&self) -> Result<outsy_platform::apply::Status, String> {
        match self.call(&Request::Status)? {
            Response::Status(s) => Ok(s),
            Response::Err { message, .. } => Err(message),
            _ => Err("unexpected helper response".into()),
        }
    }

    pub fn reconcile(&self) -> Result<String, String> {
        match self.call(&Request::Reconcile)? {
            Response::Ok { message } => Ok(message),
            Response::Err { message, .. } => Err(message),
            _ => Err("unexpected helper response".into()),
        }
    }
}
