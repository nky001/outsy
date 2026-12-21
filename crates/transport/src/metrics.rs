//! A minimal Prometheus text endpoint. Bind it to loopback: it has no
//! authentication.

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Answer every request on `listener` with whatever `render` returns.
pub async fn serve(listener: TcpListener, render: Arc<dyn Fn() -> String + Send + Sync>) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let render = render.clone();
        tokio::spawn(async move {
            let answer = async {
                let mut request = [0u8; 1024];
                let _ = s.read(&mut request).await?;
                let body = render();
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain; version=0.0.4\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                s.write_all(head.as_bytes()).await?;
                s.write_all(body.as_bytes()).await
            };
            let _ = tokio::time::timeout(Duration::from_secs(5), answer).await;
        });
    }
}
