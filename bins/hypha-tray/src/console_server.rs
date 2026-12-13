use std::sync::{Arc, RwLock};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CONSOLE_HTML_TEMPLATE: &str = include_str!("../../hypha-console/src/dashboard.html");

/// Tiny built-in loopback HTTP server inside `hypha-tray` so clicking
/// "打开全网拓扑控制台" ALWAYS opens our 4-theme Web Console immediately,
/// automatically pointing to the active local or mesh Access Point API.
pub async fn spawn_embedded_console(ap_url: Arc<RwLock<String>>) -> anyhow::Result<String> {
    let listener = match TcpListener::bind("127.0.0.1:18080").await {
        Ok(l) => l,
        Err(_) => TcpListener::bind("127.0.0.1:0").await?,
    };
    let local_addr = listener.local_addr()?;
    let url = format!("http://{local_addr}");

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let ap = ap_url.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let endpoint = ap.read().map(|s| s.clone()).unwrap_or_default();
                let html = CONSOLE_HTML_TEMPLATE.replace("__DEFAULT_ACCESS_POINT__", &endpoint);
                let body = html.as_bytes();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(body).await;
                let _ = stream.flush().await;
            });
        }
    });

    Ok(url)
}
