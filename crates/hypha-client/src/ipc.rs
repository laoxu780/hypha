use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use hypha_protocol::{ControlRequest, ControlResponse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn wait_for_daemon(socket_path: &Path, timeout: Duration) -> Result<ControlResponse> {
    tokio::time::timeout(timeout, async {
        loop {
            let status = tokio::time::timeout(
                Duration::from_millis(600),
                send_control_request(socket_path, &ControlRequest::Status),
            )
            .await;
            if let Ok(Ok(response @ ControlResponse::Status { .. })) = status {
                return response;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "daemon did not become ready at {}; check `hypha service status` and the daemon log",
            socket_path.display()
        )
    })
}

/// Sends a single control command to a running `hypha up` daemon.
/// Uses Unix domain sockets on Unix/macOS and a localhost TCP endpoint file on Windows.
pub async fn send_control_request(
    socket_path: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse> {
    let limit = match req {
        ControlRequest::Ping { count, .. } => {
            Duration::from_secs((u64::from(*count) * 3 + 3).max(10))
        }
        _ => Duration::from_secs(10),
    };
    tokio::time::timeout(limit, request(socket_path, req))
        .await
        .with_context(|| format!("local daemon did not respond at {}", socket_path.display()))?
}

async fn request(socket_path: &Path, req: &ControlRequest) -> Result<ControlResponse> {
    #[cfg(unix)]
    let mut stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| {
            format!(
                "failed to connect to hypha daemon at {} (is `hypha up` running?)",
                socket_path.display()
            )
        })?;

    #[cfg(windows)]
    let mut stream = {
        let addr_str = std::fs::read_to_string(socket_path).with_context(|| {
            format!(
                "failed to read hypha control endpoint {} (is `hypha up` running?)",
                socket_path.display()
            )
        })?;
        tokio::net::TcpStream::connect(addr_str.trim())
            .await
            .with_context(|| {
                format!(
                    "failed to connect to hypha daemon at {} (is `hypha up` running?)",
                    addr_str.trim()
                )
            })?
    };

    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await?;
    let resp: ControlResponse = serde_json::from_str(resp_line.trim())?;
    Ok(resp)
}
