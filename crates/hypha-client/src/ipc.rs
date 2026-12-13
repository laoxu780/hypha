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
/// Uses a Unix domain socket on Unix/macOS and a named pipe on Windows.
pub async fn send_control_request(
    socket_path: &Path,
    req: &ControlRequest,
) -> Result<ControlResponse> {
    let limit = match req {
        ControlRequest::Ping { count, .. } => {
            Duration::from_secs((u64::from(*count) * 3 + 3).max(10))
        }
        ControlRequest::RemotePing { count, .. } => {
            Duration::from_secs(u64::from((*count).clamp(1, 5)) * 3 + 8)
        }
        ControlRequest::MeshMatrix => Duration::from_secs(30),
        _ => Duration::from_secs(10),
    };
    tokio::time::timeout(limit, request(socket_path, req))
        .await
        .with_context(|| format!("local daemon did not respond at {}", socket_path.display()))?
}

async fn request(socket_path: &Path, req: &ControlRequest) -> Result<ControlResponse> {
    #[cfg(unix)]
    let stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .with_context(|| {
            format!(
                "failed to connect to hypha daemon at {} (is `hypha up` running?)",
                socket_path.display()
            )
        })?;

    #[cfg(windows)]
    {
        match open_control_pipe(socket_path).await {
            Ok(stream) => return exchange(stream, req).await,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Allow updated clients to talk to an older daemon during upgrades.
                let endpoint = std::fs::read_to_string(socket_path).with_context(|| {
                    format!("could not find Hypha IPC at {}", socket_path.display())
                })?;
                let address: std::net::SocketAddr = endpoint.trim().parse()?;
                anyhow::ensure!(
                    address.ip().is_loopback(),
                    "legacy IPC endpoint must be local"
                );
                return exchange(tokio::net::TcpStream::connect(address).await?, req).await;
            }
            Err(error) => return Err(error).context("could not open the Hypha named pipe"),
        }
    }
    #[cfg(unix)]
    exchange(stream, req).await
}

async fn exchange(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    req: &ControlRequest,
) -> Result<ControlResponse> {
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

#[cfg(windows)]
pub fn control_pipe_name(socket_path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};

    let path = std::path::absolute(socket_path)?;
    let path = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    Ok(format!(
        r"\\.\pipe\hypha-{:x}",
        Sha256::digest(path.as_bytes())
    ))
}

#[cfg(windows)]
async fn open_control_pipe(
    socket_path: &Path,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use std::os::windows::{fs::OpenOptionsExt, io::IntoRawHandle};
    use tokio::net::windows::named_pipe::NamedPipeClient;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };

    let name = control_pipe_name(socket_path)?;
    loop {
        match std::fs::OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_WRITE_DATA)
            .custom_flags(FILE_FLAG_OVERLAPPED | SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT)
            .open(&name)
        {
            // The open handle is overlapped and its ownership transfers to Tokio.
            Ok(file) => return unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) },
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error),
        }
    }
}
