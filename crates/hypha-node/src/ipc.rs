use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
pub use hypha_client::send_control_request;

#[cfg(unix)]
pub type ControlStream = tokio::net::UnixStream;

#[cfg(windows)]
pub type ControlStream = tokio::net::TcpStream;

#[cfg(unix)]
pub struct ControlListener {
    inner: tokio::net::UnixListener,
    path: PathBuf,
}

#[cfg(windows)]
pub struct ControlListener {
    inner: tokio::net::TcpListener,
    path: PathBuf,
}

impl ControlListener {
    #[cfg(unix)]
    pub async fn bind(socket_path: &Path) -> Result<Self> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Ok(metadata) = std::fs::symlink_metadata(socket_path) {
            use std::os::unix::fs::FileTypeExt;
            anyhow::ensure!(
                metadata.file_type().is_socket(),
                "control path is not a socket: {}",
                socket_path.display()
            );
            match std::os::unix::net::UnixStream::connect(socket_path) {
                Ok(_) => anyhow::bail!("another daemon is listening at {}", socket_path.display()),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(socket_path)?
                }
                Err(error) => return Err(error).context("failed to check existing control socket"),
            }
        }
        let inner = tokio::net::UnixListener::bind(socket_path)
            .with_context(|| format!("failed to bind control socket {}", socket_path.display()))?;
        use std::os::unix::fs::PermissionsExt;
        // Allow desktop tray / CLI running as non-root user to control a root system service
        let listener = Self {
            inner,
            path: socket_path.to_owned(),
        };
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666))?;
        Ok(listener)
    }

    #[cfg(windows)]
    pub async fn bind(socket_path: &Path) -> Result<Self> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let inner = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind localhost IPC TCP listener")?;
        let addr = inner.local_addr()?;
        std::fs::write(socket_path, addr.to_string()).with_context(|| {
            format!(
                "failed to write control endpoint file {}",
                socket_path.display()
            )
        })?;
        Ok(Self {
            inner,
            path: socket_path.to_owned(),
        })
    }

    pub async fn accept(&self) -> std::io::Result<ControlStream> {
        let (stream, _) = self.inner.accept().await?;
        Ok(stream)
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
