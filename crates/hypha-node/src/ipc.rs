use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use anyhow::{Context, Result};
pub use hypha_client::send_control_request;

#[cfg(unix)]
pub type ControlStream = tokio::net::UnixStream;

#[cfg(windows)]
pub type ControlStream = tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(unix)]
pub struct ControlListener {
    inner: tokio::net::UnixListener,
    path: PathBuf,
}

#[cfg(windows)]
pub struct ControlListener {
    pending: ControlStream,
    name: String,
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
        let name = hypha_client::control_pipe_name(socket_path)?;
        let pending =
            create_control_pipe(&name, true).context("failed to bind Hypha named pipe")?;
        Ok(Self { pending, name })
    }

    #[cfg(unix)]
    pub async fn accept(&mut self) -> std::io::Result<ControlStream> {
        let (stream, _) = self.inner.accept().await?;
        Ok(stream)
    }

    #[cfg(windows)]
    pub async fn accept(&mut self) -> std::io::Result<ControlStream> {
        if let Err(error) = self.pending.connect().await {
            let _ = self.pending.disconnect();
            return Err(error);
        }
        let next = match create_control_pipe(&self.name, false) {
            Ok(next) => next,
            Err(error) => {
                let _ = self.pending.disconnect();
                return Err(error);
            }
        };
        Ok(std::mem::replace(&mut self.pending, next))
    }
}

#[cfg(unix)]
impl Drop for ControlListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(windows)]
fn create_control_pipe(name: &str, first: bool) -> std::io::Result<ControlStream> {
    use std::mem::size_of;
    use std::ptr::null_mut;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    // Local interactive users can read and write IPC messages, without permission to
    // create server instances. The daemon owner, SYSTEM and administrators manage the pipe.
    let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12008b;;;IU)"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor = null_mut();
    // The OS allocates the descriptor, and CreateNamedPipe uses it only during this call.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            );
        LocalFree(descriptor);
        result
    }
}
