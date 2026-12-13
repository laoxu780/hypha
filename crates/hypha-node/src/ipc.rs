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
    owner: u32,
    identity: (u64, u64),
}

#[cfg(windows)]
pub struct ControlListener {
    pending: ControlStream,
    name: String,
    owner: Option<String>,
}

impl ControlListener {
    #[cfg(unix)]
    pub async fn bind(socket_path: &Path, config_path: Option<&Path>) -> Result<Self> {
        use std::os::unix::fs::{chown, FileTypeExt, MetadataExt, PermissionsExt};
        let daemon_uid = unsafe { libc::geteuid() };
        let owner = match config_path {
            Some(config) => std::fs::metadata(config)?.uid(),
            None => daemon_uid,
        };
        let socket_path = safe_socket_path(socket_path, daemon_uid, owner)?;
        if let Ok(metadata) = std::fs::symlink_metadata(&socket_path) {
            anyhow::ensure!(
                metadata.file_type().is_socket() && [daemon_uid, owner].contains(&metadata.uid()),
                "control path has an unexpected file type or owner: {}",
                socket_path.display()
            );
            match std::os::unix::net::UnixStream::connect(&socket_path) {
                Ok(_) => anyhow::bail!("another daemon is listening at {}", socket_path.display()),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(&socket_path)?
                }
                Err(error) => return Err(error).context("failed to check existing control socket"),
            }
        }
        let inner = tokio::net::UnixListener::bind(&socket_path)
            .with_context(|| format!("failed to bind control socket {}", socket_path.display()))?;
        let metadata = std::fs::symlink_metadata(&socket_path)?;
        let listener = Self {
            inner,
            path: socket_path,
            owner,
            identity: (metadata.dev(), metadata.ino()),
        };
        std::fs::set_permissions(&listener.path, std::fs::Permissions::from_mode(0o600))?;
        if daemon_uid != owner {
            chown(&listener.path, Some(owner), None)?;
        }
        Ok(listener)
    }

    #[cfg(windows)]
    pub async fn bind(socket_path: &Path, config_path: Option<&Path>) -> Result<Self> {
        let name = hypha_client::control_pipe_name(socket_path)?;
        // The service may replace node.toml while running as SYSTEM. Its enclosing
        // config directory keeps the desktop user's identity across those writes.
        let owner = config_path
            .and_then(Path::parent)
            .map(config_owner_sid)
            .transpose()?;
        let pending = create_control_pipe(&name, true, owner.as_deref())
            .context("failed to bind Hypha named pipe")?;
        Ok(Self {
            pending,
            name,
            owner,
        })
    }

    #[cfg(unix)]
    pub async fn accept(&mut self) -> std::io::Result<ControlStream> {
        loop {
            let (stream, _) = self.inner.accept().await?;
            if stream
                .peer_cred()
                .is_ok_and(|peer| [0, self.owner, unsafe { libc::geteuid() }].contains(&peer.uid()))
            {
                return Ok(stream);
            }
        }
    }

    #[cfg(windows)]
    pub async fn accept(&mut self) -> std::io::Result<ControlStream> {
        if let Err(error) = self.pending.connect().await {
            let _ = self.pending.disconnect();
            return Err(error);
        }
        let next = match create_control_pipe(&self.name, false, self.owner.as_deref()) {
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
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.identity)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn safe_socket_path(path: &Path, daemon_uid: u32, owner: u32) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .context("missing control socket parent directory")?;
    let mut existing = parent;
    while !existing.try_exists()? {
        existing = existing
            .parent()
            .context("missing IPC directory ancestor")?;
    }
    let canonical = existing.canonicalize()?;
    for dir in canonical.ancestors() {
        let metadata = std::fs::metadata(dir)?;
        let trusted = [0, daemon_uid, owner].contains(&metadata.uid());
        let sticky_ancestor =
            dir != canonical && metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        anyhow::ensure!(
            metadata.is_dir() && trusted && (metadata.mode() & 0o022 == 0 || sticky_ancestor),
            "unsafe control socket directory: {}",
            dir.display()
        );
    }
    let suffix = parent.strip_prefix(existing)?;
    anyhow::ensure!(
        suffix
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_))),
        "invalid control socket directory"
    );
    let mut dir = canonical;
    for component in suffix {
        dir.push(component);
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        if daemon_uid != owner {
            std::os::unix::fs::chown(&dir, Some(owner), None)?;
        }
    }
    Ok(dir.join(
        absolute
            .file_name()
            .context("missing control socket filename")?,
    ))
}

#[cfg(windows)]
fn create_control_pipe(
    name: &str,
    first: bool,
    owner: Option<&str>,
) -> std::io::Result<ControlStream> {
    use std::mem::size_of;
    use std::ptr::null_mut;
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let acl = pipe_acl(owner);
    let sddl: Vec<u16> = acl.encode_utf16().chain(std::iter::once(0)).collect();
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

#[cfg(any(windows, test))]
fn pipe_acl(owner: Option<&str>) -> String {
    let mut acl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)");
    if let Some(owner) = owner {
        // Read and write data, excluding the right to create pipe instances.
        acl.push_str(&format!("(A;;0x12008b;;;{owner})"));
    }
    acl
}

#[cfg(windows)]
fn config_owner_sid(path: &Path) -> Result<String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, READ_CONTROL};

    let file = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut descriptor = null_mut();
    let mut owner = null_mut();
    let mut text = null_mut();
    unsafe {
        let code = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(std::io::Error::from_raw_os_error(code as i32).into());
        }
        let converted = ConvertSidToStringSidW(owner, &mut text);
        let error = std::io::Error::last_os_error();
        LocalFree(descriptor);
        if converted == 0 {
            return Err(error.into());
        }
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sid = String::from_utf16(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(sid?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_pipe_grants_only_system_admin_daemon_owner_and_config_owner() {
        let sid = "S-1-5-21-1-2-3-1001";
        assert_eq!(
            pipe_acl(Some(sid)),
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12008b;;;{sid})")
        );
        assert_eq!(pipe_acl(None), "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)");
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn socket_and_new_parent_are_private_and_existing_shared_parent_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("private/control.sock");
        let mut listener = ControlListener::bind(&socket, None).await.unwrap();
        assert_eq!(
            std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(socket.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let client = tokio::net::UnixStream::connect(&socket).await.unwrap();
        listener.accept().await.unwrap();
        drop(client);
        drop(listener);
        assert!(!socket.exists());

        std::fs::set_permissions(
            socket.parent().unwrap(),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(ControlListener::bind(&socket, None).await.is_err());
        assert!(!socket.exists());
    }
}
