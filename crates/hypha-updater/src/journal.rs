use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

pub(crate) fn lock(path: &Path, busy: &str) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => bail!("{busy}"),
        Err(std::fs::TryLockError::Error(error)) => Err(error).context("cannot lock update state"),
    }
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("update state has no parent directory")?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    sync_dir(parent)
}

pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    atomic_write(path, &serde_json::to_vec_pretty(value)?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Swapping,
    Verifying,
    Committed,
    RolledBack,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Swap {
    pub target: PathBuf,
    pub prepared: PathBuf,
    pub backup: PathBuf,
    pub original: bool,
    #[serde(default)]
    pub bundle_identity: Option<(u64, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Journal {
    pub phase: Phase,
    pub swaps: Vec<Swap>,
    pub work_dir: PathBuf,
    pub was_running: bool,
    pub version: String,
    pub sequence: u64,
    pub previous_version: String,
}

pub fn last_sequence(state: &Path) -> Result<u64> {
    let path = state.join("release-sequence.json");
    match fs::read(&path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error).context("cannot read installed release sequence"),
    }
}

pub(crate) fn remove(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path)?,
        Ok(_) => fs::remove_file(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub fn restrict_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    if !cfg!(test) {
        set_windows_access(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    }
    #[cfg(all(windows, test))]
    let _ = path;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn grant_installed_read_access(path: &Path) -> Result<()> {
    if !cfg!(test) {
        set_windows_access(
            path,
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)",
        )?;
    }
    Ok(())
}

#[cfg(windows)]
fn set_windows_access(path: &Path, sddl: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        },
    };
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let acl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = std::ptr::null_mut();
    // Apply an inheritable protected DACL before creating any contents.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error())
            .context("cannot create update directory security descriptor");
    }
    let result = unsafe {
        SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    let error = std::io::Error::last_os_error();
    unsafe { LocalFree(descriptor) };
    if result == 0 {
        return Err(error).context("cannot restrict privileged update directory");
    }
    Ok(())
}
