use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};

/// Writes sensitive bytes to a restricted temporary file before publication.
/// Use an explicit owner source when publishing a pending identity or a backup.
pub fn write_private_file(
    path: &Path,
    bytes: &[u8],
    replace: bool,
    owner: Option<&Path>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let owner = match (owner, replace) {
        (None, true) => match path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => Some(path),
            Ok(_) => anyhow::bail!(
                "private file destination must be a regular file: {}",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        },
        (owner, _) => owner,
    };
    let mut temp = private_temp(parent, owner)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    let result = if replace {
        temp.persist(path)
    } else {
        temp.persist_noclobber(path)
    };
    result.with_context(|| format!("failed to publish private file at {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn private_temp(parent: &Path, owner: Option<&Path>) -> Result<tempfile::NamedTempFile> {
    use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
    let file = tempfile::NamedTempFile::new_in(parent)?;
    let handle = file.as_file();
    handle.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    if let Some(owner) = owner {
        let existing = std::fs::metadata(owner)?;
        let temporary = handle.metadata()?;
        if temporary.uid() != existing.uid() || temporary.gid() != existing.gid() {
            fchown(handle, Some(existing.uid()), Some(existing.gid()))?;
        }
    }
    Ok(file)
}

#[cfg(windows)]
pub(crate) use windows::create_profile_directory;
#[cfg(windows)]
use windows::private_temp;

#[cfg(windows)]
mod windows {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use anyhow::Result;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_INVALID_OWNER, ERROR_NO_TOKEN, GENERIC_READ, GENERIC_WRITE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, WRITE_OWNER,
    };

    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, ImpersonateSelf, LookupPrivilegeValueW, RevertToSelf,
        SecurityImpersonation, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION as OWNER,
        SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    struct Local(*mut std::ffi::c_void);
    impl Drop for Local {
        fn drop(&mut self) {
            // SAFETY: the contained pointer is allocated by a Win32 security API.
            unsafe { LocalFree(self.0) };
        }
    }

    fn check(code: u32) -> Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(code as i32).into())
        }
    }

    fn owner_sid(file: &File) -> Result<String> {
        let mut owner = null_mut();
        let mut descriptor = Local(null_mut());
        let mut text = null_mut();
        // SAFETY: the handle and output pointers are valid, and owner lives in descriptor.
        unsafe {
            check(GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor.0,
            ))?;
            if ConvertSidToStringSidW(owner, &mut text) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let _text = Local(text.cast());
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            Ok(String::from_utf16(std::slice::from_raw_parts(text, len))?)
        }
    }

    fn preserve_owner(file: &File, owner: &str) -> Result<()> {
        if owner_sid(file)? == owner {
            return Ok(());
        }
        let wide: Vec<_> = owner.encode_utf16().chain([0]).collect();
        let mut sid = Local(null_mut());
        // SAFETY: wide is terminated and sid points to a writable output pointer.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid.0) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let set = || {
            // SAFETY: file and SID remain valid throughout the call.
            unsafe {
                SetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    OWNER,
                    sid.0,
                    null_mut(),
                    null(),
                    null(),
                )
            }
        };
        let code = set();
        if code != ERROR_INVALID_OWNER {
            return check(code);
        }
        // SYSTEM or an administrator can preserve a user owner using SeRestorePrivilege.
        // Scope the privilege to a temporary thread token, never the process token.
        with_restore_privilege(|| check(set()))
    }

    fn with_restore_privilege(action: impl FnOnce() -> Result<()>) -> Result<()> {
        struct Revert;
        impl Drop for Revert {
            fn drop(&mut self) {
                // SAFETY: this thread is impersonating its own process token.
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }
        let mut token = null_mut();
        // SAFETY: all output pointers refer to initialized local storage. This function is synchronous.
        unsafe {
            if OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0 {
                let _existing = OwnedHandle::from_raw_handle(token);
                anyhow::bail!("cannot preserve configuration ownership while impersonating a user");
            }
            check(match GetLastError() {
                ERROR_NO_TOKEN => 0,
                error => error,
            })?;
            if ImpersonateSelf(SecurityImpersonation) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let _revert = Revert;
            if OpenThreadToken(
                GetCurrentThread(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                1,
                &mut token,
            ) == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            let token = OwnedHandle::from_raw_handle(token);
            let mut luid = Default::default();
            if LookupPrivilegeValueW(null(), SE_RESTORE_NAME, &mut luid) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            if AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &privileges,
                0,
                null_mut(),
                null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            check(GetLastError())?;
            action()
        }
    }

    fn descriptor(owner: Option<&str>, directory: bool) -> Result<Local> {
        let inherit = if directory { "OICI" } else { "" };
        let mut sddl =
            format!("D:P(A;{inherit};FA;;;SY)(A;{inherit};FA;;;BA)(A;{inherit};FA;;;OW)");
        if let Some(owner) = owner {
            sddl.push_str(&format!("(A;{inherit};FA;;;{owner})"));
        }
        let wide: Vec<_> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = Local(null_mut());
        // SAFETY: wide is terminated and the OS allocates the result.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                1,
                &mut descriptor.0,
                null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(descriptor)
    }

    fn attributes(descriptor: &Local) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        }
    }

    pub(super) fn private_temp(
        parent: &Path,
        owner: Option<&Path>,
    ) -> Result<tempfile::NamedTempFile> {
        use std::os::windows::ffi::OsStrExt;
        let owner = owner
            .map(|path| {
                let file = OpenOptions::new()
                    .access_mode(READ_CONTROL)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(path)?;
                owner_sid(&file)
            })
            .transpose()?;
        let descriptor = descriptor(owner.as_deref(), false)?;
        let attributes = attributes(&descriptor);
        let temp = tempfile::Builder::new().make_in(parent, |path| {
            let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: the path is terminated and attributes borrow the live descriptor.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE | READ_CONTROL | WRITE_OWNER,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    &attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_TEMPORARY,
                    null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: the new file handle is owned by the File.
            Ok(unsafe { File::from_raw_handle(handle) })
        })?;
        if let Some(owner) = owner {
            preserve_owner(temp.as_file(), &owner)?;
        }
        Ok(temp)
    }

    pub(crate) fn create_profile_directory(
        path: &Path,
        default_config: &Path,
    ) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        let create = || -> Result<()> {
            let owner_path = if default_config.is_file() {
                default_config
            } else {
                path.parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."))
            };
            let file = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(owner_path)?;
            let descriptor = descriptor(Some(&owner_sid(&file)?), true)?;
            let wide: Vec<_> = std::path::absolute(path)?
                .as_os_str()
                .encode_wide()
                .chain([0])
                .collect();
            let attributes = attributes(&descriptor);
            // SAFETY: path is terminated and the descriptor lives until CreateDirectoryW returns.
            if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(())
        };
        create().map_err(|err| {
            err.downcast::<std::io::Error>()
                .unwrap_or_else(std::io::Error::other)
        })
    }

    #[cfg(test)]
    #[test]
    fn identity_and_profile_directory_have_protected_dacls() {
        use windows_sys::Win32::Security::{
            GetAce, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACE_HEADER,
            CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE,
            SE_DACL_PROTECTED,
        };
        use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

        const ALLOW_ACE_TYPE: u8 = 0;
        const SYSTEM_SID: &str = "S-1-5-18";
        const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
        const OWNER_RIGHTS_SID: &str = "S-1-3-4";

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("node.toml");
        super::write_private_file(&config, b"test", false, None).unwrap();
        let original = OpenOptions::new()
            .access_mode(READ_CONTROL)
            .open(&config)
            .unwrap();
        let original_owner = owner_sid(&original).unwrap();
        drop(original);
        let profiles = dir.path().join("profiles");
        create_profile_directory(&profiles, &config).unwrap();
        super::write_private_file(&config, b"updated", true, None).unwrap();
        for path in [&config, &profiles] {
            let file = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .unwrap();
            let mut descriptor = Local(null_mut());
            let mut dacl = null_mut();
            let mut control = 0;
            let mut revision = 0;
            // SAFETY: the descriptor and DACL are returned by GetSecurityInfo and freed together.
            unsafe {
                check(GetSecurityInfo(
                    file.as_raw_handle(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut dacl,
                    null_mut(),
                    &mut descriptor.0,
                ))
                .unwrap();
                assert_ne!(
                    GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision),
                    0
                );
                assert_ne!(control & SE_DACL_PROTECTED, 0);
                assert!(!dacl.is_null());
                let owner = owner_sid(&file).unwrap();
                if path == &config {
                    assert_eq!(owner, original_owner);
                }
                let flags = if path == &profiles {
                    (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE) as u8
                } else {
                    0
                };
                let mut allowed = std::collections::HashSet::new();
                for index in 0..u32::from((*dacl).AceCount) {
                    let mut ace = null_mut();
                    assert_ne!(GetAce(dacl, index, &mut ace), 0);
                    let header = &*ace.cast::<ACE_HEADER>();
                    assert_eq!(header.AceType, ALLOW_ACE_TYPE);
                    assert_eq!(header.AceFlags, flags);
                    let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                    assert_eq!(ace.Mask, FILE_ALL_ACCESS);
                    let mut text = null_mut();
                    let sid = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
                    assert_ne!(ConvertSidToStringSidW(sid, &mut text), 0);
                    let _text = Local(text.cast());
                    let len = (0..).take_while(|&i| *text.add(i) != 0).count();
                    let sid = String::from_utf16(std::slice::from_raw_parts(text, len)).unwrap();
                    assert!(
                        matches!(
                            sid.as_str(),
                            SYSTEM_SID | ADMINISTRATORS_SID | OWNER_RIGHTS_SID
                        ) || sid == original_owner,
                        "unexpected principal {sid} in {}",
                        path.display(),
                    );
                    allowed.insert(sid);
                }
                assert!(allowed.contains(SYSTEM_SID));
                assert!(allowed.contains(ADMINISTRATORS_SID));
                assert!(
                    allowed.contains(&original_owner)
                        || (owner == original_owner && allowed.contains(OWNER_RIGHTS_SID))
                );
            }
        }
    }
}
