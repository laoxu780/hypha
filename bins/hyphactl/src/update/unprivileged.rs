use std::{
    ffi::CString,
    fs::{self, File},
    io,
    mem::MaybeUninit,
    os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, process::CommandExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{ensure, Context, Result};
use hypha_updater::stage::{self, CheckOptions, CheckResult, Staged};

pub(super) fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and has no side effects.
    unsafe { libc::geteuid() == 0 }
}

pub(super) struct Worker {
    root: tempfile::TempDir,
    options: CheckOptions,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

impl Worker {
    pub(super) fn new(options: CheckOptions) -> Result<Self> {
        let (uid, gid) = download_account()?;
        // Keep the outer directory owned by root. The helper can traverse it but can
        // only write inside the private work directory assigned to its UID.
        let root = tempfile::Builder::new()
            .prefix("hypha-update-")
            .tempdir_in("/tmp")?;
        let work = root.path().join("work");
        fs::create_dir(&work)?;
        let options_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(root.path().join("options.json"))?;
        serde_json::to_writer(&options_file, &options)?;
        // SAFETY: options_file is a newly created regular file owned by the caller.
        if unsafe { libc::fchmod(options_file.as_raw_fd(), 0o644) } != 0 {
            return Err(io::Error::last_os_error()).context("cannot share the download options");
        }
        let dir = File::open(&work)?;
        // SAFETY: dir is a newly created directory inside the root-owned temp directory.
        if unsafe { libc::fchown(dir.as_raw_fd(), uid, gid) } != 0 {
            return Err(io::Error::last_os_error()).context("cannot assign the download directory");
        }
        set_mode(&dir, 0o700)?;
        set_mode(&File::open(root.path())?, 0o711)?;
        Ok(Self {
            root,
            options,
            uid,
            gid,
        })
    }

    pub(super) fn check(&self) -> Result<CheckResult> {
        self.run(false, true)?;
        stage::check_local(&self.options, &self.work_dir())
    }

    pub(super) fn download(&self, checked: &CheckResult, json: bool) -> Result<Staged> {
        self.run(true, json)?;
        stage::cached(checked, &self.work_dir()).context("downloaded update failed verification")
    }

    pub(super) fn keep(self) {
        let _ = self.root.keep();
    }

    fn work_dir(&self) -> PathBuf {
        self.root.path().join("work")
    }

    fn run(&self, download: bool, json: bool) -> Result<()> {
        let mut command = super::Command::new(std::env::current_exe()?);
        command
            .arg("update")
            .arg("prepare")
            .arg("--work-dir")
            .arg(self.work_dir())
            .current_dir("/")
            .env_clear()
            .env("HOME", self.work_dir())
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        // SAFETY: the child only calls async-signal-safe credential functions
        // before exec. Set the sole group explicitly because macOS changes the
        // effective GID back to the real GID when setgroups gets an empty list.
        unsafe {
            let uid = self.uid;
            let gid = self.gid;
            command.pre_exec(move || {
                if libc::setgroups(1, &gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        if download {
            command.arg("--download");
        }
        if json {
            command.arg("--json");
        }
        for key in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        ensure!(
            command.status()?.success(),
            "unprivileged update preparation failed"
        );
        Ok(())
    }
}

pub(super) fn prepare(work_dir: &Path, download_archive: bool, json: bool) -> Result<()> {
    stage::ensure_unprivileged_network()?;
    let options_path = work_dir
        .parent()
        .context("missing download workspace")?
        .join("options.json");
    let options: CheckOptions = serde_json::from_reader(
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(options_path)?,
    )?;
    if download_archive {
        let checked = stage::check_local(&options, work_dir)?;
        super::download(&checked, work_dir, json)?;
    } else {
        hypha_updater::check(&options)?.save_metadata(work_dir)?;
    }
    Ok(())
}

fn set_mode(dir: &File, mode: libc::mode_t) -> Result<()> {
    // SAFETY: the caller provides an open descriptor to a directory it just created.
    if unsafe { libc::fchmod(dir.as_raw_fd(), mode) } != 0 {
        return Err(io::Error::last_os_error()).context("cannot protect the download directory");
    }
    Ok(())
}

fn download_account() -> Result<(libc::uid_t, libc::gid_t)> {
    #[cfg(target_os = "macos")]
    let accounts = ["_nobody", "nobody"];
    #[cfg(not(target_os = "macos"))]
    let accounts = ["nobody"];
    for account in accounts {
        let account = CString::new(account)?;
        let mut buffer = [0; 16384];
        let mut pwd = MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: both output pointers and the scratch buffer are valid for this call.
        let status = unsafe {
            libc::getpwnam_r(
                account.as_ptr(),
                pwd.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        if status == 0 && !found.is_null() {
            let pwd = unsafe { pwd.assume_init() };
            if pwd.pw_uid != 0 && pwd.pw_gid != 0 {
                return Ok((pwd.pw_uid, pwd.pw_gid));
            }
        }
    }
    #[cfg(target_os = "linux")]
    return Ok((65534, 65534));
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!("cannot find a non-privileged download account")
}
