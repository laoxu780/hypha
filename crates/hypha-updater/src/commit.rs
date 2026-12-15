use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, ensure, Context, Result};

use crate::{
    archive::extract_target,
    health::DaemonHealth,
    journal::{self, Journal, Phase, Swap},
    manifest::{self, Channel, Eligibility, Manifest, ReleaseTarget},
    strategy::InstallLayout,
};

const JOURNAL: &str = "update-journal.json";

/// Service operations are supplied by the platform adapter. They never rewrite registration.
pub trait InstallPlatform {
    fn running(&self) -> Result<bool>;
    fn stop(&self) -> Result<()>;
    fn start(&self) -> Result<()>;
    fn probe(&self) -> Result<DaemonHealth>;
    fn smoke(&self, cli: &Path, version: &str) -> Result<()> {
        crate::health::smoke_cli(cli, version)
    }
    fn verify_bundle(&self, _bundle: &Path) -> Result<()> {
        Ok(())
    }
    fn health_timeout(&self) -> Duration {
        Duration::from_secs(10)
    }
    fn registered_daemon(&self) -> Option<&Path> {
        None
    }
    fn finish(&self, _version: &str) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct InstallationFailure {
    pub rolled_back: bool,
    source: anyhow::Error,
    recovery: Option<anyhow::Error>,
}

impl std::fmt::Display for InstallationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(recovery) = &self.recovery {
            write!(
                f,
                "update failed; rollback requires recovery: {recovery:#}; cause: {:#}",
                self.source
            )
        } else {
            write!(f, "update failed and was rolled back: {:#}", self.source)
        }
    }
}
impl std::error::Error for InstallationFailure {}

pub fn recovery_pending(state: &Path) -> Result<bool> {
    Ok(state.join(JOURNAL).try_exists()?)
}

pub struct CommitOptions<'a> {
    pub staged_dir: &'a Path,
    /// The caller must provision this directory as privileged and inaccessible for writing by other users.
    pub state_dir: &'a Path,
    pub layout: &'a InstallLayout,
    pub target_key: &'a str,
    pub current_version: &'a str,
    pub channel: Channel,
    pub force: bool,
    pub expected_sequence: Option<u64>,
    pub no_restart: bool,
}

pub fn commit_staged(
    options: &CommitOptions<'_>,
    platform: &impl InstallPlatform,
) -> Result<Manifest> {
    commit_using(options, platform, manifest::verify)
}

pub(crate) fn commit_using(
    options: &CommitOptions<'_>,
    platform: &impl InstallPlatform,
    verify: impl Fn(&[u8], &[u8]) -> Result<Manifest>,
) -> Result<Manifest> {
    let _lock = journal::lock(
        &options.state_dir.join("update.lock"),
        "another update installation is already in progress",
    )?;
    recover_locked(options.state_dir, platform)?;
    #[cfg(windows)]
    clean_deferred(options.state_dir)?;
    let (m, s) = options.channel.filenames();
    let manifest = verify(
        &manifest::read_bounded(&options.staged_dir.join(m))?,
        &manifest::read_bounded(&options.staged_dir.join(s))?,
    )?;
    ensure!(
        options
            .expected_sequence
            .is_none_or(|seq| seq == manifest.release_seq),
        "the staged release changed after confirmation; download it again"
    );
    match manifest.install_eligibility(
        options.current_version,
        journal::last_sequence(options.state_dir)?,
        options.channel,
        options.force,
    )? {
        Eligibility::Available => (),
        Eligibility::Current => bail!("release is already installed"),
        Eligibility::MigrationRequired { notice } => bail!("{notice}"),
    }
    let target = manifest
        .targets
        .get(options.target_key)
        .context("missing release target")?;
    ensure!(
        target.layout == options.layout.kind(),
        "release target layout differs from installed layout"
    );
    let private = tempfile::Builder::new()
        .prefix("update-private-")
        .tempdir_in(options.state_dir)?;
    journal::restrict_private_dir(private.path())?;
    let archive = private.path().join("archive");
    target.copy_verified(
        &options.staged_dir.join(&target.filename),
        &mut File::create(&archive)?,
    )?;
    let extracted = private.path().join("extracted");
    extract_target(&archive, target, &extracted)?;
    let daemon = platform.registered_daemon();
    let cli = staged_cli(options.layout, target, &extracted)?;
    let was_running = platform.running()?;
    let previous_version = if was_running {
        platform
            .probe()
            .ok()
            .and_then(|h| h.version)
            .unwrap_or_else(|| options.current_version.into())
    } else {
        options.current_version.into()
    };
    ensure!(
        !options.no_restart || !was_running,
        "stop the running Hypha daemon before using --no-restart"
    );
    let mut prepared = Vec::new();
    let swaps = prepare_swaps(
        options.layout,
        target,
        &extracted,
        daemon,
        platform,
        &mut prepared,
    )?;
    if was_running {
        ensure!(!swaps.is_empty(), "update contains no installable files");
    }
    let path = options.state_dir.join(JOURNAL);
    let mut record = Journal {
        phase: Phase::Swapping,
        swaps,
        work_dir: private.path().to_path_buf(),
        was_running,
        version: manifest.version.clone(),
        sequence: manifest.release_seq,
        previous_version,
    };
    let saved = journal::atomic_json(&path, &record);
    if saved.is_err() && !path.exists() {
        return Err(saved.unwrap_err());
    }
    let _ = private.keep();
    for dir in prepared {
        let _ = dir.keep();
    }
    let applied = (|| {
        saved?;
        if was_running {
            platform
                .stop()
                .context("cannot stop existing Hypha service")?;
        }
        for swap in &record.swaps {
            apply_swap(swap)?;
            journal::sync_dir(swap.target.parent().unwrap())?;
            journal::sync_dir(swap.backup.parent().unwrap())?;
        }
        record.phase = Phase::Verifying;
        journal::atomic_json(&path, &record)?;
        platform.smoke(&cli, &manifest.version)?;
        if was_running {
            platform.start().context("cannot start new Hypha service")?;
            crate::health::wait_healthy(
                &manifest.version,
                false,
                platform.health_timeout(),
                || platform.probe(),
            )?;
        }
        record.phase = Phase::Committed;
        journal::atomic_json(&path, &record)?;
        Ok::<_, anyhow::Error>(())
    })();
    if let Err(error) = applied {
        // Re-read the persisted decision before undoing an operation whose fsync failed.
        let disk: Journal = serde_json::from_slice(&fs::read(&path)?)?;
        if disk.phase == Phase::Committed {
            finish_committed(options.state_dir, &disk, platform)?;
            return Ok(manifest);
        }
        let recovery = rollback(options.state_dir, &disk, platform).err();
        return Err(InstallationFailure {
            rolled_back: recovery.is_none(),
            source: error,
            recovery,
        }
        .into());
    }
    finish_committed(options.state_dir, &record, platform)?;
    Ok(manifest)
}

fn staged_cli(layout: &InstallLayout, target: &ReleaseTarget, extracted: &Path) -> Result<PathBuf> {
    let name = crate::strategy::cli_bin_name();
    match layout {
        InstallLayout::MacosAppBundle { .. } => {
            Ok(extracted.join("Hypha.app/Contents/MacOS").join(name))
        }
        InstallLayout::BinaryDir { .. } => {
            let name = target
                .expected_entries
                .iter()
                .find(|entry| entry.rsplit('/').next() == Some(name))
                .context("signed layout lacks management CLI")?;
            Ok(extracted.join(name))
        }
    }
}

fn prepare_swaps(
    layout: &InstallLayout,
    target: &ReleaseTarget,
    extracted: &Path,
    daemon: Option<&Path>,
    platform: &impl InstallPlatform,
    prepared: &mut Vec<tempfile::TempDir>,
) -> Result<Vec<Swap>> {
    let mut swaps = Vec::new();
    let mut push = |source: &Path, destination: PathBuf| -> Result<()> {
        let parent = destination
            .parent()
            .context("update destination has no parent")?;
        let work = tempfile::Builder::new()
            .prefix(".hypha-swap-")
            .tempdir_in(parent)?;
        journal::restrict_private_dir(work.path())?;
        let next = work.path().join("new");
        if source.is_dir() {
            copy_tree(source, &next)?;
        } else {
            copy_file(source, &next)?;
        }
        #[cfg(windows)]
        journal::grant_installed_read_access(&next)?;
        let original = match fs::symlink_metadata(&destination) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink()
                        && meta.is_dir() == source.is_dir()
                        && (meta.is_file() || meta.is_dir()),
                    "unsafe update destination {}",
                    destination.display()
                );
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        journal::sync_dir(work.path())?;
        journal::sync_dir(parent)?;
        let backup = work.path().join("old.hypha-bak");
        #[cfg(target_os = "macos")]
        let bundle_identity = if original && source.is_dir() {
            Some(file_identity(&next)?)
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let bundle_identity = None;
        swaps.push(Swap {
            target: destination,
            prepared: next,
            backup,
            original,
            bundle_identity,
        });
        prepared.push(work);
        Ok(())
    };
    let daemon_file;
    match layout {
        InstallLayout::MacosAppBundle { app_dir } => {
            let app = extracted.join("Hypha.app");
            platform.verify_bundle(&app)?;
            daemon_file = app
                .join("Contents/MacOS")
                .join(crate::strategy::daemon_bin_name());
            ensure!(
                app.join("Contents/MacOS")
                    .join(crate::strategy::cli_bin_name())
                    .is_file()
                    && daemon_file.is_file(),
                "archive lacks service executables"
            );
            push(&app, app_dir.clone())?;
        }
        InstallLayout::BinaryDir { dir, .. } => {
            let cli_name = crate::strategy::cli_bin_name();
            let cli = target
                .expected_entries
                .iter()
                .find(|name| name.rsplit('/').next() == Some(cli_name))
                .context("signed layout lacks management CLI")?;
            let root = Path::new(cli).parent().unwrap();
            daemon_file = extracted
                .join(root)
                .join(crate::strategy::daemon_bin_name());
            ensure!(daemon_file.is_file(), "archive lacks daemon");
            // The signed list is the install allowlist. Packaged data under share/ remains managed by the installer.
            for entry in &target.expected_entries {
                let path = Path::new(entry);
                if path.parent() == Some(root) {
                    push(&extracted.join(path), dir.join(path.file_name().unwrap()))?;
                }
            }
        }
    }
    if let Some(path) = daemon.filter(|path| *path != layout.daemon_path()) {
        push(&daemon_file, path.to_path_buf())?;
    }
    Ok(swaps)
}

fn apply_swap(swap: &Swap) -> Result<()> {
    #[cfg(target_os = "macos")]
    if swap.bundle_identity.is_some() {
        exchange(&swap.prepared, &swap.target)?;
        return Ok(());
    }
    if swap.original {
        #[cfg(unix)]
        fs::hard_link(&swap.target, &swap.backup)?;
        #[cfg(windows)]
        fs::rename(&swap.target, &swap.backup)?;
        journal::sync_dir(swap.backup.parent().unwrap())?;
    }
    fs::rename(&swap.prepared, &swap.target)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn file_identity(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

#[cfg(target_os = "macos")]
fn exchange(first: &Path, second: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let first = CString::new(first.as_os_str().as_bytes())?;
    let second = CString::new(second.as_os_str().as_bytes())?;
    // Both directories are on the same volume. The rename is a single APFS operation.
    if unsafe { libc::renamex_np(first.as_ptr(), second.as_ptr(), libc::RENAME_SWAP) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("cannot atomically exchange the macOS app bundle");
    }
    Ok(())
}

fn copy_file(source: &Path, dest: &Path) -> Result<()> {
    fs::copy(source, dest)
        .with_context(|| format!("cannot prepare updated file {}", dest.display()))?;
    // FlushFileBuffers requires write access on Windows.
    File::options()
        .write(true)
        .open(dest)
        .and_then(|file| file.sync_all())
        .with_context(|| format!("cannot flush prepared update file {}", dest.display()))?;
    Ok(())
}

fn copy_tree(source: &Path, dest: &Path) -> Result<()> {
    fs::create_dir(dest)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let path = dest.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &path)?;
        } else {
            copy_file(&entry.path(), &path)?;
        }
    }
    journal::sync_dir(dest)
}

pub fn recover(state: &Path, platform: &impl InstallPlatform) -> Result<()> {
    let _lock = journal::lock(
        &state.join("update.lock"),
        "another update installation is already in progress",
    )?;
    recover_locked(state, platform)?;
    #[cfg(windows)]
    clean_deferred(state)?;
    Ok(())
}

fn recover_locked(state: &Path, platform: &impl InstallPlatform) -> Result<()> {
    let path = state.join(JOURNAL);
    match fs::read(&path) {
        Ok(bytes) => {
            let record: Journal = serde_json::from_slice(&bytes)?;
            match record.phase {
                Phase::Committed => finish_committed(state, &record, platform),
                Phase::RolledBack => clear(state, &record),
                _ => rollback(state, &record, platform),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn rollback(state: &Path, record: &Journal, platform: &impl InstallPlatform) -> Result<()> {
    let modified = record.swaps.iter().any(|swap| {
        #[cfg(target_os = "macos")]
        if let Some(candidate) = swap.bundle_identity {
            return file_identity(&swap.target).is_ok_and(|identity| identity == candidate);
        }
        swap.backup.exists() || !swap.prepared.exists()
    });
    if record.was_running && modified && platform.running()? {
        platform.stop()?;
    }
    for swap in record.swaps.iter().rev() {
        #[cfg(target_os = "macos")]
        if let Some(candidate) = swap.bundle_identity {
            if file_identity(&swap.target)? == candidate {
                exchange(&swap.target, &swap.prepared)?;
                journal::sync_dir(swap.target.parent().unwrap())?;
                journal::sync_dir(swap.prepared.parent().unwrap())?;
            }
            continue;
        }
        if swap.backup.try_exists()? {
            #[cfg(unix)]
            {
                fs::rename(&swap.backup, &swap.target)?;
                journal::sync_dir(swap.backup.parent().unwrap())?;
            }
            #[cfg(windows)]
            {
                // Retain the displaced candidate until the original has been restored.
                if swap.target.try_exists()? {
                    fs::rename(&swap.target, &swap.prepared)?;
                }
                fs::rename(&swap.backup, &swap.target)?;
            }
        } else if !swap.original && !swap.prepared.try_exists()? {
            journal::remove(&swap.target)?;
        }
        journal::sync_dir(swap.target.parent().unwrap())?;
    }
    if record.was_running {
        platform.start()?;
        crate::health::wait_healthy(
            &record.previous_version,
            true,
            platform.health_timeout(),
            || platform.probe(),
        )?;
    }
    let mut completed: Journal = serde_json::from_slice(&fs::read(state.join(JOURNAL))?)?;
    completed.phase = Phase::RolledBack;
    journal::atomic_json(&state.join(JOURNAL), &completed)?;
    clear(state, &completed)
}

fn finish_committed(state: &Path, record: &Journal, platform: &impl InstallPlatform) -> Result<()> {
    journal::atomic_json(&state.join("release-sequence.json"), &record.sequence)?;
    platform.finish(&record.version)?;
    clear(state, record)
}

fn clear(state: &Path, record: &Journal) -> Result<()> {
    for swap in &record.swaps {
        let dir = swap.prepared.parent().unwrap();
        match journal::remove(dir) {
            #[cfg(windows)]
            Err(error)
                if record.phase == Phase::Committed
                    && error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| matches!(e.raw_os_error(), Some(5 | 32))) =>
            {
                defer_cleanup(state, dir)?;
            }
            result => result?,
        }
    }
    journal::remove(&record.work_dir)?;
    journal::remove(&state.join(JOURNAL))?;
    journal::sync_dir(state)
}

#[cfg(windows)]
fn defer_cleanup(state: &Path, dir: &Path) -> Result<()> {
    let path = state.join("update-cleanup.json");
    let mut paths: Vec<PathBuf> = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error.into()),
    };
    if !paths.iter().any(|path| path == dir) {
        paths.push(dir.into());
    }
    journal::atomic_json(&path, &paths)
}

#[cfg(windows)]
pub fn cleanup_deferred(state: &Path) -> Result<bool> {
    let _lock = journal::lock(
        &state.join("update.lock"),
        "another update installation is already in progress",
    )?;
    clean_deferred(state)?;
    Ok(state.join("update-cleanup.json").try_exists()?)
}

#[cfg(windows)]
fn clean_deferred(state: &Path) -> Result<()> {
    let path = state.join("update-cleanup.json");
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut paths: Vec<PathBuf> = serde_json::from_slice(&bytes)?;
    paths.retain(|path| journal::remove(path).is_err());
    if paths.is_empty() {
        journal::remove(&path)?;
    } else {
        journal::atomic_json(&path, &paths)?;
    }
    Ok(())
}
