use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};

use crate::manifest::hash_file_sha256;

const MACOS_BIN_DIR: &str = "Contents/MacOS";
const MACOS_DESKTOP: &str = "Hypha";
const UNIX_CLI: &str = "hyphactl";
const UNIX_DAEMON: &str = "hyphad";
const UNIX_CA: &str = "hypha-ca";

pub const fn cli_bin_name() -> &'static str {
    if cfg!(windows) {
        "hyphactl.exe"
    } else {
        UNIX_CLI
    }
}

pub const fn daemon_bin_name() -> &'static str {
    if cfg!(windows) {
        "hyphad.exe"
    } else {
        UNIX_DAEMON
    }
}

pub const fn ca_bin_name() -> &'static str {
    if cfg!(windows) {
        "hypha-ca.exe"
    } else {
        UNIX_CA
    }
}

pub const fn desktop_bin_name() -> &'static str {
    if cfg!(windows) {
        "Hypha.exe"
    } else if cfg!(target_os = "macos") {
        MACOS_DESKTOP
    } else {
        "hypha"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallLayout {
    /// Installed inside a macOS `Hypha.app` bundle (e.g. `/Applications/Hypha.app`).
    MacOsAppBundle {
        app_dir: PathBuf,
        ca_path: Option<PathBuf>,
    },
    /// Flat binary directory (Linux `/usr/local/bin`, Windows install dir, or standalone CLI dir).
    BinaryDir { dir: PathBuf, include_desktop: bool },
}

impl InstallLayout {
    /// Detects the active installation layout from the path of the running Hypha executable.
    pub fn detect_from_exe(exe_path: &Path) -> Result<Self> {
        let exe = exe_path
            .canonicalize()
            .unwrap_or_else(|_| exe_path.to_path_buf());
        let dir = exe
            .parent()
            .ok_or_else(|| anyhow!("cannot determine parent directory of {}", exe.display()))?
            .to_path_buf();

        // Check for `<...>/Hypha.app/Contents/MacOS/<bin>`
        if dir.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
            if let Some(contents) = dir.parent() {
                if contents.file_name().and_then(|n| n.to_str()) == Some("Contents") {
                    if let Some(app_dir) = contents.parent() {
                        if app_dir.extension().and_then(|e| e.to_str()) == Some("app") {
                            let sibling_ca = app_dir.parent().map(|p| p.join(UNIX_CA));
                            let ca_path = sibling_ca.filter(|p| p.is_file());
                            return Ok(Self::MacOsAppBundle {
                                app_dir: app_dir.to_path_buf(),
                                ca_path,
                            });
                        }
                    }
                }
            }
        }

        let include_desktop = dir.join(desktop_bin_name()).is_file();
        Ok(Self::BinaryDir {
            dir,
            include_desktop,
        })
    }

    pub fn has_desktop(&self) -> bool {
        match self {
            Self::MacOsAppBundle { .. } => true,
            Self::BinaryDir {
                include_desktop, ..
            } => *include_desktop,
        }
    }

    pub fn cli_path(&self) -> PathBuf {
        match self {
            Self::MacOsAppBundle { app_dir, .. } => app_dir.join(MACOS_BIN_DIR).join(UNIX_CLI),
            Self::BinaryDir { dir, .. } => dir.join(cli_bin_name()),
        }
    }

    pub fn hyphad_path(&self) -> PathBuf {
        match self {
            Self::MacOsAppBundle { app_dir, .. } => app_dir.join(MACOS_BIN_DIR).join(UNIX_DAEMON),
            Self::BinaryDir { dir, .. } => dir.join(daemon_bin_name()),
        }
    }

    pub fn desktop_path(&self) -> Option<PathBuf> {
        match self {
            Self::MacOsAppBundle { app_dir, .. } => {
                Some(app_dir.join(MACOS_BIN_DIR).join(MACOS_DESKTOP))
            }
            Self::BinaryDir {
                dir,
                include_desktop,
            } => include_desktop.then(|| dir.join(desktop_bin_name())),
        }
    }
}

#[derive(Debug)]
struct ReplacedEntry {
    target: PathBuf,
    backup: Option<PathBuf>,
    is_dir: bool,
}

/// Holds backup paths from an in-progress atomic swap so callers can commit or roll back.
#[derive(Debug)]
pub struct InstallTransaction {
    entries: Vec<ReplacedEntry>,
}

impl InstallTransaction {
    /// Applies extracted release files onto `layout`, keeping backups for atomic rollback.
    pub fn apply(layout: &InstallLayout, extracted_dir: &Path) -> Result<Self> {
        match layout {
            InstallLayout::MacOsAppBundle { app_dir, ca_path } => {
                apply_macos_bundle(app_dir, ca_path.as_deref(), extracted_dir)
            }
            InstallLayout::BinaryDir {
                dir,
                include_desktop,
            } => apply_binary_dir(dir, *include_desktop, extracted_dir),
        }
    }

    /// Restores every replaced binary/bundle back to its pre-update state.
    pub fn rollback(mut self) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for entry in self.entries.drain(..).rev() {
            if let Err(err) = rollback_entry(&entry) {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    /// Removes backup copies after the new version passes health checks.
    /// On Windows, locked `.old` binaries of the currently running process are left for next-launch cleanup.
    pub fn commit(mut self) {
        for entry in self.entries.drain(..) {
            if let Some(backup) = entry.backup {
                if entry.is_dir {
                    let _ = fs::remove_dir_all(&backup);
                } else {
                    let _ = fs::remove_file(&backup);
                }
            }
        }
    }
}

fn rollback_entry(entry: &ReplacedEntry) -> Result<()> {
    if entry.target.exists() {
        if entry.is_dir {
            let _ = fs::remove_dir_all(&entry.target);
        } else {
            let _ = fs::remove_file(&entry.target);
        }
    }
    if let Some(backup) = &entry.backup {
        fs::rename(backup, &entry.target).with_context(|| {
            format!(
                "failed restoring backup {} -> {}",
                backup.display(),
                entry.target.display()
            )
        })?;
    }
    Ok(())
}

/// Removes stale `*.old` and `*.hypha-bak-*` artifacts left behind by previous Windows/Unix updates.
pub fn cleanup_stale_backups(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".old") || name.contains(".hypha-bak-") {
            if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn backup_path_for(target: &Path) -> PathBuf {
    let pid = std::process::id();
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hypha".to_string());
    if cfg!(windows) {
        target.with_file_name(format!("{name}.old"))
    } else {
        target.with_file_name(format!("{name}.hypha-bak-{pid}"))
    }
}

fn find_extracted_dir_named(root: &Path, target_name: &str) -> Option<PathBuf> {
    if root.file_name().and_then(|n| n.to_str()) == Some(target_name) && root.is_dir() {
        return Some(root.to_path_buf());
    }
    let direct = root.join(target_name);
    if direct.is_dir() {
        return Some(direct);
    }
    for entry in fs::read_dir(root).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some(target_name) {
                return Some(path);
            }
            let nested = path.join(target_name);
            if nested.is_dir() {
                return Some(nested);
            }
        }
    }
    None
}

fn find_extracted_file(root: &Path, filename: &str) -> Option<PathBuf> {
    let direct = root.join(filename);
    if direct.is_file() {
        return Some(direct);
    }
    for entry in fs::read_dir(root).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let nested = path.join(filename);
            if nested.is_file() {
                return Some(nested);
            }
        }
    }
    None
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &target)?;
            #[cfg(unix)]
            {
                let perm = entry.metadata()?.permissions();
                let _ = fs::set_permissions(&target, perm);
            }
        }
    }
    Ok(())
}

fn stage_file_replace(src: &Path, target: &Path, executable: bool) -> Result<ReplacedEntry> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("invalid target path {}", target.display()))?;
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bin".to_string());
    let staged = parent.join(format!(".{name}.hypha-new-{pid}"));
    fs::copy(src, &staged)
        .with_context(|| format!("failed staging {} -> {}", src.display(), staged.display()))?;

    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = executable;

    let backup = if target.exists() {
        let bak = backup_path_for(target);
        if bak.exists() {
            let _ = fs::remove_file(&bak);
        }
        fs::rename(target, &bak).with_context(|| {
            let _ = fs::remove_file(&staged);
            format!(
                "failed backing up {} -> {}",
                target.display(),
                bak.display()
            )
        })?;
        Some(bak)
    } else {
        None
    };

    if let Err(err) = fs::rename(&staged, target) {
        let _ = fs::remove_file(&staged);
        if let Some(ref bak) = backup {
            let _ = fs::rename(bak, target);
        }
        return Err(err).with_context(|| format!("failed activating {}", target.display()));
    }

    Ok(ReplacedEntry {
        target: target.to_path_buf(),
        backup,
        is_dir: false,
    })
}

fn apply_macos_bundle(
    app_dir: &Path,
    ca_path: Option<&Path>,
    extracted_dir: &Path,
) -> Result<InstallTransaction> {
    let new_app = find_extracted_dir_named(extracted_dir, "Hypha.app")
        .ok_or_else(|| anyhow!("extracted macOS archive does not contain Hypha.app"))?;
    for bin in [UNIX_CLI, UNIX_DAEMON, MACOS_DESKTOP] {
        ensure!(
            new_app.join(MACOS_BIN_DIR).join(bin).is_file(),
            "extracted Hypha.app is missing Contents/MacOS/{bin}"
        );
    }

    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&new_app)
            .status()
            .context("failed to run codesign --verify on staged Hypha.app")?;
        ensure!(
            status.success(),
            "staged Hypha.app failed codesign verification"
        );
    }

    let parent = app_dir
        .parent()
        .ok_or_else(|| anyhow!("invalid Hypha.app path {}", app_dir.display()))?;
    let staged_app = parent.join(format!(".Hypha.app.hypha-new-{}", std::process::id()));
    if staged_app.exists() {
        let _ = fs::remove_dir_all(&staged_app);
    }
    copy_dir_recursive(&new_app, &staged_app)?;

    let mut entries = Vec::new();
    let backup = if app_dir.exists() {
        let bak = backup_path_for(app_dir);
        if bak.exists() {
            let _ = fs::remove_dir_all(&bak);
        }
        fs::rename(app_dir, &bak).with_context(|| {
            let _ = fs::remove_dir_all(&staged_app);
            format!(
                "failed backing up {} -> {}",
                app_dir.display(),
                bak.display()
            )
        })?;
        Some(bak)
    } else {
        None
    };

    if let Err(err) = fs::rename(&staged_app, app_dir) {
        let _ = fs::remove_dir_all(&staged_app);
        if let Some(ref bak) = backup {
            let _ = fs::rename(bak, app_dir);
        }
        return Err(err).with_context(|| format!("failed activating {}", app_dir.display()));
    }

    entries.push(ReplacedEntry {
        target: app_dir.to_path_buf(),
        backup,
        is_dir: true,
    });

    if let Some(ca_target) = ca_path {
        if let Some(new_ca) = find_extracted_file(extracted_dir, UNIX_CA) {
            match stage_file_replace(&new_ca, ca_target, true) {
                Ok(entry) => entries.push(entry),
                Err(err) => {
                    let _ = InstallTransaction { entries }.rollback();
                    return Err(err);
                }
            }
        }
    }

    Ok(InstallTransaction { entries })
}

fn apply_binary_dir(
    dir: &Path,
    include_desktop: bool,
    extracted_dir: &Path,
) -> Result<InstallTransaction> {
    let mut required = vec![cli_bin_name(), daemon_bin_name()];
    if include_desktop {
        required.push(desktop_bin_name());
    }

    let mut to_install: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    for bin in required {
        let src = find_extracted_file(extracted_dir, bin)
            .ok_or_else(|| anyhow!("extracted release archive is missing required binary {bin}"))?;
        to_install.push((src, dir.join(bin), true));
    }
    let ca_target = dir.join(ca_bin_name());
    if ca_target.is_file() {
        if let Some(src) = find_extracted_file(extracted_dir, ca_bin_name()) {
            to_install.push((src, ca_target, true));
        }
    }

    // Windows auxiliary DLLs: only replace when hash differs (daemon must already be stopped).
    if cfg!(windows) {
        for dll in ["wintun.dll", "WebView2Loader.dll"] {
            if let Some(src) = find_extracted_file(extracted_dir, dll) {
                let target = dir.join(dll);
                let should_update = if target.is_file() {
                    let (src_hash, _) = hash_file_sha256(&src)?;
                    let (dst_hash, _) = hash_file_sha256(&target)?;
                    src_hash != dst_hash
                } else {
                    dll == "wintun.dll"
                };
                if should_update {
                    to_install.push((src, target, false));
                }
            }
        }
    }

    let mut entries = Vec::new();
    for (src, target, executable) in to_install {
        match stage_file_replace(&src, &target, executable) {
            Ok(entry) => entries.push(entry),
            Err(err) => {
                let _ = InstallTransaction { entries }.rollback();
                return Err(err);
            }
        }
    }

    Ok(InstallTransaction { entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_bundle_paths_and_external_ca() {
        let temp = tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let app = dir.join("Hypha.app");
        let bin = app.join(MACOS_BIN_DIR);
        fs::create_dir_all(&bin).unwrap();
        let ca = dir.join(UNIX_CA);
        fs::write(&ca, b"ca").unwrap();
        let cli = bin.join(UNIX_CLI);
        fs::write(&cli, b"cli").unwrap();

        let layout = InstallLayout::detect_from_exe(&cli).unwrap();
        assert_eq!(
            layout,
            InstallLayout::MacOsAppBundle {
                app_dir: app,
                ca_path: Some(ca),
            }
        );
        assert_eq!(layout.cli_path(), cli);
        assert_eq!(layout.hyphad_path(), bin.join(UNIX_DAEMON));
        assert_eq!(layout.desktop_path(), Some(bin.join(MACOS_DESKTOP)));
    }

    #[test]
    fn desktop_archive_must_include_all_installed_binaries() {
        let temp = tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let bin = dir.join("bin");
        let extracted = dir.join("extracted");
        fs::create_dir(&bin).unwrap();
        fs::create_dir(&extracted).unwrap();
        for name in [cli_bin_name(), daemon_bin_name(), desktop_bin_name()] {
            fs::write(bin.join(name), b"old").unwrap();
        }
        for name in [cli_bin_name(), daemon_bin_name()] {
            fs::write(extracted.join(name), b"new").unwrap();
        }

        let layout = InstallLayout::detect_from_exe(&bin.join(cli_bin_name())).unwrap();
        let desktop = bin.join(desktop_bin_name());
        assert_eq!(layout.desktop_path(), Some(desktop.clone()));
        assert!(layout.has_desktop());
        assert!(InstallTransaction::apply(&layout, &extracted).is_err());
        assert_eq!(fs::read(layout.cli_path()).unwrap(), b"old");

        fs::write(extracted.join(desktop_bin_name()), b"new").unwrap();
        let transaction = InstallTransaction::apply(&layout, &extracted).unwrap();
        assert_eq!(fs::read(&desktop).unwrap(), b"new");
        transaction.rollback().unwrap();
        assert_eq!(fs::read(&desktop).unwrap(), b"old");
    }
}
