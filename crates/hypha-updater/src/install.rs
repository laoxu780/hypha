use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};

use crate::manifest::hash_file_sha256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallLayout {
    /// Installed inside a macOS `Hypha.app` bundle (e.g. `/Applications/Hypha.app`).
    MacOsAppBundle {
        app_dir: PathBuf,
        ca_path: Option<PathBuf>,
    },
    /// Flat binary directory (Linux `/usr/local/bin`, Windows install dir, or standalone CLI dir).
    BinaryDir {
        dir: PathBuf,
        include_tray: bool,
    },
}

impl InstallLayout {
    /// Detects the active installation layout from the path of the running `hypha` executable.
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
                            let sibling_ca = app_dir.parent().map(|p| p.join("hypha-ca"));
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

        let tray_name = if cfg!(windows) {
            "hypha-tray.exe"
        } else {
            "hypha-tray"
        };
        let include_tray = dir.join(tray_name).is_file();
        Ok(Self::BinaryDir { dir, include_tray })
    }

    pub fn has_desktop(&self) -> bool {
        match self {
            Self::MacOsAppBundle { .. } => true,
            Self::BinaryDir { include_tray, .. } => *include_tray,
        }
    }

    pub fn hyphad_path(&self) -> PathBuf {
        match self {
            Self::MacOsAppBundle { app_dir, .. } => app_dir.join("Contents/MacOS/hyphad"),
            Self::BinaryDir { dir, .. } => dir.join(if cfg!(windows) {
                "hyphad.exe"
            } else {
                "hyphad"
            }),
        }
    }

    pub fn hypha_tray_path(&self) -> Option<PathBuf> {
        match self {
            Self::MacOsAppBundle { app_dir, .. } => Some(app_dir.join("Contents/MacOS/hypha-tray")),
            Self::BinaryDir {
                dir,
                include_tray: true,
            } => Some(dir.join(if cfg!(windows) {
                "hypha-tray.exe"
            } else {
                "hypha-tray"
            })),
            Self::BinaryDir {
                include_tray: false,
                ..
            } => None,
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
            InstallLayout::BinaryDir { dir, include_tray } => {
                apply_binary_dir(dir, *include_tray, extracted_dir)
            }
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
    for bin in ["hypha", "hyphad", "hypha-tray"] {
        ensure!(
            new_app.join("Contents/MacOS").join(bin).is_file(),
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
        if let Some(new_ca) = find_extracted_file(extracted_dir, "hypha-ca") {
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
    include_tray: bool,
    extracted_dir: &Path,
) -> Result<InstallTransaction> {
    let mut required: Vec<&str> = if cfg!(windows) {
        vec!["hypha.exe", "hyphad.exe"]
    } else {
        vec!["hypha", "hyphad"]
    };
    if include_tray {
        required.push(if cfg!(windows) {
            "hypha-tray.exe"
        } else {
            "hypha-tray"
        });
    }

    let optional_bins: &[&str] = if cfg!(windows) {
        &["hypha-ca.exe"]
    } else {
        &["hypha-ca"]
    };

    let mut to_install: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    for bin in required {
        let src = find_extracted_file(extracted_dir, bin)
            .ok_or_else(|| anyhow!("extracted release archive is missing required binary {bin}"))?;
        to_install.push((src, dir.join(bin), true));
    }
    for &bin in optional_bins {
        let target = dir.join(bin);
        if target.exists() {
            if let Some(src) = find_extracted_file(extracted_dir, bin) {
                to_install.push((src, target, true));
            }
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
