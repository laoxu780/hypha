use crate::manifest::TargetLayout;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case")]
pub enum InstallLayout {
    MacosAppBundle { app_dir: PathBuf },
    BinaryDir { dir: PathBuf, has_desktop: bool },
}

impl InstallLayout {
    pub fn from_executable(exe: &Path, os: &str, exists: impl Fn(&Path) -> bool) -> Result<Self> {
        let dir = exe
            .parent()
            .context("cannot locate update installation directory")?;
        if os == "macos" && dir.ends_with("Contents/MacOS") {
            if let Some(app_dir) = dir
                .parent()
                .and_then(Path::parent)
                .filter(|p| p.extension().is_some_and(|e| e == "app"))
            {
                return Ok(Self::MacosAppBundle {
                    app_dir: app_dir.into(),
                });
            }
        }
        let name = if os == "windows" {
            "Hypha.exe"
        } else {
            "hypha"
        };
        Ok(Self::BinaryDir {
            dir: dir.into(),
            has_desktop: exists(&dir.join(name)),
        })
    }
    pub fn kind(&self) -> TargetLayout {
        match self {
            Self::MacosAppBundle { .. } => TargetLayout::MacosAppBundle,
            Self::BinaryDir { .. } => TargetLayout::BinaryDir,
        }
    }
    pub fn has_desktop(&self) -> bool {
        match self {
            Self::MacosAppBundle { .. } => true,
            Self::BinaryDir { has_desktop, .. } => *has_desktop,
        }
    }
    pub fn cli_path(&self) -> PathBuf {
        self.bin_dir().join(cli_bin_name())
    }
    pub fn daemon_path(&self) -> PathBuf {
        self.bin_dir().join(daemon_bin_name())
    }
    pub fn desktop_path(&self) -> Option<PathBuf> {
        self.has_desktop()
            .then(|| self.bin_dir().join(desktop_bin_name()))
    }
    pub fn bin_dir(&self) -> PathBuf {
        match self {
            Self::MacosAppBundle { app_dir } => app_dir.join("Contents/MacOS"),
            Self::BinaryDir { dir, .. } => dir.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum UpdateStrategy {
    SelfReplace {
        layout: InstallLayout,
    },
    UnraidPlugin {
        plg_path: PathBuf,
        plugin_script: PathBuf,
    },
    ExternalManaged {
        manager: String,
        upgrade_hint: String,
    },
    Blocked {
        reason: String,
        action_hint: String,
    },
}

pub fn detect_strategy(exe: &Path) -> Result<UpdateStrategy> {
    let canonical = exe.canonicalize()?;
    detect_with(&canonical, std::env::consts::OS, Path::exists, |path| {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
                return false;
            };
            let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            // Query mount flags without testing writability using a filesystem mutation.
            unsafe {
                libc::statvfs(path.as_ptr(), info.as_mut_ptr()) == 0
                    && info.assume_init().f_flag & libc::ST_RDONLY as libc::c_ulong != 0
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            false
        }
    })
}

fn detect_with(
    exe: &Path,
    os: &str,
    exists: impl Fn(&Path) -> bool,
    readonly: impl Fn(&Path) -> bool,
) -> Result<UpdateStrategy> {
    let external = |manager: &str, hint: &str| UpdateStrategy::ExternalManaged {
        manager: manager.into(),
        upgrade_hint: hint.into(),
    };
    if os == "linux" {
        let plg = PathBuf::from("/boot/config/plugins/hypha.plg");
        if exists(Path::new("/etc/unraid-version")) && exists(&plg) {
            return Ok(UpdateStrategy::UnraidPlugin {
                plg_path: plg,
                plugin_script: "/usr/local/emhttp/plugins/dynamix.plugin.manager/scripts/plugin"
                    .into(),
            });
        }
        if exists(Path::new("/.dockerenv"))
            || exists(Path::new("/run/.containerenv"))
            || exists(Path::new("/usr/local/bin/entrypoint.sh"))
                && exists(Path::new("/config/node.toml"))
        {
            return Ok(external("container", "Pull or import the new Hypha image and recreate the container with its existing configuration mount."));
        }
        if exe.starts_with("/usr/bin") || exe.starts_with("/usr/lib") {
            return Ok(external("system package manager", "Upgrade Hypha with the system package manager (apt upgrade hypha or dnf upgrade hypha)."));
        }
    } else if os == "macos" {
        if exe.starts_with("/opt/homebrew")
            || exe.starts_with("/usr/local/Cellar")
            || exe.starts_with("/usr/local/Caskroom")
        {
            return Ok(external("Homebrew", "Run brew upgrade hypha."));
        }
        if exe
            .components()
            .any(|c| c.as_os_str() == "AppTranslocation")
            || readonly(exe)
        {
            return Ok(UpdateStrategy::Blocked {
                reason: "app translocation or read-only volume".into(),
                action_hint: "Move Hypha.app to Applications and reopen it.".into(),
            });
        }
    }
    if readonly(exe) {
        return Ok(UpdateStrategy::Blocked {
            reason: "read-only installation volume".into(),
            action_hint: "Install the new release on a writable volume.".into(),
        });
    }
    Ok(UpdateStrategy::SelfReplace {
        layout: InstallLayout::from_executable(exe, os, exists)?,
    })
}

pub fn target_key(os: &str, arch: &str, has_desktop: bool) -> Result<&'static str> {
    Ok(match (os, arch, has_desktop) {
        ("macos", "aarch64", _) => "macos-arm64",
        ("macos", "x86_64", _) => "macos-x64",
        ("windows", "x86_64", _) => "windows-x64",
        ("linux", "aarch64", true) => "linux-arm64-desktop",
        ("linux", "aarch64", false) => "linux-arm64-core",
        ("linux", "x86_64", true) => "linux-x64-desktop",
        ("linux", "x86_64", false) => "linux-x64-core",
        _ => bail!("unsupported update platform {os}/{arch}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t10_distribution_strategies_with_mock_platform() {
        let linux = Path::new("/usr/local/bin/hyphactl");
        let unraid = detect_with(
            linux,
            "linux",
            |p| {
                [
                    Path::new("/etc/unraid-version"),
                    Path::new("/boot/config/plugins/hypha.plg"),
                ]
                .contains(&p)
            },
            |_| false,
        )
        .unwrap();
        assert!(matches!(unraid, UpdateStrategy::UnraidPlugin { .. }));
        let container =
            detect_with(linux, "linux", |p| p == Path::new("/.dockerenv"), |_| false).unwrap();
        assert!(matches!(container, UpdateStrategy::ExternalManaged { .. }));
        let translocated = detect_with(
            Path::new("/private/AppTranslocation/foo/Hypha.app/Contents/MacOS/Hypha"),
            "macos",
            |_| false,
            |_| false,
        )
        .unwrap();
        assert!(matches!(translocated, UpdateStrategy::Blocked { .. }));
    }
}
