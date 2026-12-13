use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{anyhow, Context, Result};

pub struct ServiceInstallParams {
    pub hyphad_bin: PathBuf,
    pub config_path: PathBuf,
    pub socket_path: PathBuf,
    pub api_listen: Option<SocketAddr>,
    pub dns_listen: Option<SocketAddr>,
    pub dns_domain: String,
}

/// Resolves the `hyphad` executable path (sibling of current `hypha` binary by default).
pub fn resolve_hyphad_path(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    let exe = std::env::current_exe().context("cannot determine current executable path")?;
    let bin_name = if cfg!(windows) {
        "hyphad.exe"
    } else {
        "hyphad"
    };
    if let Some(dir) = exe.parent() {
        let sibling = dir.join(bin_name);
        if sibling.exists() {
            return Ok(sibling);
        }
    }
    Ok(PathBuf::from(bin_name))
}

fn build_daemon_args(p: &ServiceInstallParams) -> Vec<String> {
    let mut args = vec![
        "--config".into(),
        p.config_path.display().to_string(),
        "--socket".into(),
        p.socket_path.display().to_string(),
    ];
    if let Some(api) = p.api_listen {
        args.push("--api-listen".into());
        args.push(api.to_string());
    }
    if let Some(dns) = p.dns_listen {
        args.push("--dns-listen".into());
        args.push(dns.to_string());
    }
    args
}

#[cfg(target_os = "macos")]
const MACOS_PLIST_PATH: &str = "/Library/LaunchDaemons/io.hypha.daemon.plist";

#[cfg(target_os = "macos")]
pub fn install_service(params: &ServiceInstallParams) -> Result<()> {
    // Install `hyphad` into `/usr/local/bin/hyphad` so macOS TCC never blocks launchd
    // when the user launches `Hypha.app` from ~/Downloads, ~/Desktop, or ~/Documents.
    let installed_bin = PathBuf::from("/usr/local/bin/hyphad");
    std::fs::create_dir_all("/usr/local/bin")
        .context("failed to create /usr/local/bin (run with administrator privileges)")?;
    if params.hyphad_bin != installed_bin && params.hyphad_bin.exists() {
        let _ = Command::new("launchctl")
            .args(["bootout", "system", MACOS_PLIST_PATH])
            .output();
        std::fs::copy(&params.hyphad_bin, &installed_bin).with_context(|| {
            format!(
                "failed to copy {} to {}",
                params.hyphad_bin.display(),
                installed_bin.display()
            )
        })?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&installed_bin, std::fs::Permissions::from_mode(0o755));
    }
    let daemon_bin = if installed_bin.exists() {
        installed_bin
    } else {
        params.hyphad_bin.clone()
    };

    let args = build_daemon_args(params);
    let xml_escape = |value: &str| {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut prog_args = format!(
        "        <string>{}</string>\n",
        xml_escape(&daemon_bin.to_string_lossy())
    );
    for a in &args {
        prog_args.push_str(&format!("        <string>{}</string>\n", xml_escape(a)));
    }

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.hypha.daemon</string>
    <key>ProgramArguments</key>
    <array>
{prog_args}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/hypha.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/hypha.log</string>
</dict>
</plist>
"#
    );

    // Unload previous daemon if present
    let _ = Command::new("launchctl")
        .args(["bootout", "system", MACOS_PLIST_PATH])
        .output();

    std::fs::write(MACOS_PLIST_PATH, plist).with_context(|| {
        format!("failed to write {MACOS_PLIST_PATH} (run with `sudo hypha service install`)")
    })?;

    let status = Command::new("launchctl")
        .args(["bootstrap", "system", MACOS_PLIST_PATH])
        .status()
        .context("failed to execute launchctl")?;
    if !status.success() {
        // Fallback for older macOS launchctl syntax
        let fallback = Command::new("launchctl")
            .args(["load", "-w", MACOS_PLIST_PATH])
            .status()
            .context("failed to execute launchctl load")?;
        if !fallback.success() {
            return Err(anyhow!(
                "launchctl failed to load {MACOS_PLIST_PATH}; check `/var/log/hypha.log`"
            ));
        }
    }

    // Auto-configure macOS Split DNS via `/etc/resolver/<dns_domain>` (zero impact on other domains)
    if let Some(dns_addr) = params.dns_listen {
        let domain = params.dns_domain.trim().trim_matches('.').to_lowercase();
        if !domain.is_empty() {
            let resolver_file = format!("/etc/resolver/{domain}");
            let _ = std::fs::create_dir_all("/etc/resolver");
            let content = format!(
                "# Managed by Hypha Mesh VPN\nnameserver {}\nport {}\n",
                dns_addr.ip(),
                dns_addr.port()
            );
            match std::fs::write(&resolver_file, content) {
                Ok(()) => println!(
                    "  MagicDNS : *.{domain} -> {} (via {resolver_file})",
                    dns_addr
                ),
                Err(error) => {
                    eprintln!("MagicDNS resolver setup failed at {resolver_file}: {error}")
                }
            }
        }
    }

    println!("Installed and started macOS LaunchDaemon: {MACOS_PLIST_PATH}");
    println!("  Binary : {}", daemon_bin.display());
    println!("  Config : {}", params.config_path.display());
    println!("  Socket : {}", params.socket_path.display());
    println!("  Logs   : /var/log/hypha.log");
    println!("\nYou can now launch `hypha-tray` (or Hypha.app) as a normal user without sudo!");
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn uninstall_service() -> Result<()> {
    let _ = Command::new("launchctl")
        .args(["bootout", "system", MACOS_PLIST_PATH])
        .output();
    if Path::new(MACOS_PLIST_PATH).exists() {
        std::fs::remove_file(MACOS_PLIST_PATH).with_context(|| {
            format!("failed to remove {MACOS_PLIST_PATH} (run with `sudo hypha service uninstall`)")
        })?;
    }
    // Clean up any Hypha-managed `/etc/resolver/*` Split DNS files
    if let Ok(entries) = std::fs::read_dir("/etc/resolver") {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(text) = std::fs::read_to_string(&p) {
                if text.contains("# Managed by Hypha Mesh VPN") {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
    println!("Uninstalled macOS LaunchDaemon: {MACOS_PLIST_PATH}");
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn service_status() -> Result<()> {
    let out = Command::new("launchctl")
        .args(["print", "system/io.hypha.daemon"])
        .output()
        .context("failed to invoke launchctl")?;
    if out.status.success() {
        println!("Hypha macOS LaunchDaemon (io.hypha.daemon) is INSTALLED and LOADED.");
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("state =") || trimmed.starts_with("pid =") {
                println!("  {trimmed}");
            }
        }
    } else {
        println!("Hypha macOS LaunchDaemon (io.hypha.daemon) is NOT running.");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
const LINUX_UNIT_PATH: &str = "/etc/systemd/system/hypha.service";

#[cfg(target_os = "linux")]
pub fn install_service(params: &ServiceInstallParams) -> Result<()> {
    let exec = std::iter::once(params.hyphad_bin.display().to_string())
        .chain(build_daemon_args(params))
        .map(|arg| {
            format!(
                "\"{}\"",
                arg.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('%', "%%")
                    .replace('\n', "\\n")
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    let unit = format!(
        r#"[Unit]
Description=Hypha Decentralized Mesh VPN Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=:{exec}
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"#
    );

    std::fs::write(LINUX_UNIT_PATH, unit).with_context(|| {
        format!("failed to write {LINUX_UNIT_PATH} (run with `sudo hypha service install`)")
    })?;
    let reload = Command::new("systemctl").arg("daemon-reload").status()?;
    anyhow::ensure!(reload.success(), "systemctl daemon-reload failed");
    let status = Command::new("systemctl")
        .args(["enable", "hypha.service"])
        .status()
        .context("failed to run systemctl")?;
    if !status.success() {
        return Err(anyhow!("systemctl enable hypha.service failed"));
    }
    let start = Command::new("systemctl")
        .args(["restart", "hypha.service"])
        .status()?;
    anyhow::ensure!(start.success(), "systemctl restart hypha.service failed");
    println!("Installed and started systemd service: {LINUX_UNIT_PATH}");
    if let Some(dns) = params.dns_listen {
        println!("  MagicDNS : *.{} -> {dns}", params.dns_domain);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn uninstall_service() -> Result<()> {
    let _ = Command::new("systemctl")
        .args(["disable", "--now", "hypha.service"])
        .status();
    if Path::new(LINUX_UNIT_PATH).exists() {
        std::fs::remove_file(LINUX_UNIT_PATH)?;
    }
    let _ = Command::new("systemctl").arg("daemon-reload").status();
    println!("Uninstalled systemd service: {LINUX_UNIT_PATH}");
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn service_status() -> Result<()> {
    let _ = Command::new("systemctl")
        .args(["status", "--no-pager", "hypha.service"])
        .status();
    Ok(())
}

#[cfg(target_os = "windows")]
const WIN_TASK_NAME: &str = "HyphaDaemon";

#[cfg(target_os = "windows")]
pub fn install_service(params: &ServiceInstallParams) -> Result<()> {
    let mut daemon_args = build_daemon_args(params);
    let log = params.config_path.with_file_name("hyphad.log");
    daemon_args.extend(["--log-file".to_owned(), log.display().to_string()]);
    let args = daemon_args
        .into_iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let tr = format!("\"{}\" {}", params.hyphad_bin.display(), args);

    let _ = Command::new("schtasks")
        .args(["/End", "/TN", WIN_TASK_NAME])
        .output();

    let status = Command::new("schtasks")
        .args([
            "/Create",
            "/F",
            "/SC",
            "ONSTART",
            "/RU",
            "SYSTEM",
            "/RL",
            "HIGHEST",
            "/TN",
            WIN_TASK_NAME,
            "/TR",
            &tr,
        ])
        .status()
        .context("failed to run schtasks (run PowerShell as Administrator)")?;
    if !status.success() {
        return Err(anyhow!(
            "failed to register Windows background task '{WIN_TASK_NAME}' (run as Administrator)"
        ));
    }

    let start = Command::new("schtasks")
        .args(["/Run", "/TN", WIN_TASK_NAME])
        .status()?;
    anyhow::ensure!(
        start.success(),
        "failed to start Windows background task '{WIN_TASK_NAME}'"
    );

    // Auto-configure Windows NRPT Split DNS rule for `.<dns_domain>` -> local MagicDNS IP (port 53)
    if let Some(dns_addr) = params.dns_listen {
        let domain = params.dns_domain.trim().trim_matches('.').to_lowercase();
        if !domain.is_empty() && dns_addr.port() == 53 {
            let ps = format!(
                "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'Hypha MagicDNS' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
                 Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers '{}' -Comment 'Hypha MagicDNS' -ErrorAction Stop",
                dns_addr.ip()
            );
            let result = Command::new("powershell")
                .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
                .status();
            if result.is_ok_and(|status| status.success()) {
                println!(
                    "  MagicDNS : *.{domain} -> {} (Windows NRPT)",
                    dns_addr.ip()
                );
            } else {
                eprintln!("MagicDNS resolver setup failed for *.{domain} (Windows NRPT)");
            }
        }
    }

    println!("Installed and started Windows SYSTEM background service '{WIN_TASK_NAME}'!");
    println!("  Binary : {}", params.hyphad_bin.display());
    println!("  Config : {}", params.config_path.display());
    println!("  Socket : {}", params.socket_path.display());
    println!("\nYou can now double-click `hypha-tray.exe` as a normal user (no UAC / no console window)!");
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn uninstall_service() -> Result<()> {
    let _ = Command::new("schtasks")
        .args(["/End", "/TN", WIN_TASK_NAME])
        .output();
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", "hyphad.exe"])
        .output();
    let _ = Command::new("powershell")
        .args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Hypha MagicDNS' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue",
        ])
        .output();
    let status = Command::new("schtasks")
        .args(["/Delete", "/F", "/TN", WIN_TASK_NAME])
        .status()
        .context("failed to delete scheduled task")?;
    if !status.success() {
        return Err(anyhow!("failed to remove '{WIN_TASK_NAME}'"));
    }
    println!("Uninstalled Windows background service '{WIN_TASK_NAME}'.");
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn service_status() -> Result<()> {
    let _ = Command::new("schtasks")
        .args(["/Query", "/TN", WIN_TASK_NAME, "/V", "/FO", "LIST"])
        .status();
    Ok(())
}
