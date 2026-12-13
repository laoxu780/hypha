use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{anyhow, Context, Result};

#[cfg(target_os = "macos")]
pub fn configure_dns(params: &ServiceInstallParams) -> Result<()> {
    let domain = hypha_config::normalize_dns_domain(&params.dns_domain)?;
    reconcile_resolvers(
        Path::new("/etc/resolver"),
        params.dns_listen.map(|address| (domain.as_str(), address)),
    )
}

#[cfg(target_os = "macos")]
fn reconcile_resolvers(dir: &std::path::Path, target: Option<(&str, SocketAddr)>) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    const MARKER: &str = "# Managed by Hypha Mesh VPN";
    let managed = |text: &str| text.lines().next() == Some(MARKER);
    if let Some((domain, address)) = target {
        std::fs::create_dir_all(dir)?;
        let destination = dir.join(domain);
        match std::fs::symlink_metadata(&destination) {
            Ok(metadata) => anyhow::ensure!(
                metadata.is_file() && managed(&std::fs::read_to_string(&destination)?),
                "user resolver already exists at {}",
                destination.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
        writeln!(
            temporary,
            "{MARKER}\nnameserver {}\nport {}",
            address.ip(),
            address.port()
        )?;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
        temporary.as_file().sync_all()?;
        temporary.persist(destination)?;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        if Some(entry.file_name().as_os_str())
            == target.map(|(domain, _)| std::ffi::OsStr::new(domain))
        {
            continue;
        }
        if entry.file_type()?.is_file()
            && std::fs::read_to_string(entry.path()).is_ok_and(|text| managed(&text))
        {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn configure_dns(_: &ServiceInstallParams) -> Result<()> {
    Ok(())
}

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
    reconcile_resolvers(Path::new("/etc/resolver"), None)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_scheduler_uses_distinct_unicode_action_fields_and_updates_before_stopping() {
        assert_eq!(
            quote_windows_argument(r"C:\目录 with spaces\"),
            r#""C:\目录 with spaces\\""#
        );
        assert_eq!(quote_windows_argument(r#"x\"y"#), r#""x\\\"y""#);
        let script = WINDOWS_REGISTER_TASK;
        assert!(script.contains("$exec.Path = $env:HYPHA_TASK_EXECUTABLE"));
        assert!(script.contains("$exec.Arguments = $env:HYPHA_TASK_ARGUMENTS"));
        assert!(
            script.find("$folder.RegisterTaskDefinition").unwrap()
                < script.find("$replacement.Stop").unwrap()
        );
        assert!(script.contains("$folder.RegisterTask($name, $oldXml"));
        assert!(script.contains("$folder.DeleteTask($name, 0)"));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_dns_switch_preserves_user_resolvers_and_previous_suffix_on_failure() {
        use std::fs;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let loopback = "127.0.0.1:15353".parse().unwrap();
        reconcile_resolvers(dir, Some(("old.test", loopback))).unwrap();
        fs::write(dir.join("user.test"), "nameserver 192.0.2.1\n").unwrap();
        std::os::unix::fs::symlink(dir.join("old.test"), dir.join("alias.test")).unwrap();
        assert!(reconcile_resolvers(dir, Some(("user.test", loopback))).is_err());
        assert!(dir.join("old.test").is_file());
        reconcile_resolvers(dir, Some(("new.test", loopback))).unwrap();
        assert!(!dir.join("old.test").exists());
        assert!(dir.join("alias.test").is_symlink());
        assert_eq!(
            fs::read_to_string(dir.join("user.test")).unwrap(),
            "nameserver 192.0.2.1\n"
        );
        reconcile_resolvers(dir, Some(("old.test", loopback))).unwrap();
        assert!(!dir.join("new.test").exists());
        assert!(dir.join("old.test").exists());
    }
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

#[cfg(any(windows, test))]
fn quote_windows_argument(arg: &str) -> String {
    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        quoted.extend(std::iter::repeat_n(
            '\\',
            if ch == '"' {
                backslashes * 2 + 1
            } else {
                backslashes
            },
        ));
        backslashes = 0;
        quoted.push(ch);
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

// Register through the Task Scheduler COM API. An update validates the replacement
// before stopping any running instance. Retain the old XML and running state for rollback.
#[cfg(any(windows, test))]
const WINDOWS_REGISTER_TASK: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new()
$scheduler = New-Object -ComObject 'Schedule.Service'
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
$name = $env:HYPHA_TASK_NAME
$previous = $null
try { $previous = $folder.GetTask($name) } catch {
    if ($_.Exception.HResult -ne -2147024894 -and $_.Exception.InnerException.HResult -ne -2147024894) { throw }
}
$oldXml = $null
$oldRunning = $false
if ($null -ne $previous) {
    $oldXml = $previous.Xml
    $oldRunning = $previous.GetInstances(0).Count -gt 0
}
$task = $scheduler.NewTask(0)
$task.Principal.UserId = 'SYSTEM'
$task.Principal.LogonType = 5
$task.Principal.RunLevel = 1
$task.Settings.ExecutionTimeLimit = 'PT0S'
$task.Settings.DisallowStartIfOnBatteries = $false
$task.Settings.StopIfGoingOnBatteries = $false
$null = $task.Triggers.Create(8)
$exec = $task.Actions.Create(0)
$exec.Path = $env:HYPHA_TASK_EXECUTABLE
$exec.Arguments = $env:HYPHA_TASK_ARGUMENTS
# TASK_CREATE_OR_UPDATE | TASK_IGNORE_REGISTRATION_TRIGGERS
$replacement = $folder.RegisterTaskDefinition($name, $task, 38, 'SYSTEM', $null, 5, $null)
try {
    $replacement.Stop(0)
    for ($i = 0; $replacement.GetInstances(0).Count -gt 0; $i++) {
        if ($i -ge 50) { throw 'Previous task instance did not stop' }
        Start-Sleep -Milliseconds 100
    }
    $null = $replacement.Run($null)
} catch {
    $failure = $_
    try {
        if ($null -ne $oldXml) {
            $restored = $folder.RegisterTask($name, $oldXml, 38, 'SYSTEM', $null, 5, $null)
            if ($oldRunning -and $restored.GetInstances(0).Count -eq 0) { $null = $restored.Run($null) }
        } else {
            $folder.DeleteTask($name, 0)
        }
    } catch { throw "Task replacement failed: $failure. Task restoration failed: $_" }
    throw $failure
}
"#;

#[cfg(target_os = "windows")]
pub fn install_service(params: &ServiceInstallParams) -> Result<()> {
    let mut daemon_args = build_daemon_args(params);
    let log = params.config_path.with_file_name("hyphad.log");
    daemon_args.extend(["--log-file".to_owned(), log.display().to_string()]);
    let args = daemon_args
        .iter()
        .map(|arg| quote_windows_argument(arg))
        .collect::<Vec<_>>()
        .join(" ");
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_REGISTER_TASK,
        ])
        .env("HYPHA_TASK_NAME", WIN_TASK_NAME)
        .env("HYPHA_TASK_EXECUTABLE", &params.hyphad_bin)
        .env("HYPHA_TASK_ARGUMENTS", args)
        .output()
        .context("could not run Windows Task Scheduler registration")?;
    anyhow::ensure!(
        output.status.success(),
        "Windows Task Scheduler registration failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );

    println!("Installed and started Windows SYSTEM background service '{WIN_TASK_NAME}'!");
    println!("  Binary : {}", params.hyphad_bin.display());
    println!("  Config : {}", params.config_path.display());
    println!("  Socket : {}", params.socket_path.display());
    println!("\nYou can now double-click `hypha-tray.exe` as a normal user (no UAC / no console window)!");
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn configure_dns(params: &ServiceInstallParams) -> Result<()> {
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

    Ok(())
}

#[cfg(target_os = "windows")]
pub fn uninstall_service() -> Result<()> {
    let _ = Command::new("schtasks")
        .args(["/End", "/TN", WIN_TASK_NAME])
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
