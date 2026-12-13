use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{anyhow, Context, Result};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Locates a bundled sibling binary (e.g. `hypha` or `hyphad`) next to `hypha-tray`.
pub fn find_sibling_binary(base_name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let file_name = if cfg!(windows) {
        format!("{base_name}.exe")
    } else {
        base_name.to_string()
    };
    let candidate = dir.join(&file_name);
    if candidate.exists() {
        return Some(candidate);
    }
    #[cfg(unix)]
    {
        let usr_local = PathBuf::from("/usr/local/bin").join(&file_name);
        if usr_local.exists() {
            return Some(usr_local);
        }
    }
    None
}

/// Copies UTF-8 text into the OS clipboard without extra native C dependencies.
pub fn copy_to_clipboard(text: &str) {
    #[cfg(target_os = "macos")]
    {
        if let Ok(mut child) = Command::new("pbcopy").stdin(Stdio::piped()).spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(mut child) = Command::new("cmd")
            .args(["/C", "clip"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }

    #[cfg(target_os = "linux")]
    {
        for (bin, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            if let Ok(mut child) = Command::new(bin).args(args).stdin(Stdio::piped()).spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().map(|s| s.success()).unwrap_or(false) {
                    break;
                }
            }
        }
    }
}

/// Opens a URL in the user's default web browser.
pub fn open_url(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

/// Opens a directory in macOS Finder / Windows Explorer / Linux file manager.
pub fn open_folder(path: &Path) {
    let _ = std::fs::create_dir_all(path);

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(path).spawn();
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("explorer").arg(path).spawn();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(path).spawn();
    }
}

/// Shows a subtle native OS notification (best-effort, non-blocking).
pub fn notify(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let escaped_title = title.replace('\\', "\\\\").replace('"', "\\\"");
        let escaped_body = body.replace('\\', "\\\\").replace('"', "\\\"");
        let script =
            format!("display notification \"{escaped_body}\" with title \"{escaped_title}\"");
        let _ = Command::new("osascript").args(["-e", &script]).spawn();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("notify-send").args([title, body]).spawn();
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", "Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show($env:HYPHA_NOTICE_BODY, $env:HYPHA_NOTICE_TITLE)"])
            .env("HYPHA_NOTICE_TITLE", title)
            .env("HYPHA_NOTICE_BODY", body)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

/// Shows a native confirmation dialog asking whether to auto-install and start the Hypha service.
pub fn prompt_confirm_bootstrap() -> bool {
    #[cfg(target_os = "macos")]
    {
        let script = r#"display dialog "Hypha 后台网络服务尚未启用。\n\n是否现在自动安装系统服务并连接？（仅需授权一次，之后开机静默运行）" with title "Hypha Mesh VPN" buttons {"稍后", "立即安装并连接"} default button "立即安装并连接""#;
        Command::new("osascript")
            .args(["-e", script])
            .output()
            .map(|o| {
                o.status.success() && String::from_utf8_lossy(&o.stdout).contains("立即安装并连接")
            })
            .unwrap_or(false)
    }

    #[cfg(target_os = "windows")]
    {
        let ps = r#"Add-Type -AssemblyName PresentationFramework; $r = [System.Windows.MessageBox]::Show("Hypha 后台网络服务尚未启用。`n`n是否现在自动安装系统服务并连接？（仅需 UAC 授权一次，之后开机静默运行）", "Hypha Mesh VPN", "YesNo", "Question"); if ($r -eq "Yes") { Write-Output "YES" }"#;
        Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("YES"))
            .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    {
        false
    }
}

/// Prompts the user for a `hypha1_...` invite token using a native OS input dialog.
pub fn prompt_invite_token() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"text returned of (display dialog "请粘贴 Mesh 邀请码（hypha1_… 或 hypha2_…）以加入网络：" with title "加入 Hypha Mesh" default answer "" buttons {"取消", "加入网络"} default button "加入网络")"#;
        let out = Command::new("osascript")
            .args(["-e", script])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    #[cfg(target_os = "windows")]
    {
        let ps = r#"Add-Type -AssemblyName Microsoft.VisualBasic; $v = [Microsoft.VisualBasic.Interaction]::InputBox("请粘贴 Mesh 邀请码（hypha1_… 或 hypha2_…）以加入网络：", "加入 Hypha Mesh", ""); if ($v) { Write-Output $v }"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    #[cfg(target_os = "linux")]
    {
        None
    }
}

/// Joins from the tray and saves the node configuration as the current user.
pub fn run_join_token(config_path: &Path, socket_path: &Path, raw_input: &str) -> Result<()> {
    let token = raw_input
        .split_whitespace()
        .find(|word| {
            word.starts_with(hypha_protocol::INVITE_PREFIX)
                || word.starts_with(hypha_protocol::TCP_INVITE_PREFIX)
        })
        .unwrap_or_else(|| raw_input.trim());
    let invite = hypha_protocol::InviteToken::from_token_string(token)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut config = runtime.block_on(hypha_client::join_network(
        &invite,
        "0.0.0.0:0".parse()?,
        None,
        Vec::new(),
    ))?;
    config.control_socket = Some(socket_path.to_owned());
    config.accept_routes = true;
    config.save(config_path)
}

/// One-click elevated service installation (Tailscale-style single OS permission prompt).
/// Copies/registers `hyphad` as a persistent OS background service and starts it immediately.
pub fn install_service_elevated(
    hypha_bin: &Path,
    hyphad_bin: &Path,
    config_path: &Path,
    socket_path: &Path,
) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let q = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "'\\''"));
        let shell_cmd = format!(
            "{} --config {} --socket {} service install --hyphad {}",
            q(hypha_bin),
            q(config_path),
            q(socket_path),
            q(hyphad_bin),
        );
        let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!("do shell script \"{escaped}\" with administrator privileges");
        let out = Command::new("osascript")
            .args(["-e", &script])
            .output()
            .context("failed to invoke macOS authorization dialog")?;
        if !out.status.success() {
            return Err(anyhow!("{}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
        let args = format!(
            "--config \"{}\" --socket \"{}\" service install --hyphad \"{}\"",
            config_path.display(),
            socket_path.display(),
            hyphad_bin.display()
        );
        let ps = format!(
            "$p = Start-Process -FilePath {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList {}; exit $p.ExitCode",
            q(&hypha_bin.display().to_string()), q(&args)
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("failed to trigger Windows UAC elevation")?;
        if !out.status.success() {
            return Err(anyhow!(
                "UAC 授权取消或服务安装失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let out = Command::new("pkexec")
            .args([
                &hypha_bin.display().to_string(),
                "--config",
                &config_path.display().to_string(),
                "--socket",
                &socket_path.display().to_string(),
                "service",
                "install",
                "--hyphad",
                &hyphad_bin.display().to_string(),
            ])
            .output()
            .context("failed to invoke pkexec")?;
        if !out.status.success() {
            return Err(anyhow!("{}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn macos_launch_agent_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join("Library/LaunchAgents/io.hypha.tray.plist"))
}

/// Checks whether the Hypha tray icon is configured to launch automatically at user login.
pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos_launch_agent_path()
            .map(|p| p.exists())
            .unwrap_or(false)
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "HyphaTray",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    {
        dirs::config_dir()
            .map(|d| d.join("autostart/hypha-tray.desktop").exists())
            .unwrap_or(false)
    }
}

/// Enables or disables automatic login startup for the tray UI (no admin privileges needed).
pub fn set_autostart(enabled: bool) -> Result<()> {
    let exe = std::env::current_exe().context("cannot determine hypha-tray executable path")?;

    #[cfg(target_os = "macos")]
    {
        let Some(plist_path) = macos_launch_agent_path() else {
            return Ok(());
        };
        if enabled {
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.hypha.tray</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#,
                exe.display()
            );
            std::fs::write(&plist_path, plist)?;
        } else if plist_path.exists() {
            let _ = std::fs::remove_file(&plist_path);
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        if enabled {
            let val = format!("\"{}\"", exe.display());
            let _ = Command::new("reg")
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "HyphaTray",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &val,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        } else {
            let _ = Command::new("reg")
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "HyphaTray",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(dir) = dirs::config_dir() {
            let desktop_path = dir.join("autostart/hypha-tray.desktop");
            if enabled {
                let _ = std::fs::create_dir_all(dir.join("autostart"));
                let content = format!(
                    "[Desktop Entry]\nType=Application\nName=Hypha Mesh VPN\nExec={}\nX-GNOME-Autostart-enabled=true\n",
                    exe.display()
                );
                let _ = std::fs::write(desktop_path, content);
            } else if desktop_path.exists() {
                let _ = std::fs::remove_file(desktop_path);
            }
        }
        Ok(())
    }
}
