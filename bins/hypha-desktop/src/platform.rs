use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Locates a bundled helper next to the desktop executable.
pub fn find_sibling_binary(file_name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join(file_name);
    if candidate.is_file() {
        return Some(candidate);
    }
    #[cfg(unix)]
    {
        let usr_local = PathBuf::from("/usr/local/bin").join(file_name);
        if usr_local.is_file() {
            return Some(usr_local);
        }
    }
    None
}

/// Opens a directory in macOS Finder / Windows Explorer / Linux file manager.
pub fn open_folder(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;

    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg(path).spawn()?;
    }

    #[cfg(target_os = "windows")]
    {
        Command::new("explorer").arg(path).spawn()?;
    }

    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open").arg(path).spawn()?;
    }
    Ok(())
}

/// Elevate only the offline installer after downloading the raw archive.
pub fn install_staged_update(
    cli: &Path,
    staged: &Path,
    paths: &crate::desktop::Paths,
    channel: hypha_updater::manifest::Channel,
    expected_seq: u64,
) -> Result<()> {
    let channel = match channel {
        hypha_updater::manifest::Channel::Stable => "stable",
        hypha_updater::manifest::Channel::Beta => "beta",
    };
    run_elevated(
        cli,
        &[
            "update",
            "install-staged",
            "--staged-dir",
            staged.to_str().context("无效的更新缓存路径")?,
            "--expected-seq",
            &expected_seq.to_string(),
            "--channel",
            channel,
            "--config",
            paths.config.to_str().context("无效的节点配置路径")?,
            "--socket",
            paths.socket().to_str().context("无效的后台连接路径")?,
        ],
    )
}

pub fn relaunch_updated(
    layout: &hypha_updater::strategy::InstallLayout,
    paths: &crate::desktop::Paths,
) -> Result<()> {
    use hypha_updater::strategy::InstallLayout;
    let mut cmd = match layout {
        InstallLayout::MacosAppBundle { app_dir } => {
            let mut command = Command::new("/usr/bin/open");
            command.arg("-n").arg(app_dir).arg("--args");
            command
        }
        InstallLayout::BinaryDir { .. } => {
            Command::new(layout.desktop_path().context("未找到更新后的桌面程序")?)
        }
    };
    cmd.arg("--open").arg("--config").arg(&paths.config);
    if let Some(socket) = &paths.explicit_socket {
        cmd.arg("--socket").arg(socket);
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.spawn().context("无法启动更新后的 Hypha")?;
    Ok(())
}

pub fn open_release_notes(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    Command::new("/usr/bin/open").arg(url).spawn()?;
    #[cfg(target_os = "linux")]
    Command::new("xdg-open").arg(url).spawn()?;
    #[cfg(windows)]
    Command::new("explorer.exe").arg(url).spawn()?;
    Ok(())
}

/// Shows a subtle native OS notification (best-effort, non-blocking).
pub fn notify(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run";
        let _ = Command::new("osascript")
            .args(["-e", script, "--", title, body])
            .spawn();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("notify-send").args([title, body]).spawn();
    }

    #[cfg(target_os = "windows")]
    {
        let script = r#"
            [Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime] > $null
            [Windows.UI.Notifications.ToastNotification,Windows.UI.Notifications,ContentType=WindowsRuntime] > $null
            $xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent('ToastText02')
            $text = $xml.GetElementsByTagName('text')
            $text.Item(0).AppendChild($xml.CreateTextNode($env:HYPHA_NOTICE_TITLE)) > $null
            $text.Item(1).AppendChild($xml.CreateTextNode($env:HYPHA_NOTICE_BODY)) > $null
            $toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
            $appId = 'Hypha.MeshVPN.Desktop'
            $registration = "HKCU:\Software\Classes\AppUserModelId\$appId"
            if (!(Test-Path -LiteralPath $registration)) { New-Item -Path $registration -Force > $null }
            New-ItemProperty -LiteralPath $registration -Name 'DisplayName' -Value 'Hypha' -PropertyType String -Force > $null
            [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
        "#;
        let _ = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                script,
            ])
            .env("HYPHA_NOTICE_TITLE", title)
            .env("HYPHA_NOTICE_BODY", body)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

#[derive(Clone, Copy)]
pub enum InstallMode {
    Upgrade,
    Pending,
    Recover,
}

/// One-click elevated service installation (Tailscale-style single OS permission prompt).
/// Copies/registers `hyphad` as a persistent OS background service and starts it immediately.
pub fn install_service_elevated(
    hypha_bin: &Path,
    hyphad_bin: &Path,
    config_path: &Path,
    socket_path: &Path,
    mode: InstallMode,
) -> Result<()> {
    let flags = match mode {
        InstallMode::Upgrade => "",
        InstallMode::Pending => "--activate-pending",
        InstallMode::Recover => "--recover",
    };
    #[cfg(target_os = "macos")]
    {
        let q = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', "'\\''"));
        let shell_cmd = format!(
            "{} --config {} --socket {} service install {flags} --hyphad {}",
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
            .context("无法唤起 macOS 管理员授权窗口")?;
        if !out.status.success() {
            return Err(authorization_error(&out, "管理员授权操作失败", None));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let result_file = tempfile::NamedTempFile::new()?;
        let q = |s: &str| format!("'{}'", s.replace('\'', "''"));
        let args = format!(
            "--config \"{}\" --socket \"{}\" service install {flags} --hyphad \"{}\" --activation-error-file \"{}\"",
            config_path.display(),
            socket_path.display(),
            hyphad_bin.display(),
            result_file.path().display(),
        );
        let ps = format!(
            "$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList {}; exit $p.ExitCode",
            q(&hypha_bin.display().to_string()), q(&args)
        );
        let out = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("无法唤起 Windows 管理员授权窗口")?;
        if !out.status.success() {
            let detail = std::fs::read_to_string(result_file.path()).unwrap_or_default();
            return Err(authorization_error(&out, "后台服务安装失败", Some(detail)));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let mut command = Command::new("pkexec");
        command.args([
            &hypha_bin.display().to_string(),
            "--config",
            &config_path.display().to_string(),
            "--socket",
            &socket_path.display().to_string(),
            "service",
            "install",
            "--hyphad",
            &hyphad_bin.display().to_string(),
        ]);
        if !flags.is_empty() {
            command.arg(flags);
        }
        let out = command
            .output()
            .context("无法通过 pkexec 唤起管理员授权窗口")?;
        if !out.status.success() {
            return Err(anyhow!(
                "系统授权已取消或服务启动失败（{}）{}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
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
            .map(|d| d.join("autostart/hypha.desktop").exists())
            .unwrap_or(false)
    }
}

/// Enables or disables automatic login startup for the tray UI (no admin privileges needed).
pub fn set_autostart(enabled: bool) -> Result<()> {
    let exe = std::env::current_exe().context("无法确定 Hypha 桌面程序的路径")?;

    #[cfg(target_os = "macos")]
    {
        let Some(plist_path) = macos_launch_agent_path() else {
            return Ok(());
        };
        if enabled {
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let executable = exe
                .to_string_lossy()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.hypha.tray</string>
    <key>ProgramArguments</key>
    <array>
        <string>{executable}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#,
            );
            std::fs::write(&plist_path, plist)?;
        } else if plist_path.exists() {
            std::fs::remove_file(&plist_path)?;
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
            let desktop_path = dir.join("autostart/hypha.desktop");
            if enabled {
                std::fs::create_dir_all(dir.join("autostart"))?;
                let executable = exe
                    .to_string_lossy()
                    .replace('\\', "\\\\\\\\")
                    .replace('"', "\\\\\"")
                    .replace('`', "\\\\`")
                    .replace('$', "\\\\$")
                    .replace('%', "%%");
                let content = format!(
                    "[Desktop Entry]\nType=Application\nName=Hypha Mesh VPN\nExec=\"{executable}\"\nX-GNOME-Autostart-enabled=true\n",
                );
                std::fs::write(desktop_path, content)?;
            } else if desktop_path.exists() {
                std::fs::remove_file(desktop_path)?;
            }
        }
        Ok(())
    }
}

pub fn portable_macos_location() -> bool {
    cfg!(target_os = "macos")
        && std::env::current_exe().is_ok_and(|path| {
            path.to_string_lossy().contains("/AppTranslocation/")
                || dirs::download_dir().is_some_and(|directory| path.starts_with(directory))
        })
}

pub fn uninstall_service_elevated(paths: &crate::desktop::Paths) -> Result<()> {
    let cli =
        find_sibling_binary(hypha_updater::cli_bin_name()).context("找不到 hyphactl 管理工具")?;
    let socket = paths.socket();
    let args = [
        "--config",
        paths.config.to_str().context("无效的配置路径")?,
        "--socket",
        socket.to_str().context("无效的控制路径")?,
        "service",
        "uninstall",
    ];
    run_elevated(&cli, &args)
}

#[cfg(target_os = "macos")]
pub fn install_cli_on_path() -> Result<()> {
    let cli =
        find_sibling_binary(hypha_updater::cli_bin_name()).context("找不到 hyphactl 管理工具")?;
    let dir = Path::new("/usr/local/bin");
    let target = dir.join(hypha_updater::cli_bin_name());
    if target.symlink_metadata().is_ok() {
        if target.canonicalize()? == cli.canonicalize()? {
            return Ok(());
        }
        return Err(anyhow!("{} 已被占用", target.display()));
    }
    run_elevated(Path::new("/bin/mkdir"), &["-p", "/usr/local/bin"])?;
    run_elevated(
        Path::new("/bin/ln"),
        &[
            "-s",
            cli.to_str().context("无效的管理工具路径")?,
            target.to_str().unwrap(),
        ],
    )
}

fn run_elevated(program: &Path, args: &[&str]) -> Result<()> {
    #[cfg(target_os = "macos")]
    let output = {
        let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
        let line = std::iter::once(program.to_str().context("无效的程序路径")?)
            .chain(args.iter().copied())
            .map(quote)
            .collect::<Vec<_>>()
            .join(" ");
        let line = line.replace('\\', "\\\\").replace('"', "\\\"");
        Command::new("osascript")
            .args([
                "-e",
                &format!("do shell script \"{line}\" with administrator privileges"),
            ])
            .output()?
    };
    #[cfg(target_os = "windows")]
    let output = {
        if args.starts_with(&["update", "install-staged"])
            && hypha_updater::is_windows_administrator()
        {
            Command::new(program)
                .args(args)
                .creation_flags(CREATE_NO_WINDOW)
                .output()?
        } else {
            let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
            let arguments = args
                .iter()
                .map(|arg| format!("\"{arg}\""))
                .collect::<Vec<_>>()
                .join(" ");
            let script = format!("$ErrorActionPreference = 'Stop'; $p = Start-Process -FilePath {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList {}; exit $p.ExitCode", quote(&program.to_string_lossy()), quote(&arguments));
            Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()?
        }
    };
    #[cfg(target_os = "linux")]
    let output = Command::new("pkexec").arg(program).args(args).output()?;
    if !output.status.success() {
        if args.starts_with(&["update", "install-staged"]) {
            match output.status.code() {
                Some(41) => return Err(anyhow!("更新失败，已自动恢复旧版本")),
                Some(42) => return Err(anyhow!("更新失败，需要管理员执行更新恢复")),
                _ => (),
            }
        }
        return Err(authorization_error(&output, "后台服务操作失败", None));
    }
    Ok(())
}

fn authorization_error(
    output: &std::process::Output,
    context: &str,
    details: Option<String>,
) -> anyhow::Error {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("user canceled")
        || lower.contains("user cancelled")
        || lower.contains("(-128)")
        || lower.contains("1223")
        || output.status.code() == Some(1223)
        || (cfg!(target_os = "linux") && output.status.code() == Some(126))
    {
        return anyhow!("已取消管理员授权，可稍后重试");
    }
    let details = details
        .filter(|detail| !detail.trim().is_empty())
        .unwrap_or_else(|| stderr.trim().to_owned());
    let details = localize_activation_detail(&details);
    if details.is_empty() {
        anyhow!("{context}（{}）", output.status)
    } else {
        anyhow!("{context} · {details}")
    }
}

fn localize_activation_detail(details: &str) -> String {
    [
        (
            "activation recovery failed; the backup and pending identity are available",
            "恢复失败，原配置备份和待启用身份已保留",
        ),
        (
            "restored the previous activation state; retry enabling the saved identity",
            "已恢复中断前的状态，请重新启用已保存的身份",
        ),
        (
            "no service activation needs recovery",
            "没有需要恢复的服务切换",
        ),
        (
            "pending identity is invalid; replace or discard it",
            "待启用身份无效，请替换或放弃",
        ),
        (
            "previous network and service restored; the new identity is pending",
            "旧网络与后台服务已恢复，新身份仍待启用",
        ),
        (
            "service did not become ready; the new identity is pending",
            "后台服务未就绪，新身份已保存",
        ),
        (
            "timed out waiting for the matching tunnel; inspect the daemon log",
            "等待匹配网络的隧道就绪超时，请查看后台日志",
        ),
    ]
    .into_iter()
    .fold(details.to_owned(), |message, (source, translation)| {
        message.replace(source, translation)
    })
}

pub fn show_window(window: &mut gpui::Window, cx: &mut gpui::App) {
    #[cfg(target_os = "macos")]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Ok(handle) = HasWindowHandle::window_handle(window) {
            if let RawWindowHandle::AppKit(handle) = handle.as_raw() {
                // GPUI lends the live NSView for this window. The callback runs on the UI thread.
                let view = unsafe { handle.ns_view.cast::<objc2_app_kit::NSView>().as_ref() };
                if let Some(native) = view.window().filter(|native| native.isMiniaturized()) {
                    native.deminiaturize(None);
                }
            }
        }
    }
    window.activate_window();
    cx.activate(true);
}

#[cfg(target_os = "macos")]
pub type TrayAnchor = Option<(gpui::DisplayId, gpui::Bounds<gpui::Pixels>)>;

#[cfg(target_os = "windows")]
pub type TrayAnchor = tray_icon::Rect;

#[cfg(target_os = "macos")]
pub fn clear_tray_highlight() {
    use objc2_app_kit::{NSApplication, NSStatusBarButton, NSView};

    fn unhighlight(view: &NSView) -> bool {
        if let Some(button) = view.downcast_ref::<NSStatusBarButton>() {
            button.highlight(false);
            return true;
        }
        view.subviews().iter().any(|child| unhighlight(&child))
    }

    // tray-icon 0.19.3 leaves the menu-less button highlighted on right mouse-up.
    // Its synchronous callback still has the original status item window.
    if let Some(marker) = objc2::MainThreadMarker::new() {
        if let Some(view) = NSApplication::sharedApplication(marker)
            .currentEvent()
            .and_then(|event| event.window(marker))
            .and_then(|window| window.contentView())
        {
            unhighlight(&view);
        }
    }
}

#[cfg(target_os = "macos")]
pub fn tray_anchor(rect: tray_icon::Rect) -> TrayAnchor {
    use gpui::{point, px, size, Bounds};
    use objc2_app_kit::{NSEvent, NSScreen};
    use objc2_foundation::{NSNumber, NSString};

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayPixelsHigh(display: u32) -> usize;
    }

    let marker = objc2::MainThreadMarker::new()?;
    let mouse = NSEvent::mouseLocation();
    // AppKit reports one global coordinate space in points. Select the screen before
    // dividing the tray rectangle by its backing scale.
    let screen = NSScreen::screens(marker).iter().find(|candidate| {
        let frame = candidate.frame();
        mouse.x >= frame.origin.x
            && mouse.x < frame.origin.x + frame.size.width
            && mouse.y >= frame.origin.y
            && mouse.y < frame.origin.y + frame.size.height
    })?;
    let number = screen
        .deviceDescription()
        .objectForKey(&NSString::from_str("NSScreenNumber"))?
        .downcast::<NSNumber>()
        .ok()?;
    let display = gpui::DisplayId::new(number.unsignedIntValue().into());
    let frame = screen.frame();
    let scale = screen.backingScaleFactor();
    let x = rect.position.x / scale - frame.origin.x;
    // tray-icon flips the AppKit Y origin using CGDisplayPixelsHigh before scaling.
    let flipped_origin = unsafe { CGDisplayPixelsHigh(CGMainDisplayID()) } as f64;
    let y = rect.position.y / scale - (flipped_origin - frame.origin.y - frame.size.height);
    if x < 0. || x >= frame.size.width || y < -2. || y >= frame.size.height {
        return None;
    }
    Some((
        display,
        Bounds::new(
            point(px(x as f32), px(y as f32)),
            size(
                px(rect.size.width as f32 / scale as f32),
                px(rect.size.height as f32 / scale as f32),
            ),
        ),
    ))
}

#[cfg(target_os = "windows")]
pub fn tray_anchor(
    display: gpui::DisplayId,
    rect: tray_icon::Rect,
) -> Option<gpui::Bounds<gpui::Pixels>> {
    use gpui::{point, px, size, Bounds};

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MonitorFromPoint(point: Point, flags: u32) -> isize;
    }
    #[link(name = "shcore")]
    unsafe extern "system" {
        fn GetDpiForMonitor(monitor: isize, kind: i32, x: *mut u32, y: *mut u32) -> i32;
    }

    let center = Point {
        x: rect.position.x as i32 + rect.size.width as i32 / 2,
        y: rect.position.y as i32 + rect.size.height as i32 / 2,
    };
    let (monitor, dpi) = unsafe {
        let monitor = MonitorFromPoint(center, 2);
        let (mut x, mut y) = (96, 96);
        let dpi = if GetDpiForMonitor(monitor, 0, &mut x, &mut y) >= 0 {
            x
        } else {
            96
        };
        (monitor, dpi)
    };
    if monitor != u64::from(display) as isize {
        return None;
    }
    let scale = dpi.max(1) as f32 / 96.;
    Some(Bounds::new(
        point(
            px(rect.position.x as f32 / scale),
            px(rect.position.y as f32 / scale),
        ),
        size(
            px(rect.size.width as f32 / scale),
            px(rect.size.height as f32 / scale),
        ),
    ))
}
