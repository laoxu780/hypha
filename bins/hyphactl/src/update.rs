use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::Subcommand;
use hypha_updater::{
    check_for_update, cleanup_stale_backups, download_and_extract_with_progress, InstallLayout,
    InstallTransaction, UpdateConfig,
};

use crate::service::{self, ActiveServiceInfo};

#[derive(Subcommand)]
pub(crate) enum UpdateCommands {
    /// Check for a newer signed Hypha release without modifying local files
    Check {
        /// Override the signed `update-manifest.json` URL
        #[arg(long)]
        manifest_url: Option<String>,

        /// Override the Ed25519 release verification public key (64 hex chars)
        #[arg(long)]
        pubkey: Option<String>,

        /// Optional Bearer token for private release endpoints (or set HYPHA_UPDATE_TOKEN)
        #[arg(long)]
        token: Option<String>,
    },

    /// Download, verify (Ed25519 + SHA-256), atomically install, and restart the Hypha service
    Apply {
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,

        /// Reinstall the current release or override the Unraid RAMFS protection
        #[arg(long, default_value_t = false)]
        force: bool,

        /// Replace binaries only without restarting the registered OS background service
        #[arg(long, default_value_t = false)]
        no_restart: bool,

        /// Verify the manifest and report the planned update without downloading or installing
        #[arg(long)]
        dry_run: bool,

        /// Override the signed `update-manifest.json` URL
        #[arg(long)]
        manifest_url: Option<String>,

        /// Override the Ed25519 release verification public key (64 hex chars)
        #[arg(long)]
        pubkey: Option<String>,

        /// Optional Bearer token for private release endpoints (or set HYPHA_UPDATE_TOKEN)
        #[arg(long)]
        token: Option<String>,

        /// Report update failure details back to desktop across Windows UAC elevation
        #[arg(long, hide = true)]
        error_file: Option<PathBuf>,
    },
}

fn build_config(
    layout: &InstallLayout,
    manifest_url: Option<String>,
    pubkey: Option<String>,
    token: Option<String>,
) -> UpdateConfig {
    let mut cfg = UpdateConfig::for_current(env!("CARGO_PKG_VERSION"), layout.has_desktop());
    if let Some(url) = manifest_url {
        cfg.manifest_url = url;
    }
    if let Some(key) = pubkey {
        cfg.public_key_hex = key;
    }
    if let Some(tok) = token {
        cfg.token = Some(tok);
    }
    cfg
}

fn current_layout() -> Result<InstallLayout> {
    let exe = std::env::current_exe().context("cannot determine current hyphactl executable path")?;
    InstallLayout::detect_from_exe(&exe)
}

fn cleanup_layout_backups(layout: &InstallLayout) {
    match layout {
        InstallLayout::MacOsAppBundle { app_dir, .. } => {
            if let Some(parent) = app_dir.parent() {
                cleanup_stale_backups(parent);
            }
        }
        InstallLayout::BinaryDir { dir, .. } => {
            cleanup_stale_backups(dir);
        }
    }
}

fn restart_registered_service(
    cli_bin: &Path,
    hyphad_bin: &Path,
    info: &ActiveServiceInfo,
    fallback_config: &Path,
    fallback_socket: Option<&Path>,
) -> Result<()> {
    let config = info.config_path.as_deref().unwrap_or(fallback_config);
    let mut cmd = Command::new(cli_bin);
    cmd.arg("--config").arg(config);
    if let Some(sock) = info.socket_path.as_deref().or(fallback_socket) {
        cmd.arg("--socket").arg(sock);
    }
    cmd.args(["service", "install", "--hyphad"]).arg(hyphad_bin);
    if let Some(api) = info.api_listen {
        cmd.arg("--api-listen").arg(api.to_string());
    }
    if let Some(dns) = info.dns_listen {
        cmd.arg("--dns-listen").arg(dns.to_string());
    } else {
        cmd.arg("--no-dns");
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed invoking {} service install", cli_bin.display()))?;
    ensure!(
        output.status.success(),
        "failed restarting Hypha service ({}): {} {}",
        output.status,
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

pub(crate) async fn run(
    action: UpdateCommands,
    config_path: &Path,
    socket_path: Option<&Path>,
    json: bool,
) -> Result<()> {
    match action {
        UpdateCommands::Check {
            manifest_url,
            pubkey,
            token,
        } => {
            let layout = current_layout()?;
            let cfg = build_config(&layout, manifest_url, pubkey, token);
            let result = check_for_update(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("Current version : v{}", result.current_version);
                println!("Latest version  : v{}", result.latest_version);
                println!("Platform asset  : {}", result.asset_key);
                println!("Published       : {}", result.published_at);
                if let Some(asset) = &result.asset {
                    println!(
                        "Package         : {} ({:.1} MB)\nSHA-256         : {}",
                        asset.filename,
                        asset.size as f64 / 1_000_000.,
                        asset.sha256
                    );
                }
                if result.update_available {
                    println!("Status          : UPDATE AVAILABLE");
                    if let Some(notes) = &result.notes {
                        println!("Release notes   : {notes}");
                    }
                    if let Some(url) = &result.notes_url {
                        println!("Details         : {url}");
                    }
                    if result.asset.is_some() {
                        println!("\nRun `hyphactl update apply` to download, verify, and install.");
                    } else {
                        println!(
                            "\nNo prebuilt archive for '{}' is listed in this manifest.",
                            result.asset_key
                        );
                    }
                } else {
                    println!("Status          : Up to date");
                }
            }
            Ok(())
        }

        UpdateCommands::Apply {
            yes,
            force,
            no_restart,
            dry_run,
            manifest_url,
            pubkey,
            token,
            error_file,
        } => {
            let result = run_apply(
                yes,
                force,
                no_restart,
                dry_run,
                json,
                manifest_url,
                pubkey,
                token,
                config_path,
                socket_path,
            )
            .await;
            if let Err(error) = &result {
                if json {
                    crate::output::print_json(
                        &serde_json::json!({"status":"failed", "error":format!("{error:#}")}),
                    )?;
                }
            }
            if let (Err(err), Some(path)) = (&result, &error_file) {
                let _ = std::fs::write(path, format!("{err:#}"));
            }
            result
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_apply(
    yes: bool,
    force: bool,
    no_restart: bool,
    dry_run: bool,
    json: bool,
    manifest_url: Option<String>,
    pubkey: Option<String>,
    token: Option<String>,
    config_path: &Path,
    socket_path: Option<&Path>,
) -> Result<()> {
    let layout = current_layout()?;
    #[cfg(target_os = "linux")]
    if !force && is_unraid_ramfs_update(&layout, Path::new("/etc")) {
        bail!("Unraid stores /usr/local/bin in RAMFS. Update from Plugins → Check for Updates to keep the upgrade after reboot. Use --force to override.");
    }
    let cfg = build_config(&layout, manifest_url, pubkey, token);
    let check = check_for_update(&cfg)?;

    ensure!(
        !hypha_updater::is_newer_version(&check.latest_version, &check.current_version)?,
        "refusing to downgrade from v{} to v{}",
        check.current_version,
        check.latest_version
    );
    if !check.update_available && !force {
        if json {
            crate::output::print_json(
                &serde_json::json!({"status":"up_to_date", "version":check.current_version}),
            )?;
        } else {
            println!(
                "Hypha v{} is already up to date (latest: v{}).",
                check.current_version, check.latest_version
            );
        }
        return Ok(());
    }

    let asset = check.asset.ok_or_else(|| {
        anyhow!(
            "manifest v{} does not include a package for '{}'",
            check.latest_version,
            check.asset_key
        )
    })?;

    let observed = if no_restart {
        Ok(None)
    } else {
        service::active_service_info()
    };
    if dry_run {
        if json {
            crate::output::print_json(
                &serde_json::json!({"status":"dry_run", "current":check.current_version, "version":check.latest_version, "asset":asset, "restart_service":observed.as_ref().ok().and_then(|info| info.as_ref()).is_some_and(|service| service.running)}),
            )?;
        } else {
            println!(
                "Verified v{}: {} ({} bytes)\nSHA-256: {}\nInstall directory: {}",
                check.latest_version,
                asset.filename,
                asset.size,
                asset.sha256,
                install_root(&layout)?.display()
            );
        }
        return Ok(());
    }
    preflight(&layout)?;
    if !no_restart
        && observed
            .as_ref()
            .ok()
            .and_then(|service| service.as_ref())
            .is_some_and(|service| service.running)
    {
        service::require_admin("update apply").context("restarting the registered service requires administrator privileges; use --no-restart to replace binaries only")?;
    }
    cleanup_layout_backups(&layout);
    let desktop_running = layout
        .desktop_path()
        .is_some_and(|path| desktop_running(&path));
    eprintln!(
        "Verified signed release manifest: v{} -> v{} ({})",
        check.current_version, check.latest_version, asset.filename
    );

    if !yes {
        if !io::stdin().is_terminal() {
            bail!("refusing interactive update without --yes in non-interactive mode");
        }
        eprint!(
            "Proceed with downloading and installing v{}? [y/N]: ",
            check.latest_version
        );
        io::stderr().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        let normalized = answer.trim().to_ascii_lowercase();
        if normalized != "y" && normalized != "yes" {
            if json {
                crate::output::print_json(&serde_json::json!({"status":"cancelled"}))?;
            } else {
                println!("Update cancelled.");
            }
            return Ok(());
        }
    }

    let work = tempfile::tempdir().context("failed creating temporary update staging directory")?;
    eprintln!(
        "Downloading {} ({} bytes) and verifying SHA-256...",
        asset.filename, asset.size
    );
    let tty = io::stderr().is_terminal();
    let mut progress = 0;
    let extracted = download_and_extract_with_progress(
        &asset,
        cfg.token.as_deref(),
        work.path(),
        |done, total| {
            if tty {
                if let Some(total) = total.filter(|total| *total > 0) {
                    let percent = (done.saturating_mul(100) / total).min(100);
                    if percent != progress || done == total {
                        progress = percent;
                        let fill = (percent / 5) as usize;
                        eprint!(
                            "\r[{}{}] {percent:3}%  {:.1}/{:.1} MB",
                            "=".repeat(fill),
                            " ".repeat(20 - fill),
                            done as f64 / 1_000_000.,
                            total as f64 / 1_000_000.
                        );
                        let _ = io::stderr().flush();
                    }
                }
            }
        },
    );
    if tty {
        eprintln!();
    }
    let extracted = extracted?;
    eprintln!("Archive checksum verified and extracted.");

    let (active_service, restart_hint) = if no_restart {
        (None, Some("Service restart was skipped. Restart the running Hypha daemon manually to load the new version.".to_string()))
    } else {
        match observed {
            Ok(Some(info)) if info.running => (Some(info), None),
            Ok(_) if daemon_is_running(config_path, socket_path).await => (
                None,
                Some("A daemon is running outside the registered Hypha service. Restart it using the command or service manager that launched it.".into()),
            ),
            Ok(_) => (None, None),
            Err(error) => (
                None,
                Some(format!("System service detection failed: {error:#}. Restart the running Hypha daemon manually, then run `hyphactl status`.")),
            ),
        }
    };

    #[cfg(windows)]
    if active_service.is_some() {
        eprintln!("Stopping Hypha Windows service before replacing binaries...");
        if let Err(error) = service::stop_running_task_for_update() {
            resume_windows_after_failure(&active_service);
            return Err(error);
        }
    }

    eprintln!("Applying atomic binary swap...");
    let tx = match InstallTransaction::apply(&layout, &extracted) {
        Ok(transaction) => transaction,
        Err(error) => {
            #[cfg(windows)]
            resume_windows_after_failure(&active_service);
            return Err(error);
        }
    };

    let cli_bin = layout.cli_path();
    let hyphad_bin = layout.hyphad_path();

    // Smoke-check the newly installed hyphactl binary before committing.
    let version_check = Command::new(&cli_bin)
        .arg("--version")
        .output()
        .with_context(|| format!("failed running {} --version", cli_bin.display()));
    if let Err(err) = version_check.and_then(|out| {
        ensure!(
            out.status.success(),
            "new hyphactl binary failed --version check ({})",
            out.status
        );
        Ok(())
    }) {
        eprintln!("Post-install verification failed: {err:#}. Rolling back...");
        tx.rollback()
            .context("rollback failed after version check")?;
        #[cfg(windows)]
        resume_windows_after_failure(&active_service);
        return Err(err);
    }

    if let Some(info) = &active_service {
        eprintln!("Refreshing and verifying Hypha system service...");
        if let Err(err) =
            restart_registered_service(&cli_bin, &hyphad_bin, info, config_path, socket_path)
        {
            eprintln!("Service restart failed: {err:#}. Rolling back to previous version...");
            tx.rollback()
                .context("rollback failed after service restart error")?;
            if let Err(recovery) =
                restart_registered_service(&cli_bin, &hyphad_bin, info, config_path, socket_path)
            {
                eprintln!("Failed to restart the previous Hypha service: {recovery:#}");
            }
            return Err(err);
        }
    }

    tx.commit();
    if json {
        crate::output::print_json(
            &serde_json::json!({"status":"updated", "version":check.latest_version, "desktop_restart_needed":desktop_running, "warning":restart_hint}),
        )?;
    } else {
        println!("Hypha successfully updated to v{}!", check.latest_version);
    }
    if let Some(hint) = restart_hint {
        eprintln!("Warning: {hint}");
    }
    if desktop_running {
        eprintln!("Restart the running Hypha desktop application to load the new version.");
    }
    Ok(())
}

fn install_root(layout: &InstallLayout) -> Result<&Path> {
    match layout {
        InstallLayout::MacOsAppBundle { app_dir, .. } => {
            app_dir.parent().context("app bundle has no parent")
        }
        InstallLayout::BinaryDir { dir, .. } => Ok(dir),
    }
}

fn preflight(layout: &InstallLayout) -> Result<()> {
    let root = install_root(layout)?;
    tempfile::NamedTempFile::new_in(root).with_context(|| {
        format!(
            "cannot write to {}. Run hyphactl update apply with administrator privileges",
            root.display()
        )
    })?;
    Ok(())
}

fn desktop_running(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let output = Command::new("ps")
            .args(["-axww", "-o", "command="])
            .output();
        let executable = path.display().to_string();
        output.is_ok_and(|output| {
            String::from_utf8_lossy(&output.stdout).lines().any(|line| {
                let line = line.trim_start();
                line == executable
                    || line
                        .strip_prefix(executable.as_str())
                        .is_some_and(|suffix| suffix.starts_with(' '))
            })
        })
    }
    #[cfg(windows)]
    {
        let _ = path;
        Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq Hypha.exe", "/FO", "CSV", "/NH"])
            .output()
            .is_ok_and(|output| {
                String::from_utf8_lossy(&output.stdout)
                    .to_ascii_lowercase()
                    .contains(r#""hypha.exe""#)
            })
    }
}

async fn daemon_is_running(config_path: &Path, socket_path: Option<&Path>) -> bool {
    let config = hypha_config::NodeConfig::load(config_path).ok();
    let socket =
        hypha_config::resolve_socket_path(socket_path.map(Path::to_path_buf), config.as_ref());
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(600),
            hypha_client::send_control_request(&socket, &hypha_protocol::ControlRequest::Status),
        )
        .await,
        Ok(Ok(hypha_protocol::ControlResponse::Status { .. }))
    )
}

#[cfg(windows)]
fn resume_windows_after_failure(active_service: &Option<ActiveServiceInfo>) {
    if active_service.is_some() {
        if let Err(error) = service::resume_task_after_update_failure() {
            eprintln!("Failed to resume the previous Hypha Windows service: {error:#}");
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn is_unraid_ramfs_update(layout: &InstallLayout, etc: &Path) -> bool {
    matches!(layout, InstallLayout::BinaryDir { dir, .. } if dir == Path::new("/usr/local/bin"))
        && etc.join("unraid-version").is_file()
        && etc.join("rc.d/rc.hypha").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_probes_the_directory_without_leaving_files() {
        let temp = tempfile::tempdir().unwrap();
        let directory = InstallLayout::BinaryDir {
            dir: temp.path().into(),
            include_desktop: false,
        };
        assert!(preflight(&directory).is_ok());
        assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
        let missing = InstallLayout::BinaryDir {
            dir: temp.path().join("missing"),
            include_desktop: false,
        };
        assert!(preflight(&missing)
            .unwrap_err()
            .to_string()
            .contains("administrator privileges"));
    }

    #[test]
    fn detects_only_unraid_system_binary_updates() {
        let etc = tempfile::tempdir().unwrap();
        let system = InstallLayout::BinaryDir {
            dir: "/usr/local/bin".into(),
            include_desktop: false,
        };
        let user = InstallLayout::BinaryDir {
            dir: "/opt/hypha".into(),
            include_desktop: false,
        };
        std::fs::write(etc.path().join("unraid-version"), "7").unwrap();
        assert!(!is_unraid_ramfs_update(&system, etc.path()));
        std::fs::create_dir(etc.path().join("rc.d")).unwrap();
        std::fs::write(etc.path().join("rc.d/rc.hypha"), "").unwrap();
        assert!(is_unraid_ramfs_update(&system, etc.path()));
        assert!(!is_unraid_ramfs_update(&user, etc.path()));
    }
}
