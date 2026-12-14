use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::Subcommand;
use hypha_updater::{
    check_for_update, cleanup_stale_backups, download_and_extract, InstallLayout,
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

        /// Emit machine-readable JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Download, verify (Ed25519 + SHA-256), atomically install, and restart the Hypha service
    Apply {
        /// Skip interactive confirmation prompt
        #[arg(short = 'y', long, default_value_t = false)]
        yes: bool,

        /// Reinstall even when the remote version is not newer than the current version
        #[arg(long, default_value_t = false)]
        force: bool,

        /// Replace binaries only without restarting the registered OS background service
        #[arg(long, default_value_t = false)]
        no_restart: bool,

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
    let exe = std::env::current_exe().context("cannot determine current hypha executable path")?;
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

fn installed_hypha_path(layout: &InstallLayout) -> PathBuf {
    match layout {
        InstallLayout::MacOsAppBundle { app_dir, .. } => app_dir.join("Contents/MacOS/hypha"),
        InstallLayout::BinaryDir { dir, .. } => dir.join(if cfg!(windows) {
            "hypha.exe"
        } else {
            "hypha"
        }),
    }
}

fn restart_registered_service(
    hypha_bin: &Path,
    hyphad_bin: &Path,
    info: &ActiveServiceInfo,
    fallback_config: &Path,
    fallback_socket: Option<&Path>,
) -> Result<()> {
    let config = info.config_path.as_deref().unwrap_or(fallback_config);
    let mut cmd = Command::new(hypha_bin);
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
    }
    let output = cmd
        .output()
        .with_context(|| format!("failed invoking {} service install", hypha_bin.display()))?;
    ensure!(
        output.status.success(),
        "failed restarting Hypha service ({}): {} {}",
        output.status,
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

pub(crate) fn run(
    action: UpdateCommands,
    config_path: &Path,
    socket_path: Option<&Path>,
) -> Result<()> {
    match action {
        UpdateCommands::Check {
            manifest_url,
            pubkey,
            token,
            json,
        } => {
            let layout = current_layout()?;
            cleanup_layout_backups(&layout);
            let cfg = build_config(&layout, manifest_url, pubkey, token);
            let result = check_for_update(&cfg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("Current version : v{}", result.current_version);
                println!("Latest version  : v{}", result.latest_version);
                println!("Platform asset  : {}", result.asset_key);
                if result.update_available {
                    println!("Status          : UPDATE AVAILABLE");
                    if let Some(notes) = &result.notes {
                        println!("Release notes   : {notes}");
                    }
                    if let Some(url) = &result.notes_url {
                        println!("Details         : {url}");
                    }
                    if result.asset.is_some() {
                        println!("\nRun `hypha update apply` to download, verify, and install.");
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
            manifest_url,
            pubkey,
            token,
            error_file,
        } => {
            let result = run_apply(
                yes,
                force,
                no_restart,
                manifest_url,
                pubkey,
                token,
                config_path,
                socket_path,
            );
            if let (Err(err), Some(path)) = (&result, &error_file) {
                let _ = std::fs::write(path, format!("{err:#}"));
            }
            result
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_apply(
    yes: bool,
    force: bool,
    no_restart: bool,
    manifest_url: Option<String>,
    pubkey: Option<String>,
    token: Option<String>,
    config_path: &Path,
    socket_path: Option<&Path>,
) -> Result<()> {
    let layout = current_layout()?;
    cleanup_layout_backups(&layout);
    let cfg = build_config(&layout, manifest_url, pubkey, token);
    let check = check_for_update(&cfg)?;

    if !check.update_available && !force {
        println!(
            "Hypha v{} is already up to date (latest: v{}).",
            check.current_version, check.latest_version
        );
        return Ok(());
    }

    let asset = check.asset.ok_or_else(|| {
        anyhow!(
            "manifest v{} does not include a package for '{}'",
            check.latest_version,
            check.asset_key
        )
    })?;

    println!(
        "Verified signed release manifest: v{} -> v{} ({})",
        check.current_version, check.latest_version, asset.filename
    );

    if !yes {
        if !io::stdin().is_terminal() {
            bail!("refusing interactive update without --yes in non-interactive mode");
        }
        print!("Proceed with downloading and installing v{}? [y/N]: ", check.latest_version);
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        let normalized = answer.trim().to_ascii_lowercase();
        if normalized != "y" && normalized != "yes" {
            println!("Update cancelled.");
            return Ok(());
        }
    }

    let work = tempfile::tempdir().context("failed creating temporary update staging directory")?;
    println!(
        "Downloading {} ({} bytes) and verifying SHA-256...",
        asset.filename, asset.size
    );
    let extracted = download_and_extract(&asset, cfg.token.as_deref(), work.path())?;
    println!("Archive checksum verified and extracted.");

    let active_service = if no_restart {
        None
    } else {
        service::active_service_info()
    };

    #[cfg(windows)]
    if active_service.as_ref().is_some_and(|info| info.running) {
        println!("Stopping Hypha Windows service before replacing binaries...");
        service::stop_running_task_for_update()?;
    }

    println!("Applying atomic binary swap...");
    let tx = InstallTransaction::apply(&layout, &extracted)?;

    let hypha_bin = installed_hypha_path(&layout);
    let hyphad_bin = layout.hyphad_path();

    // Smoke-check the newly installed hypha binary before committing.
    let version_check = Command::new(&hypha_bin)
        .arg("--version")
        .output()
        .with_context(|| format!("failed running {} --version", hypha_bin.display()));
    if let Err(err) = version_check.and_then(|out| {
        ensure!(
            out.status.success(),
            "new hypha binary failed --version check ({})",
            out.status
        );
        Ok(())
    }) {
        eprintln!("Post-install verification failed: {err:#}. Rolling back...");
        tx.rollback().context("rollback failed after version check")?;
        #[cfg(windows)]
        if let Some(info) = &active_service {
            let _ = restart_registered_service(
                &hypha_bin,
                &hyphad_bin,
                info,
                config_path,
                socket_path,
            );
        }
        return Err(err);
    }

    if let Some(info) = &active_service {
        println!("Refreshing and verifying Hypha system service...");
        if let Err(err) =
            restart_registered_service(&hypha_bin, &hyphad_bin, info, config_path, socket_path)
        {
            eprintln!("Service restart failed: {err:#}. Rolling back to previous version...");
            tx.rollback()
                .context("rollback failed after service restart error")?;
            let _ = restart_registered_service(
                &hypha_bin,
                &hyphad_bin,
                info,
                config_path,
                socket_path,
            );
            return Err(err);
        }
    }

    tx.commit();
    println!("Hypha successfully updated to v{}!", check.latest_version);
    Ok(())
}
