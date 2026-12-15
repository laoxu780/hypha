#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app_state;
mod desktop;
mod icon;
mod platform;
mod theme;
mod tray;
mod views;

use anyhow::Result;
use clap::Parser;
use gpui::{ActivationPolicy, App, QuitMode};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = hypha_updater::desktop_bin_name(), version, about = "Hypha Mesh VPN desktop client")]
struct Args {
    /// Path to node.toml.
    #[arg(long, env = "HYPHA_CONFIG")]
    config: Option<PathBuf>,
    /// Path to the local daemon IPC socket.
    #[arg(long, env = "HYPHA_SOCKET")]
    socket: Option<PathBuf>,
    /// Open the main window at launch.
    #[arg(long)]
    open: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let config = std::path::absolute(
        args.config
            .unwrap_or_else(|| hypha_config::default_config_dir().join("node.toml")),
    )?;
    std::fs::create_dir_all(config.parent().expect("config has a parent"))?;
    let paths = desktop::Paths {
        config,
        explicit_socket: args.socket.map(std::path::absolute).transpose()?,
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    gpui_platform::application()
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx: &mut App| {
            cx.set_activation_policy(ActivationPolicy::Accessory);
            gpui_component::init(cx);
            views::bind_keys(cx);
            app_state::start(cx, paths, runtime, args.open);
        });
    Ok(())
}
