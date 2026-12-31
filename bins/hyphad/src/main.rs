use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use hypha_node::{run_node, run_profiles, RunArgs};
use tracing_subscriber::EnvFilter;

/// Headless Hypha Mesh VPN daemon.
#[derive(Parser)]
#[command(name = "hyphad", version)]
struct Args {
    /// Path to the node configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Enable multiple profiles with the selected config as the default.
    #[arg(long)]
    profiles: bool,
    /// Path to the local IPC socket or endpoint file.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Append daemon logs to this file.
    #[arg(long)]
    log_file: Option<PathBuf>,
    #[command(flatten)]
    run: RunArgs,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let subscriber = tracing_subscriber::fmt().with_env_filter(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("hypha=info")),
    );
    if let Some(path) = args.log_file {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        subscriber.with_ansi(false).with_writer(file).init();
    } else {
        subscriber.init();
    }
    let result = if args.profiles || args.config.is_none() {
        run_profiles(args.config, args.socket, args.run).await
    } else {
        run_node(args.config, args.socket, args.run).await
    };
    if let Err(error) = &result {
        tracing::error!(error = %format!("{error:#}"), "Hypha daemon stopped");
    }
    result
}
