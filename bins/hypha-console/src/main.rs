use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

/// Completely decoupled, zero-dependency Web Management Console for Hypha Mesh.
/// Can run on any machine (laptop, relay, container) and connect to one or more
/// `hyphad --api-listen` Mesh Access Points with automatic failover.
#[derive(Parser)]
#[command(
    name = "hypha-console",
    version,
    about = "Standalone Hypha Mesh Management Console (host-agnostic Web UI)"
)]
struct Args {
    /// Local HTTP address to serve the console UI
    #[arg(long, default_value = "127.0.0.1:8088")]
    listen: SocketAddr,

    /// Default Mesh Access Point URL(s), comma-separated for automatic failover
    #[arg(long, default_value = "http://100.64.0.1:8081")]
    endpoint: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let listener = TcpListener::bind(args.listen).await?;
    let actual = listener.local_addr()?;

    let sanitized_ep = args.endpoint.trim().replace('"', "");
    let html = DASHBOARD_HTML.replace("__DEFAULT_ACCESS_POINT__", &sanitized_ep);
    let body = Arc::new(html.into_bytes());

    println!("Hypha Console listening on http://{actual}/");
    println!("Connected Mesh Access Point(s): {sanitized_ep}");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nStopping Hypha Console...");
                break;
            }
            res = listener.accept() => {
                let Ok((mut stream, _)) = res else { continue };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.flush().await;
                });
            }
        }
    }
    Ok(())
}
