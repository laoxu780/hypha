use anyhow::{bail, ensure, Context, Result};
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[derive(Debug, Clone)]
pub struct DaemonHealth {
    pub version: Option<String>,
    pub tunnel_ready: bool,
    pub paused: bool,
}

pub fn wait_healthy(
    target: &str,
    allow_missing_version: bool,
    timeout: Duration,
    mut probe: impl FnMut() -> Result<DaemonHealth>,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let detail = match probe() {
            Ok(h)
                if (h.version.as_deref() == Some(target)
                    || allow_missing_version && h.version.is_none())
                    && (h.tunnel_ready || h.paused) =>
            {
                return Ok(())
            }
            Ok(h) => format!(
                "daemon reported version {:?}, tunnel ready {}, paused {}",
                h.version, h.tunnel_ready, h.paused
            ),
            Err(error) => format!("{error:#}"),
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("daemon {target} did not become healthy: {detail}");
        }
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

pub fn smoke_cli(cli: &Path, target: &str) -> Result<()> {
    let mut process = std::process::Command::new(cli)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("cannot run updated CLI")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while process.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            let _ = process.kill();
            let _ = process.wait();
            bail!("updated CLI version smoke check timed out");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let output = process.wait_with_output()?;
    ensure!(
        output.status.success()
            && std::str::from_utf8(&output.stdout)?.trim() == format!("hyphactl {target}"),
        "updated CLI version smoke check failed"
    );
    Ok(())
}
