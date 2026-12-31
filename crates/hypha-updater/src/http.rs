use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{bail, ensure, Context, Result};
use ureq::http::Uri;

use crate::error::{attempts_failed, error, UpdateErrorKind};
use crate::manifest::{ReleaseTarget, MAX_METADATA_BYTES};

pub(crate) fn validate_url(url: &str) -> Result<Uri> {
    let uri: Uri = url.parse().context("invalid update URL")?;
    let authority = uri.authority().context("update URL requires a host")?;
    ensure!(
        !authority.as_str().contains('@') && !url.contains(['#', '\\']),
        "invalid update URL authority or fragment"
    );
    match uri.scheme_str() {
        Some("https") => Ok(uri),
        Some("http")
            if matches!(
                uri.host().map(str::to_ascii_lowercase).as_deref(),
                Some("localhost" | "127.0.0.1" | "[::1]")
            ) =>
        {
            Ok(uri)
        }
        _ => bail!("update URL must use HTTPS or an exact loopback host"),
    }
}

fn redirect(url: &Uri, location: &str) -> Result<Uri> {
    let next = if location.starts_with('/') && !location.starts_with("//") {
        format!(
            "{}://{}{}",
            url.scheme_str().unwrap(),
            url.authority().unwrap(),
            location
        )
    } else {
        location.to_owned()
    };
    let next = validate_url(&next)?;
    ensure!(
        url.scheme_str() != Some("https") || next.scheme_str() == Some("https"),
        "HTTPS update redirect may not downgrade to HTTP"
    );
    Ok(next)
}

fn get(
    url: &str,
    range: Option<u64>,
    timeout: Duration,
) -> Result<ureq::http::Response<ureq::Body>> {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(Arc::new(rustls_rustcrypto::provider()))
        .build();
    let agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build()
        .new_agent();
    let mut uri = validate_url(url)?;
    for _ in 0..=10 {
        let mut req = agent
            .get(uri.to_string())
            .header("Accept-Encoding", "identity");
        if let Some(offset) = range {
            req = req.header("Range", format!("bytes={offset}-"));
        }
        let response = req
            .call()
            .map_err(|error| anyhow::anyhow!("update HTTP request failed: {error}"))?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get("Location")
                .context("update redirect has no Location")?
                .to_str()?;
            uri = redirect(&uri, location)?;
        } else {
            return Ok(response);
        }
    }
    bail!("too many update redirects")
}

pub(crate) fn fetch_metadata(url: &str) -> Result<Vec<u8>> {
    let response = get(url, None, Duration::from_secs(30))?;
    let status = response.status();
    if status == 404 {
        return Err(error(
            UpdateErrorKind::MetadataUnavailable,
            format!("update metadata HTTP {status}"),
        ));
    }
    ensure!(status == 200, "update metadata HTTP {status}");
    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_METADATA_BYTES,
        "update metadata too large"
    );
    Ok(bytes)
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct DownloadProgress {
    pub downloaded: u64,
    pub total: u64,
    pub speed_bps: u64,
    pub mirror_index: usize,
}

/// Return false from the callback to cancel and retain the partial download.
pub type ProgressCallback<'a> = dyn FnMut(DownloadProgress) -> bool + 'a;

#[derive(Debug)]
pub struct DownloadCancelled;
impl std::fmt::Display for DownloadCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("update download cancelled")
    }
}
impl std::error::Error for DownloadCancelled {}

pub(crate) fn download(
    target: &ReleaseTarget,
    mirrors: &[String],
    part: &Path,
    dest: &Path,
    progress: &mut ProgressCallback<'_>,
) -> Result<()> {
    let mut errors = Vec::new();
    for (index, mirror) in mirrors.iter().enumerate() {
        let url = format!("{}/{}", mirror.trim_end_matches('/'), target.relative_path);
        let outcome = (|| {
            if fs::metadata(part).is_ok_and(|file| file.len() == target.size) {
                if target.verify_archive(part).is_ok() {
                    fs::rename(part, dest)?;
                    return Ok(());
                }
                fs::remove_file(part)?;
            }
            download_from(&url, target.size, part, index, progress)?;
            if let Err(error) = target.verify_archive(part) {
                fs::remove_file(part)?;
                return Err(error);
            }
            fs::rename(part, dest)?;
            Ok(())
        })();
        match outcome {
            Ok(()) => return Ok(()),
            Err(error) if error.is::<DownloadCancelled>() => return Err(error),
            Err(error) => errors.push(error.context(format!("mirror {}", index + 1))),
        }
    }
    Err(attempts_failed("all update mirrors failed", errors))
}

fn download_from(
    url: &str,
    size: u64,
    part: &Path,
    mirror_index: usize,
    progress: &mut ProgressCallback<'_>,
) -> Result<()> {
    let offset = fs::metadata(part)
        .ok()
        .map(|m| m.len())
        .filter(|n| *n < size)
        .unwrap_or(0);
    let started = Instant::now();
    let response = get(
        url,
        (offset > 0).then_some(offset),
        Duration::from_secs(300),
    )?;
    let start = match response.status().as_u16() {
        200 => 0,
        206 if offset > 0 => {
            let expected = format!("bytes {offset}-{}/{size}", size - 1);
            ensure!(
                response
                    .headers()
                    .get("Content-Range")
                    .and_then(|v| v.to_str().ok())
                    == Some(expected.as_str()),
                "invalid update Content-Range"
            );
            offset
        }
        _ => bail!("archive HTTP {}", response.status()),
    };
    let mut file = if start > 0 {
        OpenOptions::new().append(true).open(part)?
    } else {
        File::create(part)?
    };
    let mut reader = response.into_body().into_reader();
    let mut done = start;
    let mut buf = [0; 64 * 1024];
    loop {
        let speed_bps = ((done - start) as f64 / started.elapsed().as_secs_f64().max(0.001)) as u64;
        if !progress(DownloadProgress {
            downloaded: done,
            total: size,
            speed_bps,
            mirror_index,
        }) {
            return Err(DownloadCancelled.into());
        }
        let count = reader.read(&mut buf)?;
        if count == 0 {
            break;
        }
        done += count as u64;
        ensure!(done <= size, "archive exceeds signed size");
        file.write_all(&buf[..count])?;
    }
    file.sync_all()?;
    ensure!(done == size, "incomplete archive download");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t1_url_boundaries_and_redirect_downgrade() {
        for host in [
            "localhost.evil.com",
            "127.0.0.1.evil.com",
            "127.0.0.2",
            "localhost@evil.com",
        ] {
            assert!(validate_url(&format!("http://{host}/m.json")).is_err());
        }
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            assert!(validate_url(&format!("http://{host}:123/m.json")).is_ok());
        }
        assert!(redirect(
            &validate_url("https://example.com/m.json").unwrap(),
            "http://127.0.0.1/m.json"
        )
        .is_err());
    }
}
