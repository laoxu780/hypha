use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use sha2::{Digest, Sha256};

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB

fn validate_url(url: &str) -> Result<bool> {
    let uri = url
        .parse::<ureq::http::Uri>()
        .context("invalid update URL")?;
    if uri.scheme_str() == Some("https") && uri.host().is_some() {
        return Ok(true);
    }
    let loopback = uri.host().is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback())
    });
    if uri.scheme_str() == Some("http") && loopback {
        return Ok(false);
    }
    bail!("refusing non-HTTPS update URL: {url}");
}

fn build_agent(timeout: Duration, https: bool) -> ureq::Agent {
    let crypto = Arc::new(rustls_rustcrypto::provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(crypto)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(https)
        .max_redirects(if https { 10 } else { 0 })
        .timeout_global(Some(timeout))
        .user_agent(format!("hypha-updater/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .new_agent()
}

pub fn fetch_small_bytes(url: &str, token: Option<&str>) -> Result<Vec<u8>> {
    let https = validate_url(url)?;
    let agent = build_agent(Duration::from_secs(30), https);
    let mut req = agent.get(url);
    if let Some(tok) = token.filter(|t| !t.trim().is_empty()) {
        req = req.header("Authorization", &format!("Bearer {}", tok.trim()));
    }
    let response = req
        .call()
        .map_err(|e| anyhow!("HTTP GET {url} failed: {e}"))?;
    let mut reader = response
        .into_body()
        .into_reader()
        .take(MAX_MANIFEST_BYTES + 1);
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .with_context(|| format!("failed reading response body from {url}"))?;
    ensure!(
        data.len() as u64 <= MAX_MANIFEST_BYTES,
        "manifest/signature response exceeded {} bytes",
        MAX_MANIFEST_BYTES
    );
    Ok(data)
}

pub fn download_and_verify(
    url: &str,
    token: Option<&str>,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
) -> Result<()> {
    download_with_progress(url, token, dest, expected_sha256, expected_size, |_, _| {})
}

pub fn download_with_progress(
    url: &str,
    token: Option<&str>,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<()> {
    let https = validate_url(url)?;
    let agent = build_agent(Duration::from_secs(300), https);
    let mut req = agent.get(url);
    if let Some(tok) = token.filter(|t| !t.trim().is_empty()) {
        req = req.header("Authorization", &format!("Bearer {}", tok.trim()));
    }
    let response = req
        .call()
        .map_err(|e| anyhow!("failed downloading {url}: {e}"))?;

    let mut file =
        File::create(dest).with_context(|| format!("failed creating {}", dest.display()))?;
    let mut reader = response.into_body().into_reader();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;

    let download_result = (|| -> Result<()> {
        progress(0, expected_size);
        loop {
            let n = reader
                .read(&mut buf)
                .with_context(|| format!("network error while downloading {url}"))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            ensure!(
                total <= MAX_ARCHIVE_BYTES,
                "downloaded archive exceeded limit of {} bytes",
                MAX_ARCHIVE_BYTES
            );
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])?;
            progress(total, expected_size);
        }
        file.sync_all()?;
        if let Some(expected) = expected_size {
            ensure!(
                total == expected,
                "downloaded size mismatch: expected {expected} bytes, got {total} bytes"
            );
        }
        let actual_hex = hex::encode(hasher.finalize());
        ensure!(
            actual_hex.eq_ignore_ascii_case(expected_sha256.trim()),
            "SHA-256 mismatch for {}: expected {}, got {}",
            url,
            expected_sha256.trim(),
            actual_hex
        );
        Ok(())
    })();

    if download_result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    download_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_reports_verified_download_and_http_requires_a_real_loopback_host() {
        use std::net::TcpListener;
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/asset", server.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            use std::io::BufRead;
            let mut request = std::io::BufReader::new(&stream);
            loop {
                let mut line = String::new();
                if request.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .unwrap();
        });
        let temp = tempfile::tempdir().unwrap();
        let mut events = Vec::new();
        download_with_progress(
            &url,
            None,
            &temp.path().join("asset"),
            &hex::encode(Sha256::digest(b"hello")),
            Some(5),
            |done, total| events.push((done, total)),
        )
        .unwrap();
        worker.join().unwrap();
        assert_eq!(events.first(), Some(&(0, Some(5))));
        assert_eq!(events.last(), Some(&(5, Some(5))));
        assert!(events.windows(2).all(|pair| pair[0].0 <= pair[1].0));
        assert!(validate_url("http://127.0.0.1.example.org/asset").is_err());
        assert_eq!(validate_url("https://example.org/asset").unwrap(), true);
    }
}
