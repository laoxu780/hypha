pub mod archive;
pub mod http;
pub mod install;
pub mod manifest;

use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Serialize};

pub use archive::extract_archive;
pub use install::{
    ca_bin_name, cleanup_stale_backups, cli_bin_name, daemon_bin_name, desktop_bin_name,
    InstallLayout, InstallTransaction,
};
pub use manifest::{
    asset_key_for_platform, build_manifest_from_dist, current_platform_asset_key, hash_file_sha256,
    is_newer_version, parse_hex_key_32, parse_semver, sign_manifest_bytes, verify_manifest_bytes,
    ArchiveFormat, ReleaseAsset, ReleaseManifest, DEFAULT_MANIFEST_URL,
    DEFAULT_RELEASE_PUBLIC_KEY_HEX, KNOWN_RELEASE_ASSETS, MANIFEST_SCHEMA_VERSION,
};

#[derive(Debug, Clone)]
pub struct UpdateConfig {
    pub manifest_url: String,
    pub signature_url: Option<String>,
    pub public_key_hex: String,
    pub current_version: String,
    pub token: Option<String>,
    pub has_desktop: bool,
}

impl UpdateConfig {
    pub fn for_current(current_version: impl Into<String>, has_desktop: bool) -> Self {
        let manifest_url = std::env::var("HYPHA_UPDATE_MANIFEST_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_MANIFEST_URL.to_string());
        let public_key_hex = std::env::var("HYPHA_UPDATE_PUBKEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_RELEASE_PUBLIC_KEY_HEX.to_string());
        let token = std::env::var("HYPHA_UPDATE_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        Self {
            manifest_url,
            signature_url: None,
            public_key_hex,
            current_version: current_version.into(),
            token,
            has_desktop,
        }
    }

    pub fn resolved_signature_url(&self) -> String {
        self.signature_url
            .clone()
            .unwrap_or_else(|| format!("{}.sig", self.manifest_url))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub asset_key: String,
    pub asset: Option<ReleaseAsset>,
    pub published_at: String,
    pub notes_url: Option<String>,
    pub notes: Option<String>,
}

/// Fetches the remote `update-manifest.json` + `.sig`, verifies the Ed25519 signature,
/// and compares the remote SemVer against `config.current_version`.
pub fn check_for_update(config: &UpdateConfig) -> Result<UpdateCheckResult> {
    let pub_key = parse_hex_key_32(&config.public_key_hex)?;
    ensure!(
        pub_key != [0u8; 32],
        "release verification public key is not configured"
    );

    let manifest_bytes = http::fetch_small_bytes(&config.manifest_url, config.token.as_deref())?;
    let sig_url = config.resolved_signature_url();
    let sig_bytes = http::fetch_small_bytes(&sig_url, config.token.as_deref())?;
    let sig_b64 = std::str::from_utf8(&sig_bytes)
        .map_err(|_| anyhow!("manifest signature file is not valid UTF-8"))?;

    let manifest = verify_manifest_bytes(&pub_key, &manifest_bytes, sig_b64)?;
    let update_available = is_newer_version(&config.current_version, &manifest.version)?;
    let asset_key = current_platform_asset_key(config.has_desktop)?;
    let asset = manifest.assets.get(asset_key).cloned().or_else(|| {
        // Fallback between Windows MSVC/GNU if only one is published.
        if asset_key == "windows-x64-gnu" {
            manifest.assets.get("windows-x64").cloned()
        } else {
            None
        }
    });

    Ok(UpdateCheckResult {
        current_version: config.current_version.clone(),
        latest_version: manifest.version,
        update_available,
        asset_key: asset_key.to_string(),
        asset,
        published_at: manifest.published_at,
        notes_url: manifest.notes_url,
        notes: manifest.notes,
    })
}

/// Downloads the verified release asset, verifies its SHA-256 digest and size,
/// and extracts it into a fresh subdirectory inside `work_dir`.
pub fn download_and_extract(
    asset: &ReleaseAsset,
    token: Option<&str>,
    work_dir: &Path,
) -> Result<PathBuf> {
    download_and_extract_with_progress(asset, token, work_dir, |_, _| {})
}

pub fn download_and_extract_with_progress(
    asset: &ReleaseAsset,
    token: Option<&str>,
    work_dir: &Path,
    progress: impl FnMut(u64, Option<u64>),
) -> Result<PathBuf> {
    let archive_path = work_dir.join(&asset.filename);
    http::download_with_progress(
        &asset.url,
        token,
        &archive_path,
        &asset.sha256,
        Some(asset.size),
        progress,
    )?;
    let extract_dir = work_dir.join("extracted");
    archive::extract_archive(&archive_path, asset.format, &extract_dir)?;
    Ok(extract_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Write;
    use tempfile::TempDir;

    fn sample_keypair() -> ([u8; 32], [u8; 32]) {
        let secret = [42u8; 32];
        let pub_key = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
        (secret, pub_key)
    }

    fn sample_manifest(version: &str) -> ReleaseManifest {
        let mut assets = BTreeMap::new();
        assets.insert(
            "linux-x64-core".to_string(),
            ReleaseAsset {
                filename: "hypha-linux-x64-core.tar.gz".to_string(),
                url: "https://example.invalid/hypha-linux-x64-core.tar.gz".to_string(),
                sha256: "a".repeat(64),
                size: 1234,
                format: ArchiveFormat::TarGz,
            },
        );
        ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            version: version.to_string(),
            published_at: "2026-12-14T15:30:00Z".to_string(),
            notes_url: Some("https://example.invalid/releases/v0.2.0".to_string()),
            notes: Some("Release summary".to_string()),
            assets,
        }
    }

    #[test]
    fn manifest_sign_and_verify_detects_tampering_and_wrong_key() {
        let (secret, pub_key) = sample_keypair();
        let manifest = sample_manifest("0.2.0");
        let bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig = sign_manifest_bytes(&secret, &bytes);

        let verified = verify_manifest_bytes(&pub_key, &bytes, &sig).unwrap();
        assert_eq!(verified, manifest);

        // Tampered byte must fail verification.
        let mut tampered = bytes.clone();
        tampered[0] ^= 0x01;
        assert!(verify_manifest_bytes(&pub_key, &tampered, &sig).is_err());

        // Wrong public key must fail verification.
        let wrong_pub = SigningKey::from_bytes(&[7u8; 32]).verifying_key().to_bytes();
        assert!(verify_manifest_bytes(&wrong_pub, &bytes, &sig).is_err());
    }

    #[test]
    fn semver_comparison_blocks_downgrade_and_equal() {
        assert!(is_newer_version("0.1.0", "0.1.1").unwrap());
        assert!(is_newer_version("v0.1.0", "v0.2.0").unwrap());
        assert!(!is_newer_version("0.1.0", "0.1.0").unwrap());
        assert!(!is_newer_version("0.2.0", "0.1.9").unwrap());
    }

    #[test]
    fn platform_asset_selection_matches_core_and_desktop() {
        assert_eq!(
            asset_key_for_platform("macos", "aarch64", false).unwrap(),
            "macos-arm64"
        );
        assert_eq!(
            asset_key_for_platform("macos", "x86_64", true).unwrap(),
            "macos-x64"
        );
        assert_eq!(
            asset_key_for_platform("linux", "x86_64", false).unwrap(),
            "linux-x64-core"
        );
        assert_eq!(
            asset_key_for_platform("linux", "x86_64", true).unwrap(),
            "linux-x64-desktop"
        );
        assert_eq!(
            asset_key_for_platform("linux", "aarch64", false).unwrap(),
            "linux-arm64-core"
        );
        assert_eq!(
            asset_key_for_platform("linux", "aarch64", true).unwrap(),
            "linux-arm64-desktop"
        );
    }

    #[test]
    fn tar_gz_extract_and_binary_dir_atomic_rollback() {
        let tmp = TempDir::new().unwrap();
        let install_dir = tmp.path().canonicalize().unwrap().join("bin");
        fs::create_dir_all(&install_dir).unwrap();

        let cli_name = cli_bin_name();
        let hyphad_name = daemon_bin_name();
        fs::write(install_dir.join(cli_name), b"old-hypha").unwrap();
        fs::write(install_dir.join(hyphad_name), b"old-hyphad").unwrap();

        // Build a tar.gz containing the new binaries.
        let archive_path = tmp.path().join("release.tar.gz");
        {
            let file = fs::File::create(&archive_path).unwrap();
            let enc = GzEncoder::new(file, Compression::default());
            let mut tar = tar::Builder::new(enc);
            for (name, content) in [
                (cli_name, &b"new-hypha"[..]),
                (hyphad_name, &b"new-hyphad"[..]),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                tar.append_data(&mut header, format!("hypha-core/{name}"), &content[..])
                    .unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }

        let extracted = tmp.path().join("extracted");
        extract_archive(&archive_path, ArchiveFormat::TarGz, &extracted).unwrap();

        let layout = InstallLayout::detect_from_exe(&install_dir.join(cli_name)).unwrap();
        assert_eq!(layout.cli_path(), install_dir.join(cli_name));
        assert_eq!(layout.hyphad_path(), install_dir.join(hyphad_name));
        assert!(!layout.has_desktop());
        let tx = InstallTransaction::apply(&layout, &extracted).unwrap();
        assert_eq!(fs::read(install_dir.join(cli_name)).unwrap(), b"new-hypha");
        assert_eq!(
            fs::read(install_dir.join(hyphad_name)).unwrap(),
            b"new-hyphad"
        );

        // Simulate post-update health-check failure -> rollback must restore exact old binaries.
        tx.rollback().unwrap();
        assert_eq!(fs::read(install_dir.join(cli_name)).unwrap(), b"old-hypha");
        assert_eq!(
            fs::read(install_dir.join(hyphad_name)).unwrap(),
            b"old-hyphad"
        );
    }

    #[test]
    fn zip_rejects_path_traversal() {
        let tmp = TempDir::new().unwrap();
        let zip_path = tmp.path().join("evil.zip");
        {
            let file = fs::File::create(&zip_path).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file("../escape.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"evil").unwrap();
            writer.finish().unwrap();
        }
        let dest = tmp.path().join("out");
        assert!(extract_archive(&zip_path, ArchiveFormat::Zip, &dest).is_err());
    }

    #[test]
    fn end_to_end_http_check_download_verify_and_extract() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        use std::thread;

        let (secret, pub_key) = sample_keypair();
        let tmp = TempDir::new().unwrap();

        // Create a valid zip archive for the current platform.
        let zip_path = tmp.path().join("hypha-test.zip");
        {
            let file = fs::File::create(&zip_path).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file("hypha-bin/hypha", zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"hypha-v0.2.0").unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = fs::read(&zip_path).unwrap();
        let (sha256, size) = hash_file_sha256(&zip_path).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let asset_key = current_platform_asset_key(false).unwrap().to_string();
        let mut assets = BTreeMap::new();
        assets.insert(
            asset_key.clone(),
            ReleaseAsset {
                filename: "hypha-test.zip".to_string(),
                url: format!("http://{addr}/hypha-test.zip"),
                sha256,
                size,
                format: ArchiveFormat::Zip,
            },
        );
        let manifest = ReleaseManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            version: "0.2.0".to_string(),
            published_at: "2026-12-14T16:00:00Z".to_string(),
            notes_url: Some("https://github.com/laoxu780/hypha/releases/tag/v0.2.0".to_string()),
            notes: Some("Test release".to_string()),
            assets,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig_bytes = format!("{}\n", sign_manifest_bytes(&secret, &manifest_bytes)).into_bytes();

        let m_bytes = manifest_bytes.clone();
        let s_bytes = sig_bytes.clone();
        let z_bytes = zip_bytes.clone();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("/");
                // Drain remaining request headers.
                loop {
                    let mut h = String::new();
                    reader.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                let body = match path {
                    "/update-manifest.json" => &m_bytes,
                    "/update-manifest.json.sig" => &s_bytes,
                    "/hypha-test.zip" => &z_bytes,
                    _ => panic!("unexpected path {path}"),
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });

        let cfg = UpdateConfig {
            manifest_url: format!("http://{addr}/update-manifest.json"),
            signature_url: None,
            public_key_hex: hex::encode(pub_key),
            current_version: "0.1.0".to_string(),
            token: None,
            has_desktop: false,
        };
        let check = check_for_update(&cfg).unwrap();
        assert!(check.update_available);
        assert_eq!(check.latest_version, "0.2.0");
        assert_eq!(check.asset_key, asset_key);

        let work = TempDir::new().unwrap();
        let extracted = download_and_extract(check.asset.as_ref().unwrap(), None, work.path()).unwrap();
        assert_eq!(
            fs::read(extracted.join("hypha-bin/hypha")).unwrap(),
            b"hypha-v0.2.0"
        );
        server.join().unwrap();
    }
}
