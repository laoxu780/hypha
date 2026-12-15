use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const SIGNATURE_DOMAIN: &[u8] = b"hypha-update-manifest-v1\n";

/// Default public GitHub Releases manifest URL for `laoxu780/hypha`.
pub const DEFAULT_MANIFEST_URL: &str =
    "https://github.com/laoxu780/hypha/releases/latest/download/update-manifest.json";

/// Embedded Ed25519 release verification public key (32 bytes, hex encoded).
pub const DEFAULT_RELEASE_PUBLIC_KEY_HEX: &str =
    "fbe3b9e71eafc26a081343f1223e90251f320670795b0eeb8d026a5557cfab2d";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    TarGz,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub filename: String,
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub format: ArchiveFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema_version: u32,
    pub version: String,
    pub published_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub assets: BTreeMap<String, ReleaseAsset>,
}

/// Known release asset specifications mapped from manifest key to `(filename, format)`.
// Archive names are stable across the executable rename.
pub const KNOWN_RELEASE_ASSETS: &[(&str, &str, ArchiveFormat)] = &[
    ("macos-arm64", "hypha-macos-arm64.zip", ArchiveFormat::Zip),
    ("macos-x64", "hypha-macos-x64.zip", ArchiveFormat::Zip),
    ("windows-x64", "hypha-windows-x64.zip", ArchiveFormat::Zip),
    (
        "windows-x64-gnu",
        "hypha-windows-x64-gnu.zip",
        ArchiveFormat::Zip,
    ),
    (
        "linux-x64-core",
        "hypha-linux-x64-core.tar.gz",
        ArchiveFormat::TarGz,
    ),
    (
        "linux-x64-desktop",
        "hypha-linux-x64-desktop.tar.gz",
        ArchiveFormat::TarGz,
    ),
    (
        "linux-arm64-core",
        "hypha-linux-arm64-core.tar.gz",
        ArchiveFormat::TarGz,
    ),
    (
        "linux-arm64-desktop",
        "hypha-linux-arm64-desktop.tar.gz",
        ArchiveFormat::TarGz,
    ),
    (
        "unraid-x86_64",
        "hypha-unraid-x86_64.zip",
        ArchiveFormat::Zip,
    ),
    (
        "routeros-amd64-arm64",
        "hypha-routeros-amd64-arm64.tar.gz",
        ArchiveFormat::TarGz,
    ),
];

pub fn parse_hex_key_32(hex_str: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(hex_str.trim()).context("invalid hex key")?;
    raw.try_into()
        .map_err(|_| anyhow!("expected 32-byte (64 hex char) Ed25519 key"))
}

pub fn signing_payload(manifest_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(SIGNATURE_DOMAIN.len() + manifest_bytes.len());
    payload.extend_from_slice(SIGNATURE_DOMAIN);
    payload.extend_from_slice(manifest_bytes);
    payload
}

/// Signs the exact serialized bytes of `update-manifest.json` with an Ed25519 secret key
/// and returns a base64-encoded 64-byte signature.
pub fn sign_manifest_bytes(secret_key: &[u8; 32], manifest_bytes: &[u8]) -> String {
    let signing = SigningKey::from_bytes(secret_key);
    let payload = signing_payload(manifest_bytes);
    let sig: Signature = signing.sign(&payload);
    STANDARD.encode(sig.to_bytes())
}

/// Verifies the detached Ed25519 signature of `update-manifest.json` and parses it.
pub fn verify_manifest_bytes(
    public_key: &[u8; 32],
    manifest_bytes: &[u8],
    signature_b64: &str,
) -> Result<ReleaseManifest> {
    let verifying =
        VerifyingKey::from_bytes(public_key).context("invalid Ed25519 release public key")?;
    let sig_raw = STANDARD
        .decode(signature_b64.trim())
        .context("invalid base64 in manifest signature")?;
    let sig_bytes: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 signature length (expected 64 bytes)"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let payload = signing_payload(manifest_bytes);
    verifying
        .verify(&payload, &sig)
        .map_err(|_| anyhow!("release manifest Ed25519 signature verification failed"))?;

    let manifest: ReleaseManifest =
        serde_json::from_slice(manifest_bytes).context("invalid release manifest JSON")?;
    ensure!(
        manifest.schema_version == MANIFEST_SCHEMA_VERSION,
        "unsupported update manifest schema_version {}",
        manifest.schema_version
    );
    let _ = parse_semver(&manifest.version)?;
    for (key, asset) in &manifest.assets {
        ensure!(
            asset.sha256.len() == 64 && asset.sha256.chars().all(|c| c.is_ascii_hexdigit()),
            "asset '{key}' has invalid sha256 digest"
        );
        ensure!(
            !asset.url.trim().is_empty(),
            "asset '{key}' has empty download url"
        );
    }
    Ok(manifest)
}

pub fn parse_semver(raw: &str) -> Result<Version> {
    let trimmed = raw.trim();
    let normalized = trimmed.strip_prefix('v').unwrap_or(trimmed);
    Version::parse(normalized).with_context(|| format!("invalid SemVer version '{raw}'"))
}

pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool> {
    let cur = parse_semver(current)?;
    let cand = parse_semver(candidate)?;
    Ok(cand > cur)
}

/// Selects the primary release asset key for the given platform tuple.
pub fn asset_key_for_platform(os: &str, arch: &str, has_desktop: bool) -> Result<&'static str> {
    match (os, arch) {
        ("macos", "aarch64") => Ok("macos-arm64"),
        ("macos", "x86_64") => Ok("macos-x64"),
        ("windows", "x86_64") => {
            if cfg!(all(target_os = "windows", target_env = "gnu")) {
                Ok("windows-x64-gnu")
            } else {
                Ok("windows-x64")
            }
        }
        ("linux", "x86_64") => Ok(if has_desktop {
            "linux-x64-desktop"
        } else {
            "linux-x64-core"
        }),
        ("linux", "aarch64") => Ok(if has_desktop {
            "linux-arm64-desktop"
        } else {
            "linux-arm64-core"
        }),
        _ => bail!("unsupported platform for automatic update: {os}/{arch}"),
    }
}

pub fn current_platform_asset_key(has_desktop: bool) -> Result<&'static str> {
    asset_key_for_platform(std::env::consts::OS, std::env::consts::ARCH, has_desktop)
}

/// Computes lowercase hex SHA-256 and file byte length.
pub fn hash_file_sha256(path: &Path) -> Result<(String, u64)> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Scans `dist_dir` for known Hypha release archives and constructs a `ReleaseManifest`.
pub fn build_manifest_from_dist(
    version: &str,
    published_at: String,
    base_url: &str,
    notes_url: Option<String>,
    notes: Option<String>,
    dist_dir: &Path,
) -> Result<ReleaseManifest> {
    let parsed = parse_semver(version)?;
    let base = base_url.trim_end_matches('/');
    let mut assets = BTreeMap::new();
    for &(key, filename, format) in KNOWN_RELEASE_ASSETS {
        let candidate = dist_dir.join(filename);
        if candidate.is_file() {
            let (sha256, size) = hash_file_sha256(&candidate)?;
            assets.insert(
                key.to_string(),
                ReleaseAsset {
                    filename: filename.to_string(),
                    url: format!("{base}/{filename}"),
                    sha256,
                    size,
                    format,
                },
            );
        }
    }
    ensure!(
        !assets.is_empty(),
        "no recognized Hypha release archives found in {}",
        dist_dir.display()
    );
    Ok(ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        version: parsed.to_string(),
        published_at,
        notes_url,
        notes,
        assets,
    })
}
