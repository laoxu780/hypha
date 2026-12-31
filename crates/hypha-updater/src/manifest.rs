use crate::error::{error, UpdateErrorKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::Path,
};

use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::{
    http::validate_url,
    keys::{TrustedReleaseKey, TRUSTED_RELEASE_KEYS},
};

pub const SCHEMA_VERSION: u32 = 2;
pub const SIGNATURE_DOMAIN: &[u8] = b"hypha-update-manifest-v2\n";
pub const MAX_METADATA_BYTES: u64 = 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const RELEASE_BASE: &str = "https://github.com/laoxu780/hypha/releases/latest/download";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    #[default]
    Stable,
    Beta,
}

impl Channel {
    pub const fn filenames(self) -> (&'static str, &'static str) {
        match self {
            Self::Stable => ("update-manifest.v2.json", "update-manifest.v2.sig.json"),
            Self::Beta => (
                "update-manifest.beta.v2.json",
                "update-manifest.beta.v2.sig.json",
            ),
        }
    }

    pub fn urls(self) -> (String, String) {
        let (manifest, signature) = self.filenames();
        (
            format!("{RELEASE_BASE}/{manifest}"),
            format!("{RELEASE_BASE}/{signature}"),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    TarGz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetLayout {
    MacosAppBundle,
    BinaryDir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTarget {
    pub filename: String,
    pub relative_path: String,
    pub sha256: String,
    pub size: u64,
    pub format: ArchiveFormat,
    pub layout: TargetLayout,
    pub expected_entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema_version: u32,
    pub channel: Channel,
    pub version: String,
    pub release_seq: u64,
    pub published_at: String,
    pub expires_at: String,
    pub min_self_update_version: String,
    pub migration_notice: Option<String>,
    pub notes_url: Option<String>,
    pub notes: Option<String>,
    pub mirrors: Vec<String>,
    pub targets: BTreeMap<String, ReleaseTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    pub schema_version: u32,
    pub key_id: String,
    pub algorithm: String,
    pub signature_b64: String,
}

fn signing_payload(bytes: &[u8]) -> Vec<u8> {
    [SIGNATURE_DOMAIN, bytes].concat()
}

pub fn sign(key_id: &str, secret: &[u8; 32], bytes: &[u8]) -> SignatureEnvelope {
    let signature = SigningKey::from_bytes(secret).sign(&signing_payload(bytes));
    SignatureEnvelope {
        schema_version: SCHEMA_VERSION,
        key_id: key_id.into(),
        algorithm: "ed25519".into(),
        signature_b64: STANDARD.encode(signature.to_bytes()),
    }
}

pub fn verify(bytes: &[u8], envelope: &[u8]) -> Result<Manifest> {
    verify_with_keys(
        bytes,
        envelope,
        TRUSTED_RELEASE_KEYS,
        OffsetDateTime::now_utc(),
    )
}

pub(crate) fn verify_with_keys(
    bytes: &[u8],
    envelope: &[u8],
    keys: &[TrustedReleaseKey],
    now: OffsetDateTime,
) -> Result<Manifest> {
    ensure!(
        envelope.len() as u64 <= MAX_METADATA_BYTES,
        "signature envelope too large"
    );
    let envelope: SignatureEnvelope =
        serde_json::from_slice(envelope).context("invalid update signature envelope")?;
    ensure!(
        envelope.schema_version == SCHEMA_VERSION && envelope.algorithm == "ed25519",
        "unsupported update signature envelope"
    );
    let key = keys
        .iter()
        .find(|key| key.key_id == envelope.key_id)
        .context("unknown release key")?;
    ensure!(!key.revoked, "release key has been revoked");
    verify_with_key(bytes, &envelope, &parse_key(key.public_key_hex)?, now)
}

pub fn verify_with_key(
    bytes: &[u8],
    envelope: &SignatureEnvelope,
    key: &[u8; 32],
    now: OffsetDateTime,
) -> Result<Manifest> {
    ensure!(
        bytes.len() as u64 <= MAX_METADATA_BYTES,
        "manifest too large"
    );
    ensure!(
        envelope.schema_version == SCHEMA_VERSION && envelope.algorithm == "ed25519",
        "unsupported update signature envelope"
    );
    let verify = || -> Result<()> {
        let key = VerifyingKey::from_bytes(key)?;
        let signature = Signature::from_slice(&STANDARD.decode(&envelope.signature_b64)?)?;
        key.verify_strict(&signing_payload(bytes), &signature)?;
        Ok(())
    };
    verify().map_err(|cause| {
        error(
            UpdateErrorKind::Integrity,
            format!("release manifest signature verification failed: {cause:#}"),
        )
    })?;
    let manifest: Manifest =
        serde_json::from_slice(bytes).context("invalid v2 release manifest")?;
    manifest.validate(now)?;
    Ok(manifest)
}

pub fn parse_key(hex: &str) -> Result<[u8; 32]> {
    hex::decode(hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32-byte Ed25519 key"))
}

pub(crate) fn safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.ends_with([' ', '.'])
                && !part.chars().any(|c| {
                    c.is_control() || matches!(c, '\\' | ':' | '"' | '*' | '?' | '<' | '>' | '|')
                })
                && !matches!(
                    part.split('.')
                        .next()
                        .unwrap_or_default()
                        .to_ascii_uppercase()
                        .as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
}

impl Manifest {
    pub fn validate(&self, now: OffsetDateTime) -> Result<()> {
        ensure!(
            self.schema_version == SCHEMA_VERSION && self.release_seq != 0,
            "invalid update schema or release sequence"
        );
        let version = Version::parse(&self.version)?;
        let minimum = Version::parse(&self.min_self_update_version)?;
        ensure!(
            minimum.cmp_precedence(&version).is_le(),
            "minimum update version exceeds release version"
        );
        let signed = OffsetDateTime::parse(&self.published_at, &Rfc3339)?;
        let expiry = OffsetDateTime::parse(&self.expires_at, &Rfc3339)?;
        ensure!(expiry > signed, "invalid update publication interval");
        if now >= expiry {
            return Err(error(
                UpdateErrorKind::Expired,
                "update manifest has expired",
            ));
        }
        if signed > now + time::Duration::minutes(5) {
            return Err(error(
                UpdateErrorKind::PublicationInFuture,
                "update publication time is in the future",
            ));
        }
        ensure!(
            !self.mirrors.is_empty() && !self.targets.is_empty(),
            "release must include mirrors and targets"
        );
        for mirror in &self.mirrors {
            let uri = validate_url(mirror)?;
            ensure!(uri.query().is_none(), "mirror base may not contain a query");
        }
        if let Some(notes) = &self.notes_url {
            validate_url(notes)?;
        }
        for target in self.targets.values() {
            ensure!(
                safe_path(&target.filename) && !target.filename.contains('/'),
                "unsafe archive filename"
            );
            ensure!(
                safe_path(&target.relative_path)
                    && target
                        .relative_path
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b)),
                "unsafe mirror archive path"
            );
            ensure!(
                target.relative_path.rsplit('/').next() == Some(&target.filename),
                "mirror path does not match filename"
            );
            ensure!(
                target.size > 0 && target.size <= MAX_ARCHIVE_BYTES,
                "invalid archive size"
            );
            ensure!(
                hex::decode(&target.sha256).is_ok_and(|digest| digest.len() == 32),
                "invalid archive SHA-256"
            );
            ensure!(
                ![Channel::Stable, Channel::Beta].iter().any(|channel| {
                    let (m, s) = channel.filenames();
                    [
                        m,
                        s,
                        "staged.json",
                        "release-sequence.json",
                        "update-journal.json",
                    ]
                    .contains(&target.filename.as_str())
                }),
                "archive filename conflicts with update metadata"
            );
            let mut seen = BTreeSet::new();
            ensure!(
                !target.expected_entries.is_empty()
                    && target
                        .expected_entries
                        .iter()
                        .all(|entry| safe_path(entry) && seen.insert(entry.to_ascii_lowercase())),
                "invalid expected archive entries"
            );
        }
        Ok(())
    }

    pub fn eligibility(
        &self,
        current: &str,
        last: u64,
        channel: Channel,
        force: bool,
    ) -> Result<Eligibility> {
        self.evaluate_eligibility(current, last, channel, force, !force)
    }

    pub(crate) fn install_eligibility(
        &self,
        current: &str,
        last: u64,
        channel: Channel,
        force: bool,
    ) -> Result<Eligibility> {
        self.evaluate_eligibility(current, last, channel, force, false)
    }

    fn evaluate_eligibility(
        &self,
        current: &str,
        last: u64,
        channel: Channel,
        force: bool,
        allow_older: bool,
    ) -> Result<Eligibility> {
        ensure!(
            self.channel == channel,
            "release channel does not match requested channel"
        );
        let current = Version::parse(current)?;
        let target = Version::parse(&self.version)?;
        let order = target.cmp_precedence(&current);
        if order.is_lt() && allow_older {
            return Ok(Eligibility::Current);
        }
        ensure!(!order.is_lt(), "release would downgrade installed version");
        ensure!(
            self.release_seq >= last,
            "release sequence is older than installed sequence"
        );
        if order.is_eq() && !force {
            return Ok(Eligibility::Current);
        }
        ensure!(
            self.release_seq > last || (force && order.is_eq() && self.release_seq == last),
            "release sequence is not newer than installed sequence"
        );
        if current
            .cmp_precedence(&Version::parse(&self.min_self_update_version)?)
            .is_lt()
        {
            return Ok(Eligibility::MigrationRequired {
                notice: self.migration_notice.clone().unwrap_or_else(|| {
                    "Install the new release manually before using automatic updates.".into()
                }),
            });
        }
        Ok(Eligibility::Available)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Eligibility {
    Available,
    Current,
    MigrationRequired { notice: String },
}

fn open_regular(path: &Path) -> Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x00200000);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "update metadata or archive is not a regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "update file is a Windows reparse point"
        );
    }
    Ok(file)
}

pub(crate) fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    open_regular(path)?
        .take(MAX_METADATA_BYTES + 1)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= MAX_METADATA_BYTES,
        "update metadata too large"
    );
    Ok(data)
}

pub fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut hash = Sha256::new();
    let count = std::io::copy(
        &mut open_regular(path)?.take(MAX_ARCHIVE_BYTES + 1),
        &mut hash,
    )?;
    ensure!(count <= MAX_ARCHIVE_BYTES, "archive too large");
    Ok((hex::encode(hash.finalize()), count))
}

impl ReleaseTarget {
    pub fn verify_archive(&self, path: &Path) -> Result<()> {
        let (hash, size) = hash_file(path)?;
        ensure!(size == self.size, "archive size mismatch");
        if !hash.eq_ignore_ascii_case(&self.sha256) {
            return Err(error(
                UpdateErrorKind::Integrity,
                "archive SHA-256 mismatch",
            ));
        }
        Ok(())
    }

    pub(crate) fn copy_verified(&self, path: &Path, private_copy: &mut File) -> Result<()> {
        let mut source = open_regular(path)?.take(self.size + 1);
        let mut hash = Sha256::new();
        let mut buf = [0; 64 * 1024];
        let mut total = 0;
        loop {
            let count = source.read(&mut buf)?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > self.size {
                bail!("archive size mismatch");
            }
            hash.update(&buf[..count]);
            private_copy.write_all(&buf[..count])?;
        }
        ensure!(total == self.size, "archive size mismatch");
        if !hex::encode(hash.finalize()).eq_ignore_ascii_case(&self.sha256) {
            return Err(error(
                UpdateErrorKind::Integrity,
                "archive SHA-256 mismatch",
            ));
        }
        private_copy.sync_all()?;
        Ok(())
    }
}
