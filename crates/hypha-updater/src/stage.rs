use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    http::{download, fetch_metadata, ProgressCallback},
    journal::{atomic_json, lock},
    manifest::{self, Channel, Eligibility, Manifest, ReleaseTarget},
    strategy::{target_key, UpdateStrategy},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckOptions {
    pub current_version: String,
    pub channel: Channel,
    pub last_sequence: u64,
    pub force: bool,
    pub strategy: UpdateStrategy,
    pub mirrors: Vec<String>,
    pub manifest_urls: Option<(String, String)>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub manifest: Manifest,
    pub eligibility: Eligibility,
    pub strategy: UpdateStrategy,
    pub target_key: String,
    #[serde(skip)]
    bytes: Vec<u8>,
    #[serde(skip)]
    signature: Vec<u8>,
    #[serde(skip)]
    extra_mirrors: Vec<String>,
}

impl CheckResult {
    pub fn target(&self) -> Option<&ReleaseTarget> {
        self.manifest.targets.get(&self.target_key)
    }

    pub fn save_metadata(&self, dir: &Path) -> Result<()> {
        let (manifest, signature) = self.manifest.channel.filenames();
        crate::journal::atomic_write(&dir.join(manifest), &self.bytes)?;
        crate::journal::atomic_write(&dir.join(signature), &self.signature)
    }
}

/// Reverify metadata prepared by a separate download process.
pub fn check_local(options: &CheckOptions, dir: &Path) -> Result<CheckResult> {
    let (manifest, signature) = options.channel.filenames();
    let bytes = manifest::read_bounded(&dir.join(manifest))?;
    let signature = manifest::read_bounded(&dir.join(signature))?;
    let manifest = manifest::verify(&bytes, &signature)?;
    finish_check(options, bytes, signature, manifest)
}

pub fn check(options: &CheckOptions) -> Result<CheckResult> {
    ensure_unprivileged_network()?;
    let (m, s) = options
        .manifest_urls
        .clone()
        .unwrap_or_else(|| options.channel.urls());
    let (name, sig_name) = options.channel.filenames();
    let mut sources = vec![(m, s)];
    for base in &options.mirrors {
        let base = crate::http::validate_url(base)?;
        ensure!(
            base.query().is_none(),
            "update mirror may not contain a query"
        );
        let base = base.to_string();
        let base = base.trim_end_matches('/');
        sources.push((format!("{base}/{name}"), format!("{base}/{sig_name}")));
    }
    let mut failures = Vec::new();
    for (manifest_url, signature_url) in sources {
        let attempt = (|| {
            let bytes = fetch_metadata(&manifest_url)?;
            let signature = fetch_metadata(&signature_url)?;
            let manifest = manifest::verify(&bytes, &signature)?;
            finish_check(options, bytes, signature, manifest)
        })();
        match attempt {
            Ok(check) => return Ok(check),
            Err(error) => failures.push(format!("{error:#}")),
        }
    }
    anyhow::bail!("cannot verify release metadata: {}", failures.join("; "))
}

pub(crate) fn finish_check(
    options: &CheckOptions,
    bytes: Vec<u8>,
    signature: Vec<u8>,
    manifest: Manifest,
) -> Result<CheckResult> {
    let eligibility = manifest.eligibility(
        &options.current_version,
        options.last_sequence,
        options.channel,
        options.force,
    )?;
    let has_desktop =
        matches!(&options.strategy, UpdateStrategy::SelfReplace { layout } if layout.has_desktop());
    let target_key = target_key(std::env::consts::OS, std::env::consts::ARCH, has_desktop)?.into();
    Ok(CheckResult {
        manifest,
        eligibility,
        strategy: options.strategy.clone(),
        target_key,
        bytes,
        signature,
        extra_mirrors: options.mirrors.clone(),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Staged {
    pub dir: PathBuf,
    pub version: String,
    pub target_key: String,
    pub staged_at: i64,
    pub archive_sha256: String,
}

pub fn cached(check: &CheckResult, cache: &Path) -> Option<Staged> {
    let target = check.target()?;
    let dir = cache.join(&check.manifest.version);
    let (m, s) = check.manifest.channel.filenames();
    if manifest::read_bounded(&dir.join(m)).ok()? != check.bytes
        || manifest::read_bounded(&dir.join(s)).ok()? != check.signature
    {
        return None;
    }
    target.verify_archive(&dir.join(&target.filename)).ok()?;
    Some(Staged {
        dir,
        version: check.manifest.version.clone(),
        target_key: check.target_key.clone(),
        staged_at: OffsetDateTime::now_utc().unix_timestamp(),
        archive_sha256: target.sha256.clone(),
    })
}

pub fn stage(
    check: &CheckResult,
    cache: &Path,
    progress: &mut ProgressCallback<'_>,
) -> Result<Staged> {
    #[cfg(not(test))]
    ensure_unprivileged_network()?;
    ensure!(
        check.eligibility == Eligibility::Available,
        "release is not eligible for staging"
    );
    ensure!(
        matches!(check.strategy, UpdateStrategy::SelfReplace { .. }),
        "installation is externally managed"
    );
    check.manifest.validate(OffsetDateTime::now_utc())?;
    let target = check
        .target()
        .context("release has no archive for this installation")?;
    fs::create_dir_all(cache)?;
    let _lock = lock(
        &cache.join("download.lock"),
        "another update download is already in progress",
    )?;
    let dir = cache.join(&check.manifest.version);
    fs::create_dir_all(&dir)?;
    let archive = dir.join(&target.filename);
    let part = dir.join(format!("{}.part", &target.filename));
    if target.verify_archive(&archive).is_err() {
        if archive.exists() {
            fs::remove_file(&archive)?;
        }
        let mirrors = [
            check.manifest.mirrors.as_slice(),
            check.extra_mirrors.as_slice(),
        ]
        .concat();
        download(target, &mirrors, &part, &archive, progress)?;
    }
    check.save_metadata(&dir)?;
    let staged = Staged {
        dir: dir.clone(),
        version: check.manifest.version.clone(),
        target_key: check.target_key.clone(),
        staged_at: OffsetDateTime::now_utc().unix_timestamp(),
        archive_sha256: target.sha256.clone(),
    };
    atomic_json(&dir.join("staged.json"), &staged)?;
    for entry in fs::read_dir(cache)?.flatten() {
        let path = entry.path();
        if path != dir
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| semver::Version::parse(name).is_ok())
            && path.join("staged.json").is_file()
        {
            let _ = fs::remove_dir_all(path);
        }
    }
    Ok(staged)
}

#[derive(Default, Serialize, Deserialize)]
pub struct Preferences {
    pub channel: Channel,
}

impl Preferences {
    pub fn load(cache: &Path) -> Result<Self> {
        let path = cache.join("preferences.json");
        if !path.exists() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_slice(&manifest::read_bounded(&path)?)?)
    }
    pub fn save(&self, cache: &Path) -> Result<()> {
        fs::create_dir_all(cache)?;
        atomic_json(&cache.join("preferences.json"), self)
    }
}

pub fn cache_dir() -> Result<PathBuf> {
    Ok(dirs::cache_dir()
        .context("cannot locate the user cache directory")?
        .join("hypha/updates"))
}

pub fn ensure_unprivileged_network() -> Result<()> {
    #[cfg(unix)]
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "run update check or download as a regular user, then elevate only install-staged"
    );
    #[cfg(windows)]
    ensure!(
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() } == 0,
        "run update check or download outside the Administrator terminal"
    );
    Ok(())
}
