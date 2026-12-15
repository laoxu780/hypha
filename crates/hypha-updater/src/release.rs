use crate::{
    archive::extract_target,
    manifest::{
        hash_file, ArchiveFormat, Channel, Manifest, ReleaseTarget, TargetLayout, SCHEMA_VERSION,
    },
};
use anyhow::{ensure, Context, Result};
use std::{collections::BTreeMap, path::Path};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub struct ReleaseOptions {
    pub version: String,
    pub sequence: u64,
    pub channel: Channel,
    pub min_self_update: String,
    pub expires_days: u16,
    pub migration_notice: Option<String>,
    pub mirrors: Vec<String>,
    pub notes_url: Option<String>,
    pub notes: Option<String>,
}

pub fn build_manifest(dist: &Path, options: ReleaseOptions) -> Result<Manifest> {
    let mut targets = BTreeMap::new();
    let mac = [
        "Hypha.app/Contents/MacOS/Hypha",
        "Hypha.app/Contents/MacOS/hyphactl",
        "Hypha.app/Contents/MacOS/hyphad",
        "Hypha.app/Contents/MacOS/hypha-ca",
        "Hypha.app/Contents/Info.plist",
        "Hypha.app/Contents/Resources/AppIcon.icns",
    ];
    let win = [
        "Hypha.exe",
        "hyphactl.exe",
        "hyphad.exe",
        "hypha-ca.exe",
        "wintun.dll",
    ];
    let mut add = |key: &str, format, layout, expected_entries: Vec<String>| -> Result<()> {
        let suffix = match format {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::TarGz => "tar.gz",
        };
        let filename = format!("hypha-{key}.{suffix}");
        let path = dist.join(&filename);
        if !path.try_exists()? {
            return Ok(());
        }
        let (sha256, size) = hash_file(&path)?;
        let target = ReleaseTarget {
            relative_path: filename.clone(),
            filename,
            sha256,
            size,
            format,
            layout,
            expected_entries,
        };
        verify_target(dist, &target)?;
        targets.insert(key.into(), target);
        Ok(())
    };
    use ArchiveFormat::{TarGz, Zip};
    use TargetLayout::{BinaryDir, MacosAppBundle};
    for arch in ["arm64", "x64"] {
        add(
            &format!("macos-{arch}"),
            Zip,
            MacosAppBundle,
            mac.iter().map(|s| (*s).into()).collect(),
        )?;
        for kind in ["core", "desktop"] {
            let key = format!("linux-{arch}-{kind}");
            let mut expected = vec!["hyphactl", "hyphad", "hypha-ca"];
            if kind == "desktop" {
                expected.extend(["hypha", "share/hypha-desktop.desktop", "share/hypha.png"]);
            }
            add(
                &key,
                TarGz,
                BinaryDir,
                expected
                    .iter()
                    .map(|entry| format!("hypha-{key}/{entry}"))
                    .collect(),
            )?;
        }
    }
    add(
        "windows-x64",
        Zip,
        BinaryDir,
        win.iter().map(|s| (*s).into()).collect(),
    )?;
    add(
        "unraid-x86_64",
        Zip,
        BinaryDir,
        vec!["hypha-unraid-x86_64/hypha.plg".into()],
    )?;
    add(
        "routeros-amd64-arm64",
        TarGz,
        BinaryDir,
        [
            "hypha-routeros-amd64.tar",
            "hypha-routeros-arm64.tar",
            "routeros-setup.rsc",
        ]
        .iter()
        .map(|s| (*s).into())
        .collect(),
    )?;
    ensure!(options.expires_days > 0, "release expiry must be positive");
    let now = OffsetDateTime::now_utc();
    let manifest = Manifest {
        schema_version: SCHEMA_VERSION,
        channel: options.channel,
        version: options.version,
        release_seq: options.sequence,
        published_at: now.format(&Rfc3339)?,
        expires_at: (now + time::Duration::days(options.expires_days.into())).format(&Rfc3339)?,
        min_self_update_version: options.min_self_update,
        migration_notice: options.migration_notice,
        notes_url: options.notes_url,
        notes: options.notes,
        mirrors: options.mirrors,
        targets,
    };
    manifest.validate(now)?;
    Ok(manifest)
}

fn verify_target(dist: &Path, target: &ReleaseTarget) -> Result<()> {
    let path = dist.join(&target.filename);
    target.verify_archive(&path)?;
    let tmp = tempfile::tempdir()?;
    extract_target(&path, target, &tmp.path().join("archive"))
        .with_context(|| format!("invalid release archive {}", target.filename))
}

pub fn verify_dist(manifest: &Manifest, dist: &Path) -> Result<()> {
    for target in manifest.targets.values() {
        verify_target(dist, target)?;
    }
    Ok(())
}

pub fn verify_files(manifest: &Path, signature: &Path) -> Result<Manifest> {
    crate::manifest::verify(
        &crate::manifest::read_bounded(manifest)?,
        &crate::manifest::read_bounded(signature)?,
    )
}

pub fn self_verify(
    bytes: &[u8],
    envelope: &crate::manifest::SignatureEnvelope,
    public: &[u8; 32],
) -> Result<Manifest> {
    crate::manifest::verify_with_key(bytes, envelope, public, OffsetDateTime::now_utc())
}
