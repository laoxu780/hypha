use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use flate2::read::GzDecoder;

use crate::manifest::ArchiveFormat;

fn sanitize_relative_path(raw: &Path) -> Result<Option<PathBuf>> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir => {
                bail!("archive entry contains path traversal: {}", raw.display())
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("archive entry contains absolute path: {}", raw.display())
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

pub fn extract_archive(archive_path: &Path, format: ArchiveFormat, dest_dir: &Path) -> Result<()> {
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("failed creating extraction dir {}", dest_dir.display()))?;
    match format {
        ArchiveFormat::Zip => extract_zip(archive_path, dest_dir),
        ArchiveFormat::TarGz => extract_tar_gz(archive_path, dest_dir),
    }
}

fn extract_zip(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("failed opening zip archive {}", archive_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).context("invalid zip archive")?;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(enclosed) = entry.enclosed_name() else {
            bail!("zip entry contains unsafe path: {:?}", entry.name());
        };
        let Some(rel) = sanitize_relative_path(&enclosed)? else {
            continue;
        };
        let out_path = dest_dir.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        if entry.is_symlink() {
            bail!("refusing symlink entry in zip archive: {:?}", entry.name());
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&out_path)
            .with_context(|| format!("failed creating {}", out_path.display()))?;
        io::copy(&mut entry, &mut out_file)?;
        #[cfg(unix)]
        if let Some(mode) = entry.unix_mode() {
            use std::os::unix::fs::PermissionsExt;
            let perm = mode & 0o777;
            if perm != 0 {
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(perm));
            }
        }
    }
    Ok(())
}

fn extract_tar_gz(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("failed opening tar.gz archive {}", archive_path.display()))?;
    let decoder = GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);

    for entry in archive.entries().context("invalid tar.gz archive")? {
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        let path = entry.path()?.into_owned();
        let Some(rel) = sanitize_relative_path(&path)? else {
            continue;
        };
        let out_path = dest_dir.join(&rel);

        if entry_type.is_dir() {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        ensure!(
            entry_type.is_file(),
            "refusing non-regular entry {:?} in tar.gz archive: {}",
            entry_type,
            path.display()
        );
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&out_path)
            .with_context(|| format!("failed creating {}", out_path.display()))?;
        io::copy(&mut entry, &mut out_file)?;
        #[cfg(unix)]
        if let Ok(mode) = entry.header().mode() {
            use std::os::unix::fs::PermissionsExt;
            let perm = mode & 0o777;
            if perm != 0 {
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(perm));
            }
        }
    }
    Ok(())
}
