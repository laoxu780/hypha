use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use flate2::read::GzDecoder;

const MAX_FILE: u64 = 160 * 1024 * 1024;
const MAX_TOTAL: u64 = 512 * 1024 * 1024;
const MAX_ENTRIES: usize = 20000;

fn sanitize_relative_path(raw: &Path) -> Result<Option<PathBuf>> {
    let path = raw.to_str().context("archive path is not UTF-8")?;
    let path = path
        .strip_prefix("./")
        .unwrap_or(path)
        .trim_end_matches('/');
    if path == "." || (path.is_empty() && raw == Path::new("./")) {
        return Ok(None);
    }
    ensure!(
        crate::manifest::safe_path(path),
        "unsafe archive path: {path}"
    );
    Ok(Some(path.into()))
}

fn write_entry(reader: &mut impl io::Read, path: &Path, size: u64, total: &mut u64) -> Result<()> {
    ensure!(
        size <= MAX_FILE && *total + size <= MAX_TOTAL,
        "archive exceeds extraction limits"
    );
    let mut file = File::options().write(true).create_new(true).open(path)?;
    let bytes = io::copy(&mut io::Read::take(reader, size + 1), &mut file)?;
    ensure!(bytes == size, "archive entry length mismatch");
    file.sync_all()?;
    *total += bytes;
    Ok(())
}

pub fn extract_target(
    archive: &Path,
    target: &crate::manifest::ReleaseTarget,
    dest: &Path,
) -> Result<()> {
    fs::create_dir(dest)?;
    match target.format {
        crate::manifest::ArchiveFormat::Zip => extract_zip(archive, dest)?,
        crate::manifest::ArchiveFormat::TarGz => extract_tar_gz(archive, dest)?,
    }
    for name in &target.expected_entries {
        ensure!(crate::manifest::safe_path(name), "unsafe expected entry");
        ensure!(
            dest.join(name).is_file(),
            "archive is missing expected entry {name}"
        );
    }
    Ok(())
}

fn extract_zip(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("failed opening zip archive {}", archive_path.display()))?;
    let mut archive = zip::ZipArchive::new(file).context("invalid zip archive")?;

    ensure!(archive.len() <= MAX_ENTRIES, "too many archive entries");
    let mut total = 0;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        ensure!(
            entry.is_dir() || entry.is_file(),
            "refusing special ZIP entry"
        );
        let Some(rel) = sanitize_relative_path(Path::new(entry.name()?.as_ref()))? else {
            continue;
        };
        let out_path = dest_dir.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
            continue;
        }
        ensure!(
            !entry.is_symlink()
                && entry
                    .unix_mode()
                    .is_none_or(|m| matches!(m & 0o170000, 0 | 0o100000)),
            "refusing special ZIP entry"
        );
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let size = entry.size();
        write_entry(&mut entry, &out_path, size, &mut total)?;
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

    let mut total = 0;
    for (index, entry) in archive
        .entries()
        .context("invalid tar.gz archive")?
        .enumerate()
    {
        ensure!(index < MAX_ENTRIES, "too many archive entries");
        let mut entry = entry?;
        let entry_type = entry.header().entry_type();
        ensure!(
            entry_type.is_dir() || entry_type.is_file(),
            "refusing special tar entry"
        );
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
        let size = entry.size();
        write_entry(&mut entry, &out_path, size, &mut total)?;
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
