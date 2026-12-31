use std::fmt;
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};

use crate::{normalize_dns_domain, NodeConfig};

pub const DEFAULT_PROFILE: &str = "default";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(String);

impl ProfileId {
    pub fn new(name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && name.len() <= 48
                && name.as_bytes()[0].is_ascii_lowercase()
                && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
                && !matches!(name, "con" | "prn" | "aux" | "nul")
                && !(name.len() == 4 && (name.starts_with("com") || name.starts_with("lpt")) && name.as_bytes()[3].is_ascii_digit()),
            "invalid profile name '{name}': use a lowercase letter followed by up to 47 lowercase letters, digits, hyphens or underscores"
        );
        Ok(Self(name.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_default(&self) -> bool {
        self.0 == DEFAULT_PROFILE
    }
}

impl Default for ProfileId {
    fn default() -> Self {
        Self(DEFAULT_PROFILE.into())
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug)]
pub struct ProfileStore {
    default_config: PathBuf,
}

impl ProfileStore {
    pub fn new(default_config: PathBuf) -> Self {
        Self { default_config }
    }

    fn directory(&self) -> PathBuf {
        self.default_config.with_file_name("profiles")
    }

    pub fn path(&self, id: &ProfileId) -> PathBuf {
        if id.is_default() {
            self.default_config.clone()
        } else {
            self.directory().join(format!("{id}.toml"))
        }
    }

    pub fn ids(&self) -> Result<Vec<ProfileId>> {
        let mut ids = Vec::new();
        if self.default_config.is_file() {
            ids.push(ProfileId::default());
        }
        let directory = self.directory();
        let entries = match std::fs::symlink_metadata(&directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ids),
            Ok(metadata) if metadata.is_dir() => std::fs::read_dir(directory)?,
            Ok(_) => anyhow::bail!("profiles path must be a directory"),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                if let Some(name) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.strip_suffix(".toml"))
                {
                    if let Ok(id) = ProfileId::new(name) {
                        if !id.is_default() {
                            ids.push(id);
                        }
                    }
                }
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub fn load(&self, id: &ProfileId) -> Result<NodeConfig> {
        let path = self.path(id);
        if !id.is_default() {
            self.validate_file(id)?;
        }
        NodeConfig::load(&path)
    }

    pub fn load_raw(&self, id: &ProfileId) -> Result<NodeConfig> {
        if !id.is_default() {
            self.validate_file(id)?;
        }
        NodeConfig::load_raw(&self.path(id))
    }

    pub fn remove(&self, id: &ProfileId) -> Result<()> {
        ensure!(
            !id.is_default(),
            "the default profile is managed through node.toml"
        );
        self.validate_file(id)?;
        let path = self.path(id);
        let _lock = crate::lock_config(&path)?;
        crate::NodeRuntimeState::remove_for(&path)?;
        std::fs::remove_file(path).with_context(|| format!("could not remove profile '{id}'"))
    }

    fn validate_file(&self, id: &ProfileId) -> Result<()> {
        let directory = std::fs::symlink_metadata(self.directory())?;
        ensure!(directory.is_dir(), "profiles path must be a directory");
        let metadata = std::fs::symlink_metadata(self.path(id))
            .with_context(|| format!("profile '{id}' does not exist"))?;
        ensure!(metadata.is_file(), "profile '{id}' must be a regular file");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const REPARSE_POINT: u32 = 0x400;
            ensure!(
                (directory.file_attributes() | metadata.file_attributes()) & REPARSE_POINT == 0,
                "profile '{id}' must not use reparse points"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let owner = std::fs::metadata(&self.default_config)?.uid();
            ensure!(
                directory.uid() == owner
                    && directory.mode() & 0o022 == 0
                    && metadata.uid() == owner
                    && metadata.mode() & 0o022 == 0,
                "profile '{id}' must be writable only by the default profile owner"
            );
        }
        Ok(())
    }

    pub fn add(&self, id: &ProfileId, config: &NodeConfig) -> Result<()> {
        ensure!(
            !id.is_default(),
            "the default profile is managed through node.toml"
        );
        config.validate_identity()?;
        crate::parse_cidr(&config.cidr)?;
        let mut config = config.clone();
        config.dns_domain = normalize_dns_domain(&config.dns_domain)?;
        config.control_socket = None;
        let directory = self.directory();
        match std::fs::symlink_metadata(&directory) {
            Ok(metadata) => ensure!(metadata.is_dir(), "profiles path must be a directory"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = directory
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                {
                    std::fs::create_dir_all(parent)?;
                }
                #[cfg(not(windows))]
                let builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                let builder = {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = builder;
                    builder.mode(0o700);
                    builder
                };
                #[cfg(not(windows))]
                let created = builder.create(&directory);
                #[cfg(windows)]
                let created =
                    crate::private_file::create_profile_directory(&directory, &self.default_config);
                match created {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        ensure!(
                            std::fs::symlink_metadata(&directory)?.is_dir(),
                            "profiles path must be a directory"
                        );
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        }
        config
            .save_new(&self.path(id))
            .with_context(|| format!("could not add profile '{id}'"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn created_profiles_directory_is_private_and_profile_can_be_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(dir.path().join("node.toml"));
        let config = NodeConfig::init_network(
            "office".into(),
            "laptop".into(),
            crate::DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
            false,
            None,
        )
        .unwrap();
        config.save_new(&store.path(&ProfileId::default())).unwrap();
        let id = ProfileId::new("office").unwrap();
        store.add(&id, &config).unwrap();

        let permissions = std::fs::metadata(store.directory()).unwrap().permissions();
        assert_eq!(permissions.mode() & 0o777, 0o700);
        assert_eq!(store.load(&id).unwrap().cert_b64, config.cert_b64);
    }
}
