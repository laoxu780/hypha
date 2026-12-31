use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    default_schema_version, validate_schema_version, write_private_file, ActivationPaths,
    NodeConfig, SchemaVersion,
};

pub fn runtime_state_path(config_path: &Path) -> PathBuf {
    config_path.with_extension("state.toml")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", content = "target", rename_all = "snake_case")]
pub enum ExitNodeOverride {
    Clear,
    Set(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeRuntimeState {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub cert_fingerprint: String,
    pub advertise_routes: Option<Vec<String>>,
    pub accept_routes: Option<bool>,
    pub manage_system_routes: Option<bool>,
    pub disabled_subnet_routes: Option<Vec<String>>,
    pub advertise_exit_node: Option<bool>,
    pub exit_node: Option<ExitNodeOverride>,
    pub dns_records: Option<BTreeMap<String, Ipv4Addr>>,
    pub tcp_fallback: Option<Vec<SocketAddr>>,
}

impl NodeRuntimeState {
    fn fingerprint(config: &NodeConfig) -> String {
        hex::encode(Sha256::digest(config.cert_b64.as_bytes()))
    }

    fn empty(config: &NodeConfig) -> Self {
        Self {
            schema_version: default_schema_version(),
            cert_fingerprint: Self::fingerprint(config),
            advertise_routes: None,
            accept_routes: None,
            manage_system_routes: None,
            disabled_subnet_routes: None,
            advertise_exit_node: None,
            exit_node: None,
            dns_records: None,
            tcp_fallback: None,
        }
    }

    pub fn load_for(path: &Path, config: &NodeConfig) -> Result<Self> {
        let state_path = runtime_state_path(path);
        let metadata = match std::fs::symlink_metadata(&state_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::empty(config))
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("could not read {}", state_path.display()))
            }
        };
        ensure!(
            metadata.is_file(),
            "runtime state must be a regular file: {}",
            state_path.display()
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                metadata.file_attributes() & 0x400 == 0,
                "runtime state must not be a reparse point"
            );
        }
        let text = std::fs::read_to_string(&state_path)?;
        // Inspect the identity before parsing overrides, so stale state from a different
        // identity cannot block activation even when it uses a newer schema.
        #[derive(Deserialize)]
        struct Binding {
            cert_fingerprint: String,
        }
        let binding: Binding = toml::from_str(&text)
            .map_err(|_| anyhow::anyhow!("invalid runtime state at {}", state_path.display()))?;
        if binding.cert_fingerprint != Self::fingerprint(config) {
            return Ok(Self::empty(config));
        }
        let version: SchemaVersion = toml::from_str(&text).map_err(|_| {
            anyhow::anyhow!("invalid runtime state schema at {}", state_path.display())
        })?;
        validate_schema_version(version.schema_version)?;
        toml::from_str(&text).map_err(|_| {
            anyhow::anyhow!("invalid runtime state fields at {}", state_path.display())
        })
    }

    pub(crate) fn apply(self, config: &mut NodeConfig) {
        if let Some(value) = self.advertise_routes {
            config.advertise_routes = value;
        }
        if let Some(value) = self.accept_routes {
            config.accept_routes = value;
        }
        if let Some(value) = self.manage_system_routes {
            config.manage_system_routes = value;
        }
        if let Some(value) = self.disabled_subnet_routes {
            config.disabled_subnet_routes = value;
        }
        if let Some(value) = self.advertise_exit_node {
            config.advertise_exit_node = value;
        }
        if let Some(value) = self.exit_node {
            config.exit_node = match value {
                ExitNodeOverride::Clear => None,
                ExitNodeOverride::Set(target) => Some(target),
            };
        }
        if let Some(value) = self.dns_records {
            config.dns_records = value.into_iter().collect();
        }
        if let Some(value) = self.tcp_fallback {
            config.tcp_fallback = value;
        }
    }

    /// Serializes edits against each other and desktop activation. The identity is read
    /// again under the lock so an old daemon cannot overwrite a replacement's preferences.
    pub fn update(
        path: &Path,
        expected_cert: &str,
        update: impl FnOnce(&mut Self, &NodeConfig) -> Result<()>,
    ) -> Result<()> {
        let _lock = lock_config(path)?;
        let raw = NodeConfig::load_raw(path)?;
        ensure!(
            raw.cert_b64 == expected_cert,
            "node configuration has changed; restart the daemon before updating settings"
        );
        let mut state = Self::load_for(path, &raw)?;
        let mut effective = raw.clone();
        state.clone().apply(&mut effective);
        update(&mut state, &effective)?;
        state.save_for(path)
    }

    pub fn save_for(&self, config_path: &Path) -> Result<()> {
        validate_schema_version(self.schema_version)?;
        let text = toml::to_string_pretty(self)?;
        write_private_file(
            &runtime_state_path(config_path),
            text.as_bytes(),
            true,
            Some(config_path),
        )
    }

    pub fn set_dns_records(&mut self, records: impl IntoIterator<Item = (String, Ipv4Addr)>) {
        self.dns_records = Some(records.into_iter().collect());
    }

    pub fn remove_for(path: &Path) -> Result<()> {
        let state_path = runtime_state_path(path);
        match std::fs::remove_file(&state_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                Err(error).with_context(|| format!("could not remove {}", state_path.display()))
            }
        }
    }
}

pub fn lock_config(path: &Path) -> Result<std::fs::File> {
    let paths = ActivationPaths(path);
    let lock = paths.operation_lock();
    if !lock.try_exists()? {
        if let Err(error) = write_private_file(&lock, &[], false, Some(path)) {
            if !lock.try_exists()? {
                return Err(error);
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    ensure!(
        std::fs::symlink_metadata(&lock)?.is_file(),
        "configuration lock must be a regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let handle = options.open(lock)?;
    let metadata = handle.metadata()?;
    ensure!(
        metadata.is_file(),
        "configuration lock must be a regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "configuration lock must not be a reparse point"
        );
    }
    handle
        .try_lock()
        .context("another configuration update or service activation is in progress")?;
    ensure!(
        !paths.journal().try_exists()?,
        "service activation recovery is pending for {}",
        path.display()
    );
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(name: &str) -> NodeConfig {
        NodeConfig::init_network(
            name.into(),
            "seed".into(),
            crate::DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
            false,
            None,
        )
        .unwrap()
    }

    #[test]
    fn runtime_state_is_bound_to_identity_and_leaves_the_portable_file_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("node.toml");
        let mut old = identity("old");
        old.exit_node = Some("legacy-exit".into());
        old.save(&path).unwrap();
        let initial_bytes = std::fs::read(&path).unwrap();
        let initial_mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        NodeRuntimeState::update(&path, &old.cert_b64, |state, _| {
            state.accept_routes = Some(true);
            state.manage_system_routes = Some(false);
            state.advertise_routes = Some(vec!["192.0.2.0/24".into()]);
            state.disabled_subnet_routes = Some(vec!["198.51.100.0/24".into()]);
            state.advertise_exit_node = Some(true);
            state.exit_node = Some(ExitNodeOverride::Clear);
            state.tcp_fallback = Some(vec!["127.0.0.1:4443".parse().unwrap()]);
            Ok(())
        })
        .unwrap();
        let address = "192.0.2.2".parse().unwrap();
        crate::save_dns_record(&path, &old.cert_b64, "printer", Some(address)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), initial_bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            initial_mtime
        );
        let state_path = runtime_state_path(&path);
        assert_eq!(state_path.file_name().unwrap(), "node.state.toml");
        let state_bytes = std::fs::read(&state_path).unwrap();
        assert!(!String::from_utf8_lossy(&state_bytes).contains(&old.x25519_secret_hex));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let effective = NodeConfig::load(&path).unwrap();
        assert!(effective.accept_routes && effective.advertise_exit_node);
        assert!(!effective.manage_system_routes);
        assert_eq!(effective.advertise_routes, ["192.0.2.0/24"]);
        assert_eq!(effective.disabled_subnet_routes, ["198.51.100.0/24"]);
        assert_eq!(effective.exit_node, None);
        assert_eq!(effective.dns_records["printer"], address);
        assert_eq!(effective.tcp_fallback[0].port(), 4443);
        assert_eq!(
            NodeConfig::load_raw(&path).unwrap().exit_node,
            old.exit_node
        );

        let replacement = identity("replacement");
        replacement.save(&path).unwrap();
        let effective = NodeConfig::load(&path).unwrap();
        assert!(!effective.accept_routes && effective.dns_records.is_empty());
        assert!(
            NodeRuntimeState::update(&path, &old.cert_b64, |_, _| panic!("stale writer")).is_err()
        );
        assert_eq!(std::fs::read(&state_path).unwrap(), state_bytes);
        old.save(&path).unwrap();
        assert_eq!(
            NodeConfig::load(&path).unwrap().dns_records["printer"],
            address
        );
        NodeRuntimeState::update(&path, &old.cert_b64, |state, _| {
            state.exit_node = Some(ExitNodeOverride::Set("new-exit".into()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            NodeConfig::load(&path).unwrap().exit_node.as_deref(),
            Some("new-exit")
        );
    }
}
