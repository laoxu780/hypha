use std::path::{Path, PathBuf};

use hypha_config::NodeConfig;

#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub explicit_socket: Option<PathBuf>,
}

impl Paths {
    pub fn dir(&self) -> &Path {
        self.config
            .parent()
            .expect("absolute config path has a parent")
    }

    pub fn socket(&self) -> PathBuf {
        self.explicit_socket
            .clone()
            .or_else(|| NodeConfig::load(&self.config).ok()?.control_socket)
            .unwrap_or_else(|| self.dir().join("hypha.sock"))
    }

    pub fn preferences(&self) -> PathBuf {
        self.dir().join("preferences.toml")
    }

    pub(super) fn candidates(&self) -> Vec<PathBuf> {
        let socket = self.socket();
        if self.explicit_socket.is_some()
            || self.config != hypha_config::default_config_dir().join("node.toml")
        {
            return vec![socket];
        }
        let mut paths = vec![socket];
        let alternatives = std::iter::once(self.dir().join("hypha.sock"));
        #[cfg(unix)]
        let alternatives = alternatives
            .chain([
                PathBuf::from("/var/run/hypha.sock"),
                PathBuf::from("/run/hypha/hypha.sock"),
            ])
            .chain(dirs::home_dir().map(|home| home.join(".config/hypha/hypha.sock")));
        for path in alternatives {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths
    }
}
