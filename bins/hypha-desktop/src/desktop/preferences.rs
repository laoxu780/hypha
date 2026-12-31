use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{diagnostics::write_private, Paths};
use crate::theme::ThemeMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CopyPreference {
    #[default]
    Ip,
    Domain,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub copy: CopyPreference,
    pub theme: ThemeMode,
    pub show_external: bool,
    pub offered_setup: bool,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    pub auto_download_updates: bool,
    pub ignored_update_version: Option<String>,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            copy: CopyPreference::default(),
            theme: ThemeMode::default(),
            show_external: true,
            offered_setup: false,
            auto_check_updates: true,
            auto_download_updates: false,
            ignored_update_version: None,
        }
    }
}

impl Preferences {
    pub fn load(paths: &Paths) -> Self {
        std::fs::read_to_string(paths.preferences())
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .or_else(|| {
                std::fs::read(paths.dir().join("desktop.json"))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            })
            .unwrap_or_default()
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        write_private(
            &paths.preferences(),
            toml::to_string_pretty(self)?.as_bytes(),
        )
    }
}
