pub use semver::Version;

pub fn mesh_latest_version<'a>(versions: impl IntoIterator<Item = &'a str>) -> Option<Version> {
    versions
        .into_iter()
        .filter_map(|version| Version::parse(version).ok())
        .max_by(Version::cmp_precedence)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeVersionState {
    UpToDate,
    Outdated,
    LegacyUnknown,
    Unrecognized,
}

impl NodeVersionState {
    pub fn classify(version: Option<&str>, latest: Option<&Version>) -> Self {
        let Some(version) = version else {
            return Self::LegacyUnknown;
        };
        let Ok(version) = Version::parse(version) else {
            return Self::Unrecognized;
        };
        if latest.is_some_and(|latest| version.cmp_precedence(latest).is_lt()) {
            Self::Outdated
        } else {
            Self::UpToDate
        }
    }

    pub fn needs_update(self) -> bool {
        matches!(self, Self::Outdated | Self::LegacyUnknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_mesh_versions_using_semver_precedence() {
        let local = "0.10.0+local";
        let remote = "0.9.99";
        let latest = mesh_latest_version([local, remote, "custom"]).unwrap();
        assert_eq!(
            NodeVersionState::classify(Some(remote), Some(&latest)),
            NodeVersionState::Outdated
        );
        assert_eq!(
            NodeVersionState::classify(Some("0.10.0+zzz"), Some(&latest)),
            NodeVersionState::UpToDate
        );
        assert_eq!(
            NodeVersionState::classify(None, Some(&latest)),
            NodeVersionState::LegacyUnknown
        );
        let latest = mesh_latest_version([local, "0.11.0-rc.2", "0.11.0-rc.10"]).unwrap();
        assert_eq!(latest.to_string(), "0.11.0-rc.10");
        assert_eq!(
            NodeVersionState::classify(Some(local), Some(&latest)),
            NodeVersionState::Outdated
        );
    }
}
