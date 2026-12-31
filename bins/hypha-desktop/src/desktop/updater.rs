use anyhow::Result;
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct UpdateState {
    pub current_version: String,
    pub checking: bool,
    pub updating: bool,
    pub available: Option<hypha_updater::stage::CheckResult>,
    pub channel: hypha_updater::manifest::Channel,
    pub progress: Option<hypha_updater::http::DownloadProgress>,
    #[serde(skip)]
    pub cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    pub staged: Option<hypha_updater::stage::Staged>,
    pub last_checked_at: Option<u64>,
    pub error: Option<String>,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self {
            current_version: env!("CARGO_PKG_VERSION").to_owned(),
            checking: false,
            updating: false,
            available: None,
            channel: Default::default(),
            progress: None,
            cancel: None,
            staged: None,
            last_checked_at: None,
            error: None,
        }
    }
}

impl UpdateState {
    pub fn actionable_version(&self, ignored: Option<&str>) -> Option<&str> {
        let info = self.available.as_ref()?;
        let version = info.manifest.version.as_str();
        (info.eligibility != hypha_updater::manifest::Eligibility::Current
            && ignored != Some(version))
        .then_some(version)
    }

    pub fn can_download(&self) -> bool {
        self.available.as_ref().is_some_and(|info| {
            info.eligibility == hypha_updater::manifest::Eligibility::Available
                && matches!(
                    info.strategy,
                    hypha_updater::strategy::UpdateStrategy::SelfReplace { .. }
                )
                && info.target().is_some()
        })
    }
}

pub fn check_for_updates_blocking() -> Result<(
    hypha_updater::stage::CheckResult,
    Option<hypha_updater::stage::Staged>,
)> {
    let cache = hypha_updater::stage::cache_dir()?;
    let preferences = hypha_updater::stage::Preferences::load(&cache)?;
    let strategy = hypha_updater::detect_strategy(&std::env::current_exe()?)?;
    let checked = hypha_updater::check(&hypha_updater::stage::CheckOptions {
        current_version: env!("CARGO_PKG_VERSION").into(),
        channel: preferences.channel,
        last_sequence: 0,
        force: false,
        strategy,
        mirrors: Vec::new(),
        manifest_urls: None,
    })?;
    let cached = (checked.eligibility == hypha_updater::manifest::Eligibility::Available)
        .then(|| hypha_updater::stage::cached(&checked, &cache))
        .flatten();
    Ok((checked, cached))
}

pub fn localize_update_error(error: &anyhow::Error, context: &str) -> String {
    if let Some(failure) = error.downcast_ref::<hypha_updater::commit::InstallationFailure>() {
        return if failure.rolled_back {
            "更新失败，已自动恢复旧版本"
        } else {
            "更新失败，需要管理员执行更新恢复"
        }
        .into();
    }
    use hypha_updater::UpdateErrorKind::*;
    match hypha_updater::update_error_kind(error) {
        Some(MetadataUnavailable) => "当前更新通道没有可用的签名清单".into(),
        Some(Expired) => "更新清单已过期".into(),
        Some(PublicationInFuture) => "更新清单的发布时间晚于本机时间，请检查系统时钟".into(),
        Some(Integrity) => "更新文件校验失败".into(),
        None => format!("{context} · {error:#}"),
    }
}

pub fn last_check_time(time: u64) -> String {
    match hypha_config::now_unix_secs().saturating_sub(time) {
        0..=59 => "刚刚".into(),
        seconds @ 60..=3599 => format!("{} 分钟前", seconds / 60),
        seconds @ 3600..=86399 => format!("{} 小时前", seconds / 3600),
        seconds => format!("{} 天前", seconds / 86400),
    }
}
