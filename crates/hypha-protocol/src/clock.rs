use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn unix_time() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

pub fn now_unix_secs() -> u64 {
    unix_time().as_secs()
}

pub fn now_unix_ms() -> u64 {
    unix_time().as_millis() as u64
}
