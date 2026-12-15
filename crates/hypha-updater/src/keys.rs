#[derive(Debug, Clone, Copy)]
pub struct TrustedReleaseKey {
    pub key_id: &'static str,
    pub public_key_hex: &'static str,
    pub revoked: bool,
}

pub const TRUSTED_RELEASE_KEYS: &[TrustedReleaseKey] = &[TrustedReleaseKey {
    key_id: "release-2026-a",
    public_key_hex: "fbe3b9e71eafc26a081343f1223e90251f320670795b0eeb8d026a5557cfab2d",
    revoked: false,
}];
