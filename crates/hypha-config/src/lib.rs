mod private_file;
mod runtime_state;
mod secret;
pub use private_file::write_private_file;
pub use runtime_state::{lock_config, runtime_state_path, ExitNodeOverride, NodeRuntimeState};
mod profiles;
pub use profiles::{ProfileId, ProfileStore, DEFAULT_PROFILE};

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_crypto::{
    derive_node_id, generate_ed25519_keypair, generate_x25519_keypair, sign_node_cert,
};
use hypha_protocol::NodeCert;
use serde::{Deserialize, Serialize};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;
const REDACTED: &str = "<redacted>";

pub const DEFAULT_CIDR: &str = "100.64.0.0/10";
pub const DEFAULT_MTU: u16 = 1380;
pub const DEFAULT_DNS_DOMAIN: &str = "hypha";
pub const CERT_VALIDITY_SECS: u64 = 365 * 24 * 3600 * 5; // 5 years

pub fn default_stun_servers() -> Vec<String> {
    vec![
        "stun.miwifi.com:3478".to_owned(),
        "stun.chat.bilibili.com:3478".to_owned(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapPeerConfig {
    pub cert_b64: String,
    pub endpoints: Vec<SocketAddr>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub network_name: String,
    pub cidr: String,
    pub dns_domain: String,
    pub listen_addr: SocketAddr,
    pub public_endpoints: Vec<SocketAddr>,
    #[serde(default = "default_stun_servers")]
    pub stun_servers: Vec<String>,
    pub mtu: u16,
    pub control_socket: Option<PathBuf>,

    pub ca_pub_hex: String,
    pub ca_secret_hex: Option<String>,
    pub x25519_secret_hex: String,
    pub ed25519_secret_hex: String,
    pub cert_b64: String,

    #[serde(default)]
    pub bootstrap_peers: Vec<BootstrapPeerConfig>,

    /// Optional local LAN CIDR subnet(s) advertised by this node (Subnet Router),
    /// e.g. `["192.168.16.0/24"]`.
    #[serde(default)]
    pub advertise_routes: Vec<String>,

    /// Whether to accept remote peers' advertised subnets.
    #[serde(default)]
    pub accept_routes: bool,

    /// Whether to maintain system routes automatically.
    #[serde(default = "default_true")]
    pub manage_system_routes: bool,

    /// Canonical remote IPv4 CIDRs excluded by the operator.
    #[serde(default)]
    pub disabled_subnet_routes: Vec<String>,

    /// Advertise this node as a Mesh Exit Node (`0.0.0.0/0`) for full-tunnel internet routing.
    #[serde(default)]
    pub advertise_exit_node: bool,

    /// Optional selected Exit Node name or virtual IP (routes default internet traffic via that peer).
    #[serde(default)]
    pub exit_node: Option<String>,

    /// Optional custom static DNS A-record aliases under `dns_domain`,
    /// e.g. `router = "192.168.16.1"` resolves `router.<dns_domain>` -> `192.168.16.1`.
    #[serde(default)]
    pub dns_records: HashMap<String, Ipv4Addr>,

    /// Optional Bearer token required by the legacy HTTP API (`--api-listen`).
    #[serde(default)]
    pub api_token: Option<String>,

    /// Automatically attempt NAT-PMP / UPnP-IGD UDP port forwarding on residential/office gateways.
    #[serde(default = "default_upnp_enabled")]
    pub upnp_enabled: bool,

    /// TCP tunnel listener and outbound relay endpoints used across restarts.
    #[serde(default)]
    pub tcp_listen: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_fallback: Vec<SocketAddr>,
    /// Public TCP tunnel endpoints, for example when a router translates the listener port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_public_endpoints: Vec<SocketAddr>,
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

#[derive(Deserialize)]
struct SchemaVersion {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
}

fn validate_schema_version(version: u32) -> Result<()> {
    anyhow::ensure!(
        (1..=CURRENT_SCHEMA_VERSION).contains(&version),
        "unsupported Hypha config schema version {version} (supported: {CURRENT_SCHEMA_VERSION}); upgrade Hypha or restore a supported configuration"
    );
    Ok(())
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("schema_version", &self.schema_version)
            .field("network_name", &self.network_name)
            .field("cidr", &self.cidr)
            .field("dns_domain", &self.dns_domain)
            .finish_non_exhaustive()
    }
}

fn default_true() -> bool {
    true
}

fn default_upnp_enabled() -> bool {
    true
}

/// Paths next to the active configuration used by desktop service activation.
pub struct ActivationPaths<'a>(pub &'a Path);

impl ActivationPaths<'_> {
    pub fn pending(&self) -> PathBuf {
        self.0.with_extension("toml.pending")
    }
    pub fn backup(&self) -> PathBuf {
        self.0.with_extension("toml.bak")
    }
    pub fn journal(&self) -> PathBuf {
        self.0.with_extension("toml.activating")
    }
    pub fn lock(&self) -> PathBuf {
        self.0.with_extension("toml.setup-lock")
    }
    pub fn operation_lock(&self) -> PathBuf {
        self.0.with_extension("toml.activation-lock")
    }
}

pub fn default_config_dir() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("hypha")
}

pub fn resolve_socket_path(explicit: Option<PathBuf>, config: Option<&NodeConfig>) -> PathBuf {
    explicit
        .or_else(|| config.and_then(|config| config.control_socket.clone()))
        .unwrap_or_else(|| default_config_dir().join("hypha.sock"))
}

pub fn normalize_dns_domain(domain: &str) -> Result<String> {
    let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
    let valid = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    anyhow::ensure!(
        valid,
        "invalid MagicDNS suffix: use DNS labels such as home.lan"
    );
    Ok(domain)
}

pub use hypha_protocol::{now_unix_ms, now_unix_secs};

pub fn same_path(left: &Path, right: &Path) -> bool {
    left == right
        || matches!((left.canonicalize(), right.canonicalize()), (Ok(a), Ok(b)) if a == b)
        || matches!((left.parent(), right.parent()), (Some(a), Some(b)) if left.file_name() == right.file_name()
            && matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b))
}

pub fn parse_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (network, prefix, _) = hypha_protocol::parse_ipv4_cidr(cidr).with_context(|| {
        format!("invalid IPv4 CIDR '{cidr}': expected format like 100.64.0.0/10")
    })?;
    anyhow::ensure!(
        (1..=30).contains(&prefix),
        "CIDR prefix must be between 1 and 30"
    );
    Ok((network, prefix))
}

pub fn encode_cert_b64(cert: &NodeCert) -> Result<String> {
    let raw = bincode::serialize(cert)?;
    Ok(STANDARD.encode(raw))
}

pub fn decode_cert_b64(b64: &str) -> Result<NodeCert> {
    let raw = STANDARD.decode(b64.trim())?;
    Ok(bincode::deserialize(&raw)?)
}

fn decode_key32(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("expected 32-byte hex key"))
}

pub struct SignedPeerParams<'a> {
    pub network_name: String,
    pub cidr: String,
    pub ca_secret: &'a [u8; 32],
    pub ca_pub: &'a [u8; 32],
    pub node_name: String,
    pub virtual_ip: Ipv4Addr,
    pub listen_addr: SocketAddr,
    pub public_endpoints: Vec<SocketAddr>,
    pub is_relay: bool,
    pub bootstrap_peers: Vec<BootstrapPeerConfig>,
}

impl NodeConfig {
    /// Initializes a brand-new Hypha mesh network with a fresh Root CA and initial node identity.
    pub fn init_network(
        network_name: String,
        node_name: String,
        cidr: String,
        listen_addr: SocketAddr,
        public_endpoints: Vec<SocketAddr>,
        is_relay: bool,
        control_socket: Option<PathBuf>,
    ) -> Result<Self> {
        let (base_ip, prefix) = parse_cidr(&cidr)?;
        let first_host = Ipv4Addr::from(u32::from(base_ip) + 1);

        let (ca_secret, ca_pub) = generate_ed25519_keypair();
        let (x_secret, x_pub) = generate_x25519_keypair();
        let (e_secret, e_pub) = generate_ed25519_keypair();

        let now = now_unix_secs();
        let mut cert = NodeCert {
            node_id: derive_node_id(&x_pub),
            name: node_name,
            virtual_ip: first_host,
            cidr_prefix: prefix,
            x25519_pub: x_pub,
            ed25519_pub: e_pub,
            is_relay,
            issued_at: now,
            expires_at: now + CERT_VALIDITY_SECS,
            ca_signature: Vec::new(),
        };
        sign_node_cert(&ca_secret, &mut cert);

        Ok(Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            network_name,
            cidr,
            dns_domain: DEFAULT_DNS_DOMAIN.to_string(),
            listen_addr,
            public_endpoints,
            stun_servers: default_stun_servers(),
            mtu: DEFAULT_MTU,
            control_socket,
            ca_pub_hex: hex::encode(ca_pub),
            ca_secret_hex: Some(hex::encode(ca_secret)),
            x25519_secret_hex: hex::encode(x_secret),
            ed25519_secret_hex: hex::encode(e_secret),
            cert_b64: encode_cert_b64(&cert)?,
            bootstrap_peers: Vec::new(),
            advertise_routes: Vec::new(),
            accept_routes: false,
            manage_system_routes: true,
            disabled_subnet_routes: Vec::new(),
            advertise_exit_node: false,
            exit_node: None,
            dns_records: HashMap::new(),
            api_token: None,
            upnp_enabled: !is_relay,
            tcp_listen: None,
            tcp_fallback: Vec::new(),
            tcp_public_endpoints: Vec::new(),
        })
    }

    /// Creates a new peer config signed by an existing CA (handy for offline provisioning and tests).
    pub fn create_signed_peer(params: SignedPeerParams<'_>) -> Result<Self> {
        let SignedPeerParams {
            network_name,
            cidr,
            ca_secret,
            ca_pub,
            node_name,
            virtual_ip,
            listen_addr,
            public_endpoints,
            is_relay,
            bootstrap_peers,
        } = params;
        let (_, prefix) = parse_cidr(&cidr)?;
        let (x_secret, x_pub) = generate_x25519_keypair();
        let (e_secret, e_pub) = generate_ed25519_keypair();
        let now = now_unix_secs();
        let mut cert = NodeCert {
            node_id: derive_node_id(&x_pub),
            name: node_name,
            virtual_ip,
            cidr_prefix: prefix,
            x25519_pub: x_pub,
            ed25519_pub: e_pub,
            is_relay,
            issued_at: now,
            expires_at: now + CERT_VALIDITY_SECS,
            ca_signature: Vec::new(),
        };
        sign_node_cert(ca_secret, &mut cert);

        Ok(Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            network_name,
            cidr,
            dns_domain: DEFAULT_DNS_DOMAIN.to_string(),
            listen_addr,
            public_endpoints,
            stun_servers: default_stun_servers(),
            mtu: DEFAULT_MTU,
            control_socket: None,
            ca_pub_hex: hex::encode(ca_pub),
            ca_secret_hex: None,
            x25519_secret_hex: hex::encode(x_secret),
            ed25519_secret_hex: hex::encode(e_secret),
            cert_b64: encode_cert_b64(&cert)?,
            bootstrap_peers,
            advertise_routes: Vec::new(),
            accept_routes: false,
            manage_system_routes: true,
            disabled_subnet_routes: Vec::new(),
            advertise_exit_node: false,
            exit_node: None,
            dns_records: HashMap::new(),
            api_token: None,
            upnp_enabled: !is_relay,
            tcp_listen: None,
            tcp_fallback: Vec::new(),
            tcp_public_endpoints: Vec::new(),
        })
    }

    /// Loads the portable identity and overlays settings bound to its certificate.
    pub fn load(path: &Path) -> Result<Self> {
        let mut config = Self::load_raw(path)?;
        NodeRuntimeState::load_for(path, &config)?.apply(&mut config);
        Ok(config)
    }

    /// Reads the portable TOML file without runtime preferences.
    pub fn load_raw(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("invalid config at {}", path.display()))
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        // TOML errors can quote the input line, which may contain a private key.
        let version: SchemaVersion =
            toml::from_str(text).map_err(|_| anyhow!("invalid node configuration TOML"))?;
        validate_schema_version(version.schema_version)?;
        toml::from_str(text).map_err(|_| anyhow!("invalid node configuration fields"))
    }

    pub fn redacted(&self) -> Self {
        let mut redacted = self.clone();
        for value in redacted.secrets_mut() {
            *value = REDACTED.into();
        }
        redacted
    }

    fn secrets_mut(&mut self) -> impl Iterator<Item = &mut String> {
        [&mut self.x25519_secret_hex, &mut self.ed25519_secret_hex]
            .into_iter()
            .chain(self.ca_secret_hex.as_mut())
            .chain(self.api_token.as_mut())
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.save_config(path, true)
    }

    pub fn save_new(&self, path: &Path) -> Result<()> {
        self.save_config(path, false)
    }

    fn save_config(&self, path: &Path, replace: bool) -> Result<()> {
        validate_schema_version(self.schema_version)?;
        let text = toml::to_string_pretty(self)?;
        write_private_file(path, text.as_bytes(), replace, None)
    }

    pub fn cert(&self) -> Result<NodeCert> {
        decode_cert_b64(&self.cert_b64)
    }

    pub fn validate_identity(&self) -> Result<()> {
        let cert = self.cert()?;
        hypha_crypto::verify_node_cert(&self.ca_pub()?, &cert, now_unix_secs())?;
        anyhow::ensure!(
            hypha_crypto::verify_node_keys(&cert, &self.ed25519_secret()?, &self.x25519_secret()?),
            "node keys do not match the signed certificate"
        );
        self.ca_secret()?;
        self.resolved_api_token()?;
        normalize_dns_domain(&self.dns_domain)?;
        Ok(())
    }

    pub fn ca_pub(&self) -> Result<[u8; 32]> {
        decode_key32(&self.ca_pub_hex)
    }

    pub fn ca_secret(&self) -> Result<Option<[u8; 32]>> {
        match &self.ca_secret_hex {
            Some(h) => Ok(Some(decode_key32(&secret::decode(h)?)?)),
            None => Ok(None),
        }
    }

    pub fn x25519_secret(&self) -> Result<[u8; 32]> {
        decode_key32(&secret::decode(&self.x25519_secret_hex)?)
    }

    pub fn ed25519_secret(&self) -> Result<[u8; 32]> {
        decode_key32(&secret::decode(&self.ed25519_secret_hex)?)
    }

    pub fn resolved_api_token(&self) -> Result<Option<String>> {
        self.api_token.as_deref().map(secret::decode).transpose()
    }

    /// Replaces the four secret fields together after every transformation succeeds.
    pub fn set_sealed(&mut self, sealed: bool) -> Result<()> {
        secret::require_windows()?;
        let mut candidate = self.clone();
        for value in candidate.secrets_mut() {
            *value = if sealed {
                secret::encode(value)?
            } else {
                secret::decode(value)?
            };
        }
        *self = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity_for_test() -> NodeConfig {
        let mut config = NodeConfig::init_network(
            "test".into(),
            "seed".into(),
            DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
            false,
            None,
        )
        .unwrap();
        config.api_token = Some("bearer-test-secret".into());
        config
    }

    #[test]
    fn schema_defaults_to_one_and_rejects_unsupported_versions() {
        let config = identity_for_test();
        let text = toml::to_string_pretty(&config).unwrap();
        let legacy = text
            .lines()
            .filter(|line| !line.starts_with("schema_version"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(NodeConfig::from_toml(&legacy).unwrap().schema_version, 1);
        for version in [0, CURRENT_SCHEMA_VERSION + 1, u32::MAX] {
            let text = format!("schema_version = {version}\n{legacy}");
            let error = NodeConfig::from_toml(&text).unwrap_err().to_string();
            assert!(error.contains(&version.to_string()) && error.contains("upgrade Hypha"));
        }
    }

    #[test]
    fn redaction_hides_cleartext_and_sealed_fields() {
        let mut config = identity_for_test();
        config.ed25519_secret_hex = "dpapi-lm-v1:sealed-test-value".into();
        let safe = toml::to_string_pretty(&config.redacted()).unwrap();
        for value in [
            &config.x25519_secret_hex,
            &config.ed25519_secret_hex,
            config.ca_secret_hex.as_ref().unwrap(),
            config.api_token.as_ref().unwrap(),
        ] {
            assert!(!safe.contains(value));
            assert!(!format!("{config:?}").contains(value));
        }
        assert_eq!(safe.matches(REDACTED).count(), 4);
        config.ca_secret_hex = None;
        config.api_token = None;
        assert!(config.redacted().ca_secret_hex.is_none() && config.redacted().api_token.is_none());
    }

    #[cfg(not(windows))]
    #[test]
    fn sealed_fields_require_windows_but_can_still_be_redacted() {
        let mut config = identity_for_test();
        config.x25519_secret_hex = "dpapi-lm-v1:AAAA".into();
        config.api_token = Some("dpapi-lm-v1:AAAA".into());
        assert!(config
            .x25519_secret()
            .unwrap_err()
            .to_string()
            .contains("only on Windows"));
        assert!(config
            .resolved_api_token()
            .unwrap_err()
            .to_string()
            .contains("only on Windows"));
        assert!(config
            .set_sealed(false)
            .unwrap_err()
            .to_string()
            .contains("0600"));
        assert_eq!(config.redacted().x25519_secret_hex, REDACTED);
    }

    #[cfg(windows)]
    #[test]
    fn machine_dpapi_round_trip_preserves_identity_and_bearer_token() {
        let mut config = identity_for_test();
        let original = toml::to_string(&config).unwrap();
        let token = config.api_token.clone();
        config.set_sealed(true).unwrap();
        assert!(config
            .secrets_mut()
            .all(|value| value.starts_with("dpapi-lm-v1:")));
        assert_eq!(config.resolved_api_token().unwrap(), token);
        config.validate_identity().unwrap();
        let sealed = toml::to_string(&config).unwrap();
        config.set_sealed(true).unwrap();
        assert_eq!(toml::to_string(&config).unwrap(), sealed);
        config.set_sealed(false).unwrap();
        assert_eq!(toml::to_string(&config).unwrap(), original);
    }

    #[test]
    fn stun_defaults_preserve_explicit_settings() {
        let cfg = NodeConfig::init_network(
            "test".into(),
            "seed".into(),
            DEFAULT_CIDR.into(),
            "127.0.0.1:0".parse().unwrap(),
            Vec::new(),
            false,
            None,
        )
        .unwrap();
        let defaults = ["stun.miwifi.com:3478", "stun.chat.bilibili.com:3478"];
        assert_eq!(cfg.stun_servers, defaults);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        cfg.save_new(&path).unwrap();
        assert_eq!(NodeConfig::load(&path).unwrap().stun_servers, defaults);

        let mut value = toml::Value::try_from(cfg).unwrap();
        value.as_table_mut().unwrap().remove("stun_servers");
        let missing: NodeConfig = value.clone().try_into().unwrap();
        assert_eq!(missing.stun_servers, defaults);

        for servers in [vec![], vec!["stun.example.com:3478".to_string()]] {
            value.as_table_mut().unwrap().insert(
                "stun_servers".into(),
                toml::Value::try_from(&servers).unwrap(),
            );
            let explicit: NodeConfig = value.clone().try_into().unwrap();
            assert_eq!(explicit.stun_servers, servers);
        }
    }
}

pub fn format_unix_timestamp(seconds: u64) -> String {
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|timestamp| {
            timestamp
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| seconds.to_string())
}

pub fn dns_record_name(name: &str, domain: &str) -> Result<String> {
    let name = normalize_dns_domain(name)?;
    let suffix = format!(".{}", normalize_dns_domain(domain)?);
    let label = name.strip_suffix(&suffix).unwrap_or(&name);
    anyhow::ensure!(
        !label.contains('.'),
        "a static DNS record must be a single label under {domain}"
    );
    Ok(label.to_owned())
}

pub fn update_dns_record(config: &mut NodeConfig, name: &str, address: Option<Ipv4Addr>) {
    let fqdn = format!("{name}.{}", config.dns_domain.trim_matches('.'));
    config.dns_records.retain(|key, _| {
        !key.eq_ignore_ascii_case(name) && !key.trim_end_matches('.').eq_ignore_ascii_case(&fqdn)
    });
    if let Some(address) = address {
        config.dns_records.insert(name.into(), address);
    }
}

pub fn update_dns_domain(config: &mut NodeConfig, domain: &str) -> Result<()> {
    let domain = normalize_dns_domain(domain)?;
    let old_suffix = format!(".{}", normalize_dns_domain(&config.dns_domain)?);
    let mut records: Vec<_> = std::mem::take(&mut config.dns_records)
        .into_iter()
        .collect();
    records.sort_unstable_by_key(|(name, _)| !name.contains('.'));
    for (name, address) in records {
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        let name = lower
            .strip_suffix(&old_suffix)
            .filter(|name| !name.contains('.'))
            .map(str::to_owned)
            .unwrap_or(name);
        config.dns_records.insert(name, address);
    }
    config.dns_domain = domain;
    Ok(())
}

/// Updates a static record without publishing the private identity again.
pub fn save_dns_record(
    path: &Path,
    cert: &str,
    name: &str,
    address: Option<Ipv4Addr>,
) -> Result<()> {
    NodeRuntimeState::update(path, cert, |state, current| {
        let mut config = current.clone();
        let label = dns_record_name(name, &config.dns_domain)?;
        update_dns_record(&mut config, &label, address);
        state.set_dns_records(config.dns_records);
        Ok(())
    })
}

/// Changes the suffix in the portable identity and migrates any DNS aliases in the overlay.
pub fn save_dns_domain(path: &Path, domain: &str) -> Result<NodeConfig> {
    let _lock = lock_config(path)?;
    let mut config = NodeConfig::load_raw(path)?;
    let mut state = NodeRuntimeState::load_for(path, &config)?;
    let mut effective = config.clone();
    state.clone().apply(&mut effective);
    update_dns_domain(&mut effective, domain)?;
    update_dns_domain(&mut config, domain)?;
    if state.dns_records.is_some() {
        // Canonical labels work under either suffix, even if publishing the identity fails.
        state.set_dns_records(effective.dns_records.clone());
        state.save_for(path)?;
    }
    config.save(path)?;
    Ok(effective)
}
