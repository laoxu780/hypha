use std::collections::HashMap;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use hypha_crypto::{
    derive_node_id, generate_ed25519_keypair, generate_x25519_keypair, sign_node_cert,
};
use hypha_protocol::NodeCert;
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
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

fn default_true() -> bool {
    true
}

fn default_upnp_enabled() -> bool {
    true
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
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

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn parse_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid CIDR '{cidr}': expected format like 100.64.0.0/10"))?;
    let ip: Ipv4Addr = ip_str.parse().context("invalid CIDR IPv4 address")?;
    let prefix: u8 = prefix_str.parse().context("invalid CIDR prefix length")?;
    if prefix == 0 || prefix > 30 {
        return Err(anyhow!("CIDR prefix must be between 1 and 30"));
    }
    Ok((ip, prefix))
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
        let mask = !0u32 << (32 - prefix);
        let first_host = Ipv4Addr::from((u32::from(base_ip) & mask) + 1);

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
    pub fn create_signed_peer(
        network_name: String,
        cidr: String,
        ca_secret: &[u8; 32],
        ca_pub: &[u8; 32],
        node_name: String,
        virtual_ip: Ipv4Addr,
        listen_addr: SocketAddr,
        public_endpoints: Vec<SocketAddr>,
        is_relay: bool,
        bootstrap_peers: Vec<BootstrapPeerConfig>,
    ) -> Result<Self> {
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

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config from {}", path.display()))?;
        toml::from_str(&text).context("failed to parse TOML config")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.save_config(path, true)
    }

    pub fn save_new(&self, path: &Path) -> Result<()> {
        self.save_config(path, false)
    }

    fn save_config(&self, path: &Path, replace: bool) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let text = toml::to_string_pretty(self)?;
        let mut temp = tempfile::NamedTempFile::new_in(parent).with_context(|| {
            format!("failed to create temporary config in {}", parent.display())
        })?;
        #[cfg(unix)]
        if replace {
            if let Ok(existing) = std::fs::metadata(path) {
                use std::os::unix::fs::{chown, MetadataExt};
                let temporary = temp.as_file().metadata()?;
                if temporary.uid() != existing.uid() || temporary.gid() != existing.gid() {
                    chown(temp.path(), Some(existing.uid()), Some(existing.gid())).with_context(
                        || format!("failed to preserve ownership of {}", path.display()),
                    )?;
                }
            }
        }
        temp.write_all(text.as_bytes())?;
        temp.as_file().sync_all()?;
        if replace {
            temp.persist(path)
                .with_context(|| format!("failed to replace config at {}", path.display()))?;
        } else {
            temp.persist_noclobber(path)
                .with_context(|| format!("failed to create new config at {}", path.display()))?;
        }
        Ok(())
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
        normalize_dns_domain(&self.dns_domain)?;
        Ok(())
    }

    pub fn ca_pub(&self) -> Result<[u8; 32]> {
        decode_key32(&self.ca_pub_hex)
    }

    pub fn ca_secret(&self) -> Result<Option<[u8; 32]>> {
        match &self.ca_secret_hex {
            Some(h) => Ok(Some(decode_key32(h)?)),
            None => Ok(None),
        }
    }

    pub fn x25519_secret(&self) -> Result<[u8; 32]> {
        decode_key32(&self.x25519_secret_hex)
    }

    pub fn ed25519_secret(&self) -> Result<[u8; 32]> {
        decode_key32(&self.ed25519_secret_hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
