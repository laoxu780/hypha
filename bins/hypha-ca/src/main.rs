use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{ArgGroup, Parser, Subcommand};
use hypha_config::{
    encode_cert_b64, normalize_dns_domain, now_unix_secs, BootstrapPeerConfig, NodeConfig,
    DEFAULT_CIDR,
};
use hypha_crypto::{generate_ed25519_keypair, sign_acl_policy, sign_crl};
use hypha_protocol::{
    evaluate_policy_offline, AclPolicyFile, RevocationList, SignedAclPolicy, IPPROTO_ICMP,
    IPPROTO_TCP, IPPROTO_UDP,
};
use serde::{Deserialize, Serialize};

/// Standalone offline Root CA tool for Hypha.
/// Keeps your Ed25519 Root CA private key completely off internet-exposed relay servers!
#[derive(Parser)]
#[command(
    name = "hypha-ca",
    version,
    about = "Offline Root CA tool for Hypha (decouples CA signing authority from online relays)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a brand-new offline Root CA file (`ca.toml`)
    Init {
        #[arg(long, default_value = "main")]
        network: String,

        #[arg(long, default_value = DEFAULT_CIDR)]
        cidr: String,

        #[arg(long, default_value = "ca.toml")]
        out: PathBuf,
    },

    /// Extract Root CA credentials from an existing `node.toml`, optionally stripping
    /// `ca_secret_hex` from the node so the online relay becomes zero-privilege!
    Extract {
        /// Existing node config containing `ca_secret_hex`
        #[arg(long)]
        from: PathBuf,

        /// Output path for the offline `ca.toml`
        #[arg(long, default_value = "ca.toml")]
        out: PathBuf,

        /// Remove `ca_secret_hex` from `--from` after safely writing `ca.toml`
        #[arg(long, default_value_t = false)]
        strip_source: bool,
    },

    /// Offline-issue a signed `node.toml` for a new peer without contacting any online server
    Issue {
        /// Path to offline `ca.toml`
        #[arg(long)]
        ca: PathBuf,

        /// Node name (e.g. `laptop`, `relay-sg`)
        #[arg(long)]
        name: String,

        /// Assigned virtual IPv4 address within the network CIDR
        #[arg(long)]
        ip: Ipv4Addr,

        /// Local UDP listen address
        #[arg(long, default_value = "0.0.0.0:0")]
        listen: SocketAddr,

        /// Public UDP endpoint(s) if this node is a relay
        #[arg(long = "public")]
        public_endpoints: Vec<SocketAddr>,

        /// Mark as preferred mesh relay
        #[arg(long, default_value_t = false)]
        relay: bool,

        /// Existing relay's `node.toml` whose certificate will be embedded as bootstrap peer
        #[arg(long)]
        bootstrap_node: Option<PathBuf>,

        /// Public UDP endpoint of the bootstrap relay (e.g. 8.138.205.144:51820)
        #[arg(long, requires = "bootstrap_node")]
        bootstrap_addr: Option<SocketAddr>,

        /// MagicDNS suffix to write into the node config
        #[arg(long)]
        domain: Option<String>,

        /// Output path for the newly issued `node.toml`
        #[arg(long)]
        out: PathBuf,
    },

    /// Generate a CA-signed Certificate Revocation List (CRL) to evict node(s) across the mesh.
    /// Apply the resulting file to a node with `hyphactl crl apply`.
    #[command(group(ArgGroup::new("signer").required(true).args(["ca", "from_node"])))]
    Revoke {
        /// Path to offline `ca.toml`
        #[arg(long)]
        ca: Option<PathBuf>,

        /// Path to an offline `node.toml` containing the root CA key
        #[arg(long)]
        from_node: Option<PathBuf>,

        /// Monotonically increasing sequence (default: current Unix timestamp)
        #[arg(long)]
        seq: Option<u64>,

        /// Hex Node ID(s) to revoke (e.g. `12cf23a7`)
        #[arg(long = "node-id", required = true)]
        node_ids: Vec<String>,

        /// Optional file to write base64-encoded signed CRL
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Sign or dry-run test a decentralized Mesh ACL policy (`acl.toml`)
    Acl {
        #[command(subcommand)]
        action: AclCommands,
    },

    /// Generate release signing keys and sign/verify `update-manifest.json` for auto-updates
    Release {
        #[command(subcommand)]
        action: ReleaseCommands,
    },
}

#[derive(Subcommand)]
enum ReleaseCommands {
    /// Generate a dedicated offline Ed25519 keypair for signing release manifests
    Keygen {
        /// Output TOML file path (permissions 0600 on Unix; keep offline and out of Git!)
        #[arg(long)]
        out: PathBuf,
    },

    /// Build `update-manifest.json` from a release dist directory and sign it into `update-manifest.json.sig`
    SignManifest {
        /// Path to release signing key TOML created by `hypha-ca release keygen`
        #[arg(long)]
        key: PathBuf,

        /// SemVer version being released (e.g. `0.1.0` or `v0.1.1`)
        #[arg(long)]
        version: String,

        /// Base download URL prefix where the release archives will be hosted
        /// (e.g. `https://github.com/laoxu780/hypha/releases/download/v0.1.0`)
        #[arg(long)]
        base_url: String,

        /// Directory containing built release archives (`hypha-*.zip`, `hypha-*.tar.gz`)
        #[arg(long)]
        dist_dir: PathBuf,

        /// Optional release notes page URL
        #[arg(long)]
        notes_url: Option<String>,

        /// Optional short release summary shown in update prompts
        #[arg(long)]
        notes: Option<String>,

        /// RFC3339 timestamp (defaults to current UTC unix timestamp string)
        #[arg(long)]
        published_at: Option<String>,

        /// Output directory for `update-manifest.json` and `update-manifest.json.sig` (defaults to `--dist-dir`)
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },

    /// Verify a signed `update-manifest.json` and `update-manifest.json.sig` pair
    VerifyManifest {
        /// Path to `update-manifest.json`
        #[arg(long)]
        manifest: PathBuf,

        /// Path to `update-manifest.json.sig` (defaults to `<manifest>.sig`)
        #[arg(long)]
        sig: Option<PathBuf>,

        /// Hex-encoded Ed25519 public key (defaults to embedded Hypha release public key)
        #[arg(long)]
        pubkey: Option<String>,
    },
}

#[derive(Subcommand)]
enum AclCommands {
    /// Sign an `acl.toml` policy file with the Root CA key for global Gossip distribution
    Sign {
        /// Path to offline `ca.toml` (alternative to `--from-node`)
        #[arg(long)]
        ca: Option<PathBuf>,

        /// Path to a CA-holding `node.toml` (alternative to `--ca`)
        #[arg(long)]
        from_node: Option<PathBuf>,

        /// Input TOML ACL policy file
        #[arg(long)]
        policy: PathBuf,

        /// Monotonically increasing ACL sequence number (default: current unix timestamp)
        #[arg(long)]
        seq: Option<u64>,

        /// Optional output file for the base64-encoded `SignedAclPolicy`
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Dry-run test an `acl.toml` rule set offline before publishing (prevents lockouts!)
    Test {
        /// Input TOML ACL policy file
        #[arg(long)]
        policy: PathBuf,

        /// Source node name (e.g. `friend-pc` or `mac`)
        #[arg(long)]
        from: String,

        /// Optional source IPv4 address (default: 100.64.0.99)
        #[arg(long, default_value = "100.64.0.99")]
        from_ip: Ipv4Addr,

        /// Target `<node|ip>[:port]` or `exit:<node>[:port]` (e.g. `192.168.16.1:80`, `unraid:8096`)
        #[arg(long)]
        to: String,

        /// Protocol: `tcp`, `udp`, or `icmp`
        #[arg(long, default_value = "tcp")]
        proto: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReleaseSigningKeyFile {
    release_pub_hex: String,
    release_secret_hex: String,
}

impl ReleaseSigningKeyFile {
    fn load(path: &PathBuf) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read release key file {}", path.display()))?;
        toml::from_str(&text).context("invalid release signing key TOML")
    }

    fn save(&self, path: &PathBuf) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OfflineCaFile {
    network_name: String,
    cidr: String,
    ca_pub_hex: String,
    ca_secret_hex: String,
}

impl OfflineCaFile {
    fn load(path: &PathBuf) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read CA file {}", path.display()))?;
        toml::from_str(&text).context("invalid CA TOML format")
    }

    fn save(&self, path: &PathBuf) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn ca_secret(&self) -> Result<[u8; 32]> {
        hex::decode(self.ca_secret_hex.trim())?
            .try_into()
            .map_err(|_| anyhow!("invalid 32-byte ca_secret_hex"))
    }

    fn ca_pub(&self) -> Result<[u8; 32]> {
        hex::decode(self.ca_pub_hex.trim())?
            .try_into()
            .map_err(|_| anyhow!("invalid 32-byte ca_pub_hex"))
    }
}

fn load_signer(ca: Option<PathBuf>, from_node: Option<PathBuf>) -> Result<[u8; 32]> {
    if let Some(path) = ca {
        return OfflineCaFile::load(&path)?.ca_secret();
    }
    let path = from_node.context("provide --ca or --from-node")?;
    NodeConfig::load(&path)?
        .ca_secret()?
        .with_context(|| format!("{} does not contain ca_secret_hex", path.display()))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Init { network, cidr, out } => {
            let (ca_secret, ca_pub) = generate_ed25519_keypair();
            let ca = OfflineCaFile {
                network_name: network.clone(),
                cidr: cidr.clone(),
                ca_pub_hex: hex::encode(ca_pub),
                ca_secret_hex: hex::encode(ca_secret),
            };
            ca.save(&out)?;
            println!("Created offline Root CA for network '{network}' ({cidr})");
            println!("  CA Public Key : {}", ca.ca_pub_hex);
            println!("  Saved to      : {}", out.display());
            println!("Keep this file offline on a trusted machine!");
        }

        Commands::Extract {
            from,
            out,
            strip_source,
        } => {
            let mut node_cfg = NodeConfig::load(&from)?;
            let ca_secret_hex = node_cfg
                .ca_secret_hex
                .clone()
                .ok_or_else(|| anyhow!("{} does not contain ca_secret_hex", from.display()))?;
            let ca = OfflineCaFile {
                network_name: node_cfg.network_name.clone(),
                cidr: node_cfg.cidr.clone(),
                ca_pub_hex: node_cfg.ca_pub_hex.clone(),
                ca_secret_hex,
            };
            ca.save(&out)?;
            println!("Extracted offline Root CA to {}", out.display());

            if strip_source {
                node_cfg.ca_secret_hex = None;
                node_cfg.save(&from)?;
                println!(
                    "Stripped ca_secret_hex from {} — online node is now zero-privilege!",
                    from.display()
                );
            }
        }

        Commands::Issue {
            ca,
            name,
            ip,
            listen,
            public_endpoints,
            relay,
            bootstrap_node,
            bootstrap_addr,
            domain,
            out,
        } => {
            let ca_file = OfflineCaFile::load(&ca)?;
            let ca_secret = ca_file.ca_secret()?;
            let ca_pub = ca_file.ca_pub()?;

            let mut bootstrap_peers = Vec::new();
            if let Some(bp_path) = bootstrap_node {
                let bp_cfg = NodeConfig::load(&bp_path)?;
                let bp_cert = bp_cfg.cert()?;
                let mut eps = bp_cfg.public_endpoints.clone();
                if let Some(a) = bootstrap_addr {
                    if !eps.contains(&a) {
                        eps.insert(0, a);
                    }
                }
                bootstrap_peers.push(BootstrapPeerConfig {
                    cert_b64: encode_cert_b64(&bp_cert)?,
                    endpoints: eps,
                });
            }

            let mut cfg = NodeConfig::create_signed_peer(
                ca_file.network_name,
                ca_file.cidr,
                &ca_secret,
                &ca_pub,
                name.clone(),
                ip,
                listen,
                public_endpoints,
                relay,
                bootstrap_peers,
            )?;
            if let Some(domain) = domain {
                cfg.dns_domain = normalize_dns_domain(&domain)?;
            }
            let cert = cfg.cert()?;
            cfg.save(&out)?;
            println!("Issued offline signed node config:");
            println!("  Node name  : {}", cert.name);
            println!("  Node ID    : {:08x}", cert.node_id);
            println!("  Virtual IP : {}/{}", cert.virtual_ip, cert.cidr_prefix);
            println!("  Saved to   : {}", out.display());
        }

        Commands::Revoke {
            ca,
            from_node,
            seq,
            node_ids,
            out,
        } => {
            let ca_secret = load_signer(ca, from_node)?;
            let now = now_unix_secs();
            let seq = seq.unwrap_or(now);

            let mut parsed_ids = Vec::new();
            for hex_id in node_ids {
                let id = u32::from_str_radix(hex_id.trim().trim_start_matches("0x"), 16)
                    .with_context(|| format!("invalid hex node id '{hex_id}'"))?;
                parsed_ids.push(id);
            }

            let mut crl = RevocationList {
                seq,
                revoked_ids: parsed_ids.clone(),
                updated_at: now,
                ca_signature: Vec::new(),
            };
            sign_crl(&ca_secret, &mut crl);
            let b64 = STANDARD.encode(bincode::serialize(&crl)?);

            let revoked = parsed_ids
                .iter()
                .map(|id| format!("{id:08x}"))
                .collect::<Vec<_>>()
                .join(", ");
            println!("Signed CRL (seq={seq}, revoked={revoked})");
            if let Some(path) = out {
                std::fs::write(&path, &b64)?;
                println!("Wrote signed CRL to {}", path.display());
                println!("Apply with `hyphactl crl apply <file>`.");
            } else {
                println!("\n{b64}\n");
                println!(
                    "Save the base64 payload to a file, then run `hyphactl crl apply <file>`."
                );
            }
        }

        Commands::Acl { action } => match action {
            AclCommands::Sign {
                ca,
                from_node,
                policy,
                seq,
                out,
            } => {
                let ca_secret = load_signer(ca, from_node)?;
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("failed to read ACL policy {}", policy.display()))?;
                let parsed: AclPolicyFile =
                    toml::from_str(&text).context("failed to parse ACL TOML policy")?;
                let rule_count = parsed.rules.len();
                let (mode, acl_policy) = parsed.into_policy();
                let now = now_unix_secs();
                let seq_val = seq.unwrap_or(now);

                let mut signed = SignedAclPolicy {
                    seq: seq_val,
                    issued_at: now,
                    mode,
                    policy: acl_policy,
                    ca_signature: Vec::new(),
                };
                sign_acl_policy(&ca_secret, &mut signed);
                let b64 = signed.encode_b64()?;

                if let Some(out_path) = out {
                    std::fs::write(&out_path, &b64)?;
                    println!(
                        "Wrote signed ACL policy (seq={seq_val}, mode={}, rules={rule_count}) to {}",
                        mode.as_str(),
                        out_path.display()
                    );
                } else {
                    println!(
                        "Signed ACL policy (seq={seq_val}, mode={}, rules={rule_count}):\n\n{b64}\n",
                        mode.as_str()
                    );
                }
                println!("Apply via CLI:  hypha acl apply <file-or-b64>");
                println!("Or via HTTP API: POST /api/acl {{\"policy_b64\":\"...\"}}");
            }

            AclCommands::Test {
                policy,
                from,
                from_ip,
                to,
                proto,
            } => {
                let text = std::fs::read_to_string(&policy)
                    .with_context(|| format!("failed to read ACL policy {}", policy.display()))?;
                let parsed: AclPolicyFile =
                    toml::from_str(&text).context("failed to parse ACL TOML policy")?;
                let (mode, acl_policy) = parsed.into_policy();

                let proto_num = match proto.trim().to_lowercase().as_str() {
                    "tcp" => IPPROTO_TCP,
                    "udp" => IPPROTO_UDP,
                    "icmp" => IPPROTO_ICMP,
                    other => {
                        return Err(anyhow!("unsupported protocol '{other}' (use tcp/udp/icmp)"))
                    }
                };

                let trimmed_to = to.trim();
                let (is_exit, exit_node, dst_name, dst_ip, dst_port) =
                    if let Some(rest) = trimmed_to.strip_prefix("exit:") {
                        let (node, port_str) = match rest.rsplit_once(':') {
                            Some((n, p)) => (n, p),
                            None => (rest, "443"),
                        };
                        let port = port_str
                            .parse::<u16>()
                            .with_context(|| format!("invalid port '{port_str}'"))?;
                        (
                            true,
                            Some(node.to_string()),
                            String::new(),
                            Ipv4Addr::new(1, 1, 1, 1),
                            port,
                        )
                    } else {
                        let (host_part, port) = match trimmed_to.rsplit_once(':') {
                            Some((h, p)) => (
                                h,
                                p.parse::<u16>()
                                    .with_context(|| format!("invalid port '{p}'"))?,
                            ),
                            None => (trimmed_to, 0),
                        };
                        if let Ok(ip) = host_part.parse::<Ipv4Addr>() {
                            (false, None, String::new(), ip, port)
                        } else {
                            (
                                false,
                                None,
                                host_part.to_string(),
                                Ipv4Addr::new(100, 64, 0, 200),
                                port,
                            )
                        }
                    };

                let (action, matched_rule) = evaluate_policy_offline(
                    &acl_policy,
                    &from,
                    from_ip,
                    &dst_name,
                    dst_ip,
                    proto_num,
                    dst_port,
                    is_exit,
                    exit_node.as_deref(),
                );
                let reason = match matched_rule {
                    Some(i) => format!("matched rule #{}", i + 1),
                    None => format!("default_action={}", acl_policy.default_action.as_str()),
                };
                println!(
                    "{}  (mode={}, from={} -> to={} [{}], {})",
                    action.as_str().to_uppercase(),
                    mode.as_str(),
                    from,
                    to,
                    proto.to_lowercase(),
                    reason
                );
            }
        },

        Commands::Release { action } => match action {
            ReleaseCommands::Keygen { out } => {
                let (secret, public) = generate_ed25519_keypair();
                let key_file = ReleaseSigningKeyFile {
                    release_pub_hex: hex::encode(public),
                    release_secret_hex: hex::encode(secret),
                };
                key_file.save(&out)?;
                println!("Generated Hypha release signing keypair!");
                println!("  Public Key (embed in hypha-updater): {}", key_file.release_pub_hex);
                println!("  Secret Key saved to                : {}", out.display());
            }
            ReleaseCommands::SignManifest {
                key,
                version,
                base_url,
                dist_dir,
                notes_url,
                notes,
                published_at,
                out_dir,
            } => {
                let key_file = ReleaseSigningKeyFile::load(&key)?;
                let secret = hypha_updater::parse_hex_key_32(&key_file.release_secret_hex)?;
                let pub_key = hypha_updater::parse_hex_key_32(&key_file.release_pub_hex)?;
                let published_at = published_at.unwrap_or_else(|| format!("{}", now_unix_secs()));
                let manifest = hypha_updater::build_manifest_from_dist(
                    &version,
                    published_at,
                    &base_url,
                    notes_url,
                    notes,
                    &dist_dir,
                )?;
                let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
                let sig_b64 = hypha_updater::sign_manifest_bytes(&secret, &manifest_bytes);

                // Self-verify before writing to disk.
                hypha_updater::verify_manifest_bytes(&pub_key, &manifest_bytes, &sig_b64)?;

                let target_dir = out_dir.unwrap_or(dist_dir);
                std::fs::create_dir_all(&target_dir)?;
                let manifest_path = target_dir.join("update-manifest.json");
                let sig_path = target_dir.join("update-manifest.json.sig");
                std::fs::write(&manifest_path, &manifest_bytes)?;
                std::fs::write(&sig_path, format!("{sig_b64}\n"))?;

                println!("Signed Hypha update manifest v{}", manifest.version);
                println!("  Manifest  : {}", manifest_path.display());
                println!("  Signature : {}", sig_path.display());
                println!("  Assets    : {}", manifest.assets.len());
                println!("  Public Key: {}", key_file.release_pub_hex);
            }
            ReleaseCommands::VerifyManifest {
                manifest,
                sig,
                pubkey,
            } => {
                let sig_path = sig.unwrap_or_else(|| {
                    let mut os = manifest.as_os_str().to_os_string();
                    os.push(".sig");
                    PathBuf::from(os)
                });
                let manifest_bytes = std::fs::read(&manifest)
                    .with_context(|| format!("failed reading {}", manifest.display()))?;
                let sig_text = std::fs::read_to_string(&sig_path)
                    .with_context(|| format!("failed reading {}", sig_path.display()))?;
                let key_hex = pubkey
                    .as_deref()
                    .unwrap_or(hypha_updater::DEFAULT_RELEASE_PUBLIC_KEY_HEX);
                let pub_key = hypha_updater::parse_hex_key_32(key_hex)?;
                let parsed =
                    hypha_updater::verify_manifest_bytes(&pub_key, &manifest_bytes, &sig_text)?;
                println!(
                    "Verified update-manifest.json: v{} ({} assets)",
                    parsed.version,
                    parsed.assets.len()
                );
            }
        },
    }
    Ok(())
}
