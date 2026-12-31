use std::net::Ipv4Addr;
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use tokio::sync::{mpsc, Mutex};

/// Abstract Layer-3 TUN device so the node engine works identically with a real OS
/// TUN interface (`tun-rs`) and an in-memory mock TUN for rootless integration tests.
#[async_trait]
pub trait TunDevice: Send + Sync {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize>;
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize>;
    fn mtu(&self) -> u16;
    fn is_system(&self) -> bool {
        false
    }
    fn if_name(&self) -> Option<String> {
        None
    }
    fn if_index(&self) -> Option<u32> {
        None
    }
}

/// Real cross-platform TUN device backed by `tun-rs` (macOS utun / Linux tun / Windows Wintun).
#[cfg(not(target_os = "android"))]
pub struct RealTunDevice {
    dev: Arc<tun_rs::AsyncDevice>,
    mtu: u16,
}

#[cfg(not(target_os = "android"))]
impl RealTunDevice {
    pub fn create(virtual_ip: Ipv4Addr, prefix: u8, mtu: u16) -> Result<Self> {
        Self::create_for_profile(virtual_ip, prefix, mtu, None)
    }

    pub(crate) fn create_for_profile(
        virtual_ip: Ipv4Addr,
        prefix: u8,
        mtu: u16,
        _profile: Option<&str>,
    ) -> Result<Self> {
        let builder = tun_rs::DeviceBuilder::new()
            .ipv4(virtual_ip, prefix, None)
            .mtu(mtu);
        // Let the kernel allocate the first free name so an existing TUN is left alone.
        #[cfg(target_os = "linux")]
        let builder = builder.name("hypha%d");
        let dev = builder.build_async()?;
        // Rename the newly created adapter. Naming it in the builder can open an existing Wintun adapter.
        #[cfg(target_os = "windows")]
        {
            let name = match _profile {
                Some(profile) if profile != hypha_config::DEFAULT_PROFILE => {
                    format!("Hypha - {profile}")
                }
                _ => "Hypha".into(),
            };
            if let Err(error) = dev.set_name(&name) {
                tracing::warn!(%error, %name, "could not rename the Wintun adapter; using its assigned name");
            }
        }
        Ok(Self {
            dev: Arc::new(dev),
            mtu,
        })
    }
}

#[cfg(unix)]
pub struct ExternalTunDevice {
    dev: tun_rs::AsyncDevice,
    name: String,
    mtu: u16,
}

#[cfg(unix)]
impl ExternalTunDevice {
    /// Take ownership of a host-provided TUN descriptor for a route-managed application.
    ///
    /// # Safety
    /// The descriptor must refer to an open, valid TUN using native IP packet framing.
    /// The caller must transfer sole ownership even when device initialization fails.
    pub unsafe fn from_raw_fd(fd: std::os::fd::RawFd, name: String, mtu: u16) -> Result<Self> {
        Ok(Self {
            dev: unsafe { tun_rs::AsyncDevice::from_fd(fd)? },
            name,
            mtu,
        })
    }
}

#[cfg(unix)]
#[async_trait]
impl TunDevice for ExternalTunDevice {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.dev.recv(buf).await
    }
    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.dev.send(buf).await
    }
    fn mtu(&self) -> u16 {
        self.mtu
    }
    fn if_name(&self) -> Option<String> {
        Some(self.name.clone())
    }
}

#[cfg(not(target_os = "android"))]
#[async_trait]
impl TunDevice for RealTunDevice {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.dev.recv(buf).await
    }

    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.dev.send(buf).await
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn is_system(&self) -> bool {
        true
    }

    fn if_name(&self) -> Option<String> {
        self.dev.name().ok()
    }

    fn if_index(&self) -> Option<u32> {
        self.dev.if_index().ok()
    }
}

/// In-memory TUN device for single-machine multi-node VPN tests without requiring root/sudo.
pub struct MockTunDevice {
    inbound_rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    outbound_tx: mpsc::UnboundedSender<Vec<u8>>,
    mtu: u16,
}

/// External handle to inject IP packets into a `MockTunDevice` and read packets written to it.
pub struct MockTunHandle {
    inject_tx: mpsc::UnboundedSender<Vec<u8>>,
    delivered_rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl MockTunDevice {
    pub fn pair(mtu: u16) -> (Arc<Self>, MockTunHandle) {
        let (inject_tx, inbound_rx) = mpsc::unbounded_channel();
        let (outbound_tx, delivered_rx) = mpsc::unbounded_channel();
        let dev = Arc::new(Self {
            inbound_rx: Mutex::new(inbound_rx),
            outbound_tx,
            mtu,
        });
        let handle = MockTunHandle {
            inject_tx,
            delivered_rx: Mutex::new(delivered_rx),
        };
        (dev, handle)
    }
}

impl MockTunHandle {
    /// Simulates the OS kernel sending an IPv4 packet out through the TUN interface.
    pub fn inject_outbound_ip(&self, packet: Vec<u8>) {
        let _ = self.inject_tx.send(packet);
    }

    /// Reads an IPv4 packet delivered into the OS kernel by the Hypha node.
    pub async fn recv_delivered_ip(&self) -> Option<Vec<u8>> {
        self.delivered_rx.lock().await.recv().await
    }
}

#[async_trait]
impl TunDevice for MockTunDevice {
    async fn recv(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut rx = self.inbound_rx.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "mock tun closed",
            )),
        }
    }

    async fn send(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound_tx.send(buf.to_vec()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "mock tun handle dropped")
        })?;
        Ok(buf.len())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }
}

/// Extracts the destination IPv4 address from a raw Layer-3 IPv4 packet.
pub fn parse_ipv4_dst(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

/// Builds a minimal valid IPv4 header + payload for integration testing.
pub fn build_test_ipv4_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP protocol number
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}
