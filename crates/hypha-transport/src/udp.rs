use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex};

use crate::{Transport, TransportError};

/// Dual-socket UDP transport supporting both IPv4 and native IPv6 P2P simultaneously.
/// Uses an explicit `IPV6_V6ONLY = true` secondary IPv6 socket so existing IPv4 configs
/// (`0.0.0.0:51820`) gain IPv6 P2P automatically without dual-stack address-mapping quirks.
#[cfg(unix)]
pub trait SocketProtector: Send + Sync {
    fn protect(&self, fd: std::os::fd::RawFd) -> bool;
}

pub struct UdpTransport {
    sockets: watch::Sender<Arc<UdpSockets>>,
    bind_addr: Option<SocketAddr>,
    rebind_lock: Mutex<()>,
    #[cfg(unix)]
    protector: Option<Arc<dyn SocketProtector>>,
}

struct UdpSockets {
    v4_socket: Option<Arc<UdpSocket>>,
    v6_socket: Option<Arc<UdpSocket>>,
    local_addr: SocketAddr,
    local_v6_addr: Option<SocketAddr>,
}

fn bind_v6_only(
    port: u16,
    #[cfg(unix)] protector: Option<&dyn SocketProtector>,
) -> std::io::Result<UdpSocket> {
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    bind_socket(
        addr,
        true,
        #[cfg(unix)]
        protector,
    )
}

fn bind_socket(
    addr: SocketAddr,
    only_v6: bool,
    #[cfg(unix)] protector: Option<&dyn SocketProtector>,
) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if only_v6 {
        sock.set_only_v6(true)?;
    }
    #[cfg(unix)]
    if let Some(protector) = protector {
        use std::os::fd::AsRawFd;
        if !protector.protect(sock.as_raw_fd()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "could not protect UDP socket",
            ));
        }
    }
    for (direction, set_size) in [
        (
            "receive",
            Socket::set_recv_buffer_size as fn(&Socket, usize) -> _,
        ),
        ("send", Socket::set_send_buffer_size),
    ] {
        if ![4, 2, 1]
            .into_iter()
            .any(|mib| set_size(&sock, mib * 1024 * 1024).is_ok())
        {
            tracing::debug!(%addr, direction, "could not increase UDP socket buffer");
        }
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    UdpSocket::from_std(sock.into())
}

impl UdpSockets {
    fn bind(
        addr: SocketAddr,
        #[cfg(unix)] protector: Option<&dyn SocketProtector>,
    ) -> std::io::Result<Self> {
        match addr {
            SocketAddr::V4(_) => {
                let v4 = bind_socket(
                    addr,
                    false,
                    #[cfg(unix)]
                    protector,
                )?;
                let local_addr = v4.local_addr()?;

                // Best-effort native IPv6 socket on the same port (or ephemeral fallback).
                let v6_socket = bind_v6_only(
                    local_addr.port(),
                    #[cfg(unix)]
                    protector,
                )
                .or_else(|_| {
                    bind_v6_only(
                        0,
                        #[cfg(unix)]
                        protector,
                    )
                })
                .ok()
                .map(Arc::new);
                let local_v6_addr = v6_socket.as_ref().and_then(|s| s.local_addr().ok());

                if let Some(v6) = local_v6_addr {
                    tracing::debug!(%local_addr, %v6, "UdpTransport bound dual IPv4 + IPv6 sockets");
                }

                Ok(Self {
                    v4_socket: Some(Arc::new(v4)),
                    v6_socket,
                    local_addr,
                    local_v6_addr,
                })
            }
            SocketAddr::V6(_) => {
                let v6 = bind_socket(
                    addr,
                    false,
                    #[cfg(unix)]
                    protector,
                )?;
                let local_addr = v6.local_addr()?;
                Ok(Self {
                    v4_socket: None,
                    v6_socket: Some(Arc::new(v6)),
                    local_addr,
                    local_v6_addr: Some(local_addr),
                })
            }
        }
    }

    pub fn from_socket(socket: Arc<UdpSocket>) -> Result<Self, TransportError> {
        let local_addr = socket.local_addr()?;
        match local_addr {
            SocketAddr::V4(_) => Ok(Self {
                v4_socket: Some(socket),
                v6_socket: None,
                local_addr,
                local_v6_addr: None,
            }),
            SocketAddr::V6(_) => Ok(Self {
                v4_socket: None,
                v6_socket: Some(socket),
                local_addr,
                local_v6_addr: Some(local_addr),
            }),
        }
    }
}

impl UdpTransport {
    pub async fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        Self::bind_inner(
            addr,
            #[cfg(unix)]
            None,
        )
    }

    #[cfg(unix)]
    pub async fn bind_protected(
        addr: SocketAddr,
        protector: Arc<dyn SocketProtector>,
    ) -> Result<Self, TransportError> {
        Self::bind_inner(addr, Some(protector))
    }

    fn bind_inner(
        addr: SocketAddr,
        #[cfg(unix)] protector: Option<Arc<dyn SocketProtector>>,
    ) -> Result<Self, TransportError> {
        Ok(Self {
            sockets: watch::channel(Arc::new(UdpSockets::bind(
                addr,
                #[cfg(unix)]
                protector.as_deref(),
            )?))
            .0,
            bind_addr: Some(addr),
            rebind_lock: Mutex::new(()),
            #[cfg(unix)]
            protector,
        })
    }

    pub fn from_socket(socket: Arc<UdpSocket>) -> Result<Self, TransportError> {
        Ok(Self {
            sockets: watch::channel(Arc::new(UdpSockets::from_socket(socket)?)).0,
            bind_addr: None,
            rebind_lock: Mutex::new(()),
            #[cfg(unix)]
            protector: None,
        })
    }
}

#[async_trait]
impl Transport for UdpTransport {
    fn local_addr(&self) -> SocketAddr {
        self.sockets.borrow().local_addr
    }
    fn local_v6_addr(&self) -> Option<SocketAddr> {
        self.sockets.borrow().local_v6_addr
    }

    async fn rebind(&self) -> Result<(), TransportError> {
        let _guard = self.rebind_lock.lock().await;
        let Some(addr) = self.bind_addr else {
            return Ok(());
        };
        // Publish the replacement only after it has bound. If the old socket still
        // owns a requested fixed port, fall back to an ephemeral port on the same IP.
        let mut ephemeral = addr;
        ephemeral.set_port(0);
        let sockets = UdpSockets::bind(
            addr,
            #[cfg(unix)]
            self.protector.as_deref(),
        )
        .or_else(|error| {
            if error.kind() == std::io::ErrorKind::AddrInUse {
                UdpSockets::bind(
                    ephemeral,
                    #[cfg(unix)]
                    self.protector.as_deref(),
                )
            } else {
                Err(error)
            }
        })?;
        self.sockets.send_replace(Arc::new(sockets));
        Ok(())
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        let socket = {
            let sockets = self.sockets.borrow();
            if target.is_ipv4() {
                sockets.v4_socket.clone()
            } else {
                sockets.v6_socket.clone()
            }
        };
        let socket = socket.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "UDP address family is unavailable",
            )
        })?;
        Ok(socket.send_to(buf, target).await?)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError> {
        let mut receiver = self.sockets.subscribe();
        loop {
            let sockets = receiver.borrow_and_update().clone();
            tokio::select! {
                biased;
                changed = receiver.changed() => { changed.map_err(|_| TransportError::Closed)?; }
                result = sockets.recv_from(buf) => return result,
            }
        }
    }
}

impl UdpSockets {
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError> {
        match (&self.v4_socket, &self.v6_socket) {
            (Some(v4), Some(v6)) => loop {
                let ready = tokio::select! {
                    result = v4.readable() => { result?; v4 }
                    result = v6.readable() => { result?; v6 }
                };
                match ready.try_recv_from(buf) {
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    result => return Ok(result?),
                }
            },
            (Some(v4), None) => Ok(v4.recv_from(buf).await?),
            (None, Some(v6)) => Ok(v6.recv_from(buf).await?),
            (None, None) => Err(TransportError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn rebind_wakes_a_pending_read_and_receives_on_the_new_socket() {
        let receiver = Arc::new(
            UdpTransport::bind("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap(),
        );
        let old = receiver.local_addr();
        let read = tokio::spawn({
            let receiver = receiver.clone();
            async move {
                let mut bytes = [0; 10];
                let (n, _) = receiver.recv_from(&mut bytes).await.unwrap();
                bytes[..n].to_vec()
            }
        });
        tokio::task::yield_now().await;
        receiver.rebind().await.unwrap();
        assert_ne!(receiver.local_addr(), old);
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender
            .send_to(b"rebound", receiver.local_addr())
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), read)
                .await
                .unwrap()
                .unwrap(),
            b"rebound"
        );
    }

    #[tokio::test]
    async fn dual_socket_v4_and_v6_roundtrip() {
        let a = UdpTransport::bind("0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();
        let b = UdpTransport::bind("0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();

        // Test IPv4 loopback
        let b_v4: SocketAddr = format!("127.0.0.1:{}", b.local_addr().port())
            .parse()
            .unwrap();
        a.send_to(b"hello-v4", b_v4).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-v4");

        // Test IPv6 loopback when host has IPv6 enabled
        if let (Some(_), Some(b_v6_bound)) = (a.local_v6_addr(), b.local_v6_addr()) {
            let b_v6: SocketAddr = format!("[::1]:{}", b_v6_bound.port()).parse().unwrap();
            a.send_to(b"hello-v6", b_v6).await.unwrap();
            let (n, from) = tokio::time::timeout(Duration::from_secs(1), b.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(from.is_ipv6());
            assert_eq!(&buf[..n], b"hello-v6");
        }
    }
}
