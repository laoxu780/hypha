use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;

use async_trait::async_trait;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::{Transport, TransportError};

/// Dual-socket UDP transport supporting both IPv4 and native IPv6 P2P simultaneously.
/// Uses an explicit `IPV6_V6ONLY = true` secondary IPv6 socket so existing IPv4 configs
/// (`0.0.0.0:51820`) gain IPv6 P2P automatically without dual-stack address-mapping quirks.
pub struct UdpTransport {
    v4_socket: Option<Arc<UdpSocket>>,
    v6_socket: Option<Arc<UdpSocket>>,
    local_addr: SocketAddr,
    local_v6_addr: Option<SocketAddr>,
}

fn bind_v6_only(port: u16) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.set_nonblocking(true)?;
    let addr = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

impl UdpTransport {
    pub async fn bind(addr: SocketAddr) -> Result<Self, TransportError> {
        match addr {
            SocketAddr::V4(_) => {
                let v4 = UdpSocket::bind(addr).await?;
                let local_addr = v4.local_addr()?;

                // Best-effort native IPv6 socket on the same port (or ephemeral fallback).
                let v6_socket = bind_v6_only(local_addr.port())
                    .or_else(|_| bind_v6_only(0))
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
                let v6 = UdpSocket::bind(addr).await?;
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

#[async_trait]
impl Transport for UdpTransport {
    fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    fn local_v6_addr(&self) -> Option<SocketAddr> {
        self.local_v6_addr
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        match target {
            SocketAddr::V4(_) => {
                if let Some(s) = &self.v4_socket {
                    Ok(s.send_to(buf, target).await?)
                } else {
                    Err(TransportError::Io(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "IPv4 socket not available",
                    )))
                }
            }
            SocketAddr::V6(_) => {
                if let Some(s) = &self.v6_socket {
                    Ok(s.send_to(buf, target).await?)
                } else {
                    Err(TransportError::Io(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "IPv6 socket not available",
                    )))
                }
            }
        }
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError> {
        match (&self.v4_socket, &self.v6_socket) {
            (Some(v4), Some(v6)) => loop {
                // Wait for readiness before borrowing the single caller-owned receive buffer.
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
