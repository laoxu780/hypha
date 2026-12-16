pub mod sim;
pub mod tcp;
pub mod udp;

use std::net::SocketAddr;

use async_trait::async_trait;
use thiserror::Error;

pub use sim::*;
pub use tcp::*;
pub use udp::*;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("transport closed")]
    Closed,
}

/// Abstract datagram transport allowing the entire Hypha mesh engine to run
/// identically over real UDP sockets, TCP fallback tunnels, and in-memory simulations.
#[async_trait]
pub trait Transport: Send + Sync {
    fn local_addr(&self) -> SocketAddr;
    fn local_v6_addr(&self) -> Option<SocketAddr> {
        None
    }
    fn tcp_listen_addr(&self) -> Option<SocketAddr> {
        None
    }
    /// Dynamically enables or disables TCP fallback routing for a specific remote endpoint
    /// (used for automatic UDP -> TCP failover when firewalls block UDP).
    fn set_tcp_fallback(&self, _target: SocketAddr, _enabled: bool) {}
    /// Returns true if traffic to `target` is currently routed over TCP fallback.
    fn is_tcp_fallback(&self, _target: SocketAddr) -> bool {
        false
    }
    async fn rebind(&self) -> Result<(), TransportError> {
        Ok(())
    }
    fn request_shutdown(&self) {}
    async fn wait_shutdown(&self) {}
    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError>;
}
