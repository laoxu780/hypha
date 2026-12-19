use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;

use crate::{Transport, TransportError, UdpTransport};

const MAX_FRAME_LEN: usize = 65535;

/// Pluggable hybrid transport wrapping `UdpTransport` with automatic length-framed TCP fallback
/// (`[u16 BE length][hypha datagram]`).
///
/// - On relays: pass `tcp_listen = Some(0.0.0.0:443)` to accept firewalled clients where UDP is blocked.
/// - On clients: pass `tcp_fallback_peers = vec![relay_tcp_addr]` so packets to those endpoints
///   transparently traverse TCP without touching any Noise, Router, or TUN code!
pub struct TcpFallbackTransport {
    udp: UdpTransport,
    tcp_peers: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    outbound_tcp_targets: Arc<RwLock<HashSet<SocketAddr>>>,
    inbound_rx: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    inbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    tcp_listen_addr: Option<SocketAddr>,
    listener_task: Mutex<Option<JoinHandle<()>>>,
    shutdown: watch::Sender<bool>,
}

impl TcpFallbackTransport {
    pub async fn bind(
        udp_addr: SocketAddr,
        tcp_listen: Option<SocketAddr>,
        tcp_fallback_peers: Vec<SocketAddr>,
    ) -> Result<Self, TransportError> {
        let udp = UdpTransport::bind(udp_addr).await?;
        let (inbound_tx, inbound_rx) = mpsc::channel(256);
        let tcp_peers: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let outbound_tcp_targets: Arc<RwLock<HashSet<SocketAddr>>> =
            Arc::new(RwLock::new(tcp_fallback_peers.into_iter().collect()));
        let (shutdown, mut stopped) = watch::channel(false);

        let (tcp_listen_addr, listener_task) = if let Some(addr) = tcp_listen {
            let listener = TcpListener::bind(addr).await?;
            let bound = listener.local_addr()?;
            let peers_map = tcp_peers.clone();
            let in_tx = inbound_tx.clone();
            let task = tokio::spawn(async move {
                loop {
                    let result = tokio::select! {
                        _ = stopped.wait_for(|stopped| *stopped) => break,
                        result = listener.accept() => result,
                    };
                    match result {
                        Ok((stream, peer_addr)) => {
                            let _ = stream.set_nodelay(true);
                            tracing::debug!(%peer_addr, "accepted TCP fallback tunnel");
                            attach_tcp_stream(
                                stream,
                                peer_addr,
                                peers_map.clone(),
                                in_tx.clone(),
                                stopped.clone(),
                            );
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "TCP fallback accept error");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            });
            (Some(bound), Some(task))
        } else {
            (None, None)
        };

        Ok(Self {
            udp,
            tcp_peers,
            outbound_tcp_targets,
            inbound_rx: Mutex::new(inbound_rx),
            inbound_tx,
            tcp_listen_addr,
            listener_task: Mutex::new(listener_task),
            shutdown,
        })
    }

    pub fn tcp_listen_addr(&self) -> Option<SocketAddr> {
        self.tcp_listen_addr
    }

    /// Send a UDP probe even when regular traffic to this endpoint uses TCP fallback.
    pub async fn send_udp(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        self.udp.send_to(buf, target).await
    }

    async fn send_over_tcp(
        &self,
        target: SocketAddr,
        data: Vec<u8>,
    ) -> Result<usize, TransportError> {
        let len = data.len();
        let peer = self.tcp_peers.read().unwrap().get(&target).cloned();
        let data = match peer {
            Some(tx) => match tx.try_send(data) {
                Ok(()) => return Ok(len),
                Err(mpsc::error::TrySendError::Closed(data)) => data,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "TCP send queue is full",
                    )
                    .into());
                }
            },
            None => data,
        };
        // Dial outbound TCP connection on demand if `target` is configured or dynamically enabled for TCP fallback
        let is_target = self.outbound_tcp_targets.read().unwrap().contains(&target);
        if is_target {
            let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target))
                .await
                .map_err(|_| {
                    TransportError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TCP fallback dial timed out",
                    ))
                })??;
            let _ = stream.set_nodelay(true);
            let tx = {
                let targets = self.outbound_tcp_targets.read().unwrap();
                if !targets.contains(&target) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "TCP fallback was disabled while dialing",
                    )
                    .into());
                }
                attach_tcp_stream(
                    stream,
                    target,
                    self.tcp_peers.clone(),
                    self.inbound_tx.clone(),
                    self.shutdown.subscribe(),
                )
            };
            tx.send(data).await.map_err(|_| TransportError::Closed)?;
            return Ok(len);
        }
        Err(TransportError::Io(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "no active TCP fallback peer",
        )))
    }
}

impl Drop for TcpFallbackTransport {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
        if let Some(task) = self.listener_task.get_mut() {
            task.abort();
        }
    }
}

fn attach_tcp_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    peers_map: Arc<RwLock<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    inbound_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    mut shutdown: watch::Receiver<bool>,
) -> mpsc::Sender<Vec<u8>> {
    let (mut reader, mut writer) = stream.into_split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    peers_map.write().unwrap().insert(peer_addr, out_tx.clone());

    let peers_w = peers_map.clone();
    let connection = out_tx.downgrade();
    tokio::spawn(async move {
        let write = async move {
            while let Some(frame) = out_rx.recv().await {
                if frame.len() > MAX_FRAME_LEN {
                    continue;
                }
                writer
                    .write_all(&(frame.len() as u16).to_be_bytes())
                    .await?;
                writer.write_all(&frame).await?;
            }
            Ok::<(), std::io::Error>(())
        };
        let read = async move {
            let mut hdr = [0u8; 2];
            loop {
                reader.read_exact(&mut hdr).await?;
                let len = u16::from_be_bytes(hdr) as usize;
                if len == 0 {
                    continue;
                }
                let mut payload = vec![0u8; len];
                reader.read_exact(&mut payload).await?;
                if inbound_tx.send((peer_addr, payload)).await.is_err() {
                    break;
                }
            }
            Ok::<(), std::io::Error>(())
        };
        tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => {},
            _ = write => {},
            _ = read => {},
        }
        let mut peers = peers_w.write().unwrap();
        if let Some(connection) = connection.upgrade() {
            if peers
                .get(&peer_addr)
                .is_some_and(|active| active.same_channel(&connection))
            {
                peers.remove(&peer_addr);
            }
        }
    });

    out_tx
}

#[async_trait]
impl Transport for TcpFallbackTransport {
    fn local_addr(&self) -> SocketAddr {
        self.udp.local_addr()
    }

    fn local_v6_addr(&self) -> Option<SocketAddr> {
        self.udp.local_v6_addr()
    }

    fn tcp_listen_addr(&self) -> Option<SocketAddr> {
        self.tcp_listen_addr
    }

    fn set_tcp_fallback(&self, target: SocketAddr, enabled: bool) {
        let mut set = self.outbound_tcp_targets.write().unwrap();
        if enabled {
            set.insert(target);
        } else {
            set.remove(&target);
            self.tcp_peers.write().unwrap().remove(&target);
        }
    }

    fn is_tcp_fallback(&self, target: SocketAddr) -> bool {
        self.outbound_tcp_targets.read().unwrap().contains(&target)
            || self.tcp_peers.read().unwrap().contains_key(&target)
    }

    async fn send_udp(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        TcpFallbackTransport::send_udp(self, buf, target).await
    }

    async fn rebind(&self) -> Result<(), TransportError> {
        self.udp.rebind().await?;
        self.tcp_peers.write().unwrap().clear();
        Ok(())
    }

    fn request_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    async fn wait_shutdown(&self) {
        if let Some(task) = self.listener_task.lock().await.take() {
            let _ = task.await;
        }
        self.tcp_peers.write().unwrap().clear();
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        if *self.shutdown.borrow() {
            return Err(TransportError::Closed);
        }
        let use_tcp = self.is_tcp_fallback(target);
        if use_tcp {
            return self.send_over_tcp(target, buf.to_vec()).await;
        }
        self.udp.send_to(buf, target).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), TransportError> {
        let (len, from, _) = self.recv_with_path(buf).await?;
        Ok((len, from))
    }

    async fn recv_with_path(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr, bool), TransportError> {
        let mut rx = self.inbound_rx.lock().await;
        tokio::select! {
            res = self.udp.recv_from(buf) => res.map(|(len, from)| (len, from, false)),
            maybe = rx.recv() => {
                match maybe {
                    Some((from, data)) => {
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        Ok((n, from, true))
                    }
                    None => Err(TransportError::Closed),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_fallback_transport_roundtrip() {
        let server = TcpFallbackTransport::bind(
            "127.0.0.1:0".parse().unwrap(),
            Some("127.0.0.1:0".parse().unwrap()),
            vec![],
        )
        .await
        .unwrap();
        let tcp_addr = server.tcp_listen_addr().unwrap();

        let client =
            TcpFallbackTransport::bind("127.0.0.1:0".parse().unwrap(), None, vec![tcp_addr])
                .await
                .unwrap();

        client
            .send_to(b"hello over tcp fallback", tcp_addr)
            .await
            .unwrap();

        let mut buf = [0u8; 128];
        let (n, peer_addr) =
            tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"hello over tcp fallback");

        // Reply back to client over the same accepted TCP connection
        server
            .send_to(b"ack from tcp relay", peer_addr)
            .await
            .unwrap();
        let (n2, from2) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from2, tcp_addr);
        assert_eq!(&buf[..n2], b"ack from tcp relay");
    }
}
