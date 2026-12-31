use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use hypha_protocol::recover_lock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

use crate::{Transport, TransportError, UdpTransport};

const MAX_FRAME_LEN: usize = 65535;
const READ_IDLE: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
];

type Frame = (SocketAddr, Vec<u8>);
type Inbound = (u64, Frame);

#[derive(Default)]
struct Target {
    pending: Option<u64>,
    retry: Option<Instant>,
    failures: usize,
}

#[derive(Default)]
struct Connections {
    peers: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    targets: HashMap<SocketAddr, Target>,
    next_dial: u64,
}

struct Dial {
    target: SocketAddr,
    ticket: u64,
    first: Vec<u8>,
}

#[derive(Clone)]
struct TcpState {
    connections: Arc<StdMutex<Connections>>,
    inbound: mpsc::Sender<Inbound>,
    epoch: watch::Sender<u64>,
    read_idle: Duration,
}

/// UDP transport with optional length-prefixed TCP tunnels. Outbound TCP dials run
/// in a background task so slow endpoints cannot stall packet forwarding.
pub struct TcpFallbackTransport {
    udp: UdpTransport,
    tcp: TcpState,
    dials: mpsc::Sender<Dial>,
    inbound_rx: Mutex<mpsc::Receiver<Inbound>>,
    tcp_listen_addr: Option<SocketAddr>,
    worker: Mutex<Option<JoinHandle<()>>>,
    shutdown: watch::Sender<bool>,
}

impl TcpFallbackTransport {
    pub async fn bind(
        udp: SocketAddr,
        tcp: Option<SocketAddr>,
        targets: Vec<SocketAddr>,
    ) -> Result<Self, TransportError> {
        Self::bind_with_idle(udp, tcp, targets, READ_IDLE).await
    }

    async fn bind_with_idle(
        udp: SocketAddr,
        tcp: Option<SocketAddr>,
        targets: Vec<SocketAddr>,
        read_idle: Duration,
    ) -> Result<Self, TransportError> {
        let udp = UdpTransport::bind(udp).await?;
        let listener = match tcp {
            Some(address) => Some(TcpListener::bind(address).await?),
            None => None,
        };
        let tcp_listen_addr = listener.as_ref().map(TcpListener::local_addr).transpose()?;
        let (inbound, inbound_rx) = mpsc::channel(256);
        let (dials, dial_rx) = mpsc::channel(256);
        let (shutdown, stopped) = watch::channel(false);
        let tcp = TcpState {
            connections: Arc::new(StdMutex::new(Connections {
                targets: targets
                    .into_iter()
                    .map(|target| (target, Target::default()))
                    .collect(),
                ..Default::default()
            })),
            inbound,
            epoch: watch::channel(0).0,
            read_idle,
        };
        let worker = tokio::spawn(tcp.clone().run(listener, dial_rx, stopped));
        Ok(Self {
            udp,
            tcp,
            dials,
            inbound_rx: Mutex::new(inbound_rx),
            tcp_listen_addr,
            worker: Mutex::new(Some(worker)),
            shutdown,
        })
    }

    pub fn tcp_listen_addr(&self) -> Option<SocketAddr> {
        self.tcp_listen_addr
    }

    pub async fn send_udp(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        self.udp.send_to(buf, target).await
    }

    fn send_over_tcp(
        &self,
        buf: &[u8],
        target: SocketAddr,
    ) -> Option<Result<usize, TransportError>> {
        let mut state = recover_lock(self.tcp.connections.lock());
        let mut frame = None;
        if let Some(sender) = state.peers.get(&target) {
            match sender.try_send(buf.to_vec()) {
                Ok(()) => return Some(Ok(buf.len())),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    return Some(Err(would_block("TCP send queue is full")))
                }
                Err(mpsc::error::TrySendError::Closed(data)) => {
                    frame = Some(data);
                }
            }
            state.peers.remove(&target);
        }
        let entry = state.targets.get(&target)?;
        if entry.pending.is_some() || entry.retry.is_some_and(|retry| Instant::now() < retry) {
            return Some(Err(would_block("TCP fallback is dialing or backing off")));
        }
        state.next_dial = state.next_dial.wrapping_add(1);
        let ticket = state.next_dial;
        let queued = self
            .dials
            .try_send(Dial {
                target,
                ticket,
                first: frame.unwrap_or_else(|| buf.to_vec()),
            })
            .is_ok();
        if queued {
            if let Some(entry) = state.targets.get_mut(&target) {
                entry.pending = Some(ticket);
            }
        }
        Some(Err(would_block(if queued {
            "TCP fallback dial scheduled"
        } else {
            "TCP fallback dial queue is full"
        })))
    }
}

fn would_block(message: &'static str) -> TransportError {
    io::Error::new(io::ErrorKind::WouldBlock, message).into()
}

impl Drop for TcpFallbackTransport {
    fn drop(&mut self) {
        self.shutdown.send_replace(true);
    }
}

impl TcpState {
    async fn run(
        self,
        listener: Option<TcpListener>,
        mut dials: mpsc::Receiver<Dial>,
        mut stopped: watch::Receiver<bool>,
    ) {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = async { let _ = stopped.wait_for(|stopped| *stopped).await; } => break,
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                dial = dials.recv(), if jobs.len() < 512 => {
                    let Some(dial) = dial else { break; };
                    jobs.spawn(self.clone().dial(dial));
                }
                result = async {
                    match &listener {
                        Some(listener) => listener.accept().await,
                        None => std::future::pending().await,
                    }
                }, if jobs.len() < 512 => match result {
                    Ok((stream, address)) => {
                        let mut state = recover_lock(self.connections.lock());
                        let epoch = self.epoch.subscribe();
                        let (sender, receiver) = mpsc::channel(256);
                        state.peers.insert(address, sender.clone());
                        jobs.spawn(self.clone().connection(stream, address, sender, receiver, epoch));
                    }
                    Err(error) => {
                        tracing::warn!(%error, "TCP fallback accept error");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
        jobs.shutdown().await;
        recover_lock(self.connections.lock()).peers.clear();
    }

    async fn dial(self, dial: Dial) {
        let Dial {
            target,
            ticket,
            first,
        } = dial;
        let mut epoch = {
            let state = recover_lock(self.connections.lock());
            if !state
                .targets
                .get(&target)
                .is_some_and(|entry| entry.pending == Some(ticket))
            {
                return;
            }
            self.epoch.subscribe()
        };
        let stream = tokio::select! {
            _ = epoch.changed() => return,
            stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target)) => stream,
        };
        let (stream, sender, receiver) = {
            let mut state = recover_lock(self.connections.lock());
            let Some(entry) = state
                .targets
                .get_mut(&target)
                .filter(|entry| entry.pending == Some(ticket))
            else {
                return;
            };
            entry.pending = None;
            let Ok(Ok(stream)) = stream else {
                entry.retry =
                    Some(Instant::now() + RETRY_DELAYS[entry.failures.min(RETRY_DELAYS.len() - 1)]);
                entry.failures = entry.failures.saturating_add(1);
                return;
            };
            *entry = Target::default();
            if let Some(sender) = state.peers.get(&target) {
                if !sender.is_closed() {
                    let _ = sender.try_send(first);
                    return;
                }
            }
            let (sender, receiver) = mpsc::channel(256);
            let _ = sender.try_send(first);
            state.peers.insert(target, sender.clone());
            (stream, sender, receiver)
        };
        self.connection(stream, target, sender, receiver, epoch)
            .await;
    }

    async fn connection(
        self,
        stream: TcpStream,
        address: SocketAddr,
        sender: mpsc::Sender<Vec<u8>>,
        mut outgoing: mpsc::Receiver<Vec<u8>>,
        mut epoch: watch::Receiver<u64>,
    ) {
        let _ = stream.set_nodelay(true);
        let _ = socket2::SockRef::from(&stream)
            .set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(Duration::from_secs(15)));
        let connection_epoch = *epoch.borrow();
        let (mut reader, mut writer) = stream.into_split();
        let write = async {
            const BATCH_LIMIT: usize = MAX_FRAME_LEN + 2;
            let mut batch = Vec::with_capacity(BATCH_LIMIT);
            let mut pending = None;
            loop {
                let first = match pending.take() {
                    Some(frame) => frame,
                    None => match outgoing.recv().await {
                        Some(frame) => frame,
                        None => break,
                    },
                };
                batch.clear();
                let mut frame = first;
                loop {
                    if !frame.is_empty() && frame.len() <= MAX_FRAME_LEN {
                        if batch.len() + 2 + frame.len() > BATCH_LIMIT {
                            pending = Some(frame);
                            break;
                        }
                        batch.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                        batch.extend_from_slice(&frame);
                    }
                    match outgoing.try_recv() {
                        Ok(next) => frame = next,
                        Err(_) => break,
                    }
                }
                if !batch.is_empty() {
                    writer.write_all(&batch).await?;
                }
            }
            Ok::<(), io::Error>(())
        };
        let read = async {
            loop {
                let frame = tokio::time::timeout(self.read_idle, async {
                    loop {
                        let len = reader.read_u16().await? as usize;
                        if len == 0 {
                            continue;
                        }
                        let mut frame = vec![0; len];
                        reader.read_exact(&mut frame).await?;
                        return Ok::<_, io::Error>(frame);
                    }
                })
                .await??;
                if self
                    .inbound
                    .send((connection_epoch, (address, frame)))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok::<(), io::Error>(())
        };
        // Retain only a weak sender so removing a peer also wakes its writer.
        let connection = sender.downgrade();
        drop(sender);
        tokio::select! {
            _ = epoch.changed() => {},
            _ = write => {},
            _ = read => {},
        }
        let mut state = recover_lock(self.connections.lock());
        if let Some(sender) = connection.upgrade() {
            if state
                .peers
                .get(&address)
                .is_some_and(|peer| peer.same_channel(&sender))
            {
                state.peers.remove(&address);
            }
        }
    }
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
        let mut state = recover_lock(self.tcp.connections.lock());
        if enabled {
            state.targets.entry(target).or_default();
        } else {
            state.targets.remove(&target);
            state.peers.remove(&target);
        }
    }

    fn is_tcp_fallback(&self, target: SocketAddr) -> bool {
        let state = recover_lock(self.tcp.connections.lock());
        state.targets.contains_key(&target) || state.peers.contains_key(&target)
    }

    async fn send_udp(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        self.udp.send_to(buf, target).await
    }

    async fn rebind(&self) -> Result<(), TransportError> {
        let result = self.udp.rebind().await;
        let mut state = recover_lock(self.tcp.connections.lock());
        self.tcp
            .epoch
            .send_modify(|epoch| *epoch = epoch.wrapping_add(1));
        state.peers.clear();
        state
            .targets
            .values_mut()
            .for_each(|target| *target = Target::default());
        result
    }

    fn request_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    async fn wait_shutdown(&self) {
        if let Some(worker) = self.worker.lock().await.take() {
            let _ = worker.await;
        }
    }

    async fn send_to(&self, buf: &[u8], target: SocketAddr) -> Result<usize, TransportError> {
        if *self.shutdown.borrow() {
            return Err(TransportError::Closed);
        }
        if let Some(result) = self.send_over_tcp(buf, target) {
            return result;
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
        let mut stopped = self.shutdown.subscribe();
        loop {
            tokio::select! {
                _ = stopped.wait_for(|stopped| *stopped) => return Err(TransportError::Closed),
                res = self.udp.recv_from(buf) => return res.map(|(len, from)| (len, from, false)),
                maybe = rx.recv() => match maybe {
                    Some((epoch, (from, data))) if epoch == *self.tcp.epoch.borrow() => {
                        let len = data.len().min(buf.len());
                        buf[..len].copy_from_slice(&data[..len]);
                        return Ok((len, from, true));
                    }
                    Some(_) => continue,
                    None => return Err(TransportError::Closed),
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

        assert!(
            matches!(client.send_to(b"hello over tcp fallback", tcp_addr).await,
            Err(TransportError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock)
        );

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

    #[tokio::test]
    async fn coalesced_frames_keep_order_across_batch_boundaries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stream, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut remote, _) = accepted.unwrap();
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let (sender, receiver) = mpsc::channel(8);
        let epoch = watch::channel(0).0;
        let state = TcpState {
            connections: Arc::default(),
            inbound,
            epoch: epoch.clone(),
            read_idle: READ_IDLE,
        };
        let frames = [
            vec![1; 32_000],
            vec![2; 200],
            vec![3; MAX_FRAME_LEN],
            vec![4; 8],
        ];
        for frame in &frames {
            sender.try_send(frame.clone()).unwrap();
        }
        let task = tokio::spawn(state.connection(
            stream.unwrap(),
            address,
            sender,
            receiver,
            epoch.subscribe(),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            for expected in frames {
                let len = remote.read_u16().await.unwrap() as usize;
                let mut received = vec![0; len];
                remote.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected);
            }
        })
        .await
        .unwrap();
        drop(remote);
        task.await.unwrap();
    }

    async fn wait_for_failure(
        client: &TcpFallbackTransport,
        address: SocketAddr,
        failures: usize,
    ) -> Instant {
        // Some TCP stacks let a failed connect run until the application deadline.
        tokio::time::timeout(CONNECT_TIMEOUT + Duration::from_secs(2), async {
            loop {
                if let Some(retry) = recover_lock(client.tcp.connections.lock())
                    .targets
                    .get(&address)
                    .filter(|entry| entry.failures == failures)
                    .and_then(|entry| entry.retry)
                {
                    return retry;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn unreachable_target_never_blocks_sender_and_retries_with_backoff() {
        // Keep the port reserved without listening so only this test controls it.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let target = reserved.local_addr().unwrap();
        let client = TcpFallbackTransport::bind("127.0.0.1:0".parse().unwrap(), None, vec![target])
            .await
            .unwrap();
        for attempt in 1..=2 {
            let before = Instant::now();
            let result =
                tokio::time::timeout(Duration::from_millis(80), client.send_to(b"probe", target))
                    .await
                    .unwrap();
            assert!(
                matches!(result, Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock)
            );
            let retry = wait_for_failure(&client, target, attempt).await;
            assert!(retry >= before + RETRY_DELAYS[attempt - 1]);
            let ticket = recover_lock(client.tcp.connections.lock()).next_dial;
            assert!(client.send_to(b"probe", target).await.is_err());
            assert_eq!(
                recover_lock(client.tcp.connections.lock()).next_dial,
                ticket
            );
            tokio::time::sleep_until(retry).await;
        }
        client.request_shutdown();
        client.wait_shutdown().await;
    }

    #[tokio::test]
    async fn connection_with_no_inbound_frames_is_closed_and_removed() {
        let server = TcpFallbackTransport::bind_with_idle(
            "127.0.0.1:0".parse().unwrap(),
            Some("127.0.0.1:0".parse().unwrap()),
            vec![],
            Duration::from_millis(80),
        )
        .await
        .unwrap();
        let mut remote = TcpStream::connect(server.tcp_listen_addr().unwrap())
            .await
            .unwrap();
        let address = remote.local_addr().unwrap();
        // A partial frame leaves the TCP socket open but cannot keep the tunnel alive.
        remote.write_all(&[0, 8, 42]).await.unwrap();
        let mut byte = [0];
        let n = tokio::time::timeout(Duration::from_secs(2), remote.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        assert!(!server.is_tcp_fallback(address));
        server.request_shutdown();
        server.wait_shutdown().await;
    }
}
