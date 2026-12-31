use hypha_protocol::recover_lock;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use hypha_protocol::NodeId;
use rand::Rng;
use snow::{Builder, HandshakeState, StatelessTransportState};

use crate::error::CryptoError;

/// Noise IK pattern: 1-RTT mutually authenticated handshake when the initiator
/// already knows the responder's static X25519 public key (from its CA-signed NodeCert).
pub const NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MAX_PENDING_PACKETS: usize = 32;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_NOISE_PACKET: usize = 65535;
pub const NOISE_DATA_OVERHEAD: usize = NONCE_PREFIX_LEN + 16;
const NONCE_PREFIX_LEN: usize = 8;

/// WireGuard-inspired session lifecycle constants for forward secrecy and self-healing.
pub const DEFAULT_REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const DEFAULT_REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const DEFAULT_PREVIOUS_GRACE_TIME: Duration = Duration::from_secs(30);
pub const DEFAULT_KEEPALIVE_AFTER_IDLE: Duration = Duration::from_secs(25);
pub const DEFAULT_REKEY_AFTER_MESSAGES: u64 = 1u64 << 32;

/// 64-packet sliding window anti-replay filter for UDP datagrams.
#[derive(Debug, Default)]
struct ReplayWindow {
    max_nonce: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    fn check_and_accept(&mut self, nonce: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_nonce = nonce;
            self.bitmap = 1;
            return true;
        }
        if nonce > self.max_nonce {
            let shift = nonce - self.max_nonce;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_nonce = nonce;
            true
        } else {
            let diff = self.max_nonce - nonce;
            if diff >= 64 {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

struct EstablishedSlot {
    session_id: u32,
    transport: StatelessTransportState,
    tx_nonce: AtomicU64,
    replay: Mutex<ReplayWindow>,
    established_at: Instant,
    last_tx: AtomicU64,
    last_rx: AtomicU64,
}

impl EstablishedSlot {
    fn millis_since_established(&self) -> u64 {
        self.established_at.elapsed().as_millis() as u64
    }

    fn record_activity(&self, last: &AtomicU64) {
        let now = self.millis_since_established();
        if last.load(Relaxed) < now {
            last.fetch_max(now, Relaxed);
        }
    }

    fn idle_for(&self, last: &AtomicU64) -> Duration {
        Duration::from_millis(
            self.millis_since_established()
                .saturating_sub(last.load(Relaxed)),
        )
    }

    fn encrypt_into(&self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        if plaintext.len() > MAX_NOISE_PACKET - 16
            || out.len() < plaintext.len() + NOISE_DATA_OVERHEAD
        {
            return Err(CryptoError::InvalidBufferLength);
        }
        let mut nonce = self.tx_nonce.load(Relaxed);
        loop {
            let next = nonce.checked_add(1).ok_or(CryptoError::NonceExhausted)?;
            match self
                .tx_nonce
                .compare_exchange_weak(nonce, next, Relaxed, Relaxed)
            {
                Ok(_) => break,
                Err(current) => nonce = current,
            }
        }
        out[..NONCE_PREFIX_LEN].copy_from_slice(&nonce.to_be_bytes());
        let written = self
            .transport
            .write_message(nonce, plaintext, &mut out[NONCE_PREFIX_LEN..])
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;
        self.record_activity(&self.last_tx);
        Ok(NONCE_PREFIX_LEN + written)
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![
            0;
            (plaintext.len() + NOISE_DATA_OVERHEAD)
                .min(MAX_NOISE_PACKET + NONCE_PREFIX_LEN)
        ];
        let written = self.encrypt_into(plaintext, &mut out)?;
        out.truncate(written);
        Ok(out)
    }
}

struct HandshakingSlot {
    session_id: u32,
    state: HandshakeState,
    started_at: Instant,
}

/// Per-peer Noise session state supporting:
/// - Concurrent zero-drop rekeying (`active` continues encrypting/decrypting while `handshaking` runs)
/// - `previous` grace slot (accepts in-flight UDP packets from the prior session for 30s after rekey)
/// - Independent per-peer locking so traffic to different peers never contends!
struct PeerSession {
    active: Option<Arc<EstablishedSlot>>,
    previous: Option<Arc<EstablishedSlot>>,
    handshaking: Option<HandshakingSlot>,
    pending_packets: VecDeque<Vec<u8>>,
    last_keepalive_at: Option<Instant>,
    last_rekey_attempt: Option<Instant>,
}

impl PeerSession {
    fn new() -> Self {
        Self {
            active: None,
            previous: None,
            handshaking: None,
            pending_packets: VecDeque::new(),
            last_keepalive_at: None,
            last_rekey_attempt: None,
        }
    }

    fn install_established(&mut self, slot: EstablishedSlot) {
        if let Some(old) = self.active.take() {
            self.previous = Some(old);
        }
        self.active = Some(Arc::new(slot));
        self.handshaking = None;
        self.last_rekey_attempt = None;
    }

    fn flush_pending(&mut self) -> Result<Vec<(u32, Vec<u8>)>, CryptoError> {
        let mut out = Vec::with_capacity(self.pending_packets.len());
        let Some(active) = self.active.as_ref() else {
            return Ok(out);
        };
        while let Some(pkt) = self.pending_packets.pop_front() {
            let ct = active.encrypt(&pkt)?;
            out.push((active.session_id, ct));
        }
        Ok(out)
    }
}

pub enum EncryptOutcome {
    Encrypted {
        session_id: u32,
        ciphertext: Vec<u8>,
    },
    NeedHandshake {
        session_id: u32,
        init_payload: Vec<u8>,
    },
    Queued,
}

pub enum EncryptIntoOutcome {
    Encrypted {
        session_id: u32,
        len: usize,
    },
    NeedHandshake {
        session_id: u32,
        init_payload: Vec<u8>,
    },
    Queued,
}

#[derive(Debug, Clone, Copy)]
pub struct NoiseLifecycleConfig {
    pub rekey_after_time: Duration,
    pub reject_after_time: Duration,
    pub previous_grace_time: Duration,
    pub keepalive_after_idle: Duration,
    pub rekey_after_messages: u64,
}

impl Default for NoiseLifecycleConfig {
    fn default() -> Self {
        Self {
            rekey_after_time: DEFAULT_REKEY_AFTER_TIME,
            reject_after_time: DEFAULT_REJECT_AFTER_TIME,
            previous_grace_time: DEFAULT_PREVIOUS_GRACE_TIME,
            keepalive_after_idle: DEFAULT_KEEPALIVE_AFTER_IDLE,
            rekey_after_messages: DEFAULT_REKEY_AFTER_MESSAGES,
        }
    }
}

/// Thread-safe, per-peer sharded Noise IK session manager.
/// Steady-state TX and RX clone the selected slot before running AEAD.
pub struct SessionManager {
    local_id: NodeId,
    local_x25519_secret: [u8; 32],
    sessions: RwLock<HashMap<NodeId, Arc<Mutex<PeerSession>>>>,
    lifecycle: NoiseLifecycleConfig,
}

impl SessionManager {
    pub fn new(local_id: NodeId, local_x25519_secret: [u8; 32]) -> Self {
        Self::with_lifecycle(
            local_id,
            local_x25519_secret,
            NoiseLifecycleConfig::default(),
        )
    }

    pub fn with_lifecycle(
        local_id: NodeId,
        local_x25519_secret: [u8; 32],
        lifecycle: NoiseLifecycleConfig,
    ) -> Self {
        Self {
            local_id,
            local_x25519_secret,
            sessions: RwLock::new(HashMap::new()),
            lifecycle,
        }
    }

    fn get_or_create_peer(&self, peer_id: NodeId) -> Arc<Mutex<PeerSession>> {
        if let Some(slot) = recover_lock(self.sessions.read()).get(&peer_id).cloned() {
            return slot;
        }
        let mut map = recover_lock(self.sessions.write());
        map.entry(peer_id)
            .or_insert_with(|| Arc::new(Mutex::new(PeerSession::new())))
            .clone()
    }

    fn get_peer(&self, peer_id: NodeId) -> Option<Arc<Mutex<PeerSession>>> {
        recover_lock(self.sessions.read()).get(&peer_id).cloned()
    }

    pub fn is_established(&self, peer_id: NodeId) -> bool {
        let Some(slot) = self.get_peer(peer_id) else {
            return false;
        };
        let guard = recover_lock(slot.lock());
        guard
            .active
            .as_ref()
            .map(|a| a.established_at.elapsed() < self.lifecycle.reject_after_time)
            .unwrap_or(false)
    }

    pub fn reset_session(&self, peer_id: NodeId) {
        recover_lock(self.sessions.write()).remove(&peer_id);
    }

    pub fn retain_pending_packets(&self, peer_id: NodeId, mut keep: impl FnMut(&[u8]) -> bool) {
        if let Some(peer) = self.get_peer(peer_id) {
            recover_lock(peer.lock())
                .pending_packets
                .retain(|packet| keep(packet));
        }
    }

    /// Handles a cryptographically verified `SessionReset` from `peer_id`.
    /// Drops `active` if it matches `unknown_session_id` (preventing delayed stale drops)
    /// and returns `true` if a stale active session was cleared.
    pub fn handle_session_reset(&self, peer_id: NodeId, unknown_session_id: u32) -> bool {
        let Some(slot) = self.get_peer(peer_id) else {
            return false;
        };
        let mut peer = recover_lock(slot.lock());
        let mut cleared = false;
        if let Some(ref active) = peer.active {
            if active.session_id == unknown_session_id || unknown_session_id == 0 {
                peer.active = None;
                cleared = true;
            }
        }
        if let Some(ref prev) = peer.previous {
            if prev.session_id == unknown_session_id {
                peer.previous = None;
            }
        }
        cleared
    }

    /// Initiates a Noise IK handshake to `peer_id` using their CA-verified static X25519 key.
    /// If an `active` session already exists (periodic Rekey), it remains active so zero packets
    /// are dropped while the new 1-RTT handshake completes!
    pub fn initiate_handshake(
        &self,
        peer_id: NodeId,
        peer_x25519_pub: &[u8; 32],
    ) -> Result<(u32, Vec<u8>), CryptoError> {
        let peer = self.get_or_create_peer(peer_id);
        let mut peer = recover_lock(peer.lock());
        self.start_handshake(&mut peer, peer_x25519_pub)
    }

    /// Starts a recovery handshake only when there is no fresh handshake in flight.
    pub fn try_initiate_handshake(
        &self,
        peer_id: NodeId,
        peer_x25519_pub: &[u8; 32],
    ) -> Result<Option<(u32, Vec<u8>)>, CryptoError> {
        let peer = self.get_or_create_peer(peer_id);
        let mut peer = recover_lock(peer.lock());
        if peer
            .handshaking
            .as_ref()
            .is_some_and(|hs| hs.started_at.elapsed() < HANDSHAKE_TIMEOUT)
        {
            return Ok(None);
        }
        self.start_handshake(&mut peer, peer_x25519_pub).map(Some)
    }

    fn start_handshake(
        &self,
        peer: &mut PeerSession,
        peer_x25519_pub: &[u8; 32],
    ) -> Result<(u32, Vec<u8>), CryptoError> {
        let params = NOISE_PATTERN
            .parse()
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;
        let mut hs = Builder::new(params)
            .local_private_key(&self.local_x25519_secret)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?
            .remote_public_key(peer_x25519_pub)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?
            .build_initiator()
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;

        let mut buf = vec![0u8; 1024];
        let len = hs
            .write_message(&[], &mut buf)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;
        buf.truncate(len);

        let session_id: u32 = rand::thread_rng().gen_range(1..=u32::MAX);
        peer.handshaking = Some(HandshakingSlot {
            session_id,
            state: hs,
            started_at: Instant::now(),
        });
        peer.last_rekey_attempt = Some(Instant::now());

        Ok((session_id, buf))
    }

    /// Handles an incoming Noise IK HandshakeInit message, verifying the initiator's
    /// static public key matches their CA-signed `NodeCert`, and returns the HandshakeResp bytes
    /// plus any queued packets ready to send now that the session is established.
    pub fn handle_handshake_init(
        &self,
        peer_id: NodeId,
        expected_peer_pub: &[u8; 32],
        session_id: u32,
        init_payload: &[u8],
    ) -> Result<(Vec<u8>, Vec<(u32, Vec<u8>)>), CryptoError> {
        let params = NOISE_PATTERN
            .parse()
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;
        let mut hs = Builder::new(params)
            .local_private_key(&self.local_x25519_secret)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?
            .build_responder()
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;

        let mut payload_out = vec![0u8; 1024];
        hs.read_message(init_payload, &mut payload_out)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;

        let remote_pub = hs.get_remote_static().ok_or(CryptoError::PeerKeyMismatch)?;
        if remote_pub != expected_peer_pub {
            return Err(CryptoError::PeerKeyMismatch);
        }

        let mut resp_buf = vec![0u8; 1024];
        let resp_len = hs
            .write_message(&[], &mut resp_buf)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;
        resp_buf.truncate(resp_len);

        let transport = hs
            .into_stateless_transport_mode()
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;

        let peer_arc = self.get_or_create_peer(peer_id);
        let mut peer = recover_lock(peer_arc.lock());
        // Both peers select the lower node ID as initiator when their handshakes cross.
        if self.local_id < peer_id
            && peer
                .handshaking
                .as_ref()
                .is_some_and(|hs| hs.started_at.elapsed() < HANDSHAKE_TIMEOUT)
        {
            tracing::debug!(peer_id, "local Noise handshake takes precedence");
            return Err(CryptoError::SimultaneousHandshake);
        }

        let now = Instant::now();
        peer.install_established(EstablishedSlot {
            session_id,
            transport,
            tx_nonce: AtomicU64::new(0),
            replay: Mutex::default(),
            established_at: now,
            last_tx: AtomicU64::new(0),
            last_rx: AtomicU64::new(0),
        });

        let flushed = peer.flush_pending()?;
        Ok((resp_buf, flushed))
    }

    /// Completes an initiated Noise IK handshake upon receiving HandshakeResp,
    /// returning all queued packets now encrypted under the established session.
    pub fn handle_handshake_resp(
        &self,
        peer_id: NodeId,
        session_id: u32,
        resp_payload: &[u8],
    ) -> Result<Vec<(u32, Vec<u8>)>, CryptoError> {
        let peer_arc = self
            .get_peer(peer_id)
            .ok_or(CryptoError::NoSession(peer_id))?;
        let mut peer = recover_lock(peer_arc.lock());

        let Some(hs_slot) = peer.handshaking.take() else {
            // Already established or no matching handshake in flight
            if let Some(ref active) = peer.active {
                if active.session_id == session_id {
                    return Ok(Vec::new());
                }
            }
            return Err(CryptoError::NoSession(peer_id));
        };

        if hs_slot.session_id != session_id {
            let expected = hs_slot.session_id;
            peer.handshaking = Some(hs_slot);
            return Err(CryptoError::SessionMismatch {
                expected,
                actual: session_id,
            });
        }

        let mut hs = hs_slot.state;
        let mut dummy = vec![0u8; 1024];
        if let Err(e) = hs.read_message(resp_payload, &mut dummy) {
            return Err(CryptoError::Noise(format!("{e:?}")));
        }

        let transport = hs
            .into_stateless_transport_mode()
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;

        let now = Instant::now();
        peer.install_established(EstablishedSlot {
            session_id,
            transport,
            tx_nonce: AtomicU64::new(0),
            replay: Mutex::default(),
            established_at: now,
            last_tx: AtomicU64::new(0),
            last_rx: AtomicU64::new(0),
        });

        peer.flush_pending()
    }

    /// Encrypts plaintext for `peer_id` if a valid non-expired active session is established.
    /// Otherwise queues the packet and either initiates a new Noise IK handshake or waits.
    pub fn encrypt_or_queue(
        &self,
        peer_id: NodeId,
        peer_x25519_pub: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<EncryptOutcome, CryptoError> {
        let mut ciphertext = vec![
            0;
            (plaintext.len() + NOISE_DATA_OVERHEAD)
                .min(MAX_NOISE_PACKET + NONCE_PREFIX_LEN)
        ];
        Ok(
            match self.encrypt_or_queue_into(
                peer_id,
                peer_x25519_pub,
                plaintext,
                &mut ciphertext,
            )? {
                EncryptIntoOutcome::Encrypted { session_id, len } => {
                    ciphertext.truncate(len);
                    EncryptOutcome::Encrypted {
                        session_id,
                        ciphertext,
                    }
                }
                EncryptIntoOutcome::NeedHandshake {
                    session_id,
                    init_payload,
                } => EncryptOutcome::NeedHandshake {
                    session_id,
                    init_payload,
                },
                EncryptIntoOutcome::Queued => EncryptOutcome::Queued,
            },
        )
    }

    /// Writes established-session ciphertext into a caller-owned buffer.
    pub fn encrypt_or_queue_into(
        &self,
        peer_id: NodeId,
        peer_x25519_pub: &[u8; 32],
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<EncryptIntoOutcome, CryptoError> {
        if plaintext.len() > MAX_NOISE_PACKET - 16
            || out.len() < plaintext.len() + NOISE_DATA_OVERHEAD
        {
            return Err(CryptoError::InvalidBufferLength);
        }
        let peer_arc = self.get_or_create_peer(peer_id);
        let mut peer = recover_lock(peer_arc.lock());
        if let Some(active) = &peer.active {
            if active.established_at.elapsed() < self.lifecycle.reject_after_time {
                let active = Arc::clone(active);
                drop(peer);
                let len = active.encrypt_into(plaintext, out)?;
                return Ok(EncryptIntoOutcome::Encrypted {
                    session_id: active.session_id,
                    len,
                });
            }
            peer.active = None;
        }
        let handshake = if peer
            .handshaking
            .as_ref()
            .is_some_and(|hs| hs.started_at.elapsed() < HANDSHAKE_TIMEOUT)
        {
            EncryptIntoOutcome::Queued
        } else {
            let (session_id, init_payload) = self.start_handshake(&mut peer, peer_x25519_pub)?;
            EncryptIntoOutcome::NeedHandshake {
                session_id,
                init_payload,
            }
        };
        if peer.pending_packets.len() >= MAX_PENDING_PACKETS {
            peer.pending_packets.pop_front();
        }
        peer.pending_packets.push_back(plaintext.to_vec());
        Ok(handshake)
    }

    /// Encrypts an empty Noise Keepalive frame (`plaintext = &[]`) if an active session exists.
    pub fn encrypt_keepalive(
        &self,
        peer_id: NodeId,
    ) -> Result<Option<(u32, Vec<u8>)>, CryptoError> {
        let Some(peer_arc) = self.get_peer(peer_id) else {
            return Ok(None);
        };
        let mut peer = recover_lock(peer_arc.lock());
        let Some(active) = peer.active.clone() else {
            return Ok(None);
        };
        if active.established_at.elapsed() >= self.lifecycle.reject_after_time {
            return Ok(None);
        }
        peer.last_keepalive_at = Some(Instant::now());
        drop(peer);
        Ok(Some((active.session_id, active.encrypt(&[])?)))
    }

    pub fn decrypt(
        &self,
        peer_id: NodeId,
        session_id: u32,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0; ciphertext.len().saturating_sub(NOISE_DATA_OVERHEAD)];
        let written = self.decrypt_into(peer_id, session_id, ciphertext, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    /// Accepts matching active and grace sessions. Authenticates before updating replay state.
    pub fn decrypt_into(
        &self,
        peer_id: NodeId,
        session_id: u32,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let Some((nonce, body)) = ciphertext.split_first_chunk::<NONCE_PREFIX_LEN>() else {
            return Err(CryptoError::PayloadTooShort);
        };
        if body.len() < 16 {
            return Err(CryptoError::PayloadTooShort);
        }
        if out.len() < body.len() - 16 {
            return Err(CryptoError::InvalidBufferLength);
        }
        let peer_arc = self
            .get_peer(peer_id)
            .ok_or(CryptoError::NoSession(peer_id))?;
        let peer = recover_lock(peer_arc.lock());
        let slot = match (&peer.active, &peer.previous) {
            (Some(active), _) if active.session_id == session_id => {
                if active.established_at.elapsed() >= self.lifecycle.reject_after_time {
                    return Err(CryptoError::NoSession(peer_id));
                }
                active.clone()
            }
            (_, Some(previous))
                if previous.session_id == session_id
                    && previous.idle_for(&previous.last_rx)
                        < self.lifecycle.previous_grace_time =>
            {
                previous.clone()
            }
            (Some(active), _) => {
                return Err(CryptoError::SessionMismatch {
                    expected: active.session_id,
                    actual: session_id,
                })
            }
            _ => return Err(CryptoError::NoSession(peer_id)),
        };
        drop(peer);

        let nonce = u64::from_be_bytes(*nonce);
        let len = slot
            .transport
            .read_message(nonce, body, out)
            .map_err(|e| CryptoError::Noise(format!("{e:?}")))?;
        if !recover_lock(slot.replay.lock()).check_and_accept(nonce) {
            return Err(CryptoError::ReplayDetected(nonce));
        }
        slot.record_activity(&slot.last_rx);
        Ok(len)
    }

    /// Returns peer IDs whose active Noise session should initiate a background zero-drop Rekey
    /// (age >= `rekey_after_time` or messages >= `rekey_after_messages`, rate-limited per handshake timeout).
    pub fn peers_needing_rekey(&self) -> Vec<NodeId> {
        let snapshot: Vec<(NodeId, Arc<Mutex<PeerSession>>)> = recover_lock(self.sessions.read())
            .iter()
            .map(|(&id, arc)| (id, arc.clone()))
            .collect();
        let mut need = Vec::new();
        for (peer_id, arc) in snapshot {
            let peer = recover_lock(arc.lock());
            let Some(ref active) = peer.active else {
                continue;
            };
            // Only rekey sessions that have seen traffic recently (avoid rekeying dead peers forever)
            let recently_used = active.idle_for(&active.last_tx) < self.lifecycle.reject_after_time
                || active.idle_for(&active.last_rx) < self.lifecycle.reject_after_time;
            if !recently_used {
                continue;
            }
            let due = active.established_at.elapsed() >= self.lifecycle.rekey_after_time
                || active.tx_nonce.load(Relaxed) >= self.lifecycle.rekey_after_messages;
            if !due {
                continue;
            }
            let already_trying = peer
                .last_rekey_attempt
                .map(|t| t.elapsed() < HANDSHAKE_TIMEOUT)
                .unwrap_or(false);
            if !already_trying {
                need.push(peer_id);
            }
        }
        need
    }

    /// Returns peer IDs with established sessions that have been idle for `keepalive_after_idle`
    /// and should send an encrypted empty keepalive frame to keep NAT pinholes & liveness fresh.
    pub fn peers_needing_keepalive(&self) -> Vec<NodeId> {
        let snapshot: Vec<(NodeId, Arc<Mutex<PeerSession>>)> = recover_lock(self.sessions.read())
            .iter()
            .map(|(&id, arc)| (id, arc.clone()))
            .collect();
        let mut need = Vec::new();
        for (peer_id, arc) in snapshot {
            let peer = recover_lock(arc.lock());
            let Some(ref active) = peer.active else {
                continue;
            };
            if active.established_at.elapsed() >= self.lifecycle.reject_after_time {
                continue;
            }
            let idle_tx = active.idle_for(&active.last_tx) >= self.lifecycle.keepalive_after_idle;
            let keepalive_ready = peer
                .last_keepalive_at
                .map(|t| t.elapsed() >= self.lifecycle.keepalive_after_idle)
                .unwrap_or(true);
            if idle_tx && keepalive_ready {
                need.push(peer_id);
            }
        }
        need
    }

    /// Cleans up expired `previous` grace slots and sessions past `reject_after_time`.
    pub fn prune_expired_sessions(&self) {
        // Serialize directory removal with peer creation. Existing callers may still own
        // a slot, so retain it until the directory holds the only peer reference.
        recover_lock(self.sessions.write()).retain(|_, arc| {
            let mut peer = recover_lock(arc.lock());
            if let Some(ref prev) = peer.previous {
                if prev.idle_for(&prev.last_rx) >= self.lifecycle.previous_grace_time {
                    peer.previous = None;
                }
            }
            if let Some(ref active) = peer.active {
                if active.established_at.elapsed() >= self.lifecycle.reject_after_time {
                    peer.active = None;
                }
            }
            if let Some(ref hs) = peer.handshaking {
                if hs.started_at.elapsed() >= HANDSHAKE_TIMEOUT * 3 {
                    peer.handshaking = None;
                    peer.pending_packets.clear();
                }
            }
            peer.active.is_some()
                || peer.previous.is_some()
                || peer.handshaking.is_some()
                || Arc::strong_count(arc) > 1
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::generate_x25519_keypair;

    #[test]
    fn caller_buffers_preserve_limits_and_only_accept_authenticated_packets_once() {
        let (a_secret, a_public) = generate_x25519_keypair();
        let (b_secret, b_public) = generate_x25519_keypair();
        let a = SessionManager::new(1, a_secret);
        let b = SessionManager::new(2, b_secret);
        let (sid, init) = a.initiate_handshake(2, &b_public).unwrap();
        let (resp, _) = b.handle_handshake_init(1, &a_public, sid, &init).unwrap();
        a.handle_handshake_resp(2, sid, &resp).unwrap();

        assert!(matches!(
            a.encrypt_or_queue_into(2, &b_public, b"abc", &mut [0; 26]),
            Err(CryptoError::InvalidBufferLength)
        ));
        let mut wire = [0; 27];
        assert!(
            matches!(a.encrypt_or_queue_into(2, &b_public, b"abc", &mut wire),
            Ok(EncryptIntoOutcome::Encrypted { session_id, len: 27 }) if session_id == sid)
        );
        assert_eq!(wire[..8], [0; 8]);
        let mut tampered = wire;
        tampered[8] ^= 1;
        let mut plain = [0; 3];
        assert!(b.decrypt_into(1, sid, &tampered, &mut plain).is_err());
        assert_eq!(b.decrypt_into(1, sid, &wire, &mut plain).unwrap(), 3);
        assert_eq!(&plain, b"abc");
        assert!(matches!(
            b.decrypt_into(1, sid, &wire, &mut plain),
            Err(CryptoError::ReplayDetected(0))
        ));
    }

    #[test]
    fn noise_ik_handshake_and_out_of_order_udp() {
        let (sec_a, pub_a) = generate_x25519_keypair();
        let (sec_b, pub_b) = generate_x25519_keypair();

        let mgr_a = SessionManager::new(1, sec_a);
        let mgr_b = SessionManager::new(2, sec_b);

        let (sid, init) = match mgr_a.encrypt_or_queue(2, &pub_b, b"first packet").unwrap() {
            EncryptOutcome::NeedHandshake {
                session_id,
                init_payload,
            } => (session_id, init_payload),
            _ => panic!("expected NeedHandshake"),
        };

        let (resp, _) = mgr_b.handle_handshake_init(1, &pub_a, sid, &init).unwrap();
        let flushed = mgr_a.handle_handshake_resp(2, sid, &resp).unwrap();
        assert_eq!(flushed.len(), 1);

        let ct2 = match mgr_a.encrypt_or_queue(2, &pub_b, b"second").unwrap() {
            EncryptOutcome::Encrypted { ciphertext, .. } => ciphertext,
            _ => panic!("expected encrypted"),
        };
        let ct3 = match mgr_a.encrypt_or_queue(2, &pub_b, b"third").unwrap() {
            EncryptOutcome::Encrypted { ciphertext, .. } => ciphertext,
            _ => panic!("expected encrypted"),
        };

        assert_eq!(mgr_b.decrypt(1, sid, &ct3).unwrap(), b"third");
        assert_eq!(
            mgr_b.decrypt(1, sid, &flushed[0].1).unwrap(),
            b"first packet"
        );
        assert_eq!(mgr_b.decrypt(1, sid, &ct2).unwrap(), b"second");

        assert!(matches!(
            mgr_b.decrypt(1, sid, &ct2),
            Err(CryptoError::ReplayDetected(_))
        ));
    }

    #[test]
    fn simultaneous_noise_handshakes_choose_the_same_session() {
        let (sec_a, pub_a) = generate_x25519_keypair();
        let (sec_b, pub_b) = generate_x25519_keypair();
        let a = SessionManager::new(1, sec_a);
        let b = SessionManager::new(2, sec_b);
        let (sid_a, init_a) = a.initiate_handshake(2, &pub_b).unwrap();
        let (sid_b, init_b) = b.initiate_handshake(1, &pub_a).unwrap();

        assert!(a.try_initiate_handshake(2, &pub_b).unwrap().is_none());
        assert!(matches!(
            a.handle_handshake_init(2, &pub_b, sid_b, &init_b),
            Err(CryptoError::SimultaneousHandshake)
        ));
        let (resp, _) = b.handle_handshake_init(1, &pub_a, sid_a, &init_a).unwrap();
        a.handle_handshake_resp(2, sid_a, &resp).unwrap();

        let (sid, ciphertext) = b.encrypt_keepalive(1).unwrap().unwrap();
        assert_eq!(sid, sid_a);
        assert!(a.decrypt(2, sid, &ciphertext).unwrap().is_empty());
    }

    #[test]
    fn zero_drop_rekey_preserves_inflight_packets_and_session_reset_heals() {
        let (sec_a, pub_a) = generate_x25519_keypair();
        let (sec_b, pub_b) = generate_x25519_keypair();

        let fast_cfg = NoiseLifecycleConfig {
            rekey_after_time: Duration::from_millis(20),
            reject_after_time: Duration::from_secs(10),
            previous_grace_time: Duration::from_secs(5),
            keepalive_after_idle: Duration::from_millis(15),
            rekey_after_messages: 1000,
        };

        let mgr_a = SessionManager::with_lifecycle(1, sec_a, fast_cfg);
        let mgr_b = SessionManager::with_lifecycle(2, sec_b, fast_cfg);

        // Initial handshake (sid1)
        let (sid1, init1) = mgr_a.initiate_handshake(2, &pub_b).unwrap();
        let (resp1, _) = mgr_b
            .handle_handshake_init(1, &pub_a, sid1, &init1)
            .unwrap();
        mgr_a.handle_handshake_resp(2, sid1, &resp1).unwrap();

        // Encrypt an in-flight packet under sid1 BEFORE rekey completes
        let inflight_old = match mgr_a.encrypt_or_queue(2, &pub_b, b"in-flight-old").unwrap() {
            EncryptOutcome::Encrypted {
                session_id,
                ciphertext,
            } => {
                assert_eq!(session_id, sid1);
                ciphertext
            }
            _ => panic!("expected encrypted"),
        };

        // Wait past rekey_after_time -> A should report peer 2 needs rekey
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(mgr_a.peers_needing_rekey(), vec![2]);

        // Start background rekey (sid2) — active sid1 must STILL keep working until resp2 arrives!
        let (sid2, init2) = mgr_a.initiate_handshake(2, &pub_b).unwrap();
        assert_ne!(sid1, sid2);
        let during_rekey = match mgr_a.encrypt_or_queue(2, &pub_b, b"during-rekey").unwrap() {
            EncryptOutcome::Encrypted {
                session_id,
                ciphertext,
            } => {
                assert_eq!(session_id, sid1);
                ciphertext
            }
            _ => panic!("active slot should stay operational during rekey"),
        };

        // Complete rekey on B then A
        let (resp2, _) = mgr_b
            .handle_handshake_init(1, &pub_a, sid2, &init2)
            .unwrap();
        mgr_a.handle_handshake_resp(2, sid2, &resp2).unwrap();

        // New packets use sid2
        let post_rekey = match mgr_a.encrypt_or_queue(2, &pub_b, b"after-rekey").unwrap() {
            EncryptOutcome::Encrypted {
                session_id,
                ciphertext,
            } => {
                assert_eq!(session_id, sid2);
                ciphertext
            }
            _ => panic!("expected sid2"),
        };

        // B can decrypt BOTH the new sid2 packet AND the delayed in-flight sid1 packets!
        assert_eq!(mgr_b.decrypt(1, sid2, &post_rekey).unwrap(), b"after-rekey");
        assert_eq!(
            mgr_b.decrypt(1, sid1, &inflight_old).unwrap(),
            b"in-flight-old"
        );
        assert_eq!(
            mgr_b.decrypt(1, sid1, &during_rekey).unwrap(),
            b"during-rekey"
        );

        // Keepalive encrypts empty plaintext cleanly
        let (ka_sid, ka_ct) = mgr_a.encrypt_keepalive(2).unwrap().unwrap();
        assert_eq!(ka_sid, sid2);
        assert!(mgr_b.decrypt(1, ka_sid, &ka_ct).unwrap().is_empty());

        // SessionReset clears active sid2 so A immediately triggers fresh handshake
        assert!(mgr_a.handle_session_reset(2, sid2));
        assert!(!mgr_a.is_established(2));
        assert!(matches!(
            mgr_a.encrypt_or_queue(2, &pub_b, b"post-reset").unwrap(),
            EncryptOutcome::NeedHandshake { .. }
        ));
    }
}
