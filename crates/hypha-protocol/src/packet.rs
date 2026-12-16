use crate::error::ProtocolError;

pub const PROTOCOL_VERSION: u8 = 1;
pub const DEFAULT_TTL: u8 = 8;
pub const HEADER_LEN: usize = 16;

pub const FLAG_RELAYED: u8 = 0x01;

pub type NodeId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MsgType {
    HandshakeInit = 1,
    HandshakeResp = 2,
    Data = 3,
    Gossip = 4,
    Ping = 5,
    Pong = 6,
    PunchCoord = 7,
    JoinRequest = 8,
    JoinResponse = 9,
    RemotePingReq = 10,
    RemotePingResp = 11,
    GossipDigest = 12,
    GossipFetch = 13,
    AclSync = 14,
    SessionReset = 15,
    NatReport = 16,
    NodeInfo = 17,
}

impl TryFrom<u8> for MsgType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::HandshakeInit),
            2 => Ok(Self::HandshakeResp),
            3 => Ok(Self::Data),
            4 => Ok(Self::Gossip),
            5 => Ok(Self::Ping),
            6 => Ok(Self::Pong),
            7 => Ok(Self::PunchCoord),
            8 => Ok(Self::JoinRequest),
            9 => Ok(Self::JoinResponse),
            10 => Ok(Self::RemotePingReq),
            11 => Ok(Self::RemotePingResp),
            12 => Ok(Self::GossipDigest),
            13 => Ok(Self::GossipFetch),
            14 => Ok(Self::AclSync),
            15 => Ok(Self::SessionReset),
            16 => Ok(Self::NatReport),
            17 => Ok(Self::NodeInfo),
            other => Err(ProtocolError::UnknownMsgType(other)),
        }
    }
}

/// 16-byte fixed outer routing envelope.
/// Intermediate mesh nodes inspect only `dst_id` and `ttl` to forward packets
/// without decrypting the end-to-end Noise payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    pub version: u8,
    pub msg_type: MsgType,
    pub ttl: u8,
    pub flags: u8,
    pub src_id: NodeId,
    pub dst_id: NodeId,
    pub session_id: u32,
}

impl PacketHeader {
    pub fn new(msg_type: MsgType, src_id: NodeId, dst_id: NodeId, session_id: u32) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            msg_type,
            ttl: DEFAULT_TTL,
            flags: 0,
            src_id,
            dst_id,
            session_id,
        }
    }

    pub fn is_relayed(&self) -> bool {
        (self.flags & FLAG_RELAYED) != 0
    }

    pub fn mark_relayed(&mut self) {
        self.flags |= FLAG_RELAYED;
    }

    pub fn encode(&self, buf: &mut [u8]) -> Result<(), ProtocolError> {
        if buf.len() < HEADER_LEN {
            return Err(ProtocolError::PacketTooShort {
                expected: HEADER_LEN,
                actual: buf.len(),
            });
        }
        buf[0] = self.version;
        buf[1] = self.msg_type as u8;
        buf[2] = self.ttl;
        buf[3] = self.flags;
        buf[4..8].copy_from_slice(&self.src_id.to_be_bytes());
        buf[8..12].copy_from_slice(&self.dst_id.to_be_bytes());
        buf[12..16].copy_from_slice(&self.session_id.to_be_bytes());
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < HEADER_LEN {
            return Err(ProtocolError::PacketTooShort {
                expected: HEADER_LEN,
                actual: buf.len(),
            });
        }
        let version = buf[0];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let msg_type = MsgType::try_from(buf[1])?;
        let ttl = buf[2];
        let flags = buf[3];
        let src_id = u32::from_be_bytes(buf[4..8].try_into().unwrap());
        let dst_id = u32::from_be_bytes(buf[8..12].try_into().unwrap());
        let session_id = u32::from_be_bytes(buf[12..16].try_into().unwrap());
        Ok(Self {
            version,
            msg_type,
            ttl,
            flags,
            src_id,
            dst_id,
            session_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub header: PacketHeader,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(header: PacketHeader, payload: Vec<u8>) -> Self {
        Self { header, payload }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_LEN + self.payload.len()];
        self.header
            .encode(&mut out[..HEADER_LEN])
            .expect("header buffer length verified");
        out[HEADER_LEN..].copy_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        let header = PacketHeader::decode(buf)?;
        let payload = buf[HEADER_LEN..].to_vec();
        Ok(Self { header, payload })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_roundtrip() {
        let mut hdr = PacketHeader::new(MsgType::Data, 0x11223344, 0x55667788, 42);
        hdr.mark_relayed();
        let pkt = Packet::new(hdr, b"hello hypha".to_vec());
        let encoded = pkt.encode();
        let decoded = Packet::decode(&encoded).unwrap();
        assert_eq!(pkt, decoded);
        assert!(decoded.header.is_relayed());
    }
}
