#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum QuicFrameType {
    Padding = 0x00,
    Ping = 0x01,
    Ack = 0x02,
    AckEcn = 0x03,
    ResetStream = 0x04,
    StopSending = 0x05,
    Crypto = 0x06,
    NewToken = 0x07,

    /// STREAM frames are actually the range 0x08..=0x0f (flags in low bits).
    /// We map all of them to this variant; keep the raw type around if you need flags.
    Stream = 0x08,

    MaxData = 0x10,
    MaxStreamData = 0x11,
    MaxStreamsBidi = 0x12,
    MaxStreamsUni = 0x13,
    DataBlocked = 0x14,
    StreamDataBlocked = 0x15,
    StreamsBlockedBidi = 0x16,
    StreamsBlockedUni = 0x17,
    NewConnectionId = 0x18,
    RetireConnectionId = 0x19,
    PathChallenge = 0x1a,
    PathResponse = 0x1b,
    ConnectionCloseTransport = 0x1c,
    ConnectionCloseApplication = 0x1d,
    HandshakeDone = 0x1e,
    ImmediateAck = 0x1f,
// RFC 9221 (extension): Datagram frames
    Datagram = 0x30,
    DatagramWithLen = 0x31,
    PathAck = 0x3e,
    PathAckSum = 0x3f,
    AckFrequency = 0xaf,
    PathAbandon = 0x3e75,
    PathStatusBackup = 0x3e76,
    PathStatusAvailable  = 0x3e77,
    PathNewConnectionId = 0x3e78,
    PathRetireConnectionId = 0x3e79,
    MaxPathId = 0x3e7a,
    PathsBlocked = 0x3e7b,
    PathCidsBlocked = 0x3e7c,




}

impl QuicFrameType {
    #[inline]
    #[must_use]
    pub fn from_u64(v: u64) -> Option<Self> {
        match v {
            0x00 => Some(Self::Padding),
            0x01 => Some(Self::Ping),
            0x02 => Some(Self::Ack),
            0x03 => Some(Self::AckEcn),
            0x04 => Some(Self::ResetStream),
            0x05 => Some(Self::StopSending),
            0x06 => Some(Self::Crypto),
            0x07 => Some(Self::NewToken),

            0x08..=0x0f => Some(Self::Stream),

            0x10 => Some(Self::MaxData),
            0x11 => Some(Self::MaxStreamData),
            0x12 => Some(Self::MaxStreamsBidi),
            0x13 => Some(Self::MaxStreamsUni),
            0x14 => Some(Self::DataBlocked),
            0x15 => Some(Self::StreamDataBlocked),
            0x16 => Some(Self::StreamsBlockedBidi),
            0x17 => Some(Self::StreamsBlockedUni),
            0x18 => Some(Self::NewConnectionId),
            0x19 => Some(Self::RetireConnectionId),
            0x1a => Some(Self::PathChallenge),
            0x1b => Some(Self::PathResponse),
            0x1c => Some(Self::ConnectionCloseTransport),
            0x1d => Some(Self::ConnectionCloseApplication),
            0x1e => Some(Self::HandshakeDone),

            0x30 => Some(Self::Datagram),
            0x31 => Some(Self::DatagramWithLen),

            _ => None,
        }
    }
}
