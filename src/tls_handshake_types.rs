use serde::Serialize;
use serde::Deserialize;
use strum_macros::{EnumIter, EnumString};

#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString, EnumIter, Serialize, Deserialize,Ord, PartialOrd, Hash)]
#[repr(u16)]
pub enum TlsHandshakeType {
    HelloRequest = 0,
    ClientHello = 1,         // 1
    ServerHello = 2, 
    HelloVerifyRequest =3, 
    NewSessionTicket = 4,    // 4
    EndOfEarlyData = 5,
    HelloRetryRequest = 6,
    EncryptedExtensions = 8,
    RequestConnectionID = 9,
    NewConnectionId= 10,
    Certificate = 11,        // 11
    ServerKeyExchange = 12,  // 12 (TLS 1.2)
    CertificateRequest = 13, // 13
    ServerHelloDone = 14,    // 14
    CertificateVerify = 15,  // 15
    ClientKeyExchange = 16,  // 16
    ClientCertificateRequest = 17,
    Finished = 20, // 20
    CertificateUrl = 21,
    CertificateStatus = 22,  // 22
    SupplementalData = 23,
    KeyUpdate = 24, // 24
    CompressedCertificate = 25,
    EktKey = 26,
    MessageHash = 254,
    Unknown(u8),
}

impl TlsHandshakeType {
    #[must_use]
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ClientHello,
            2 => Self::ServerHello,
            4 => Self::NewSessionTicket,
            11 => Self::Certificate,
            12 => Self::ServerKeyExchange,
            13 => Self::CertificateRequest,
            14 => Self::ServerHelloDone,
            15 => Self::CertificateVerify,
            16 => Self::ClientKeyExchange,
            20 => Self::Finished,
            22 => Self::CertificateStatus,
            24 => Self::KeyUpdate,
            other => Self::Unknown(other),
        }
    }
}
