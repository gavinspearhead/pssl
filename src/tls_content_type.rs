
use serde::{Deserialize, Serialize};
use strum_macros::{EnumIter, EnumString, FromRepr, IntoStaticStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, EnumIter,
    EnumString,
    FromRepr,
    IntoStaticStr,
    Hash,
    Default,
    Serialize,
    Deserialize)]

#[repr(u8)]
pub enum TlsRecordContentType {
    #[default]
    ChangeCipherSpec,
    Alert,
    Handshake,
    ApplicationData,
    Heartbeat,
    Tls12Cid,
    Ack,
    ReturnRoutabilityCheck,
    Unknown(u8),
}

impl From<u8> for TlsRecordContentType {
    fn from(v: u8) -> Self {
        match v {
            20 => Self::ChangeCipherSpec,
            21 => Self::Alert,
            22 => Self::Handshake,
            23 => Self::ApplicationData,
            24 => Self::Heartbeat,
            25 => Self::Tls12Cid,
            26 => Self::Ack,
            27 => Self::ReturnRoutabilityCheck,
            other => Self::Unknown(other),
        }
    }
}
