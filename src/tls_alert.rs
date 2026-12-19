use serde::{Deserialize, Serialize};
use std::fmt::Display;
use strum_macros::{EnumIter, EnumString, FromRepr, IntoStaticStr};

#[repr(u8)]
#[derive(Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Clone, Copy)]
pub enum TlsAlertLevel {
    Warning = 1,
    Fatal = 2,
}

impl Display for TlsAlertLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsAlertLevel::Warning => write!(f, "Warning"),
            TlsAlertLevel::Fatal => write!(f, "Fatal"),
        }
    }
}

impl From<TlsAlertLevel> for u8 {
    fn from(level: TlsAlertLevel) -> Self {
        level as u8
    }
}

impl From<u8> for TlsAlertLevel {
    fn from(level: u8) -> Self {
        match level {
            1 => TlsAlertLevel::Warning,
            2 => TlsAlertLevel::Fatal,
            _ => panic!("Invalid TLS_Alert_Level"),
        }
    }
}

#[derive(
    EnumIter,
    EnumString,
    FromRepr,
    IntoStaticStr,
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Ord,
    PartialOrd,
    Serialize,
    Deserialize,
    Hash,
)]
#[repr(u8)]
pub enum TlsAlertDescriptionValues {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    DecryptionFailed = 21,
    RecordOverflow = 22,
    DecompressionFailure = 30,
    HandshakeFailure = 40,
    NoCertificate = 41,
    BadCertificate = 42,
    UnsupportedCertificate = 43,
    CertificateRevoked = 44,
    CertificateExpired = 45,
    CertificateUnknown = 46,
    IllegalParameter = 47,
    UnknownCA = 48,
    AccessDenied = 49,
    DecodeError = 50,
    DecryptError = 51,
    TooManyRecords = 52,
    ExportRestriction = 60,
    ProtocolVersion = 70,
    InsufficientSecurity = 71,
    InternalError = 80,
    InappropriateFallback = 86,
    UserCanceled = 90,
    NoRenegotiation = 100,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    CertificateUnobtainable = 111,
    UnrecognizedName = 112,
    BadCertificateStatusResponse = 113,
    BadCertificateHashValue = 114,
    UnknownPSKIdentity = 115,
    CertificateRequired = 116,
    GeneralError = 117,
    NoApplicationProtocol = 120,
    EchRequired = 121,
    Unassigned130 = 130,
}

#[derive(Debug, PartialEq, Clone, Copy, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TlsAlertDescription {
    Known(TlsAlertDescriptionValues),
    Unknown(u8),
}
impl Display for TlsAlertDescription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsAlertDescription::Known(desc) => {
                let s: &'static str = desc.into();
                write!(f, "{s}")
            }
            TlsAlertDescription::Unknown(desc) => write!(f, "Unknown({desc})"),
        }
    }
}

impl From<TlsAlertDescription> for u8 {
    fn from(desc: TlsAlertDescription) -> Self {
        match desc {
            TlsAlertDescription::Known(desc) => desc as u8,
            TlsAlertDescription::Unknown(desc) => desc,
        }
    }
}

impl From<u8> for TlsAlertDescription {
    fn from(desc: u8) -> Self {
        match desc {
            0 => TlsAlertDescription::Known(TlsAlertDescriptionValues::CloseNotify),
            10 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UnexpectedMessage),
            20 => TlsAlertDescription::Known(TlsAlertDescriptionValues::BadRecordMac),
            21 => TlsAlertDescription::Known(TlsAlertDescriptionValues::DecryptionFailed),
            22 => TlsAlertDescription::Known(TlsAlertDescriptionValues::RecordOverflow),
            30 => TlsAlertDescription::Known(TlsAlertDescriptionValues::DecompressionFailure),
            40 => TlsAlertDescription::Known(TlsAlertDescriptionValues::HandshakeFailure),
            41 => TlsAlertDescription::Known(TlsAlertDescriptionValues::NoCertificate),
            42 => TlsAlertDescription::Known(TlsAlertDescriptionValues::BadCertificate),
            43 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UnsupportedCertificate),
            44 => TlsAlertDescription::Known(TlsAlertDescriptionValues::CertificateRevoked),
            45 => TlsAlertDescription::Known(TlsAlertDescriptionValues::CertificateExpired),
            46 => TlsAlertDescription::Known(TlsAlertDescriptionValues::CertificateUnknown),
            47 => TlsAlertDescription::Known(TlsAlertDescriptionValues::IllegalParameter),
            48 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UnknownCA),
            49 => TlsAlertDescription::Known(TlsAlertDescriptionValues::AccessDenied),
            50 => TlsAlertDescription::Known(TlsAlertDescriptionValues::DecodeError),
            51 => TlsAlertDescription::Known(TlsAlertDescriptionValues::DecryptError),
            52 => TlsAlertDescription::Known(TlsAlertDescriptionValues::TooManyRecords),
            60 => TlsAlertDescription::Known(TlsAlertDescriptionValues::ExportRestriction),
            70 => TlsAlertDescription::Known(TlsAlertDescriptionValues::ProtocolVersion),
            71 => TlsAlertDescription::Known(TlsAlertDescriptionValues::InsufficientSecurity),
            80 => TlsAlertDescription::Known(TlsAlertDescriptionValues::InternalError),
            86 => TlsAlertDescription::Known(TlsAlertDescriptionValues::InappropriateFallback),
            90 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UserCanceled),
            100 => TlsAlertDescription::Known(TlsAlertDescriptionValues::NoRenegotiation),
            109 => TlsAlertDescription::Known(TlsAlertDescriptionValues::MissingExtension),
            110 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UnsupportedExtension),
            111 => TlsAlertDescription::Known(TlsAlertDescriptionValues::CertificateUnobtainable),
            112 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UnrecognizedName),
            113 => {
                TlsAlertDescription::Known(TlsAlertDescriptionValues::BadCertificateStatusResponse)
            }
            114 => TlsAlertDescription::Known(TlsAlertDescriptionValues::BadCertificateHashValue),
            115 => TlsAlertDescription::Known(TlsAlertDescriptionValues::UnknownPSKIdentity),
            116 => TlsAlertDescription::Known(TlsAlertDescriptionValues::CertificateRequired),
            117 => TlsAlertDescription::Known(TlsAlertDescriptionValues::GeneralError),
            120 => TlsAlertDescription::Known(TlsAlertDescriptionValues::NoApplicationProtocol),
            121 => TlsAlertDescription::Known(TlsAlertDescriptionValues::EchRequired),
            130 => TlsAlertDescription::Known(TlsAlertDescriptionValues::Unassigned130),
            _ => TlsAlertDescription::Unknown(desc),
        }
    }
}
