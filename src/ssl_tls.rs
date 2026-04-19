use std::cmp::PartialEq;
use crate::errors::ParseErrorType::Invalid_TLS_Packet;
use crate::errors::ParseError;
use crate::ja4::{
    compute_ja3_client_fingerprint, compute_ja3_server_fingerprint, compute_ja4_client_fingerprint,
    compute_ja4_server_fingerprint,
};
use crate::packet_info::PacketInfo;
use crate::ssl_helper::{
    is_grease, parse_ssl_str, ssl_parse_slice, ssl_read_u16, ssl_read_u24, ssl_read_u8,
};
use crate::statistics::Statistics;
use crate::tls_cipher_suites::TlsCipherSuite;
use crate::tls_content_type::TlsRecordContentType;
use crate::tls_extension_types::TlsExtensionType;
use crate::tls_extension_types::TlsExtensionTypeValue::{
    ApplicationLayerProtocolNegotiation, EcPointFormats, KeyShare, ServerNameIndication,
    SignatureAlgorithms, SupportedGroups, SupportedVersions,
};
pub use crate::tls_groups::TlsSupportedGroup;
use crate::tls_handshake_types::TlsHandshakeType;
use crate::tls_signature_hash_algorithms::TlsSignatureScheme;
use std::error::Error;
use std::fmt::Display;
use serde::{Deserialize, Serialize};
use strum_macros::{EnumIter, EnumString, FromRepr, IntoStaticStr};
use tracing::debug;


#[repr(u8)]
#[derive(Debug, PartialEq, Eq, Hash)]

enum TLS_Alert_Level {
    Warning = 1,
    Fatal = 2,
}

impl Display for TLS_Alert_Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TLS_Alert_Level::Warning => write!(f, "Warning"),
            TLS_Alert_Level::Fatal => write!(f, "Fatal"),
        }
    }
}

impl From<TLS_Alert_Level> for u8 {
    fn from(level: TLS_Alert_Level) -> Self {
        level as u8
    }
}

impl From<u8> for TLS_Alert_Level {
    fn from(level: u8) -> Self {
        match level {
            1 => TLS_Alert_Level::Warning,
            2 => TLS_Alert_Level::Fatal,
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
pub enum TLS_Alert_Description {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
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
    ExportRestriction = 60,
    ProtocolVersion = 70,
    InsufficientSecurity = 71,
    InternalError = 80,
    UserCanceled = 90,
    NoRenegotiation = 100,
    UnsupportedExtension = 110,
    CertificateUnobtainable = 111,
    UnrecognizedName = 112,
    BadCertificateStatusResponse = 113,
    BadCertificateHashValue = 114,
    UnknownPSKIdentity = 115,
    UnknownExtension = 116,
    CertificatesUnknown = 117,
    CertificatesRejected = 118,
    CertificateInvalid = 119,
    IllegalCertificate = 120,
    UnknownRootCA = 121,
    UserCertificateInvalid = 122,
    CertificateRevokedUnknown = 123,
    CertificateExpiredUnknown = 124,
    CertificateRequired = 125,
    UnknownPSKIdentityUnknown = 126,
    UnrecognizedCertificateIssuer = 127,
    CertificatesExpired = 128,
    CertificatesNotYetValid = 129,
    InappropriateFallback = 130,
    IncorrectCertificateUsage = 131,
    CertificateUnknownAuthority = 132,
    CertificateAccessDenied = 133,
    CertificateVerifyFailed = 134,
    CertificateSelfSigned = 135,
    CertificateChainTooLong = 136,
    InvalidCertificate = 137,
    UnknownExtensionType = 138,
    UnsupportedCertificateExtension = 139,
    CertificateUnobtainableNonCA = 140,
    UnrecognizedNameExtension = 141,
    ClientAuthCertificateRequired = 142,
    NoRenegotiationSupported = 143,
    InvalidCertificateStatusResponse = 144,
    UnsupportedExtensionType = 145,
    CertificateRevokedUnknownCA = 146,
    CertificateExpiredUnknownCA = 147,
    NameConstraintViolation = 148,
    CertificateUnableToGetIssuerCertificate = 149,
    UnrecognizedCertificateIssuerType = 150,
    UseNotSupported = 160,
    UserSignatureRequired = 161,
    UserNotVerified = 162,
    CertificateRevokedByIssuer = 163,
    CertificateExpiredByIssuer = 164,
    CertificateUnknownIssuer = 165,
    Reserved = 255,
}

impl Display for TLS_Alert_Description {
   fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s: &'static str = self.into();
        write!(f, "{s}")
    }
}

impl From<TLS_Alert_Description> for u8 {
    fn from(desc: TLS_Alert_Description) -> Self {
        desc as u8
    }
}

impl From<u8> for TLS_Alert_Description {
    fn from(desc: u8) -> Self {
        match desc {
            0 => TLS_Alert_Description::CloseNotify,
            10 => TLS_Alert_Description::UnexpectedMessage,
            20 => TLS_Alert_Description::BadRecordMac,
            30 => TLS_Alert_Description::DecompressionFailure,
            40 => TLS_Alert_Description::HandshakeFailure,
            41 => TLS_Alert_Description::NoCertificate,
            42 => TLS_Alert_Description::BadCertificate,
            43 => TLS_Alert_Description::UnsupportedCertificate,
            44 => TLS_Alert_Description::CertificateRevoked,
            45 => TLS_Alert_Description::CertificateExpired,
            46 => TLS_Alert_Description::CertificateUnknown,
            47 => TLS_Alert_Description::IllegalParameter,
            48 => TLS_Alert_Description::UnknownCA,
            49 => TLS_Alert_Description::AccessDenied,
            50 => TLS_Alert_Description::DecodeError,
            51 => TLS_Alert_Description::DecryptError,
            60 => TLS_Alert_Description::ExportRestriction,
            70 => TLS_Alert_Description::ProtocolVersion,
            71 => TLS_Alert_Description::InsufficientSecurity,
            80 => TLS_Alert_Description::InternalError,
            90 => TLS_Alert_Description::UserCanceled,
            100 => TLS_Alert_Description::NoRenegotiation,
            110 => TLS_Alert_Description::UnsupportedExtension,
            111 => TLS_Alert_Description::CertificateUnobtainable,
            112 => TLS_Alert_Description::UnrecognizedName,
            113 => TLS_Alert_Description::BadCertificateStatusResponse,
            114 => TLS_Alert_Description::BadCertificateHashValue,
            115 => TLS_Alert_Description::UnknownPSKIdentity,
            116 => TLS_Alert_Description::UnknownExtension,
            117 => TLS_Alert_Description::CertificatesUnknown,
            118 => TLS_Alert_Description::CertificatesRejected,
            119 => TLS_Alert_Description::CertificateInvalid,
            120 => TLS_Alert_Description::IllegalCertificate,
            121 => TLS_Alert_Description::UnknownRootCA,
            122 => TLS_Alert_Description::UserCertificateInvalid,
            123 => TLS_Alert_Description::CertificateRevokedUnknown,
            124 => TLS_Alert_Description::CertificateExpiredUnknown,
            125 => TLS_Alert_Description::CertificateRequired,
            126 => TLS_Alert_Description::UnknownPSKIdentityUnknown,
            127 => TLS_Alert_Description::UnrecognizedCertificateIssuer,
            128 => TLS_Alert_Description::CertificatesExpired,
            129 => TLS_Alert_Description::CertificatesNotYetValid,
            130 => TLS_Alert_Description::InappropriateFallback,
            131 => TLS_Alert_Description::IncorrectCertificateUsage,
            132 => TLS_Alert_Description::CertificateUnknownAuthority,
            133 => TLS_Alert_Description::CertificateAccessDenied,
            134 => TLS_Alert_Description::CertificateVerifyFailed,
            135 => TLS_Alert_Description::CertificateSelfSigned,
            136 => TLS_Alert_Description::CertificateChainTooLong,
            137 => TLS_Alert_Description::InvalidCertificate,
            138 => TLS_Alert_Description::UnknownExtensionType,
            139 => TLS_Alert_Description::UnsupportedCertificateExtension,
            140 => TLS_Alert_Description::CertificateUnobtainableNonCA,
            141 => TLS_Alert_Description::UnrecognizedNameExtension,
            142 => TLS_Alert_Description::ClientAuthCertificateRequired,
            143 => TLS_Alert_Description::NoRenegotiationSupported,
            144 => TLS_Alert_Description::InvalidCertificateStatusResponse,
            145 => TLS_Alert_Description::UnsupportedExtensionType,
            146 => TLS_Alert_Description::CertificateRevokedUnknownCA,
            147 => TLS_Alert_Description::CertificateExpiredUnknownCA,
            148 => TLS_Alert_Description::NameConstraintViolation,
            149 => TLS_Alert_Description::CertificateUnableToGetIssuerCertificate,
            150 => TLS_Alert_Description::UnrecognizedCertificateIssuerType,
            160 => TLS_Alert_Description::UseNotSupported,
            161 => TLS_Alert_Description::UserSignatureRequired,
            162 => TLS_Alert_Description::UserNotVerified,
            163 => TLS_Alert_Description::CertificateRevokedByIssuer,
            164 => TLS_Alert_Description::CertificateExpiredByIssuer,
            165 => TLS_Alert_Description::CertificateUnknownIssuer,
            _ => TLS_Alert_Description::Reserved,
        }
    }
}


fn parse_sni_extension(data: &[u8], tls_data: &mut TlsExtensionData) -> Result<(), Box<dyn Error>> {
    let mut cursor = 2;
    let list_len = usize::from(ssl_read_u16(data, 0)?);
    let end = 2 + list_len;

    while cursor + 3 <= end {
        let sni_type = ssl_read_u8(data, cursor)?;
        let sni_len = usize::from(ssl_read_u16(data, cursor + 1)?);
        cursor += 3;

        if sni_type == 0 {
            let name_bytes = ssl_parse_slice(data, cursor..cursor + sni_len)?;
            tls_data.sni = parse_ssl_str(name_bytes)?;
            // Usually, we stop at the first host_name
            return Ok(());
        }
        //debug!("Unknown SNI type: {}", sni_type);
        cursor += sni_len;
    }

    Ok(())
}

fn parse_supported_groups_extension(
    data: &[u8],
    tls_data: &mut TlsExtensionData,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let groups_len = ssl_read_u16(data, 0)?;
    if groups_len % 2 != 0 {
        return Err(ParseError::new(
            Invalid_TLS_Packet,
            &format!("group length not even {groups_len}"),
        )
        .into());
    }
    if 2 + groups_len as usize > data.len() {
        return Err(ParseError::new(
            Invalid_TLS_Packet,
            &format!("group length too long {groups_len}"),
        )
        .into());
    }
    let groups_count = groups_len / 2;

    let mut gr_offset = 2;
    for _i in 0..groups_count {
        let group_id = ssl_read_u16(data, gr_offset)?;
        gr_offset += 2;
        if is_grease(group_id) {
            continue;
        }
        tls_data.group_list.push(group_id);
        *statistics
            .client_curves
            .entry(TlsSupportedGroup::from_u16(group_id))
            .or_insert(0) += 1;
        // debug!("Group {group_id:x}");
    }
    Ok(())
}

fn parse_signature_algorithms_extension(
    data: &[u8],
    tls_data: &mut TlsExtensionData,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let sigs_len = ssl_read_u16(data, 0)? as usize;
    if sigs_len % 2 != 0 {
        return Err(ParseError::new(
            Invalid_TLS_Packet,
            &format!("signature length not even {sigs_len}"),
        )
        .into());
    }
    let mut sig_offset = 2;
    let sigs_count = sigs_len / 2;
    if 2 + sigs_len > data.len() {
        return Err(ParseError::new(
            Invalid_TLS_Packet,
            &format!("Sigs length too long {sigs_len}"),
        )
        .into());
    }
    for _i in 0..sigs_count {
        let sig_alg = ssl_read_u16(data, sig_offset)?;
        sig_offset += 2;
        if !is_grease(sig_alg) {
            tls_data.sig_list.push(sig_alg);
        }
        let scheme = TlsSignatureScheme::from_u16(sig_alg);
        *statistics
            .client_signature_algorithms
            .entry(scheme)
            .or_insert(0) += 1;
    }
    Ok(())
}

fn parse_ec_point_formats_extension(
    data: &[u8],
    tls_data: &mut TlsExtensionData,
) -> Result<(), Box<dyn Error>> {
    let format_len = ssl_read_u8(data, 0)?;
    let mut pnt_offset = 1;
    for _ in 0..format_len {
        let ec_point_format = ssl_read_u8(data, pnt_offset)?;
        tls_data.point_list.push(ec_point_format);
        pnt_offset += 1;
    }
    Ok(())
}

fn parse_key_share_extension(
    data: &[u8],
    is_client: bool,
    tls_data: &mut TlsExtensionData,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    if is_client {
        let key_share_len = ssl_read_u16(data, 0)? as usize;
        let mut gr_offset = 2;
        while gr_offset < 2 + key_share_len {
            let group = ssl_read_u16(data, gr_offset)?;
            let key_len = ssl_read_u16(data, gr_offset + 2)? as usize;
            gr_offset += 4;
            *statistics
                .client_pk_curves
                .entry(TlsSupportedGroup::from_u16(group))
                .or_insert(0) += 1;
            //debug!("client group: {}", group);
            if !is_grease(group) && tls_data.key.is_empty() {
                tls_data.key = Vec::from(ssl_parse_slice(data, gr_offset..gr_offset + key_len)?);
            }
            gr_offset += key_len;
        }
    } else {
        let group = ssl_read_u16(data, 0)?;
        let key_len = ssl_read_u16(data, 2)? as usize;
        tls_data.key = ssl_parse_slice(data, 4..4 + key_len)?.to_vec();
        tls_data.group_list.push(group);
        *statistics
            .curves
            .entry(TlsSupportedGroup::from_u16(group))
            .or_insert(0) += 1;
    }
    Ok(())
}

fn parse_alpn_extension(
    data: &[u8],
    tls_data: &mut TlsExtensionData,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let alpn_len = ssl_read_u16(data, 0)? as usize;
    let mut gr_offset = 2;
    while gr_offset < 2 + alpn_len {
        let str_len = ssl_read_u8(data, gr_offset)? as usize;
        if str_len == 0 {
            return Err(ParseError::new(Invalid_TLS_Packet, "str_len is 0").into());
        }
        gr_offset += 1;
        let alpn = parse_ssl_str(ssl_parse_slice(data, gr_offset..str_len + gr_offset)?)?;
        gr_offset += str_len;
        *statistics.alpns.entry(alpn.clone()).or_insert(0) += 1;
        tls_data.alpn_list.push(alpn);
    }
    Ok(())
}

fn parse_supported_versions_extension(
    data: &[u8],
    is_client: bool,
    tls_data: &mut TlsExtensionData,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    if !is_client {
        let ver = ssl_read_u16(data, 0)?;
        tls_data.highest_version = ver;
        *statistics.tls_versions.entry(ver).or_insert(0) += 1;
    } else {
        let version_len = ssl_read_u8(data, 0)?;
        if version_len % 2 != 0 {
            return Err(ParseError::new(
                Invalid_TLS_Packet,
                &format!("versions len not even {version_len}"),
            )
            .into());
        }
        let mut gr_offset = 1;
        for _ in 0..version_len / 2 {
            let ver = ssl_read_u16(data, gr_offset)?;
            gr_offset += 2;
            if !is_grease(ver) {
                *statistics.client_tls_versions.entry(ver).or_insert(0) += 1;
                if ver > tls_data.highest_version {
                    tls_data.highest_version = ver;
                }
            }
        }
    }
    Ok(())
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Hash)]
pub struct TlsExtensionData {
    pub ext_list: Vec<u16>,
    pub group_list: Vec<u16>,
    pub point_list: Vec<u8>,
    pub alpn_list: Vec<String>,
    pub sni: String,
    pub highest_version: u16,
    pub sig_list: Vec<u16>,
    pub key: Vec<u8>,
}

pub fn parse_extension(
    extension_data: &[u8],
    is_client: bool,
    statistics: &mut Statistics,
) -> Result<TlsExtensionData, Box<dyn Error>> {
    let mut offset = 0;
    let mut tls_extension_data = TlsExtensionData::default();
    while offset + 3 < extension_data.len() {
        let ext_type_val = ssl_read_u16(extension_data, offset)?;
        let ext_type = TlsExtensionType::from_u16(ext_type_val);
        let ext_len = usize::from(ssl_read_u16(extension_data, offset + 2)?);
        offset += 4;

        //debug!("ext type: GREASE value {:x}", ext_type_val);
        let stats_entry = if is_client {
            statistics.client_extensions.entry(ext_type)
        } else {
            statistics.server_extensions.entry(ext_type)
        };
        *stats_entry.or_insert(0) += 1;
        if !is_grease(ext_type_val) {
            tls_extension_data.ext_list.push(ext_type_val);
        }
        if ext_len > 0 {
            let data = ssl_parse_slice(extension_data, offset..offset + ext_len)?;
            match ext_type {
                TlsExtensionType::Known(ServerNameIndication) => {
                    parse_sni_extension(data, &mut tls_extension_data)?;
                }
                TlsExtensionType::Known(SupportedGroups) => {
                    parse_supported_groups_extension(data, &mut tls_extension_data, statistics)?;
                }

                TlsExtensionType::Known(SignatureAlgorithms) => {
                    parse_signature_algorithms_extension(
                        data,
                        &mut tls_extension_data,
                        statistics,
                    )?;
                }

                TlsExtensionType::Known(EcPointFormats) => {
                    parse_ec_point_formats_extension(data, &mut tls_extension_data)?;
                }
                TlsExtensionType::Known(KeyShare) => {
                    parse_key_share_extension(
                        data,
                        is_client,
                        &mut tls_extension_data,
                        statistics,
                    )?;
                }

                TlsExtensionType::Known(ApplicationLayerProtocolNegotiation) => {
                    parse_alpn_extension(data, &mut tls_extension_data, statistics)?;
                }

                TlsExtensionType::Known(SupportedVersions) => parse_supported_versions_extension(
                    data,
                    is_client,
                    &mut tls_extension_data,
                    statistics,
                )?,
                _ => {}
            }
        }
        offset += ext_len;
    }
    Ok(tls_extension_data)
}

fn parse_server_hello(
    packet_info: &mut PacketInfo,
    packet: &[u8],
    statistics: &mut Statistics,
) -> Result<usize, Box<dyn Error>> {
    let mut offset = 0;
    //debug!("SH length {}", packet.len());
    let server_hello_version = ssl_read_u16(packet, offset)?;
    //debug!("SH version {:x}", server_hello_version);
    offset += 2;

    //let _random = ssl_parse_slice(packet, offset..offset + 32)?;
    offset += 32;
    //debug!("random:{:x?}", random);
    let session_id_len = ssl_read_u8(packet, offset)? as usize;
    offset += 1;
    //debug!("session id len:{}", session_id_len);
    //let _session_id = ssl_parse_slice(packet, offset..offset + session_id_len as usize)?;
    offset += session_id_len;
    //  debug!("session id :{:x?}", session_id);
    packet_info.tls_server.cipher = TlsCipherSuite::from_u16(ssl_read_u16(packet, offset)?);
    offset += 2;

    //debug!("cipher suite: {}", packet_info.tls_server.cipher.as_str());
    //  let _compression = ssl_read_u8(packet, offset)?;
    offset += 1;
    //debug!("compression: {}", compression);
    let extension_len = usize::from(ssl_read_u16(packet, offset)?);
    //debug!("extension len:{}", extension_len);
    offset += 2;
    let tls_extension_data = parse_extension(
        ssl_parse_slice(packet, offset..offset + extension_len)?,
        false,
        statistics,
    )?;
    if tls_extension_data.highest_version > 0 {
        packet_info.tls_server.version = tls_extension_data.highest_version;
    } else {
        packet_info.tls_server.version = server_hello_version;
    }
    packet_info.tls_server.curve = tls_extension_data
        .group_list
        .first()
        .map(|g| TlsSupportedGroup::from_u16(*g))
        .unwrap_or_default();
    packet_info.tls_server.alpn = tls_extension_data
        .alpn_list
        .first()
        .map_or("", |s| s.as_str())
        .to_string();
    let ja3s_hash = compute_ja3_server_fingerprint(
        server_hello_version,
        packet_info.tls_server.cipher.to_u16(),
        &tls_extension_data.ext_list,
    );
    packet_info.tls_server.ja3s = ja3s_hash;
    packet_info.tls_server.ja4s = compute_ja4_server_fingerprint(
        packet_info.tls_protocol,
        packet_info.tls_server.cipher.to_u16(),
        &tls_extension_data.ext_list,
        tls_extension_data.highest_version,
        &packet_info.tls_server.alpn,
    );

    offset += extension_len;
    Ok(offset)
}

fn parse_client_hello(
    packet_info: &mut PacketInfo,
    packet: &[u8],
    statistics: &mut Statistics,
) -> Result<usize, Box<dyn Error>> {
    let mut offset = 0;
    let client_hello_version = ssl_read_u16(packet, offset)?;
    offset += 2;

    //debug!("CH length:{}", packet.len());
    //debug!("CH version:{:x}", client_hello_version);
    let _random = ssl_parse_slice(packet, offset..offset + 32)?;
    offset += 32;
    //debug!("random:{:x?}", random);
    let session_id_len = ssl_read_u8(packet, offset)? as usize;
    offset += 1;
    //debug!("session id len:{}", session_id_len);
    // let _session_id = ssl_parse_slice(packet, offset..offset + session_id_len as usize)?;
    offset += session_id_len;
    //debug!("session id :{:x?}", session_id);
    let cipher_suite_len = ssl_read_u16(packet, offset)?;
    if cipher_suite_len % 2 != 0 {
        return Err(ParseError::new(
                Invalid_TLS_Packet,
                &format!("Uneven cipher suite length: {cipher_suite_len}")
            )
            .into());
    }
    //debug!("cipher suite length:{}", cipher_suite_len);
    offset += 2;
    let mut cipher_list = Vec::new();
    for _ in 0..cipher_suite_len / 2 {
        let cs = ssl_read_u16(packet, offset)?;
        let cs_val = TlsCipherSuite::from_u16(cs);
        if !is_grease(cs) {
            cipher_list.push(cs);
            packet_info.tls_client.ciphers.push(cs_val);
        }
        *statistics.client_ciphers.entry(cs_val).or_insert(0) += 1;
        //debug!("cipher: {:}", cs.as_str());
        offset += 2;
    }
    let compression_methods_len = ssl_read_u8(packet, offset)?;
    //debug!("compression methods len:{}", compression_methods_len);
    offset += 1;
    for _ in 0..compression_methods_len {
        // let _cm = ssl_read_u8(packet, offset)?;
        //debug!("compression method: {}", cm);
        offset += 1;
    }
    let extension_len = ssl_read_u16(packet, offset)? as usize;
    //debug!("extension len:{}", extension_len);
    offset += 2;

    let tls_extension_data = parse_extension(
        ssl_parse_slice(packet, offset..offset + extension_len)?,
        true,
        statistics,
    )?;
    //debug!("Sig list: {:x?}", sig_list);

    offset += extension_len;

    let ja4_string = compute_ja4_client_fingerprint(
        packet_info.tls_protocol,
        &cipher_list,
        &tls_extension_data.ext_list,
        tls_extension_data.highest_version,
        &tls_extension_data.alpn_list,
        !tls_extension_data.sni.is_empty(),
        &tls_extension_data.sig_list,
    );

    packet_info
        .tls_client
        .sni
        .clone_from(&tls_extension_data.sni);
    packet_info.tls_client.ja3c = compute_ja3_client_fingerprint(
        client_hello_version,
        &cipher_list,
        &tls_extension_data.ext_list,
        &tls_extension_data.group_list,
        &tls_extension_data.point_list,
    );
    packet_info.tls_client.ja4c.clone_from(&ja4_string);
    packet_info
        .tls_client
        .alpns
        .clone_from(&tls_extension_data.alpn_list);
    packet_info.tls_client.versions = vec![tls_extension_data.highest_version];
    packet_info.tls_client.signature_algorithms = tls_extension_data
        .sig_list
        .iter()
        .map(|v| TlsSignatureScheme::from_u16(*v))
        .collect::<Vec<_>>();
    packet_info.tls_client.groups = tls_extension_data
        .group_list
        .iter()
        .map(|v| TlsSupportedGroup::from_u16(*v))
        .collect();
    /*  debug!("cipher list: {:?} ", cipher_list);
    debug!("ext list: {:?} ", ext_list);
    debug!("group list: {:?} ", group_list);
    debug!("point list: {:?} ", point_list);
    debug!("alpn list: {:?} ", alpn_list);
    debug!("sni: {:?} ", sni);
    debug!("version: {:?}", client_hello_version);
    debug!("JA3: {} --", &ja3_string);
    debug!("JA3 hash: {}", hash);
    debug!("JA4: {} --", &ja4_string);*/
    Ok(offset)
}

pub(crate) fn parse_tls_handshake(
    packet: &[u8],
    packet_info: &mut PacketInfo,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let mut offset = 0;
    let len = packet.len();
    while offset < len {
        // handshake
        let handshake_type_raw = ssl_read_u8(packet, offset)?;
        let handshake_type = TlsHandshakeType::from_u8(handshake_type_raw);
        let length = ssl_read_u24(packet, offset + 1)? as usize;
        //debug!("handshake type:{} length {} {}", handshake_type, length, offset) ;

        offset += 4;

        match handshake_type {
            TlsHandshakeType::ClientHello => {
                // debug!("client hello {source_ip} {dest_ip} {sp} {dp}");
                parse_client_hello(
                    packet_info,
                    ssl_parse_slice(packet, offset..offset + length)?,
                    statistics,
                )?;
            }
            TlsHandshakeType::ServerHello => {
                // debug!( "server hello {source_ip} {dest_ip} {sp} {dp}", source_ip = packet_info.s_addr, dest_ip = packet_info.d_addr, sp = packet_info.sp, dp = packet_info.dp );
                parse_server_hello(
                    packet_info,
                    ssl_parse_slice(packet, offset..offset + length)?,
                    statistics,
                )?;
            }
            TlsHandshakeType::CertificateStatus => {
                /*   debug!(
                    "Content Type: certificate status {source_ip} {dest_ip} {sp} {dp}",
                    source_ip = packet_info.s_addr,
                    dest_ip = packet_info.d_addr,
                    sp = packet_info.sp,
                    dp = packet_info.dp
                );*/
            }
            TlsHandshakeType::Certificate => {
                //debug!("certificate");
            }
            TlsHandshakeType::CertificateRequest => {
                //   debug!("certificate request");
            }
            TlsHandshakeType::CertificateVerify => {
                //   debug!("certificate verify");
            }
            TlsHandshakeType::Finished => {
                //   debug!("finished");
            }
            TlsHandshakeType::KeyUpdate => {
                // debug!("key update");
            }
            TlsHandshakeType::NewSessionTicket => {
                // debug!("new session ticket");
            }
            TlsHandshakeType::ServerHelloDone => {
                // debug!("server hello done");
            }
            TlsHandshakeType::ClientKeyExchange => {
                // debug!("client key exchange");
            }
            TlsHandshakeType::ServerKeyExchange => {
                // key exchange // TLS 1.2 only
                // debug!("Server key exchange");
                parse_key_exchange(packet_info, ssl_parse_slice(packet, offset..offset + length)?, 0)?;
            }
            TlsHandshakeType::Unknown(v) => {
                return Err(
                    ParseError::new(Invalid_TLS_Packet, &format!("handshake type {v}")).into(),
                );
            }
        }

        offset += length;
    }
    Ok(())
}
const TLS_RECORD_HEADER_LEN: usize = 5;


pub fn parse_ssl(
    is_client: bool,
    packet_info: &mut PacketInfo,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    //debug!("{:?}", &packet);
    let packet = if is_client {
        packet_info.tls_client.data.clone()
    } else {
        packet_info.tls_server.data.clone()
    };
    let mut offset = 0;
    while offset + TLS_RECORD_HEADER_LEN <= packet.len() {
        let content_type_raw = ssl_read_u8(&packet, offset)?;
        let content_type = TlsRecordContentType::from(content_type_raw);
        // debug!("offset {} content type {} ", offset, content_type);
        // let _tls_version = ssl_read_u16(packet, offset + 1)?;
        let tls_length = usize::from(ssl_read_u16(&packet, offset + 3)?);
        // debug!("Version:{:x} length:{}", tls_version, tls_length);
        offset += 5;

        match content_type {
            TlsRecordContentType::Handshake => {
                let data = ssl_parse_slice(&packet, offset..offset + tls_length)?;
                parse_tls_handshake(data, packet_info, statistics)?;
            }

            // stop parsing
            TlsRecordContentType::ApplicationData | TlsRecordContentType::ChangeCipherSpec => {
                return Ok(());
            }

            TlsRecordContentType::Alert => {
                let level = TLS_Alert_Level::from(ssl_read_u8(&packet, offset)?);
                let description = TLS_Alert_Description::from(ssl_read_u8(&packet, offset + 1 )?);
                if level == TLS_Alert_Level::Fatal {
                    packet_info.tls_server.done = true;
                    packet_info.tls_client.done = true;

                }
                *statistics.tls_alerts.entry(description)
                    .or_insert(0) += 1;
                debug!("TLS Alert: Level {}; Description {}", level, description);
            }
            // known but ignored (for now)
             TlsRecordContentType::Heartbeat
            | TlsRecordContentType::Tls12Cid
            | TlsRecordContentType::Ack
            | TlsRecordContentType::ReturnRoutabilityCheck => {}

            TlsRecordContentType::Unknown(v) => {
                return Err(
                    ParseError::new(Invalid_TLS_Packet, &format!("Content type: {v}")).into(),
                );
            }
        }

        offset += tls_length;
    }
    Ok(())
}

fn parse_key_exchange(
    packet_info: &mut PacketInfo,
    packet: &[u8],
    offset_in: usize,
) -> Result<(), Box<dyn Error>> {
    let mut offset = offset_in;

    let cipher_name = packet_info.tls_server.cipher.as_str();

    if cipher_name.contains("ECDHE") {
        parse_ecdhe_params(packet_info, packet, &mut offset)?;
    } else if cipher_name.contains("DHE") {
        parse_dhe_params(packet_info, packet, &mut offset)?;
    }

    Ok(())
}

fn parse_ecdhe_params(
    packet_info: &mut PacketInfo,
    packet: &[u8],
    offset: &mut usize,
) -> Result<(), Box<dyn Error>> {
    let curve_type = ssl_read_u8(packet, *offset)?;
    *offset += 1;

    if curve_type != 3 {
        // Only named_curve (3) is supported.
        return Err(ParseError::new(
            Invalid_TLS_Packet,
            &format!("Unsupported curve type: {curve_type}"),
        )
        .into());
    }

    let curve = ssl_read_u16(packet, *offset)?;
    *offset += 2;
    packet_info.tls_server.curve = TlsSupportedGroup::from_u16(curve);

    let pubkey_len = ssl_read_u8(packet, *offset)? as usize;
    *offset += 1;

    packet_info.tls_server.pubkey =
        ssl_parse_slice(packet, *offset..*offset + pubkey_len)?.to_vec();
    *offset += pubkey_len;

    Ok(())
}

fn parse_dhe_params(
    packet_info: &mut PacketInfo,
    packet: &[u8],
    offset: &mut usize,
) -> Result<(), Box<dyn Error>> {
    let p_len = ssl_read_u16(packet, *offset)? as usize;
    *offset += 2;
    let p = ssl_parse_slice(packet, *offset..*offset + p_len)?;
    *offset += p_len;

    let g_len = ssl_read_u16(packet, *offset)? as usize;
    *offset += 2;
    let g = ssl_parse_slice(packet, *offset..*offset + g_len)?;
    *offset += g_len;

    let pubkey_len = ssl_read_u16(packet, *offset)? as usize;
    *offset += 2;
    let pubkey = ssl_parse_slice(packet, *offset..*offset + pubkey_len)?;
    *offset += pubkey_len;

    let sig_alg = ssl_read_u16(packet, *offset)?;
    *offset += 2;
    packet_info.tls_server.signature_algorithm = TlsSignatureScheme::from_u16(sig_alg);

    let sig_len = ssl_read_u16(packet, *offset)? as usize;
    *offset += 2;
    let sig = ssl_parse_slice(packet, *offset..*offset + sig_len)?;
    *offset += sig_len;

    debug!(
        "DHE Params - P: {:x?}, G: {:x?}, PK: {:x?}, Sig: {:x?}",
        p, g, pubkey, sig
    );
    Ok(())
}
