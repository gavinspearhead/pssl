use crate::ssl_packet::TlsSupportedGroup;
use crate::ssl_transport_protocol::TransportProtocol;
use crate::tls_cipher_suites::TlsCipherSuite;
use crate::tls_signature_hash_algorithms::TlsSignatureScheme;
use crate::util::find_domain;
use crate::TlsProtocol;
use asn_db2::{Database, IpEntry};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Instant;
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr},
};

pub const DEFAULT_PACKET_COUNT_LIMIT: u32 = 25;

#[derive(Debug, Clone, Default)]
pub struct PacketInfoList {
    pub(crate) packets: HashMap<(IpAddr, IpAddr, u16, u16), PacketInfo>,
}

impl PacketInfoList {
    #[must_use]
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct TLSClientData {
    pub(crate) ja3c: String,
    pub(crate) ja4c: String,
    pub(crate) groups: Vec<TlsSupportedGroup>,
    pub(crate) ciphers: Vec<TlsCipherSuite>,
    pub(crate) sni: String,
    pub(crate) signature_algorithms: Vec<TlsSignatureScheme>,
    pub(crate) alpns: Vec<String>,
    pub(crate) versions: Vec<u16>,
    pub(crate) data: Vec<u8>,
    pub(crate) data_len: usize,
    pub(crate) initial_seqnr: Option<u32>,
    pub(crate) packet_count: u32,
    pub(crate) packet_count_limit: u32,
    pub(crate) done: bool,
}


#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TLSServerData {
    pub(crate) ja3s: String,
    pub(crate) ja4s: String,
    pub(crate) curve: TlsSupportedGroup,
    pub(crate) version: u16,
    pub(crate) cipher: TlsCipherSuite,
    pub(crate) signature_algorithm: TlsSignatureScheme,
    pub(crate) point: u8,
    pub(crate) alpn: String,
    pub(crate) pubkey: Vec<u8>,
    pub(crate) data: Vec<u8>,
    pub(crate) data_len: usize,
    pub(crate) initial_seqnr: Option<u32>,
    pub(crate) packet_count: u32,
   
    pub(crate) packet_count_limit: u32,
    pub(crate) asn: u32,
    pub(crate) domain: String,
    pub(crate) asn_owner: String,
    pub(crate) prefix: String,
    pub(crate) done: bool,
}

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub timestamp: DateTime<Utc>,
    pub q_timestamp: Instant,
    pub sp: u16, // source port
    pub dp: u16, // destination port
    pub s_addr: IpAddr,
    pub d_addr: IpAddr,
    pub tls_protocol: TlsProtocol,
    pub transport_protocol: TransportProtocol,
    pub initial_client_secret: Vec<u8>,
    pub initial_server_secret: Vec<u8>,
    pub tls_client: TLSClientData,
    pub tls_server: TLSServerData,
    pub vlan: Vec<u16>,
}



impl Default for PacketInfo {
    fn default() -> Self {
        let mut p = PacketInfo {
            timestamp: Utc::now(),
            q_timestamp: Instant::now(),
            sp: 0,
            dp: 0,
            s_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            d_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            tls_protocol: TlsProtocol::TLS,
            transport_protocol: TransportProtocol::Tcp,
            initial_client_secret: Vec::new(),
            initial_server_secret: Vec::new(),
            tls_client: TLSClientData::default(),
            tls_server: TLSServerData::default(),
            vlan: Vec::new(),
        };
        p.tls_client.packet_count_limit = DEFAULT_PACKET_COUNT_LIMIT;
        p.tls_server.packet_count_limit = DEFAULT_PACKET_COUNT_LIMIT;
        p
    }
}

impl PacketInfo {
    #[must_use]
    pub fn new(
        timestamp: DateTime<Utc>,
        sp: u16, // source port
        dp: u16, // destination port
        s_addr: IpAddr,
        d_addr: IpAddr,
        tls_protocol: TlsProtocol,
        transport_protocol: TransportProtocol,
    ) -> Self {
        PacketInfo {
            timestamp,
            sp,
            dp,
            s_addr,
            d_addr,
            tls_protocol,
            transport_protocol,
            ..Default::default()
        }
    }

    /// Formats a TLS version number into a human-readable string.
    /// Supports TLS, DTLS, QUIC, and SSL protocols.
    ///
    /// # Examples
    /// - 768 (0x0300) → "SSL 3.0"
    /// - 769 (0x0301) → "TLS 1.0"
    /// - 771 (0x0303) → "TLS 1.2"
    /// - 772 (0x0304) → "TLS 1.3"
    /// - 65277 (0xFEFD) → "DTLS 1.2"
    /// - 65279 (0xFEFF) → "DTLS 1.0"
    /// - 1 → "QUIC v1"
    #[must_use]
    pub fn format_tls_version(version: u16) -> String {
        match version {
            // SSL versions
            0x0002 => "SSL 2.0".to_string(),
            0x0300 => "SSL 3.0".to_string(),

            // TLS versions (0x03XX format)
            0x0301 => "TLS 1.0".to_string(),
            0x0302 => "TLS 1.1".to_string(),
            0x0303 => "TLS 1.2".to_string(),
            0x0304 => "TLS 1.3".to_string(),

            // DTLS versions (0xFEXX format, inverted minor version)
            0xFEFF => "DTLS 1.0".to_string(),
            0xFEFE => "DTLS 1.1".to_string(),
            0xFEFD => "DTLS 1.2".to_string(),
            0xFEFC => "DTLS 1.3".to_string(),

            // QUIC versions
            1 => "QUIC v1".to_string(),

            // Generic fallback
            v if (0x0301..=0x03FF).contains(&v) => {
                let minor = v & 0xFF;
                format!("TLS 1.{}", minor.saturating_sub(1))
            }
            v if (0xFE00..=0xFEFF).contains(&v) => {
                let minor = 0xFF - (v & 0xFF);
                format!("DTLS 1.{minor}")
            }
            v => format!("Unknown (0x{v:04X})"),
        }
    }

    #[must_use] 
    pub fn to_json(&self) -> String {
        let v = serde_json::json!({
             "timestamp": self.timestamp.to_rfc3339(),

             "src": { "ip": self.s_addr.to_string(), "port": self.sp },
             "dst": { "ip": self.d_addr.to_string(), "port": self.dp },

             "tls_protocol": self.tls_protocol.as_str(),
             "transport_protocol": self.transport_protocol.as_str(),

             "client": {
                 "sni": self.tls_client.sni,
                 "ja3c": self.tls_client.ja3c,
                 "ja4c": self.tls_client.ja4c,
                 "groups": self.tls_client.groups.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
                 "ciphers": self.tls_client.ciphers.iter().map(TlsCipherSuite::as_str).collect::<Vec<_>>(),
                 "signature_algorithms": self.tls_client.signature_algorithms.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
                 "alpns": self.tls_client.alpns,
                 "versions": self.tls_client.versions,
             },

             "server": {
                 "ja3s": self.tls_server.ja3s,
                 "ja4s": self.tls_server.ja4s,
                 "curve": self.tls_server.curve.as_str(),
                 "version": self.tls_server.version,
                 "cipher": self.tls_server.cipher.as_str(),
                 "signature_algorithm": self.tls_server.signature_algorithm.as_str(),
                 "point": self.tls_server.point,
                 "alpn": self.tls_server.alpn,
                 "domain": self.tls_server.domain,
                 "asn": self.tls_server.asn,
                 "asn_owner": self.tls_server.asn_owner,
                 "prefix": self.tls_server.prefix,
             }
        });

        serde_json::to_string(&v).unwrap_or_else(|_| "{}".to_string())
    }

    #[must_use]
    pub fn to_csv(&self) -> String {
        fn esc(s: &str) -> String {
            // RFC4180-style escaping: quote if needed; double inner quotes.
            if s.contains([',', '"', '\n', '\r']) {
                let mut out = String::with_capacity(s.len() + 2);
                out.push('"');
                for ch in s.chars() {
                    if ch == '"' {
                        out.push('"');
                    }
                    out.push(ch);
                }
                out.push('"');
                out
            } else {
                s.to_owned()
            }
        }

        fn join_u16(v: &[u16]) -> String {
            v.iter().map(u16::to_string).collect::<Vec<_>>().join("-")
        }

        fn join_str(v: &[String]) -> String {
            v.iter().map(String::as_str).collect::<Vec<_>>().join("-")
        }

        let timestamp = self.timestamp.to_rfc3339();

        let groups = self
            .tls_client
            .groups
            .iter()
            .map(|g| g.as_str())
            .collect::<Vec<_>>()
            .join("-");

        let ciphers = self
            .tls_client
            .ciphers
            .iter()
            .map(TlsCipherSuite::as_str)
            .collect::<Vec<_>>()
            .join("-");

        let sigalgs = self
            .tls_client
            .signature_algorithms
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>()
            .join("-");

        let alpns = join_str(&self.tls_client.alpns);
        let versions = join_u16(&self.tls_client.versions);

        // One CSV row (no header), stable field order.
        [
            esc(&timestamp),
            esc(&self.s_addr.to_string()),
            esc(&self.sp.to_string()),
            esc(&self.d_addr.to_string()),
            esc(&self.dp.to_string()),
            esc(self.tls_protocol.as_str()),
            esc(self.transport_protocol.as_str()),
            esc(&self.tls_client.sni),
            esc(&self.tls_client.ja3c),
            esc(&self.tls_client.ja4c),
            esc(&groups),
            esc(&ciphers),
            esc(&sigalgs),
            esc(&alpns),
            esc(&versions),
            esc(&self.tls_server.ja3s),
            esc(&self.tls_server.ja4s),
            esc(&self.tls_server.curve.as_str()),
            esc(&self.tls_server.version.to_string()),
            esc(&self.tls_server.cipher.as_str()),
            esc(&self.tls_server.signature_algorithm.as_str()),
            esc(&self.tls_server.point.to_string()),
            esc(&self.tls_server.alpn),
            esc(&self.tls_server.asn.to_string()),
            esc(&self.tls_server.domain),
            esc(&self.tls_server.asn_owner),
            esc(&self.tls_server.prefix),
        ]
        .join(",")
    }

    pub fn update_asn(&mut self, asn_db: &Database) {
        if let Some(ip_asn_data) = asn_db.lookup(self.d_addr) {
            match ip_asn_data {
                IpEntry::V4(v4) => {
                    self.tls_server.asn = v4.as_number;
                    self.tls_server.asn_owner.clone_from(&v4.owner);
                    self.tls_server.prefix = v4.subnet.to_string();
                }
                IpEntry::V6(v6) => {
                    self.tls_server.asn = v6.as_number;
                    self.tls_server.asn_owner.clone_from(&v6.owner);
                    self.tls_server.prefix = v6.subnet.to_string();
                }
            }
        }
    }

    pub fn add_vlan(&mut self, vlan: u16) {
        self.vlan.push(vlan);
    }
    pub fn update_public_suffix(&mut self, publicsuffixlist: &publicsuffix::List) {
        if !self.tls_client.sni.is_empty() {
            self.tls_server.domain = find_domain(publicsuffixlist, &self.tls_client.sni);
        }
    }
}

impl fmt::Display for PacketInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        writeln!(
            f,
            "{}:{} => {}:{} ({}) v:{} sni:{}
             ja4c:{:?} ja4s:{}
             asn:{} domain:{} owner:{} prefix:{}
             gr:{} ci:{} sig:{} pt:{} alpn:{} alpns:{:?} vs:{:?}",
            self.s_addr,
            self.sp,
            self.d_addr,
            self.dp,
            self.tls_protocol.as_str(),
            Self::format_tls_version(self.tls_server.version),
            self.tls_client.sni,
            self.tls_client.ja4c,
            self.tls_server.ja4s,
            self.tls_server.asn,
            self.tls_server.domain,
            self.tls_server.asn_owner,
            self.tls_server.prefix,
            self.tls_server.curve.as_str(),
            self.tls_server.cipher.as_str(),
            self.tls_server.signature_algorithm.as_str(),
            self.tls_server.point,
            self.tls_server.alpn,
            self.tls_client.alpns,
            self.tls_client.versions,
        )?;

        write!(f, "")
    }
}
