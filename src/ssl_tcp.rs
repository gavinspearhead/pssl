use crate::config::Config;
use crate::errors::{ParseErrorType, ParseError};
use crate::packet_info::{PacketInfo, PacketInfoList, DEFAULT_PACKET_COUNT_LIMIT};
use crate::ssl_helper::{ssl_parse_slice, ssl_read_u16, ssl_read_u32, ssl_read_u8};
use crate::ssl_tls::parse_ssl;
use crate::ssl_transport_protocol::TransportProtocol;
use crate::statistics::Statistics;
use crate::TlsProtocol;
use chrono::{DateTime, Utc};
use std::collections::hash_map::Entry;
use std::error::Error;
use std::net::IpAddr;
use tracing::debug;

const FIN_FLAG: u8 = 1;
const SYN_FLAG: u8 = 2;
const RESET_FLAG: u8 = 4;
const PSH_FLAG: u8 = 8;
const ACK_FLAG: u8 = 16;
const URG_FLAG: u8 = 32;
const ECE_FLAG: u8 = 64;
const CWR_FLAG: u8 = 128;

const TCP_MIN_PACKET_LEN: usize = 20;
const TCP_MAX_HEADER_LEN: usize = 60;
const MAX_TLS_STREAM_BYTES: usize = 128 * 1024;

pub(crate) fn parse_tcp(
    packet: &[u8],
    packet_info_list: &mut PacketInfoList,
    config: &Config,
    ts: DateTime<Utc>,
    source_ip: &IpAddr,
    dest_ip: &IpAddr,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    if packet.len() < TCP_MIN_PACKET_LEN {
        return Err(ParseError::new(ParseErrorType::Invalid_TCP_Header, "LEN < 20").into());
    }

    let src_port = ssl_read_u16(packet, 0)?;
    let dst_port = ssl_read_u16(packet, 2)?;
    let seqnr = ssl_read_u32(packet, 4)?;

    // Header length is the high 4 bits of byte 12, multiplied by 4
    let header_len = (ssl_read_u8(packet, 12)? >> 4) as usize * 4;
    if header_len < TCP_MIN_PACKET_LEN {
        return Err(
            ParseError::new(ParseErrorType::Invalid_TCP_Header, "header length < 20").into(),
        );
    }
    if header_len > TCP_MAX_HEADER_LEN {
        return Err(
            ParseError::new(ParseErrorType::Invalid_TCP_Header, "header length > 60").into(),
        );
    }

    if packet.len() < header_len {
        return Err(
            ParseError::new( ParseErrorType::Invalid_TCP_Header, "header length > packet length") .into());
    }
    let flags = ssl_read_u8(packet, 13)?;
    if flags & SYN_FLAG != 0 {
        return handle_syn_packet(
            packet_info_list,
            config,
            ts,
            seqnr,
            src_port,
            dst_port,
            source_ip,
            dest_ip,
            flags & ACK_FLAG == ACK_FLAG
        );
    }

    if flags & (FIN_FLAG | RESET_FLAG) != 0 {
        handle_fin_packet(
            packet_info_list,
            config,
            src_port,
            dst_port,
            source_ip,
            dest_ip,
            statistics,
        )?;
    } else {
        let data = ssl_parse_slice(packet, header_len..)?;
        if !data.is_empty() {
            if config.tls_ports.contains(&src_port) {
                handle_server_data(
                    packet_info_list,
                    seqnr,
                    data,
                    src_port,
                    dst_port,
                    source_ip,
                    dest_ip,
                    statistics,
                )?;
            } else if config.tls_ports.contains(&dst_port) {
                handle_client_data(
                    packet_info_list,
                    seqnr,
                    data,
                    src_port,
                    dst_port,
                    source_ip,
                    dest_ip,
                    statistics,
                )?;
            }
        }
    }

    Ok(())
}

fn handle_syn_packet(
    packet_info_list: &mut PacketInfoList,
    config: &Config,
    ts: DateTime<Utc>,
    seqnr: u32,
    sp: u16,
    dp: u16,
    source_ip: &IpAddr,
    dest_ip: &IpAddr,
    ack_flag: bool,
) -> Result<(), Box<dyn Error>> {
    let (client_ip, server_ip, client_port, server_port, is_server_msg) =
        if config.tls_ports.contains(&dp) && !ack_flag {
            (source_ip, dest_ip, sp, dp, false)
        } else if config.tls_ports.contains(&sp) && ack_flag {
            (dest_ip, source_ip, dp, sp, true)
        } else {
            return Ok(());
        };
    let packet_info = packet_info_list
        .packets
        .entry((*client_ip, *server_ip, client_port, server_port))
        .or_insert_with(|| {
            PacketInfo::new(
                ts,
                client_port,
                server_port,
                *client_ip,
                *server_ip,
                TlsProtocol::TLS,
                TransportProtocol::Tcp,
            )
        });

    if is_server_msg && packet_info.tls_server.initial_seqnr.is_none() {
        packet_info.tls_server.initial_seqnr = Some(seqnr.wrapping_add(1));
    } else if packet_info.tls_client.initial_seqnr.is_none() && !is_server_msg {
        packet_info.tls_client.initial_seqnr = Some(seqnr.wrapping_add(1));
    }
    Ok(())
}

fn handle_fin_packet(
    packet_info_list: &mut PacketInfoList,
    config: &Config,
    sp: u16,
    dp: u16,
    source_ip: &IpAddr,
    dest_ip: &IpAddr,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let key = if config.tls_ports.contains(&sp) {
        (*dest_ip, *source_ip, dp, sp)
    } else {
        (*source_ip, *dest_ip, sp, dp)
    };
    if let Entry::Occupied(mut p) = packet_info_list.packets.entry(key) {
        let packet_data = p.get_mut();
        finalize_server(packet_data, statistics)?;
        finalize_client(packet_data, statistics)?;
    }
    Ok(())
}
const PACKET_COUNT_MAX_EXTRA: u32 = 10;
const PACKET_COUNT_RETRY_INCREMENT: u32 = 3;
fn finalize_client(p: &mut PacketInfo, statistics: &mut Statistics) -> Result<(), Box<dyn Error>> {
    if !p.tls_client.done && !p.tls_client.data.is_empty() {
        let rv = parse_ssl(true, p, statistics);
        if rv.is_err() {
            if p.tls_client.packet_count_limit >= DEFAULT_PACKET_COUNT_LIMIT + PACKET_COUNT_MAX_EXTRA {
                return rv;
            }
            p.tls_client.packet_count_limit += PACKET_COUNT_RETRY_INCREMENT; // try to read 3 more packets
            return Ok(());
        }

        p.tls_client.data.clear();
        p.tls_client.data.shrink_to_fit();

    }
    p.tls_client.initial_seqnr = None;
    p.tls_client.done = true;
    Ok(())
}

fn finalize_server(p: &mut PacketInfo, statistics: &mut Statistics) -> Result<(), Box<dyn Error>> {
    if !p.tls_server.done && !p.tls_server.data.is_empty() {
        let rv = parse_ssl(false, p, statistics);
        if rv.is_err() {
            if p.tls_server.packet_count_limit >= DEFAULT_PACKET_COUNT_LIMIT  + PACKET_COUNT_MAX_EXTRA {
                return rv;
            }
            p.tls_server.packet_count_limit += PACKET_COUNT_RETRY_INCREMENT;
            return Ok(());
        }
        p.tls_server.data.clear();
        p.tls_server.data.shrink_to_fit();
    }
    p.tls_server.initial_seqnr = None;
    p.tls_server.done = true;
    Ok(())
}

fn handle_server_data(
    packet_info_list: &mut PacketInfoList,
    seqnr: u32,
    data: &[u8],
    sp: u16,
    dp: u16,
    source_ip: &IpAddr,
    dest_ip: &IpAddr,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let key = (*dest_ip, *source_ip, dp, sp);

    let Some(packet) = packet_info_list.packets.get_mut(&key) else {
        return Ok(());
    };

    let Some(initial_seqnr) = packet.tls_server.initial_seqnr else {
        return Ok(());
    };

    let offset = seqnr.wrapping_sub(initial_seqnr) as usize;
    if offset.saturating_add(data.len()) > MAX_TLS_STREAM_BYTES {
        debug!(
            "TLS stream too large: offset={offset}, data_len={}, max={MAX_TLS_STREAM_BYTES}",
            data.len(),
        );
        return Ok(());
    }

    // Buffer management and data ingestion
    let server_data = &mut packet.tls_server.data;
    let end_index = offset + data.len();
    if server_data.len() < end_index {
        server_data.resize(end_index, 0);
    }
    server_data[offset..end_index].copy_from_slice(data);
    packet.tls_server.packet_count += 1;

    if packet.tls_server.packet_count >= packet.tls_server.packet_count_limit {
        return finalize_server(packet, statistics);
    }
    Ok(())
}

fn handle_client_data(
    packet_info_list: &mut PacketInfoList,
    seqnr: u32,
    data: &[u8],
    sp: u16,
    dp: u16,
    source_ip: &IpAddr,
    dest_ip: &IpAddr,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn Error>> {
    let key = (*source_ip, *dest_ip, sp, dp);
    let Some(entry) = packet_info_list.packets.get_mut(&key) else {
        return Ok(());
    };

    let client = &mut entry.tls_client;
    let Some(initial_seqnr) = client.initial_seqnr else {
        return Ok(());
    };

    let offset = seqnr.wrapping_sub(initial_seqnr) as usize;
    if offset.saturating_add(data.len()) > MAX_TLS_STREAM_BYTES {
        debug!("TLS packet too large: {} bytes", data.len());
        return Ok(());
    }
    let client_data_len = client.data.len() ;
    let end_index = offset + data.len();
    if client_data_len < end_index {
        client.data.resize(end_index, 0);
    }
    client.data[offset..end_index].copy_from_slice(data);
    client.packet_count += 1;

    if client.packet_count >= client.packet_count_limit {
        return finalize_client(entry, statistics);
    }

    Ok(())
}
