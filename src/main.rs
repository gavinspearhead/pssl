#![allow(non_camel_case_types)]
extern crate core;

pub mod config;
pub mod errors;
pub mod http_server;
pub mod ja4;
pub mod live_dump;
pub mod mysql_connection;
pub mod packet_info;
pub mod packet_queue;
pub mod rank;
pub mod ssl_dtls;
pub mod ssl_helper;
pub mod ssl_packet;
pub mod ssl_quic;
pub mod ssl_quic_frame_types;
pub mod ssl_tcp;
pub mod ssl_tls;
pub mod ssl_transport_protocol;
pub mod statistics;
pub mod time_stats;
pub mod tls_cipher_suites;
pub mod tls_content_type;
pub mod tls_extension_types;
pub mod tls_groups;
pub mod tls_handshake_types;
pub mod tls_signature_hash_algorithms;
pub mod util;
pub mod version;
pub mod tls_alert;

use crate::version::PROGNAME;
use crate::version::VERSION;
use chrono::{DateTime, Utc};
use clap::Parser;
use config::parse_config;
use daemonize_me::{Daemon, Group, User};
use futures::executor::block_on;
use mysql_connection::MysqlConnection;
use packet_info::PacketInfo;
use parking_lot::Mutex;
use pcap::{Activated, Active, Capture, Linktype};
use serde::{Deserialize, Serialize};
use signal_hook::iterator::Signals;
use std::fs::{File, OpenOptions};
use std::io;
use std::io::Write;
use std::net::IpAddr;
use std::process::exit;
use std::str::{self, FromStr};
use std::sync::{mpsc, Arc};
use std::thread;
use std::thread::sleep;
use std::time::{Duration, Instant};
use byteorder::{ByteOrder, NativeEndian};
use strum_macros::{EnumIter, EnumString, FromRepr, IntoStaticStr};
use tracing::{debug, error, info};
use tracing_rfc_5424::layer::Layer;
use tracing_rfc_5424::transport::UnixSocket;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{filter, fmt, prelude::*, reload}; // Needed to get `with()`

use crate::config::{parse_hosts, Config};
use crate::errors::ParseError;
use crate::errors::ParseErrorType::{InvalidData, InvalidPacketIndex, Unknown_Protocol};
use crate::http_server::listen;
use crate::live_dump::Live_dump;
use crate::mysql_connection::create_database;
use crate::packet_info::PacketInfoList;
use crate::packet_queue::PacketQueue;
use crate::ssl_helper::{ ssl_parse_slice_mut};
use crate::ssl_packet::{parse_eth, parse_frame_data, parse_ipv4, parse_ipv6, TlsSupportedGroup};
use crate::ssl_transport_protocol::TransportProtocol;
use crate::statistics::Statistics;
use crate::tls_cipher_suites::{TlsCipherSuite, TlsCipherSuiteValue};
use crate::tls_signature_hash_algorithms::{TlsSignatureScheme, TlsSignatureSchemeValue};
use crate::util::{load_asn_database, read_public_suffix_file};

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    EnumIter,
    EnumString,
    FromRepr,
    IntoStaticStr,
    Copy,
    Hash,
    Ord,
    PartialOrd,
    Serialize,
    Deserialize,
)]
pub enum TlsProtocol {
    TLS,
    DTLS,
    QUIC,
}

impl TlsProtocol {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Parser, Clone, Debug, PartialEq)]
struct Args {
    #[arg(short, long)]
    path: std::path::PathBuf,
}

fn packet_loop<T: Activated + 'static>(cap: &mut Capture<T>, packet_queue: &PacketQueue) {
    let link_type = cap.get_datalink();
    if link_type != Linktype::ETHERNET
        && link_type != Linktype(12)
        && link_type != Linktype::RAW
        && link_type != Linktype(14)
    {
        error!("Not ethernet {link_type:?}");
        exit(1);
    }

    debug!("Starting loop");
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                let ts = DateTime::<Utc>::from_timestamp(
                    packet.header.ts.tv_sec,
                    packet.header.ts.tv_usec as u32 * 1000,
                )
                .unwrap_or_else(Utc::now);
                packet_queue.push_back(Some((packet.data.to_owned(), ts, link_type)));
            }
            Err(pcap::Error::TimeoutExpired) => {
                debug!("Packet capture error: {}", pcap::Error::TimeoutExpired);
            }
            Err(e) => {
                error!("Packet capture error: {e}");
                packet_queue.push_back(None);
                break;
            }
        }
    }
}


pub(crate) fn parse_sll(
    packet: &mut [u8],
    packet_info: &mut PacketInfoList,
    config: &Config,
    ts: DateTime<Utc>,
    statistics: &mut Statistics,
    version: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut offset = 0;
    if version == 1 {
        // let _packet_type = dns_read_u16(packet, offset)?;
        offset += 2;
        // let _ll_type = dns_read_u16(packet, offset)?;
        offset += 2;
        // let _ll_addr_ln = dns_read_u16(packet, offset)?;
        offset += 2;
        //  let _source = dns_read_u64(packet, offset)?;
        offset += 8;
    } else if version == 2 {
        // let _packet_type = dns_read_u16(packet, offset)?;
        offset += 2;
        // let _mbz = dns_read_u16(packet, offset)?;
        offset += 2;
        // let _interface = dns_read_u32(packet, offset)?;
        offset += 4;
        // let _arphrd_type = dns_read_u16(packet, offset)?;
        offset += 2;
        //  let _packet_type = dns_read_u8(packet, offset)?;
        offset += 1;
        // let _ll_address_len = dns_read_u8(packet, offset)?;
        offset += 1;
        // let _ll_address = dns_read_u64(packet, offset)?;
        offset += 8;
    } else {
        return Err(ParseError::new(InvalidData, "Invalid SLL version").into());
    }
    parse_frame_data(
        ssl_parse_slice_mut(packet, offset..)?,
        packet_info,
        config,
        ts,
        statistics,
    )
}



fn ssl_read_u32_host_byte_order(packet: &[u8], offset: usize) -> Result<u32, ParseError> {
    packet
        .get(offset..offset + 4)
        .map(|r| NativeEndian::read_u32(r))
        .ok_or_else(|| ParseError::new(InvalidPacketIndex, ""))
}

pub(crate) fn parse_bsd_loopback(
    packet: &mut [u8],
    packet_info: &mut PacketInfoList,
    config: &Config,
    ts: DateTime<Utc>,
    statistics: &mut Statistics,
) -> Result<(), Box<dyn std::error::Error>> {
    let protocol_type = ssl_read_u32_host_byte_order(packet, 0)?;

    if protocol_type == 2 {
        // IPv4
        parse_ipv4(
            ssl_parse_slice_mut(packet, 4..)?,
            packet_info,
            config,
            ts,
            statistics
        )
    } else if protocol_type == 24 || protocol_type == 28 || protocol_type == 30 {
        // IPV6
        parse_ipv6(
            ssl_parse_slice_mut(packet, 4..)?,
            packet_info,
            config,
            ts,
            statistics
        )
    } else {
        Err(ParseError::new(
            Unknown_Protocol,
            &format!("Unknown protocol type: {protocol_type}"),
        )
            .into())
    }
}


fn parse_tls_packet(
    packet_queue: &PacketQueue,
    stats: &Arc<Mutex<Statistics>>,
    config: &Config,
    packet_info_list: &mut PacketInfoList,
) -> bool {
    if let Some(a_packet) = packet_queue.pop_front() {
        match a_packet {
            Some((mut packet, ts, link_type)) => {
                let result = if link_type == Linktype::ETHERNET {
                    parse_eth(&mut packet, packet_info_list, config, ts, &mut stats.lock())
                } else if link_type == Linktype(12)
                    || link_type == Linktype::RAW || link_type == Linktype(14)
                {
                    if packet.is_empty() {
                        debug!("Empty packet for link type {link_type:?}");
                        stats.lock().errors += 1;
                        return true;
                    }
                    let first_byte = packet[0];
                    let ip_version = first_byte >> 4;
                    if ip_version == 6 {
                        parse_ipv6(&mut packet, packet_info_list, config, ts, &mut stats.lock())
                    } else if ip_version == 4{
                        parse_ipv4(&mut packet, packet_info_list, config, ts, &mut stats.lock())
                    } else {
                        debug!("Unsupported IP version {ip_version}");
                        stats.lock().errors += 1;
                        return true;
                    }

                } else if link_type == Linktype::LINUX_SLL {
                    parse_sll(
                        &mut packet,
                        packet_info_list,
                        config,
                        ts,
                        &mut stats.lock(),
                        1,
                    )
                } else if link_type == Linktype::LINUX_SLL2 {
                    parse_sll(
                        &mut packet,
                        packet_info_list,
                        config,
                        ts,
                        &mut stats.lock(),
                        2,
                    )
                } else if link_type == Linktype::NULL || link_type == Linktype::LOOP {
                    parse_bsd_loopback(
                        &mut packet,
                        packet_info_list,
                        config,
                        ts,
                        &mut stats.lock()
                    )
                } else {
                    debug!("Unsupported link type {link_type:?}");
                    Ok(())
                };
                if let Err(error) = result {
                    debug!("TLS Parse error: {error:?}");
                    stats.lock().errors += 1;
                }
            }

            None => {
                return false;
            }
        }
    } else {
        sleep(Duration::from_millis(25));
    }
    true
}

const PACKET_LIST_TIMEOUT: Duration =  Duration::from_secs( 5);

fn poll(
    packet_queue: &PacketQueue,
    config: &Config,
    _rx: mpsc::Receiver<String>,
    stats: &Arc<Mutex<Statistics>>,
) {
    debug!("Starting poll()");
    let mut output_file = open_output_file(config);
    let mut database_conn = connect_database(config);
    let asn_database = load_asn_database(config);
    let publicsuffixlist: publicsuffix::List = read_public_suffix_file(&config.public_suffix_file);
    let mut last_cleanup = Instant::now();
    // Create the server
    let mut live_dump = Live_dump::new(&config.live_dump_host, config.live_dump_port)
        .unwrap_or_else(|_e| {
            error!("Cannot start live dump server");
            exit(1);
        });

    let mut packet_info = PacketInfoList::new();

    loop {
        if let Some(server) = live_dump.as_mut() {
            server.accept();
            server.read_all();
        }

        let res = parse_tls_packet(packet_queue, stats, config, &mut packet_info);
        if !res {
            debug!("parse_tls_packet returned false");
        }
        /*  if !packet_info.packets.is_empty() {
            debug!("parse_tls_packet returned {:?} packets", packet_info.packets );
        }*/
        let now = Instant::now();
        if now - last_cleanup >= Duration::from_millis(500) {
            last_cleanup = now;
            let to_remove: Vec<(IpAddr, IpAddr, u16, u16)> = packet_info
                .packets
                .iter()
                .filter(|(_, v)| {
                    (v.tls_client.done && v.tls_server.done)
                        || now.saturating_duration_since(v.q_timestamp) >
                            PACKET_LIST_TIMEOUT
                })
                .map(|(k, _)| *k)
                .collect();

            // Then remove them and act on the removed records
            for k in to_remove {
                debug!("Removing {k:?} from packet_info");

                if let Some(mut p1) = packet_info.packets.remove(&k) {
                    update_stats(&mut stats.lock(), &p1);
                    p1.update_asn(&asn_database);
                    p1.update_public_suffix(&publicsuffixlist);
                    export_session(&p1, config, &mut output_file, &mut database_conn);
                    if let Some(server) = live_dump.as_mut() {
                        server.write_all(&p1);
                    }
                } else {
                    debug!("Something went wrong removing {k:?} from packet_info");
//                    return;
                }
            }
        }
    }
}

fn update_stats(stats: &mut Statistics, packet_info: &PacketInfo) {
    // ... existing code ...
    match packet_info.tls_protocol {
        TlsProtocol::TLS => stats.tls += 1,
        TlsProtocol::QUIC => stats.quic += 1,
        TlsProtocol::DTLS => stats.dtls += 1,
    }
    if packet_info.d_addr.is_ipv4() {
        stats.ipv4 += 1;
    } else {
        stats.ipv6 += 1;
    }

    match packet_info.transport_protocol {
        TransportProtocol::Udp => stats.udp += 1,
        TransportProtocol::Tcp => stats.tcp += 1,
        TransportProtocol::Sctp => stats.sctp += 1,
        TransportProtocol::Unknown => {}
    }

    if packet_info.tls_server.cipher
        != TlsCipherSuite::Known(TlsCipherSuiteValue::TLS_NULL_WITH_NULL_NULL)
    {
        *stats
            .ciphers
            .entry(packet_info.tls_server.cipher)
            .or_insert(0) += 1;
    }
    if packet_info.tls_server.signature_algorithm
        != TlsSignatureScheme::Known(TlsSignatureSchemeValue::Unknown)
    {
        *stats
            .signature_algorithms
            .entry(packet_info.tls_server.signature_algorithm)
            .or_insert(0) += 1;
    }
    if packet_info.tls_server.curve != TlsSupportedGroup::default() {
        *stats
            .curves
            .entry(packet_info.tls_server.curve)
            .or_insert(0) += 1;
    }

    stats.sources.add(&packet_info.s_addr);
    stats.destinations.add(&packet_info.d_addr);
    if !packet_info.tls_server.ja3s.is_empty() {
        stats.ja3s.add(&packet_info.tls_server.ja3s);
    }

    if !packet_info.tls_client.ja3c.is_empty() {
        stats.ja3c.add(&packet_info.tls_client.ja3c);
    }
    if !packet_info.tls_server.ja4s.is_empty() {
        stats.ja4s.add(&packet_info.tls_server.ja4s);
    }
    if !packet_info.tls_client.ja4c.is_empty() {
        stats.ja4c.add(&packet_info.tls_client.ja4c);
    }
}

fn open_output_file(config: &Config) -> Option<File> {
    if !config.output.is_empty() && config.output != "-" {
        let mut options = OpenOptions::new();
        Some(
            options
                .append(true)
                .create(true)
                .open(&config.output)
                .unwrap_or_else(|e| {
                    error!("Cannot open file: {}", e);
                    exit(1);
                }),
        )
    } else {
        None
    }
}

fn connect_database(config: &Config) -> Option<MysqlConnection> {
    if config.database.is_empty() {
        None
    } else {
        Some(block_on(MysqlConnection::connect(
            &config.dbhostname,
            &config.dbusername,
            &config.dbpassword,
            &config.dbport,
            &config.dbname,
        )))
    }
}

fn is_valid_session(packet_info: &PacketInfo) -> bool {
    let has_packets =
        packet_info.tls_client.packet_count > 0 || packet_info.tls_server.packet_count > 0;
    let has_tls_data =
        packet_info.tls_server.version != 0 || !packet_info.tls_client.versions.is_empty();
   // debug!("has_packets: {has_packets} has_tls_data: {has_tls_data}");
    if !has_packets || !has_tls_data {
        return false;
    }
    true
}

fn export_session(
    packet_info: &PacketInfo,
    config: &Config,
    output_file: &mut Option<File>,
    database_conn: &mut Option<MysqlConnection>,
) {
    if !is_valid_session(packet_info) {
        return;
    }

    if let Some(ref mut file) = output_file {
        let content = match config.output_type.as_str() {
            "csv" => Some(packet_info.to_csv()),
            "json" => Some(packet_info.to_json()),
            _ => None,
        };

        if let Some(data) = content {
            if let Err(e) = file.write_all(data.as_bytes()) {
                error!("Write failed: {}", e);
            }
        }
    }
    if !packet_info.tls_client.sni.is_empty() {
        if let Some(ref mut db) = database_conn {
            db.insert_or_update_record(packet_info);
        }
    }

    if config.output == "-" {
        println!("{packet_info}");
    }
}

fn capture_from_file(
    config: &Config,
    pcap_path: &str,
    stats: &Arc<Mutex<Statistics>>,
    packet_queue: &PacketQueue,
) {
    let (_pq_tx, pq_rx) = mpsc::channel();
    let (tcp_tx, _tcp_rx) = mpsc::channel();
    debug!("Reading PCAP file e {pcap_path}");
    let cap = Capture::from_file(pcap_path);
    match cap {
        Ok(mut c) => {
            if let Err(e) = c.filter(&config.filter, false) {
                error!("Cannot apply filter {}: {e}", config.filter);
                exit(2);
            }
            thread::scope(|s| {
                let handle_poll = s.spawn(|| poll(&packet_queue.clone(), config, pq_rx, stats));
                let handle_packet_loop = s.spawn(|| {
                    packet_loop(&mut c, &packet_queue.clone());
                });
                handle_packet_loop.join().unwrap();
                // we wait for the main threat to terminate; then cancel the tcp cleanup threat
                let _ = tcp_tx.send(String::from("the end"));
                handle_poll.join().unwrap();
            });
        }
        Err(e) => {
            error!("Error reading PCAP file: {e:?}");
            exit(2);
        }
    }
}

fn cleanup_task(config: &Config) {
    if !config.database.is_empty() {
        loop {
            let x = block_on(MysqlConnection::connect(
                &config.dbhostname,
                &config.dbusername,
                &config.dbpassword,
                &config.dbport,
                &config.dbname,
            ));
            x.clean_database(config);
            sleep(Duration::from_hours(24));
        }
    }
}

fn stats_dump(config: &Config, statistics: &Arc<Mutex<Statistics>>) {
    if config.stats_dump_interval > 0 {
        /* debug!(
            "stats interval {} to file {}",
            config.stats_dump_interval, &config.export_stats
        );*/
        loop {
            if let Err(e) = statistics.lock().dump_stats(config, false) {
                error!("Cannot dump stats: {e}");
            }
            sleep(Duration::from_secs(u64::from(config.stats_dump_interval)));
        }
    }
}

#[inline]
fn devnull() -> io::Result<File> {
    File::open("/dev/null")
}

fn terminate_loop(stats: &Arc<Mutex<Statistics>>, config: &Arc<Config>) {
    let mut signals = match Signals::new([signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM]) {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to register signal handler: {e}");
            exit(1);
        }
    };
    // We don't necessarily need a separate thread if the main thread
    // is just going to park anyway!
    debug!("Waiting for termination...");

    if let Some(sig) = signals.forever().next() {
        debug!("Received signal: {:?}", sig);

        let s = stats.lock();
        if let Err(e) = s.dump_stats(config, true) {
            error!("Failed to dump stats on exit: {}", e);
        }
    }

    debug!("Shutting down.");
    exit(0);
}
fn capture_from_interface(
    config: &Config,
    stats: &Arc<Mutex<Statistics>>,
    packet_queue: &PacketQueue,
    mut cap_in: Vec<Capture<Active>>,
    start_time: DateTime<Utc>,
) {
    debug!("Listening on interface {:?}", config.interface);
    let (_pq_tx, pq_rx) = mpsc::channel();
    let (tcp_tx, _tcp_rx) = mpsc::channel();
    debug!("Filter: {}", config.filter);
    let config_arc = Arc::new(config.clone());

    thread::scope(|s| {
        let handle_poll = s.spawn(|| poll(packet_queue, config, pq_rx, stats));
        let handle_http = s.spawn(|| {
            let _ = listen(stats, config, start_time);
        });
        let handle_stats_dump = s.spawn(|| stats_dump(config, stats));
        let handle_cleanup = s.spawn(|| cleanup_task(config));
        let mut handle_packet_loop = Vec::new();
        for i in &mut cap_in {
            let h = s.spawn(|| {
                if let Err(e) = i.filter(&config.filter, false) {
                    error!("Cannot apply filter {}: {e}", config.filter);
                    exit(1);
                }
                packet_loop(i, packet_queue);
            });
            handle_packet_loop.push(h);
        }

        terminate_loop(stats, &config_arc);
        for h in handle_packet_loop {
            let _ = h.join();
        }
        // we wait for the main threat to terminate; then cancel the tcp cleanup threat
        let _ = tcp_tx.send(String::from_str("the end").unwrap());
        let _ = handle_http.join();
        let _ = handle_cleanup.join();
        let _ = handle_poll.join();
        let _ = handle_stats_dump.join();
    });
}

fn run(
    config: &Config,
    cap_in: Option<Vec<Capture<Active>>>,
    pcap_path: &str,
    stats: &Arc<Mutex<Statistics>>,
    start_time: DateTime<Utc>,
) {
    let packet_queue = PacketQueue::new();
    if !pcap_path.is_empty() {
        capture_from_file(config, pcap_path, stats, &packet_queue);
    } else if !config.interface.is_empty() {
        let Some(cap) = cap_in else {
            error!("Something wrong with the capture");
            exit(1);
        };
        capture_from_interface(config, stats, &packet_queue, cap, start_time);
    } else {
        error!("No capture method specified");
        exit(1);
    }
}

fn main() {
    let start_time = Utc::now();
    let mut config = Config::new();
    let mut pcap_path = String::new();
    let layers = vec![fmt::Layer::default().boxed()];
    let filter = filter::LevelFilter::WARN;
    let (filter, reload_handle) = reload::Layer::new(filter);
    let (tracing_layers, reload_handle1) = reload::Layer::new(layers);
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_layers)
        .init();

    parse_config(&mut config, &mut pcap_path);
    parse_hosts(&mut config);

    if config.debug {
        let _ = reload_handle.modify(|filter| *filter = filter::LevelFilter::DEBUG);
    }
    debug!("Config: {:?}", config);
    if !config.log_file.is_empty() {
        //debug!("Logging to {}", config.log_file);
        let _ = reload_handle1.modify(|layers| {
            let file = match OpenOptions::new()
                .append(true)
                .create(true)
                .open(&config.log_file)
            {
                Ok(f) => f,
                Err(e) => {
                    error!("Cannot create log file {} {e}", config.log_file);
                    exit(1);
                }
            };
            let layer = tracing_subscriber::fmt::layer().with_writer(file).boxed();
            (*layers).push(layer);
        });
    }

    if config.syslog {
        let _ = reload_handle1.modify(|layers| {
            (*layers).push(
                Layer::with_transport(UnixSocket::new("/var/run/systemd/journal/syslog").unwrap_or_else(|_| {
                    error!("Cannot open syslog socket"); exit(1);
                }))
                    .boxed(),
            );
        });
    }
    info!("Starting {PROGNAME} {VERSION}");
    if config.create_db {
        create_database(&config);
        exit(0);
    }
    let cap = if !config.interface.is_empty() {
        let mut cap_list = Vec::new();
        for interface in &config.interface {
            // do it here otherwise PCAP hangs on open if we do it after daemonizing
            let a_cap = Capture::from_device(interface.as_str());
            let opened_cap = match a_cap {
                Ok(x)=> x.timeout(1000).promisc(config.promisc).open(),
                Err(e) => {
                    error!("Cannot open capture on interface '{interface}': {e}");
                    exit(1);
                }
            };
            match opened_cap {
                Ok(x) => cap_list.push(x),
                Err(e) => {
                    error!("Cannot open capture on interface '{interface}' {e}");
                }
            }
        }
        if cap_list.is_empty() {
            None
        } else {
            Some(cap_list)
        }
    } else {
        None
    };

    /*let mut options = OpenOptions::new();
    std::fs::write(
        "config.json",
        serde_json::to_string_pretty(&config).unwrap(),
    );*/

    let stats = if config.import_stats.is_empty() {
        Arc::new(Mutex::new(Statistics::new(config.toplistsize)))
    } else {
        debug!("import stats from : {}", config.import_stats);
        Arc::new(Mutex::new(
            match Statistics::import(&config.import_stats, config.toplistsize) {
                Ok(x) => x,
                Err(e) => {
                    error!("Cannot import file '{}' {e}", config.import_stats);
                    exit(1);
                }
            },
        ))
    };

    if config.daemon {
        debug!("Daemonising");

        let daemon = Daemon::new()
            .pid_file(&config.pid_file, Some(false))
            .work_dir("/tmp")
            .user(User::try_from(&config.uid).unwrap_or_else(|e| {
                error!("Invalid user {}: {e}", config.uid); exit (1)} ))
            .group(Group::try_from(&config.gid).unwrap_or_else(|e| {
                error!("Invalid group {}: {e}", config.gid); exit (1)} ))
            .umask(0o077)
            .stdout(devnull().unwrap_or_else(|e| {
                error!("Cannot open /dev/null: {e}"); exit(1);}))
            .stderr(devnull().unwrap_or_else(|e| {
                error!("Cannot open /dev/null: {e}"); exit(1);}));

        match daemon.start() {
            Ok(()) => {
                debug!("Daemonised");
                run(&config, cap, &pcap_path, &stats, start_time);
            }
            Err(e) => {
                error!("Error daemonising: {}", e);
                exit(-1);
            }
        }
    } else {
        debug!("NOT Daemonising");
        run(&config, cap, &pcap_path, &stats, start_time);
    }
}
