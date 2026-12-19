use crate::packet_info::PacketInfo;
use crate::TlsProtocol;
use core::fmt;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::IpAddr;
use std::str::FromStr;
use std::{
    io::{self, Write},
    net::{TcpListener, TcpStream},
};
use strum_macros::{AsRefStr, EnumIter, EnumString, FromRepr, IntoStaticStr};
use tracing::{debug, error};

#[derive(
    Debug,
    EnumIter,
    Clone,
    IntoStaticStr,
    EnumString,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    AsRefStr,
    FromRepr,
    Default,
)]

pub(crate) enum FilterFields {
    SRC_IP,
    DST_IP,
    SRC_PORT,
    DST_PORT,
    PROTOCOL,
    #[default]
    NAME,
    DOMAIN,
    ASN,
}

impl FilterFields {
    pub(crate) fn to_str(&self) -> &'static str {
        self.into()
    }
    pub(crate) fn find(val: &str) -> Result<Self, Box<dyn std::error::Error>> {
        // Attempt to parse the string into the enum variant
        val.to_uppercase()
            .parse::<FilterFields>()
            .map_err(|_| "Not found".into())
    }
}

impl fmt::Display for FilterFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_str())
    }
}
#[cfg(test)]
mod dns_filter_fields_tests {
    use crate::live_dump::FilterFields;

    #[test]
    fn test_filter_fields() {
        assert_eq!(FilterFields::find("SRC_IP").unwrap(), FilterFields::SRC_IP);
        assert_eq!(FilterFields::find("NAME").unwrap(), FilterFields::NAME);
    }
}
#[derive(
    Debug,
    EnumIter,
    Clone,
    IntoStaticStr,
    EnumString,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    AsRefStr,
    Default,
)]
enum FilterOperator {
    #[default]
    EQUAL,
    NOT_EQUAL,
    START_WITH,
    END_WITH,
    CONTAINS,
}

impl FilterOperator {
    #[inline]
    pub(crate) fn to_str(&self) -> &'static str {
        self.into()
    }
}

impl fmt::Display for FilterOperator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_str())
    }
}
type SimpleExpr = (FilterFields, FilterOperator, String);

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize, Default)]
pub(crate) struct Filter {
    // FIELD = VALUE OR (FIELD = VALUE AND FIELD = VALUE)
    // operators =, !=, $=, ^=
    expr: SimpleExpr,
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} {} {}", self.expr.0, self.expr.1, self.expr.2)
    }
}

impl Filter {
    pub(crate) fn new(s: &str) -> Result<Filter, Box<dyn std::error::Error>> {
        let mut spl = s.split_whitespace();
        let field = if let Some(x) = spl.next() {
            match FilterFields::find(x) {
                Ok(x) => x,
                Err(e) => {
                    debug!("Not found");
                    return Err(e);
                }
            }
        } else {
            debug!("No more parts");
            return Err("not found".into());
        };

        debug!("Field: {:?}", field);
        let oper = match spl.next() {
            Some(x) => match x {
                "=" | "==" => FilterOperator::EQUAL,
                "!=" => FilterOperator::NOT_EQUAL,
                "^=" => FilterOperator::START_WITH,
                "$=" => FilterOperator::END_WITH,
                "*=" => FilterOperator::CONTAINS,
                _ => return Err("unknown operator".into()),
            },
            None => return Err("Operator not found".into()),
        };
        debug!("Oper: {:?}", oper);
        let value = spl.collect::<Vec<_>>().join(" ");
        if value.is_empty() {
            return Err("Value not found".into());
        }
        debug!("Value: {:?}", value);
        Ok(Filter {
            expr: (field, oper, value.clone()),
        })
    }

    fn matches(&self, packet_info: &PacketInfo) -> bool {
        match self.expr.0 {
            FilterFields::PROTOCOL => {
                let Ok(prot) = TlsProtocol::from_str(&self.expr.2.to_uppercase()) else {
                    return false;
                };
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.tls_protocol == prot;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.tls_protocol != prot;
                }
                false
            }
            FilterFields::SRC_IP => {
                let Ok(src_addr) = self.expr.2.parse::<IpAddr>() else {
                    return false;
                };
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.s_addr == src_addr;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.s_addr != src_addr;
                }
                false
            }
            FilterFields::DST_IP => {
                let Ok(dst_addr) = self.expr.2.parse::<IpAddr>() else {
                    return false;
                };
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.d_addr == dst_addr;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.d_addr != dst_addr;
                }
                false
            }
            FilterFields::SRC_PORT => {
                let Ok(port) = self.expr.2.parse::<u16>() else {
                    return false;
                };
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.sp == port;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.sp != port;
                }
                false
            }
            FilterFields::DST_PORT => {
                let Ok(port) = self.expr.2.parse::<u16>() else {
                    return false;
                };
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.dp == port;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.dp != port;
                }
                false
            }

            FilterFields::NAME => {
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.tls_client.sni == self.expr.2;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.tls_client.sni != self.expr.2;
                } else if self.expr.1 == FilterOperator::START_WITH {
                    return packet_info.tls_client.sni.starts_with(&self.expr.2);
                } else if self.expr.1 == FilterOperator::END_WITH {
                    return packet_info.tls_client.sni.ends_with(&self.expr.2);
                } else if self.expr.1 == FilterOperator::CONTAINS {
                    return packet_info.tls_client.sni.contains(&self.expr.2);
                }
                false
            }

            FilterFields::DOMAIN => {
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.tls_server.domain == self.expr.2;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.tls_server.domain != self.expr.2;
                } else if self.expr.1 == FilterOperator::START_WITH {
                    return packet_info.tls_server.domain.starts_with(&self.expr.2);
                } else if self.expr.1 == FilterOperator::END_WITH {
                    return packet_info.tls_server.domain.ends_with(&self.expr.2);
                } else if self.expr.1 == FilterOperator::CONTAINS {
                    return packet_info.tls_server.domain.contains(&self.expr.2);
                }
                false
            }

            FilterFields::ASN => {
                if self.expr.1 == FilterOperator::EQUAL {
                    return packet_info.tls_server.asn.to_string() == self.expr.2;
                } else if self.expr.1 == FilterOperator::NOT_EQUAL {
                    return packet_info.tls_server.asn.to_string() != self.expr.2;
                }
                false
            }
        }
    }

    #[inline]
    fn to_str(&self) -> String {
        format!("{} {} {}", self.expr.0, self.expr.1, self.expr.2)
    }
}

#[derive(Debug)]
pub(crate) struct Live_dump_session {
    stream: TcpStream,
    filters: Vec<Filter>,
}

impl Live_dump_session {
    pub(crate) fn new(s: TcpStream) -> Live_dump_session {
        Live_dump_session {
            stream: s,
            filters: Vec::new(),
        }
    }

    pub(crate) fn matches(&self, packet_info: &PacketInfo) -> bool {
        for filter in &self.filters {
            if !filter.matches(packet_info) {
                return false;
            }
        }
        true
    }

    pub(crate) fn add_filter(&mut self, s: &str) -> Result<(), Box<dyn std::error::Error>> {
        let split_str = s.split_terminator(&['\r', '\n']);

        for t in split_str {
            let x = t.trim();
            debug!("adding filter {x}");
            if x.is_empty() {
                continue;
            }
            let f = match Filter::new(x) {
                Ok(x) => x,
                Err(e) => {
                    return Err(e);
                }
            };
            self.filters.push(f);
        }
        Ok(())
    }
}

pub fn listen(address: &str, port: u16) -> Option<TcpListener> {
    if address.is_empty() || port == 0 {
        return None;
    }
    let addr = format!("{address}:{port}");
    debug!("Listening on {addr}");
    let x = TcpListener::bind(addr);
    match x {
        Ok(conn) => Some(conn),
        Err(_e) => {
            error!("Cannot listen on {address}:{port}");
            None
        }
    }
}

#[derive(Debug)]
pub(crate) struct Live_dump {
    listener: Option<TcpListener>,
    streams: Vec<Live_dump_session>,
}

impl Live_dump {
    pub fn new(addr: &str, port: u16) -> Result<Option<Live_dump>, Box<dyn std::error::Error>> {
        if addr.is_empty() || port == 0 {
            debug!("Live dump disabled");
            return Ok(None);
        }

        let ld = Live_dump {
            listener: if let Some(x) = listen(addr, port) {
                debug!("Listening on {addr}:{port}");
                let Ok(()) = x.set_nonblocking(true) else {
                    return Err(Box::from("Cannot set non-blocking on socket"));
                };
                Some(x)
            } else {
                return Err(Box::from("Cannot listen on {addr}:{port}"));
            },
            streams: Vec::new(),
        };
        Ok(Some(ld))
    }

    pub fn accept(&mut self) {
        if let Some(listener) = &self.listener {
            loop {
                match listener.accept() {
                    Ok((socket, addr)) => {
                        debug!("New connection from {addr}");
                        socket
                            .set_nonblocking(true)
                            .unwrap_or_else(|_e| { error!("set_nonblocking call failed"); });
                        self.streams.push(Live_dump_session::new(socket));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return;
                    }
                    Err(e) => {
                        error!("Couldn't get client: {e:?}");
                        return;
                    }
                }
            }
        }
    }

    pub fn write_all(&mut self, p1: &PacketInfo) {
        let mut x = Vec::new();

        let tmp_str = &format!("{p1:#}");
        for (idx, stream) in self.streams.iter().enumerate() {
            if stream.matches(p1) {
                if let Err(e) = (&stream.stream).write_all(tmp_str.as_bytes()) {
                    debug!("{e}");
                    x.push(idx);
                }
            }
        }
        for i in x.into_iter().rev() {
            debug!("Removing connection {i}");
            self.streams.remove(i);
        }
    }

    pub fn read_all(&mut self) {
        let mut buf: [u8; 128] = [0; 128];
        let mut peek_buf: [u8; 128] = [0; 128];
        for stream in &mut self.streams {
            let byte_count = match stream.stream.peek(&mut peek_buf) {
                Ok(x) => {
                    let pos = if let Some(p) = peek_buf.iter().position(|r| r == &0xa) {
                        if p == 0 {
                            let _ = (&stream.stream).read_exact(&mut buf[0..1]);
                            0
                        } else if p <= x {
                            p
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    pos
                }
                Err(_) => 0,
            };
            if byte_count > 0 {
                match (&stream.stream).read_exact(&mut buf[0..byte_count]) {
                    Ok(()) => {
                        let line = &String::from_utf8_lossy(&buf[0..byte_count]).to_lowercase();
                        if line == "show filters" {
                            let _ = stream.stream.write_all(b"Filters\n");
                            for ftr in &stream.filters {
                                let _ = stream.stream.write_all(ftr.to_str().as_bytes());
                                let _ = stream.stream.write_all(b"\n");
                            }
                            let _ = stream.stream.write_all(b"End filters\n");
                        } else if line == "reset filters" {
                            stream.filters = Vec::new();
                        } else {
                            let _ = stream.add_filter(line);
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        debug!("Nothing to read");
                        break;
                    }
                    Err(_) => {
                        debug!("Read error");
                    }
                }
            }
        }
    }
}
