use crate::errors::ParseError;
use crate::errors::ParseErrorType::Unknown_Protocol;
use serde::{Deserialize, Serialize};
use strum_macros::{EnumIter, EnumString, FromRepr, IntoStaticStr};

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
    Serialize,
    Deserialize,
    EnumIter,
    EnumString,
    FromRepr,
    IntoStaticStr,
)]
#[repr(u8)]
pub enum TransportProtocol {
    #[default]
    Unknown = 0,
    Tcp = 6,
    Udp = 17,
    Sctp = 132,
}

impl TransportProtocol {
    #[inline]
    pub(crate) fn as_str(self) -> &'static str {
        self.into()
    }
    #[inline]
    pub(crate) fn as_u8(self) -> u8 {
        self as u8
    }

    pub(crate) fn find(val: u8) -> Result<Self, ParseError> {
        match TransportProtocol::from_repr(val) {
            Some(x) => Ok(x),
            None => Err(ParseError::new(Unknown_Protocol, &val.to_string())),
        }
    }
}
