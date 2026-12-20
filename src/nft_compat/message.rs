// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, parse_string, parse_u32_be, DecodeError,
    DefaultNla, Emitable, ErrorContext as _, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};

use crate::nlas::validate_empty_payload;
use crate::{NfDefaultMessage, NfNlaList};
use netlink_packet_core::EncodeError;

const NFNL_MSG_COMPAT_GET: u8 = 0;

const NFTA_COMPAT_UNSPEC: u16 = 0;
const NFTA_COMPAT_NAME: u16 = 1;
const NFTA_COMPAT_REV: u16 = 2;
const NFTA_COMPAT_TYPE: u16 = 3;

const NFT_COMPAT_MATCH: u32 = 0;
const NFT_COMPAT_TARGET: u32 = 1;

/// Xtables extension type requested from `NFNL_SUBSYS_NFT_COMPAT`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfNftCompatType {
    /// Xtables match extension (`0`).
    Match,
    /// Xtables target extension (`1`).
    Target,
    /// Unknown or unsupported extension type.
    Other(u32),
}

impl From<NfNftCompatType> for u32 {
    fn from(value: NfNftCompatType) -> Self {
        match value {
            NfNftCompatType::Match => NFT_COMPAT_MATCH,
            NfNftCompatType::Target => NFT_COMPAT_TARGET,
            NfNftCompatType::Other(value) => value,
        }
    }
}

impl From<u32> for NfNftCompatType {
    fn from(value: u32) -> Self {
        match value {
            NFT_COMPAT_MATCH => Self::Match,
            NFT_COMPAT_TARGET => Self::Target,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables compatibility request (`NFTA_COMPAT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfNftCompatAttribute {
    /// Unspecified attribute (`NFTA_COMPAT_UNSPEC`).
    Unspecified,
    /// Xtables extension name (`NFTA_COMPAT_NAME`).
    Name(String),
    /// Xtables extension revision (`NFTA_COMPAT_REV`).
    Revision(u32),
    /// Match or target extension type (`NFTA_COMPAT_TYPE`).
    Type(NfNftCompatType),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfNftCompatAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_COMPAT_UNSPEC,
            Self::Name(_) => NFTA_COMPAT_NAME,
            Self::Revision(_) => NFTA_COMPAT_REV,
            Self::Type(_) => NFTA_COMPAT_TYPE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Revision(revision) => append_u32_be(out, *revision),
            Self::Type(value) => append_u32_be(out, (*value).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfNftCompatAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_COMPAT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_COMPAT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_COMPAT_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_COMPAT_NAME value")?,
            ),
            NFTA_COMPAT_REV => Self::Revision(
                parse_u32_be(payload)
                    .context("invalid NFTA_COMPAT_REV value")?,
            ),
            NFTA_COMPAT_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_COMPAT_TYPE value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// nftables compatibility message (`NFNL_SUBSYS_NFT_COMPAT`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfNftCompatMessage {
    /// Query an xtables extension (`NFNL_MSG_COMPAT_GET`).
    Get(NfNlaList<NfNftCompatAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

/// nftables compatibility message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfNftCompatMessageType {
    /// Query an xtables extension.
    Get,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfNftCompatMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFNL_MSG_COMPAT_GET => Self::Get,
            value => Self::Other(value),
        }
    }
}

impl From<NfNftCompatMessageType> for u8 {
    fn from(value: NfNftCompatMessageType) -> Self {
        match value {
            NfNftCompatMessageType::Get => NFNL_MSG_COMPAT_GET,
            NfNftCompatMessageType::Other(value) => value,
        }
    }
}

impl NfNftCompatMessage {
    /// Return the nftables compatibility message type.
    pub fn message_type(&self) -> NfNftCompatMessageType {
        match self {
            Self::Get(_) => NfNftCompatMessageType::Get,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfNftCompatMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Get(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfNftCompatMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfNftCompatMessageType::from(message_type) {
            NfNftCompatMessageType::Get => Self::Get(NfNlaList::parse(buf)?),
            NfNftCompatMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, ParseableParametrized};

    use super::{NfNftCompatAttribute, NfNftCompatMessage, NfNftCompatType};
    use crate::NfNlaList;

    #[test]
    fn get_message_round_trip() {
        let message = NfNftCompatMessage::Get(NfNlaList::from(vec![
            NfNftCompatAttribute::Name("tcp".to_string()),
            NfNftCompatAttribute::Revision(1),
            NfNftCompatAttribute::Type(NfNftCompatType::Target),
        ]));
        let mut raw = Vec::new();
        message.emit(&mut raw).unwrap();
        assert_eq!(
            NfNftCompatMessage::parse_with_param(&raw, 0).unwrap(),
            message
        );
    }
}
