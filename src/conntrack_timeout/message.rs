// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, append_u8, parse_string,
    parse_u16_be, parse_u32_be, parse_u8, DecodeError, DecodeErrorKind,
    DefaultNla, Emitable, ErrorContext as _, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};

use crate::nlas::validate_empty_payload;
use crate::{NfDefaultMessage, NfNlaList, NfProtoFamily};
use netlink_packet_core::EncodeError;

const IPCTNL_MSG_TIMEOUT_NEW: u8 = 0;
const IPCTNL_MSG_TIMEOUT_GET: u8 = 1;
const IPCTNL_MSG_TIMEOUT_DELETE: u8 = 2;
const IPCTNL_MSG_TIMEOUT_DEFAULT_SET: u8 = 3;
const IPCTNL_MSG_TIMEOUT_DEFAULT_GET: u8 = 4;

const CTA_TIMEOUT_UNSPEC: u16 = 0;
const CTA_TIMEOUT_NAME: u16 = 1;
const CTA_TIMEOUT_L3PROTO: u16 = 2;
const CTA_TIMEOUT_L4PROTO: u16 = 3;
const CTA_TIMEOUT_DATA: u16 = 4;
const CTA_TIMEOUT_USE: u16 = 5;

/// Attribute of a connection tracking timeout object (`CTA_TIMEOUT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackTimeoutAttribute {
    /// Unspecified attribute (`CTA_TIMEOUT_UNSPEC`).
    Unspecified,
    /// Timeout policy name (`CTA_TIMEOUT_NAME`).
    Name(String),
    /// Layer 3 protocol family (`CTA_TIMEOUT_L3PROTO`).
    L3Proto(NfProtoFamily),
    /// Layer 4 protocol number (`CTA_TIMEOUT_L4PROTO`).
    L4Proto(u8),
    /// Protocol-specific timeout values (`CTA_TIMEOUT_DATA`).
    Data(NfNlaList<DefaultNla>),
    /// Reference count (`CTA_TIMEOUT_USE`).
    Use(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

fn parse_l3proto(
    payload: &[u8],
    field: &'static str,
) -> Result<NfProtoFamily, DecodeError> {
    let value = parse_u16_be(payload)?;
    let family = u8::try_from(value).map_err(|_| {
        DecodeError::new(
            DecodeErrorKind::InvalidValue,
            format!(
                "invalid {field}: expected an 8-bit protocol family, got {value}"
            ),
        )
    })?;
    Ok(family.into())
}

impl Nla for NfConntrackTimeoutAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_TIMEOUT_UNSPEC,
            Self::Name(_) => CTA_TIMEOUT_NAME,
            Self::L3Proto(_) => CTA_TIMEOUT_L3PROTO,
            Self::L4Proto(_) => CTA_TIMEOUT_L4PROTO,
            Self::Data(_) => CTA_TIMEOUT_DATA | NLA_F_NESTED,
            Self::Use(_) => CTA_TIMEOUT_USE,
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
            Self::L3Proto(family) => {
                append_u16_be(out, u16::from(u8::from(*family)))
            }
            Self::L4Proto(protocol) => append_u8(out, *protocol),
            Self::Data(attributes) => attributes.emit_nested(out)?,
            Self::Use(value) => append_u32_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackTimeoutAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_TIMEOUT_UNSPEC => {
                validate_empty_payload(payload, "CTA_TIMEOUT_UNSPEC")?;
                Self::Unspecified
            }
            CTA_TIMEOUT_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid CTA_TIMEOUT_NAME value")?,
            ),
            CTA_TIMEOUT_L3PROTO => {
                Self::L3Proto(parse_l3proto(payload, "CTA_TIMEOUT_L3PROTO")?)
            }
            CTA_TIMEOUT_L4PROTO => Self::L4Proto(
                parse_u8(payload)
                    .context("invalid CTA_TIMEOUT_L4PROTO value")?,
            ),
            CTA_TIMEOUT_DATA => Self::Data(
                NfNlaList::parse(payload)
                    .context("invalid CTA_TIMEOUT_DATA value")?,
            ),
            CTA_TIMEOUT_USE => Self::Use(
                parse_u32_be(payload)
                    .context("invalid CTA_TIMEOUT_USE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Connection tracking timeout message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfConntrackTimeoutMessage {
    /// Create a timeout policy (`IPCTNL_MSG_TIMEOUT_NEW`).
    New(NfNlaList<NfConntrackTimeoutAttribute>),
    /// Query timeout policies (`IPCTNL_MSG_TIMEOUT_GET`).
    Get(NfNlaList<NfConntrackTimeoutAttribute>),
    /// Delete a timeout policy (`IPCTNL_MSG_TIMEOUT_DELETE`).
    Delete(NfNlaList<NfConntrackTimeoutAttribute>),
    /// Set the default timeout policy (`IPCTNL_MSG_TIMEOUT_DEFAULT_SET`).
    DefaultSet(NfNlaList<NfConntrackTimeoutAttribute>),
    /// Query the default timeout policy (`IPCTNL_MSG_TIMEOUT_DEFAULT_GET`).
    DefaultGet(NfNlaList<NfConntrackTimeoutAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

/// Connection tracking timeout message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackTimeoutMessageType {
    /// Create a timeout policy.
    New,
    /// Query timeout policies.
    Get,
    /// Delete a timeout policy.
    Delete,
    /// Set the default timeout policy.
    DefaultSet,
    /// Query the default timeout policy.
    DefaultGet,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfConntrackTimeoutMessageType {
    fn from(value: u8) -> Self {
        match value {
            IPCTNL_MSG_TIMEOUT_NEW => Self::New,
            IPCTNL_MSG_TIMEOUT_GET => Self::Get,
            IPCTNL_MSG_TIMEOUT_DELETE => Self::Delete,
            IPCTNL_MSG_TIMEOUT_DEFAULT_SET => Self::DefaultSet,
            IPCTNL_MSG_TIMEOUT_DEFAULT_GET => Self::DefaultGet,
            value => Self::Other(value),
        }
    }
}

impl From<NfConntrackTimeoutMessageType> for u8 {
    fn from(value: NfConntrackTimeoutMessageType) -> Self {
        match value {
            NfConntrackTimeoutMessageType::New => IPCTNL_MSG_TIMEOUT_NEW,
            NfConntrackTimeoutMessageType::Get => IPCTNL_MSG_TIMEOUT_GET,
            NfConntrackTimeoutMessageType::Delete => IPCTNL_MSG_TIMEOUT_DELETE,
            NfConntrackTimeoutMessageType::DefaultSet => {
                IPCTNL_MSG_TIMEOUT_DEFAULT_SET
            }
            NfConntrackTimeoutMessageType::DefaultGet => {
                IPCTNL_MSG_TIMEOUT_DEFAULT_GET
            }
            NfConntrackTimeoutMessageType::Other(value) => value,
        }
    }
}

impl NfConntrackTimeoutMessage {
    /// Return the connection tracking timeout message type.
    pub fn message_type(&self) -> NfConntrackTimeoutMessageType {
        match self {
            Self::New(_) => NfConntrackTimeoutMessageType::New,
            Self::Get(_) => NfConntrackTimeoutMessageType::Get,
            Self::Delete(_) => NfConntrackTimeoutMessageType::Delete,
            Self::DefaultSet(_) => NfConntrackTimeoutMessageType::DefaultSet,
            Self::DefaultGet(_) => NfConntrackTimeoutMessageType::DefaultGet,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfConntrackTimeoutMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::New(attributes)
            | Self::Get(attributes)
            | Self::Delete(attributes)
            | Self::DefaultSet(attributes)
            | Self::DefaultGet(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfConntrackTimeoutMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfConntrackTimeoutMessageType::from(message_type) {
            NfConntrackTimeoutMessageType::New => {
                Self::New(NfNlaList::parse(buf)?)
            }
            NfConntrackTimeoutMessageType::Get => {
                Self::Get(NfNlaList::parse(buf)?)
            }
            NfConntrackTimeoutMessageType::Delete => {
                Self::Delete(NfNlaList::parse(buf)?)
            }
            NfConntrackTimeoutMessageType::DefaultSet => {
                Self::DefaultSet(NfNlaList::parse(buf)?)
            }
            NfConntrackTimeoutMessageType::DefaultGet => {
                Self::DefaultGet(NfNlaList::parse(buf)?)
            }
            NfConntrackTimeoutMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DefaultNla, Emitable, ParseableParametrized};

    use super::{
        NfConntrackTimeoutAttribute, NfConntrackTimeoutMessage,
        NfConntrackTimeoutMessageType,
    };
    use crate::{NfNlaList, NfProtoFamily};

    #[test]
    fn attributes_and_messages_round_trip() {
        let attributes = NfNlaList::from(vec![
            NfConntrackTimeoutAttribute::Name("default".to_string()),
            NfConntrackTimeoutAttribute::L3Proto(NfProtoFamily::Ipv4),
            NfConntrackTimeoutAttribute::L4Proto(6),
            NfConntrackTimeoutAttribute::Data(
                vec![DefaultNla::new(1, vec![0, 0, 0, 30])].into(),
            ),
            NfConntrackTimeoutAttribute::Use(1),
        ]);

        for (message_type, expected_type) in [
            (0, NfConntrackTimeoutMessageType::New),
            (1, NfConntrackTimeoutMessageType::Get),
            (2, NfConntrackTimeoutMessageType::Delete),
            (3, NfConntrackTimeoutMessageType::DefaultSet),
            (4, NfConntrackTimeoutMessageType::DefaultGet),
        ] {
            let message = match message_type {
                0 => NfConntrackTimeoutMessage::New(attributes.clone()),
                1 => NfConntrackTimeoutMessage::Get(attributes.clone()),
                2 => NfConntrackTimeoutMessage::Delete(attributes.clone()),
                3 => NfConntrackTimeoutMessage::DefaultSet(attributes.clone()),
                _ => NfConntrackTimeoutMessage::DefaultGet(attributes.clone()),
            };
            assert_eq!(message.message_type(), expected_type);

            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            let parsed =
                NfConntrackTimeoutMessage::parse_with_param(&raw, message_type)
                    .unwrap();
            assert_eq!(parsed, message);
        }
    }
}
