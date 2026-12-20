// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, parse_string, parse_u16_be,
    parse_u32_be, DecodeError, DefaultNla, Emitable, ErrorContext as _, Nla,
    NlaBuffer, Parseable, ParseableParametrized, NLA_F_NESTED,
};

use crate::conntrack::NfTuple;
use crate::nlas::validate_empty_payload;
use crate::{NfDefaultMessage, NfNlaList};
use netlink_packet_core::EncodeError;

const IPCTNL_MSG_EXP_NEW: u8 = 0;
const IPCTNL_MSG_EXP_GET: u8 = 1;
const IPCTNL_MSG_EXP_DELETE: u8 = 2;
const IPCTNL_MSG_EXP_GET_STATS_CPU: u8 = 3;

const CTA_EXPECT_UNSPEC: u16 = 0;
const CTA_EXPECT_MASTER: u16 = 1;
const CTA_EXPECT_TUPLE: u16 = 2;
const CTA_EXPECT_MASK: u16 = 3;
const CTA_EXPECT_TIMEOUT: u16 = 4;
const CTA_EXPECT_ID: u16 = 5;
const CTA_EXPECT_HELP_NAME: u16 = 6;
const CTA_EXPECT_ZONE: u16 = 7;
const CTA_EXPECT_FLAGS: u16 = 8;
const CTA_EXPECT_CLASS: u16 = 9;
const CTA_EXPECT_NAT: u16 = 10;
const CTA_EXPECT_FN: u16 = 11;

const CTA_EXPECT_NAT_UNSPEC: u16 = 0;
const CTA_EXPECT_NAT_DIR: u16 = 1;
const CTA_EXPECT_NAT_TUPLE: u16 = 2;

const CTA_STATS_EXP_UNSPEC: u16 = 0;
const CTA_STATS_EXP_NEW: u16 = 1;
const CTA_STATS_EXP_CREATE: u16 = 2;
const CTA_STATS_EXP_DELETE: u16 = 3;

const IP_CT_DIR_ORIGINAL: u32 = 0;
const IP_CT_DIR_REPLY: u32 = 1;

const NF_CT_EXPECT_PERMANENT: u32 = 0x1;
const NF_CT_EXPECT_INACTIVE: u32 = 0x2;
const NF_CT_EXPECT_USERSPACE: u32 = 0x4;

bitflags! {
    /// Flags of a connection tracking expectation (`NF_CT_EXPECT_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfConntrackExpectationFlags: u32 {
        /// The expectation is permanent (`NF_CT_EXPECT_PERMANENT`).
        const Permanent = NF_CT_EXPECT_PERMANENT;
        /// The expectation is inactive (`NF_CT_EXPECT_INACTIVE`).
        const Inactive = NF_CT_EXPECT_INACTIVE;
        /// The expectation was created from userspace
        /// (`NF_CT_EXPECT_USERSPACE`).
        const Userspace = NF_CT_EXPECT_USERSPACE;
        const _ = !0;
    }
}

/// Direction of a connection tracking expectation NAT tuple
/// (`enum ip_conntrack_dir`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackExpectationNatDirection {
    /// Original direction (`IP_CT_DIR_ORIGINAL`).
    Original,
    /// Reply direction (`IP_CT_DIR_REPLY`).
    Reply,
    /// Unknown or unsupported direction.
    Other(u32),
}

impl From<NfConntrackExpectationNatDirection> for u32 {
    fn from(value: NfConntrackExpectationNatDirection) -> Self {
        match value {
            NfConntrackExpectationNatDirection::Original => IP_CT_DIR_ORIGINAL,
            NfConntrackExpectationNatDirection::Reply => IP_CT_DIR_REPLY,
            NfConntrackExpectationNatDirection::Other(value) => value,
        }
    }
}

impl From<u32> for NfConntrackExpectationNatDirection {
    fn from(value: u32) -> Self {
        match value {
            IP_CT_DIR_ORIGINAL => Self::Original,
            IP_CT_DIR_REPLY => Self::Reply,
            value => Self::Other(value),
        }
    }
}

/// Attribute of a connection tracking expectation NAT description
/// (`CTA_EXPECT_NAT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackExpectationNatAttribute {
    /// Unspecified attribute (`CTA_EXPECT_NAT_UNSPEC`).
    Unspecified,
    /// NAT tuple direction (`CTA_EXPECT_NAT_DIR`).
    Direction(NfConntrackExpectationNatDirection),
    /// NAT tuple (`CTA_EXPECT_NAT_TUPLE`).
    Tuple(NfNlaList<NfTuple>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackExpectationNatAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_EXPECT_NAT_UNSPEC,
            Self::Direction(_) => CTA_EXPECT_NAT_DIR,
            Self::Tuple(_) => CTA_EXPECT_NAT_TUPLE | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Direction(direction) => {
                append_u32_be(out, (*direction).into())
            }
            Self::Tuple(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackExpectationNatAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_EXPECT_NAT_UNSPEC => {
                validate_empty_payload(payload, "CTA_EXPECT_NAT_UNSPEC")?;
                Self::Unspecified
            }
            CTA_EXPECT_NAT_DIR => Self::Direction(
                parse_u32_be(payload)
                    .context("invalid CTA_EXPECT_NAT_DIR value")?
                    .into(),
            ),
            CTA_EXPECT_NAT_TUPLE => Self::Tuple(
                NfNlaList::parse(payload)
                    .context("invalid CTA_EXPECT_NAT_TUPLE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of a connection tracking expectation (`CTA_EXPECT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackExpectationAttribute {
    /// Unspecified attribute (`CTA_EXPECT_UNSPEC`).
    Unspecified,
    /// Master tuple (`CTA_EXPECT_MASTER`).
    Master(NfNlaList<NfTuple>),
    /// Expected tuple (`CTA_EXPECT_TUPLE`).
    Tuple(NfNlaList<NfTuple>),
    /// Tuple mask (`CTA_EXPECT_MASK`).
    Mask(NfNlaList<NfTuple>),
    /// Expectation timeout (`CTA_EXPECT_TIMEOUT`).
    Timeout(u32),
    /// Expectation ID (`CTA_EXPECT_ID`).
    Id(u32),
    /// Helper name (`CTA_EXPECT_HELP_NAME`).
    HelperName(String),
    /// Connection tracking zone (`CTA_EXPECT_ZONE`).
    Zone(u16),
    /// Expectation flags (`CTA_EXPECT_FLAGS`).
    Flags(NfConntrackExpectationFlags),
    /// Expectation class (`CTA_EXPECT_CLASS`).
    Class(u32),
    /// NAT description (`CTA_EXPECT_NAT`).
    Nat(NfNlaList<NfConntrackExpectationNatAttribute>),
    /// Userspace expectation function name (`CTA_EXPECT_FN`).
    FunctionName(String),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackExpectationAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_EXPECT_UNSPEC,
            Self::Master(_) => CTA_EXPECT_MASTER | NLA_F_NESTED,
            Self::Tuple(_) => CTA_EXPECT_TUPLE | NLA_F_NESTED,
            Self::Mask(_) => CTA_EXPECT_MASK | NLA_F_NESTED,
            Self::Timeout(_) => CTA_EXPECT_TIMEOUT,
            Self::Id(_) => CTA_EXPECT_ID,
            Self::HelperName(_) => CTA_EXPECT_HELP_NAME,
            Self::Zone(_) => CTA_EXPECT_ZONE,
            Self::Flags(_) => CTA_EXPECT_FLAGS,
            Self::Class(_) => CTA_EXPECT_CLASS,
            Self::Nat(_) => CTA_EXPECT_NAT | NLA_F_NESTED,
            Self::FunctionName(_) => CTA_EXPECT_FN,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Master(attributes)
            | Self::Tuple(attributes)
            | Self::Mask(attributes) => attributes.emit_nested(out)?,
            Self::Timeout(value) | Self::Id(value) | Self::Class(value) => {
                append_u32_be(out, *value)
            }
            Self::HelperName(name) | Self::FunctionName(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Zone(zone) => append_u16_be(out, *zone),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Nat(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackExpectationAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_EXPECT_UNSPEC => {
                validate_empty_payload(payload, "CTA_EXPECT_UNSPEC")?;
                Self::Unspecified
            }
            CTA_EXPECT_MASTER => Self::Master(
                NfNlaList::parse(payload)
                    .context("invalid CTA_EXPECT_MASTER value")?,
            ),
            CTA_EXPECT_TUPLE => Self::Tuple(
                NfNlaList::parse(payload)
                    .context("invalid CTA_EXPECT_TUPLE value")?,
            ),
            CTA_EXPECT_MASK => Self::Mask(
                NfNlaList::parse(payload)
                    .context("invalid CTA_EXPECT_MASK value")?,
            ),
            CTA_EXPECT_TIMEOUT => Self::Timeout(
                parse_u32_be(payload)
                    .context("invalid CTA_EXPECT_TIMEOUT value")?,
            ),
            CTA_EXPECT_ID => Self::Id(
                parse_u32_be(payload).context("invalid CTA_EXPECT_ID value")?,
            ),
            CTA_EXPECT_HELP_NAME => Self::HelperName(
                parse_string(payload)
                    .context("invalid CTA_EXPECT_HELP_NAME value")?,
            ),
            CTA_EXPECT_ZONE => Self::Zone(
                parse_u16_be(payload)
                    .context("invalid CTA_EXPECT_ZONE value")?,
            ),
            CTA_EXPECT_FLAGS => {
                Self::Flags(NfConntrackExpectationFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid CTA_EXPECT_FLAGS value")?,
                ))
            }
            CTA_EXPECT_CLASS => Self::Class(
                parse_u32_be(payload)
                    .context("invalid CTA_EXPECT_CLASS value")?,
            ),
            CTA_EXPECT_NAT => Self::Nat(
                NfNlaList::parse(payload)
                    .context("invalid CTA_EXPECT_NAT value")?,
            ),
            CTA_EXPECT_FN => Self::FunctionName(
                parse_string(payload).context("invalid CTA_EXPECT_FN value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Per-CPU expectation statistics attribute (`CTA_STATS_EXP_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackExpectationStatsAttribute {
    /// Unspecified attribute (`CTA_STATS_EXP_UNSPEC`).
    Unspecified,
    /// New expectations (`CTA_STATS_EXP_NEW`).
    New(u32),
    /// Created expectations (`CTA_STATS_EXP_CREATE`).
    Create(u32),
    /// Deleted expectations (`CTA_STATS_EXP_DELETE`).
    Delete(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackExpectationStatsAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_STATS_EXP_UNSPEC,
            Self::New(_) => CTA_STATS_EXP_NEW,
            Self::Create(_) => CTA_STATS_EXP_CREATE,
            Self::Delete(_) => CTA_STATS_EXP_DELETE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::New(value) | Self::Create(value) | Self::Delete(value) => {
                append_u32_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackExpectationStatsAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_STATS_EXP_UNSPEC => {
                validate_empty_payload(payload, "CTA_STATS_EXP_UNSPEC")?;
                Self::Unspecified
            }
            CTA_STATS_EXP_NEW => Self::New(
                parse_u32_be(payload)
                    .context("invalid CTA_STATS_EXP_NEW value")?,
            ),
            CTA_STATS_EXP_CREATE => Self::Create(
                parse_u32_be(payload)
                    .context("invalid CTA_STATS_EXP_CREATE value")?,
            ),
            CTA_STATS_EXP_DELETE => Self::Delete(
                parse_u32_be(payload)
                    .context("invalid CTA_STATS_EXP_DELETE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Connection tracking expectation message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfConntrackExpectationMessage {
    /// Create an expectation (`IPCTNL_MSG_EXP_NEW`).
    New(NfNlaList<NfConntrackExpectationAttribute>),
    /// Query expectations (`IPCTNL_MSG_EXP_GET`).
    Get(NfNlaList<NfConntrackExpectationAttribute>),
    /// Delete an expectation (`IPCTNL_MSG_EXP_DELETE`).
    Delete(NfNlaList<NfConntrackExpectationAttribute>),
    /// Per-CPU expectation statistics (`IPCTNL_MSG_EXP_GET_STATS_CPU`).
    GetStatsCpu(NfNlaList<NfConntrackExpectationStatsAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

/// Connection tracking expectation message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackExpectationMessageType {
    /// Create an expectation.
    New,
    /// Query expectations.
    Get,
    /// Delete an expectation.
    Delete,
    /// Per-CPU expectation statistics.
    GetStatsCpu,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfConntrackExpectationMessageType {
    fn from(value: u8) -> Self {
        match value {
            IPCTNL_MSG_EXP_NEW => Self::New,
            IPCTNL_MSG_EXP_GET => Self::Get,
            IPCTNL_MSG_EXP_DELETE => Self::Delete,
            IPCTNL_MSG_EXP_GET_STATS_CPU => Self::GetStatsCpu,
            value => Self::Other(value),
        }
    }
}

impl From<NfConntrackExpectationMessageType> for u8 {
    fn from(value: NfConntrackExpectationMessageType) -> Self {
        match value {
            NfConntrackExpectationMessageType::New => IPCTNL_MSG_EXP_NEW,
            NfConntrackExpectationMessageType::Get => IPCTNL_MSG_EXP_GET,
            NfConntrackExpectationMessageType::Delete => IPCTNL_MSG_EXP_DELETE,
            NfConntrackExpectationMessageType::GetStatsCpu => {
                IPCTNL_MSG_EXP_GET_STATS_CPU
            }
            NfConntrackExpectationMessageType::Other(value) => value,
        }
    }
}

impl NfConntrackExpectationMessage {
    /// Return the conntrack expectation message type.
    pub fn message_type(&self) -> NfConntrackExpectationMessageType {
        match self {
            Self::New(_) => NfConntrackExpectationMessageType::New,
            Self::Get(_) => NfConntrackExpectationMessageType::Get,
            Self::Delete(_) => NfConntrackExpectationMessageType::Delete,
            Self::GetStatsCpu(_) => {
                NfConntrackExpectationMessageType::GetStatsCpu
            }
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfConntrackExpectationMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::New(attributes)
            | Self::Get(attributes)
            | Self::Delete(attributes) => attributes.emit_nested(out)?,
            Self::GetStatsCpu(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfConntrackExpectationMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(
            match NfConntrackExpectationMessageType::from(message_type) {
                NfConntrackExpectationMessageType::New => {
                    Self::New(NfNlaList::parse(buf)?)
                }
                NfConntrackExpectationMessageType::Get => {
                    Self::Get(NfNlaList::parse(buf)?)
                }
                NfConntrackExpectationMessageType::Delete => {
                    Self::Delete(NfNlaList::parse(buf)?)
                }
                NfConntrackExpectationMessageType::GetStatsCpu => {
                    Self::GetStatsCpu(NfNlaList::parse(buf)?)
                }
                NfConntrackExpectationMessageType::Other(message_type) => {
                    Self::Other(NfDefaultMessage::new(
                        message_type,
                        buf.to_vec(),
                    ))
                }
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, ParseableParametrized};

    use super::{
        NfConntrackExpectationAttribute, NfConntrackExpectationFlags,
        NfConntrackExpectationMessage, NfConntrackExpectationMessageType,
        NfConntrackExpectationNatAttribute, NfConntrackExpectationNatDirection,
        NfConntrackExpectationStatsAttribute,
    };
    use crate::conntrack::{NfIpTuple, NfProtoTuple, NfProtocol, NfTuple};
    use crate::{NfNlaList, NfProtoFamily};

    fn icmp_tuple(src: &str, dst: &str) -> NfTuple {
        NfTuple::Ip(
            vec![
                NfIpTuple::SourceAddress(src.parse().unwrap()),
                NfIpTuple::DestinationAddress(dst.parse().unwrap()),
            ]
            .into(),
        )
    }

    #[test]
    fn attributes_and_messages_round_trip() {
        let _ = NfProtoFamily::Ipv4;
        let proto = NfTuple::Proto(
            vec![
                NfProtoTuple::Protocol(NfProtocol::Tcp),
                NfProtoTuple::SourcePort(1234),
                NfProtoTuple::DestinationPort(21),
            ]
            .into(),
        );
        let attributes = NfNlaList::from(vec![
            NfConntrackExpectationAttribute::Master(
                vec![icmp_tuple("192.0.2.1", "192.0.2.2")].into(),
            ),
            NfConntrackExpectationAttribute::Tuple(
                vec![icmp_tuple("192.0.2.3", "192.0.2.4"), proto].into(),
            ),
            NfConntrackExpectationAttribute::Mask(
                vec![icmp_tuple("192.0.2.3", "192.0.2.4")].into(),
            ),
            NfConntrackExpectationAttribute::Timeout(300),
            NfConntrackExpectationAttribute::Id(1),
            NfConntrackExpectationAttribute::HelperName("ftp".to_string()),
            NfConntrackExpectationAttribute::Zone(2),
            NfConntrackExpectationAttribute::Flags(
                NfConntrackExpectationFlags::Permanent
                    | NfConntrackExpectationFlags::Userspace,
            ),
            NfConntrackExpectationAttribute::Class(1),
            NfConntrackExpectationAttribute::Nat(
                vec![
                    NfConntrackExpectationNatAttribute::Direction(
                        NfConntrackExpectationNatDirection::Reply,
                    ),
                    NfConntrackExpectationNatAttribute::Tuple(
                        vec![icmp_tuple("198.51.100.1", "198.51.100.2")].into(),
                    ),
                ]
                .into(),
            ),
            NfConntrackExpectationAttribute::FunctionName(
                "expectfn".to_string(),
            ),
        ]);

        for (message_type, expected_type) in [
            (0, NfConntrackExpectationMessageType::New),
            (1, NfConntrackExpectationMessageType::Get),
            (2, NfConntrackExpectationMessageType::Delete),
        ] {
            let message = match message_type {
                0 => NfConntrackExpectationMessage::New(attributes.clone()),
                1 => NfConntrackExpectationMessage::Get(attributes.clone()),
                _ => NfConntrackExpectationMessage::Delete(attributes.clone()),
            };
            assert_eq!(message.message_type(), expected_type);

            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            let parsed = NfConntrackExpectationMessage::parse_with_param(
                &raw,
                message_type,
            )
            .unwrap();
            assert_eq!(parsed, message);
        }

        let stats = NfNlaList::from(vec![
            NfConntrackExpectationStatsAttribute::New(1),
            NfConntrackExpectationStatsAttribute::Create(2),
            NfConntrackExpectationStatsAttribute::Delete(3),
        ]);
        let message = NfConntrackExpectationMessage::GetStatsCpu(stats);
        let mut raw = Vec::new();
        message.emit(&mut raw).unwrap();
        assert_eq!(
            NfConntrackExpectationMessage::parse_with_param(&raw, 3).unwrap(),
            message
        );
    }
}
