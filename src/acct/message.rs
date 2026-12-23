// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, append_u64_be, parse_string, parse_u32_be,
    parse_u64_be, DecodeError, DefaultNla, Emitable, ErrorContext as _, Nla,
    NlaBuffer, Parseable, ParseableParametrized, NLA_F_NESTED,
};

use crate::nlas::validate_empty_payload;
use crate::{NfDefaultMessage, NfNlaList};
use netlink_packet_core::EncodeError;

const NFNL_MSG_ACCT_NEW: u8 = 0;
const NFNL_MSG_ACCT_GET: u8 = 1;
const NFNL_MSG_ACCT_GET_CTRZERO: u8 = 2;
const NFNL_MSG_ACCT_DEL: u8 = 3;
const NFNL_MSG_ACCT_OVERQUOTA: u8 = 4;

const NFACCT_UNSPEC: u16 = 0;
const NFACCT_NAME: u16 = 1;
const NFACCT_PKTS: u16 = 2;
const NFACCT_BYTES: u16 = 3;
const NFACCT_USE: u16 = 4;
const NFACCT_FLAGS: u16 = 5;
const NFACCT_QUOTA: u16 = 6;
const NFACCT_FILTER: u16 = 7;

const NFACCT_FILTER_UNSPEC: u16 = 0;
const NFACCT_FILTER_MASK: u16 = 1;
const NFACCT_FILTER_VALUE: u16 = 2;

const NFACCT_F_QUOTA_PKTS: u32 = 1 << 0;
const NFACCT_F_QUOTA_BYTES: u32 = 1 << 1;
const NFACCT_F_OVERQUOTA: u32 = 1 << 2;

bitflags! {
    /// Flags of a netfilter accounting object (`enum nfnl_acct_flags`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfAcctFlags: u32 {
        /// Apply a packet quota (`NFACCT_F_QUOTA_PKTS`).
        const QuotaPackets = NFACCT_F_QUOTA_PKTS;
        /// Apply a byte quota (`NFACCT_F_QUOTA_BYTES`).
        const QuotaBytes = NFACCT_F_QUOTA_BYTES;
        /// The object is over quota (`NFACCT_F_OVERQUOTA`).
        const OverQuota = NFACCT_F_OVERQUOTA;
        const _ = !0;
    }
}

/// Attribute of a netfilter accounting object (`NFACCT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfAcctAttribute {
    /// Unspecified attribute (`NFACCT_UNSPEC`).
    Unspecified,
    /// Accounting object name (`NFACCT_NAME`).
    Name(String),
    /// Packet counter (`NFACCT_PKTS`).
    Packets(u64),
    /// Byte counter (`NFACCT_BYTES`).
    Bytes(u64),
    /// Reference count (`NFACCT_USE`).
    Use(u32),
    /// Accounting flags (`NFACCT_FLAGS`).
    Flags(NfAcctFlags),
    /// Quota value (`NFACCT_QUOTA`).
    Quota(u64),
    /// Dump filter (`NFACCT_FILTER`).
    Filter(NfNlaList<NfAcctFilterAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfAcctAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFACCT_UNSPEC,
            Self::Name(_) => NFACCT_NAME,
            Self::Packets(_) => NFACCT_PKTS,
            Self::Bytes(_) => NFACCT_BYTES,
            Self::Use(_) => NFACCT_USE,
            Self::Flags(_) => NFACCT_FLAGS,
            Self::Quota(_) => NFACCT_QUOTA,
            Self::Filter(_) => NFACCT_FILTER | NLA_F_NESTED,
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
            Self::Packets(value) | Self::Bytes(value) | Self::Quota(value) => {
                append_u64_be(out, *value)
            }
            Self::Use(value) => append_u32_be(out, *value),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Filter(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfAcctAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFACCT_UNSPEC => {
                validate_empty_payload(payload, "NFACCT_UNSPEC")?;
                Self::Unspecified
            }
            NFACCT_NAME => Self::Name(
                parse_string(payload).context("invalid NFACCT_NAME value")?,
            ),
            NFACCT_PKTS => Self::Packets(
                parse_u64_be(payload).context("invalid NFACCT_PKTS value")?,
            ),
            NFACCT_BYTES => Self::Bytes(
                parse_u64_be(payload).context("invalid NFACCT_BYTES value")?,
            ),
            NFACCT_USE => Self::Use(
                parse_u32_be(payload).context("invalid NFACCT_USE value")?,
            ),
            NFACCT_FLAGS => Self::Flags(NfAcctFlags::from_bits_retain(
                parse_u32_be(payload).context("invalid NFACCT_FLAGS value")?,
            )),
            NFACCT_QUOTA => Self::Quota(
                parse_u64_be(payload).context("invalid NFACCT_QUOTA value")?,
            ),
            NFACCT_FILTER => Self::Filter(
                NfNlaList::parse(payload)
                    .context("invalid NFACCT_FILTER value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an accounting dump filter (`NFACCT_FILTER_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfAcctFilterAttribute {
    /// Unspecified attribute (`NFACCT_FILTER_UNSPEC`).
    Unspecified,
    /// Filter mask (`NFACCT_FILTER_MASK`).
    Mask(u32),
    /// Filter value (`NFACCT_FILTER_VALUE`).
    Value(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfAcctFilterAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFACCT_FILTER_UNSPEC,
            Self::Mask(_) => NFACCT_FILTER_MASK,
            Self::Value(_) => NFACCT_FILTER_VALUE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Mask(value) | Self::Value(value) => {
                append_u32_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfAcctFilterAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFACCT_FILTER_UNSPEC => {
                validate_empty_payload(payload, "NFACCT_FILTER_UNSPEC")?;
                Self::Unspecified
            }
            NFACCT_FILTER_MASK => Self::Mask(
                parse_u32_be(payload)
                    .context("invalid NFACCT_FILTER_MASK value")?,
            ),
            NFACCT_FILTER_VALUE => Self::Value(
                parse_u32_be(payload)
                    .context("invalid NFACCT_FILTER_VALUE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Netfilter accounting (`NFNL_SUBSYS_ACCT`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfAcctMessage {
    /// Create or update an accounting object (`NFNL_MSG_ACCT_NEW`).
    New(NfNlaList<NfAcctAttribute>),
    /// Query accounting objects (`NFNL_MSG_ACCT_GET`).
    Get(NfNlaList<NfAcctAttribute>),
    /// Query and zero accounting counters (`NFNL_MSG_ACCT_GET_CTRZERO`).
    GetCounterZero(NfNlaList<NfAcctAttribute>),
    /// Delete an accounting object (`NFNL_MSG_ACCT_DEL`).
    Delete(NfNlaList<NfAcctAttribute>),
    /// Over-quota notification (`NFNL_MSG_ACCT_OVERQUOTA`).
    OverQuota(NfNlaList<NfAcctAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

/// Netfilter accounting message type (`enum nfnl_acct_msg_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfAcctMessageType {
    /// Create or update an accounting object.
    New,
    /// Query accounting objects.
    Get,
    /// Query and zero accounting counters.
    GetCounterZero,
    /// Delete an accounting object.
    Delete,
    /// Over-quota notification.
    OverQuota,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfAcctMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFNL_MSG_ACCT_NEW => Self::New,
            NFNL_MSG_ACCT_GET => Self::Get,
            NFNL_MSG_ACCT_GET_CTRZERO => Self::GetCounterZero,
            NFNL_MSG_ACCT_DEL => Self::Delete,
            NFNL_MSG_ACCT_OVERQUOTA => Self::OverQuota,
            value => Self::Other(value),
        }
    }
}

impl From<NfAcctMessageType> for u8 {
    fn from(value: NfAcctMessageType) -> Self {
        match value {
            NfAcctMessageType::New => NFNL_MSG_ACCT_NEW,
            NfAcctMessageType::Get => NFNL_MSG_ACCT_GET,
            NfAcctMessageType::GetCounterZero => NFNL_MSG_ACCT_GET_CTRZERO,
            NfAcctMessageType::Delete => NFNL_MSG_ACCT_DEL,
            NfAcctMessageType::OverQuota => NFNL_MSG_ACCT_OVERQUOTA,
            NfAcctMessageType::Other(value) => value,
        }
    }
}

impl NfAcctMessage {
    /// Return the accounting message type.
    pub fn message_type(&self) -> NfAcctMessageType {
        match self {
            Self::New(_) => NfAcctMessageType::New,
            Self::Get(_) => NfAcctMessageType::Get,
            Self::GetCounterZero(_) => NfAcctMessageType::GetCounterZero,
            Self::Delete(_) => NfAcctMessageType::Delete,
            Self::OverQuota(_) => NfAcctMessageType::OverQuota,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfAcctMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::New(attributes)
            | Self::Get(attributes)
            | Self::GetCounterZero(attributes)
            | Self::Delete(attributes)
            | Self::OverQuota(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfAcctMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfAcctMessageType::from(message_type) {
            NfAcctMessageType::New => Self::New(NfNlaList::parse(buf)?),
            NfAcctMessageType::Get => Self::Get(NfNlaList::parse(buf)?),
            NfAcctMessageType::GetCounterZero => {
                Self::GetCounterZero(NfNlaList::parse(buf)?)
            }
            NfAcctMessageType::Delete => Self::Delete(NfNlaList::parse(buf)?),
            NfAcctMessageType::OverQuota => {
                Self::OverQuota(NfNlaList::parse(buf)?)
            }
            NfAcctMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, ParseableParametrized};

    use super::{
        NfAcctAttribute, NfAcctFilterAttribute, NfAcctFlags, NfAcctMessage,
        NfAcctMessageType,
    };
    use crate::NfNlaList;

    #[test]
    fn attributes_and_messages_round_trip() {
        let attributes = NfNlaList::from(vec![
            NfAcctAttribute::Name("quota".to_string()),
            NfAcctAttribute::Packets(10),
            NfAcctAttribute::Bytes(1024),
            NfAcctAttribute::Use(1),
            NfAcctAttribute::Flags(
                NfAcctFlags::QuotaBytes | NfAcctFlags::OverQuota,
            ),
            NfAcctAttribute::Quota(2048),
            NfAcctAttribute::Filter(
                vec![
                    NfAcctFilterAttribute::Mask(NfAcctFlags::QuotaBytes.bits()),
                    NfAcctFilterAttribute::Value(NfAcctFlags::OverQuota.bits()),
                ]
                .into(),
            ),
        ]);

        for (message_type, expected_type) in [
            (0, NfAcctMessageType::New),
            (1, NfAcctMessageType::Get),
            (2, NfAcctMessageType::GetCounterZero),
            (3, NfAcctMessageType::Delete),
            (4, NfAcctMessageType::OverQuota),
        ] {
            let message = match message_type {
                0 => NfAcctMessage::New(attributes.clone()),
                1 => NfAcctMessage::Get(attributes.clone()),
                2 => NfAcctMessage::GetCounterZero(attributes.clone()),
                3 => NfAcctMessage::Delete(attributes.clone()),
                _ => NfAcctMessage::OverQuota(attributes.clone()),
            };
            assert_eq!(message.message_type(), expected_type);

            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            let parsed =
                NfAcctMessage::parse_with_param(&raw, message_type).unwrap();
            assert_eq!(parsed, message);
        }
    }
}
