// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use crate::conntrack::attributes::NfConntrackAttribute;
use crate::nlas::parse_all_nlas;
use crate::NfDefaultMessage;
use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    DecodeError, Emitable, Parseable, ParseableParametrized,
};

/// Connection tracking (`NFNL_SUBSYS_CTNETLINK`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfConntrackMessage {
    /// Create or update a connection tracking entry.
    New(Vec<NfConntrackAttribute>),
    /// Query connection tracking entries.
    Get(Vec<NfConntrackAttribute>),
    /// Delete a connection tracking entry.
    Delete(Vec<NfConntrackAttribute>),
    /// A conntrack message whose type is unknown to this crate.
    Other(NfDefaultMessage),
}

const IPCTNL_MSG_CT_NEW: u8 = 0;
const IPCTNL_MSG_CT_GET: u8 = 1;
const IPCTNL_MSG_CT_DELETE: u8 = 2;

/// Connection tracking message type (`IPCTNL_MSG_CT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackMessageType {
    /// Create or update a connection tracking entry.
    New,
    /// Query connection tracking entries.
    Get,
    /// Delete a connection tracking entry.
    Delete,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfConntrackMessageType {
    fn from(value: u8) -> Self {
        match value {
            IPCTNL_MSG_CT_NEW => Self::New,
            IPCTNL_MSG_CT_GET => Self::Get,
            IPCTNL_MSG_CT_DELETE => Self::Delete,
            v => Self::Other(v),
        }
    }
}

impl From<NfConntrackMessageType> for u8 {
    fn from(value: NfConntrackMessageType) -> Self {
        match value {
            NfConntrackMessageType::New => IPCTNL_MSG_CT_NEW,
            NfConntrackMessageType::Get => IPCTNL_MSG_CT_GET,
            NfConntrackMessageType::Delete => IPCTNL_MSG_CT_DELETE,
            NfConntrackMessageType::Other(v) => v,
        }
    }
}

impl NfConntrackMessage {
    /// Return the connection tracking message type.
    pub fn message_type(&self) -> NfConntrackMessageType {
        match self {
            NfConntrackMessage::New(_) => NfConntrackMessageType::New,
            NfConntrackMessage::Get(_) => NfConntrackMessageType::Get,
            NfConntrackMessage::Delete(_) => NfConntrackMessageType::Delete,
            NfConntrackMessage::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfConntrackMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfConntrackMessage::New(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfConntrackMessage::Get(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfConntrackMessage::Delete(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            NfConntrackMessage::Other(message) => message.emit_nested(out)?,
        };
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfConntrackMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfConntrackMessageType::from(message_type) {
            NfConntrackMessageType::New => {
                let attributes = parse_all_nlas(buf, |nla_buf| {
                    NfConntrackAttribute::parse(&nla_buf)
                })?;
                NfConntrackMessage::New(attributes)
            }
            NfConntrackMessageType::Get => {
                let attributes = parse_all_nlas(buf, |nla_buf| {
                    NfConntrackAttribute::parse(&nla_buf)
                })?;
                NfConntrackMessage::Get(attributes)
            }
            NfConntrackMessageType::Delete => {
                let nlas = parse_all_nlas(buf, |nla_buf| {
                    NfConntrackAttribute::parse(&nla_buf)
                })?;
                NfConntrackMessage::Delete(nlas)
            }
            NfConntrackMessageType::Other(message_type) => {
                NfConntrackMessage::Other(NfDefaultMessage::new(
                    message_type,
                    buf.to_vec(),
                ))
            }
        })
    }
}
