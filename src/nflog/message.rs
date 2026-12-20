// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    DecodeError, Emitable, Parseable, ParseableParametrized,
};

use crate::nflog::{NfConfigNla, NfPacketNla};
use crate::nlas::parse_all_nlas;
use crate::{NfDefaultMessage, NfProtoFamily};
use netlink_packet_core::EncodeError;

/// NFLOG (`NFNL_SUBSYS_ULOG`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfUlogMessage {
    /// NFLOG configuration message (`NFULNL_MSG_CONFIG`).
    Config(Vec<NfConfigNla>),
    /// Logged packet message (`NFULNL_MSG_PACKET`).
    Packet(Vec<NfPacketNla>),
    /// A Ulog message whose type is unknown to this crate.
    Other(NfDefaultMessage),
}

const NFULNL_MSG_CONFIG: u8 = libc::NFULNL_MSG_CONFIG as u8;
const NFULNL_MSG_PACKET: u8 = libc::NFULNL_MSG_PACKET as u8;

/// NFLOG message type (`NFULNL_MSG_*`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfUlogMessageType {
    /// Configuration message (`NFULNL_MSG_CONFIG`).
    Config,
    /// Logged packet message (`NFULNL_MSG_PACKET`).
    Packet,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfUlogMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFULNL_MSG_CONFIG => Self::Config,
            NFULNL_MSG_PACKET => Self::Packet,
            v => Self::Other(v),
        }
    }
}

impl From<NfUlogMessageType> for u8 {
    fn from(value: NfUlogMessageType) -> Self {
        match value {
            NfUlogMessageType::Config => NFULNL_MSG_CONFIG,
            NfUlogMessageType::Packet => NFULNL_MSG_PACKET,
            NfUlogMessageType::Other(v) => v,
        }
    }
}

impl NfUlogMessage {
    /// Return the NFLOG message type.
    pub fn message_type(&self) -> NfUlogMessageType {
        match self {
            NfUlogMessage::Config(_) => NfUlogMessageType::Config,
            NfUlogMessage::Packet(_) => NfUlogMessageType::Packet,
            NfUlogMessage::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfUlogMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfUlogMessage::Config(nlas) => nlas.as_slice().emit_nested(out)?,
            NfUlogMessage::Packet(nlas) => nlas.as_slice().emit_nested(out)?,
            NfUlogMessage::Other(message) => message.emit_nested(out)?,
        };
        Ok(())
    }
}

impl NfUlogMessage {
    pub(crate) fn parse_with_family(
        buf: &[u8],
        message_type: u8,
        family: NfProtoFamily,
    ) -> Result<Self, DecodeError> {
        Ok(match NfUlogMessageType::from(message_type) {
            NfUlogMessageType::Config => {
                let nlas = parse_all_nlas(buf, |nla_buf| {
                    NfConfigNla::parse(&nla_buf)
                })?;
                NfUlogMessage::Config(nlas)
            }
            NfUlogMessageType::Packet => {
                let nlas = parse_all_nlas(buf, |nla_buf| {
                    NfPacketNla::parse_with_family(&nla_buf, family)
                })?;
                NfUlogMessage::Packet(nlas)
            }
            NfUlogMessageType::Other(message_type) => NfUlogMessage::Other(
                NfDefaultMessage::new(message_type, buf.to_vec()),
            ),
        })
    }
}

impl ParseableParametrized<[u8], u8> for NfUlogMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_family(buf, message_type, NfProtoFamily::Unspec)
    }
}
