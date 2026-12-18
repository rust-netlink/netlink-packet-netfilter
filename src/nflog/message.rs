// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    DecodeError, Emitable, Parseable, ParseableParametrized,
};

use crate::nflog::{NfConfigNla, NfPacketNla};
use crate::nlas::parse_all_nlas;
use crate::NfDefaultMessage;
use netlink_packet_core::EncodeError;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfULogMessage {
    Config(Vec<NfConfigNla>),
    Packet(Vec<NfPacketNla>),
    /// A ULog message whose type is unknown to this crate.
    Other(NfDefaultMessage),
}

const NFULNL_MSG_CONFIG: u8 = libc::NFULNL_MSG_CONFIG as u8;
const NFULNL_MSG_PACKET: u8 = libc::NFULNL_MSG_PACKET as u8;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfULogMessageType {
    Config,
    Packet,
    Other(u8),
}

impl From<u8> for NfULogMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFULNL_MSG_CONFIG => Self::Config,
            NFULNL_MSG_PACKET => Self::Packet,
            v => Self::Other(v),
        }
    }
}

impl From<NfULogMessageType> for u8 {
    fn from(value: NfULogMessageType) -> Self {
        match value {
            NfULogMessageType::Config => NFULNL_MSG_CONFIG,
            NfULogMessageType::Packet => NFULNL_MSG_PACKET,
            NfULogMessageType::Other(v) => v,
        }
    }
}

impl NfULogMessage {
    pub fn message_type(&self) -> NfULogMessageType {
        match self {
            NfULogMessage::Config(_) => NfULogMessageType::Config,
            NfULogMessage::Packet(_) => NfULogMessageType::Packet,
            NfULogMessage::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfULogMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfULogMessage::Config(nlas) => nlas.as_slice().emit_nested(out)?,
            NfULogMessage::Packet(nlas) => nlas.as_slice().emit_nested(out)?,
            NfULogMessage::Other(message) => message.emit_nested(out)?,
        };
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfULogMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfULogMessageType::from(message_type) {
            NfULogMessageType::Config => {
                let nlas = parse_all_nlas(buf, |nla_buf| {
                    NfConfigNla::parse(&nla_buf)
                })?;
                NfULogMessage::Config(nlas)
            }
            NfULogMessageType::Packet => {
                let nlas = parse_all_nlas(buf, |nla_buf| {
                    NfPacketNla::parse(&nla_buf)
                })?;
                NfULogMessage::Packet(nlas)
            }
            NfULogMessageType::Other(message_type) => NfULogMessage::Other(
                NfDefaultMessage::new(message_type, buf.to_vec()),
            ),
        })
    }
}
