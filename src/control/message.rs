// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{DecodeError, Emitable, ParseableParametrized};

use crate::NfDefaultMessage;
use netlink_packet_core::EncodeError;

/// nfnetlink control (`NFNL_SUBSYS_NONE`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfControlMessage {
    /// Begin a netfilter batch (`NFNL_MSG_BATCH_BEGIN`).
    BatchBegin,
    /// End a netfilter batch (`NFNL_MSG_BATCH_END`).
    BatchEnd,
    /// A control message whose type is unknown to this crate.
    Other(NfDefaultMessage),
}

// Defined in Linux kernel: include/uapi/linux/netfilter/nfnetlink.h
const NFNL_MSG_BATCH_BEGIN: u8 = 16;
const NFNL_MSG_BATCH_END: u8 = 17;

/// nfnetlink control message type (`NFNL_MSG_BATCH_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfControlMessageType {
    /// Begin a netfilter batch (`NFNL_MSG_BATCH_BEGIN`).
    BatchBegin,
    /// End a netfilter batch (`NFNL_MSG_BATCH_END`).
    BatchEnd,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfControlMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFNL_MSG_BATCH_BEGIN => Self::BatchBegin,
            NFNL_MSG_BATCH_END => Self::BatchEnd,
            v => Self::Other(v),
        }
    }
}

impl From<NfControlMessageType> for u8 {
    fn from(value: NfControlMessageType) -> Self {
        match value {
            NfControlMessageType::BatchBegin => NFNL_MSG_BATCH_BEGIN,
            NfControlMessageType::BatchEnd => NFNL_MSG_BATCH_END,
            NfControlMessageType::Other(v) => v,
        }
    }
}

impl NfControlMessage {
    /// Return the control message type.
    pub fn message_type(&self) -> NfControlMessageType {
        match self {
            Self::BatchBegin => NfControlMessageType::BatchBegin,
            Self::BatchEnd => NfControlMessageType::BatchEnd,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfControlMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::BatchBegin | Self::BatchEnd => {}
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfControlMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfControlMessageType::from(message_type) {
            NfControlMessageType::BatchBegin => Self::BatchBegin,
            NfControlMessageType::BatchEnd => Self::BatchEnd,
            NfControlMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}
