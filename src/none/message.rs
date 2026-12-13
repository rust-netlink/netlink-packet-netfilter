// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{DecodeError, Emitable, ParseableParametrized};

use crate::NfDefaultMessage;
use netlink_packet_core::EncodeError;

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum ControlMessage {
    BatchBegin,
    BatchEnd,
    /// A control message whose type is unknown to this crate.
    Other(NfDefaultMessage),
}

// Defined in Linux kernel: include/uapi/linux/netfilter/nfnetlink.h
const NFNL_MSG_BATCH_BEGIN: u8 = 16;
const NFNL_MSG_BATCH_END: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ControlMessageType {
    BatchBegin,
    BatchEnd,
    Other(u8),
}

impl From<u8> for ControlMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFNL_MSG_BATCH_BEGIN => Self::BatchBegin,
            NFNL_MSG_BATCH_END => Self::BatchEnd,
            v => Self::Other(v),
        }
    }
}

impl From<ControlMessageType> for u8 {
    fn from(value: ControlMessageType) -> Self {
        match value {
            ControlMessageType::BatchBegin => NFNL_MSG_BATCH_BEGIN,
            ControlMessageType::BatchEnd => NFNL_MSG_BATCH_END,
            ControlMessageType::Other(v) => v,
        }
    }
}

impl ControlMessage {
    pub fn message_type(&self) -> ControlMessageType {
        match self {
            Self::BatchBegin => ControlMessageType::BatchBegin,
            Self::BatchEnd => ControlMessageType::BatchEnd,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for ControlMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::BatchBegin | Self::BatchEnd => {}
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for ControlMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match ControlMessageType::from(message_type) {
            ControlMessageType::BatchBegin => Self::BatchBegin,
            ControlMessageType::BatchEnd => Self::BatchEnd,
            ControlMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}
