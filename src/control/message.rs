// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, Emitable,
    ErrorContext, Nla, NlaBuffer, Parseable, ParseableParametrized,
};

use crate::nlas::{parse_all_nlas, validate_fixed_payload_len};
use crate::NfDefaultMessage;
use netlink_packet_core::EncodeError;

/// nfnetlink control (`NFNL_SUBSYS_NONE`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfControlMessage {
    /// Begin a netfilter batch (`NFNL_MSG_BATCH_BEGIN`).
    BatchBegin(Vec<NfBatchAttribute>),
    /// End a netfilter batch (`NFNL_MSG_BATCH_END`).
    BatchEnd,
    /// A control message whose type is unknown to this crate.
    Other(NfDefaultMessage),
}

// Defined in Linux kernel: include/uapi/linux/netfilter/nfnetlink.h
const NFNL_MSG_BATCH_BEGIN: u8 = 16;
const NFNL_MSG_BATCH_END: u8 = 17;
const NFNL_BATCH_UNSPEC: u16 = 0;
const NFNL_BATCH_GENID: u16 = 1;

/// nfnetlink batch attribute (`NFNL_BATCH_*`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfBatchAttribute {
    /// Unspecified attribute (`NFNL_BATCH_UNSPEC`).
    Unspecified,
    /// Generation ID for this changeset (`NFNL_BATCH_GENID`).
    GenId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfBatchAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFNL_BATCH_UNSPEC,
            Self::GenId(_) => NFNL_BATCH_GENID,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::GenId(value) => append_u32_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfBatchAttribute {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFNL_BATCH_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "NFNL_BATCH_UNSPEC")?;
                Self::Unspecified
            }
            NFNL_BATCH_GENID => Self::GenId(
                parse_u32_be(payload)
                    .context("invalid NFNL_BATCH_GENID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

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
            Self::BatchBegin(_) => NfControlMessageType::BatchBegin,
            Self::BatchEnd => NfControlMessageType::BatchEnd,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfControlMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::BatchBegin(attributes) => {
                attributes.as_slice().emit_nested(out)?
            }
            Self::BatchEnd => {}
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
            NfControlMessageType::BatchBegin => {
                let attributes = parse_all_nlas(buf, |nla_buf| {
                    NfBatchAttribute::parse(&nla_buf)
                })?;
                Self::BatchBegin(attributes)
            }
            NfControlMessageType::BatchEnd => {
                validate_fixed_payload_len(buf, 0, "NFNL_MSG_BATCH_END")?;
                Self::BatchEnd
            }
            NfControlMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_payloads_on_empty_wire_attributes_and_messages() {
        let raw = [0x05, 0x00, 0x00, 0x00, 0xaa, 0x00, 0x00, 0x00];
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(NfBatchAttribute::parse(&buf).is_err());

        let error =
            NfControlMessage::parse_with_param(&[0xaa], 17).unwrap_err();
        assert!(error.is_invalid_length());
    }
}
