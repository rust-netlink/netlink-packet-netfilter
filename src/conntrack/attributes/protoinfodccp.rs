// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u64_be, parse_u64_be, parse_u8, DecodeError, DecodeErrorKind,
    DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::conntrack::attributes::{
    dccp_role::NfDccpRole, dccp_state::NfDccpState,
};
use netlink_packet_core::{append_bytes, EncodeError};

const CTA_PROTOINFO_DCCP_UNSPEC: u16 = 0;
const CTA_PROTOINFO_DCCP_STATE: u16 = 1;
const CTA_PROTOINFO_DCCP_ROLE: u16 = 2;
const CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ: u16 = 3;
const CTA_PROTOINFO_DCCP_PAD: u16 = 4;

/// DCCP connection tracking information (`CTA_PROTOINFO_DCCP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoInfoDccp {
    /// Unspecified attribute (`CTA_PROTOINFO_DCCP_UNSPEC`).
    Unspecified,
    /// DCCP connection state (`CTA_PROTOINFO_DCCP_STATE`).
    State(NfDccpState),
    /// Original-direction role (`CTA_PROTOINFO_DCCP_ROLE`).
    Role(NfDccpRole),
    /// Handshake sequence number (`CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ`).
    HandshakeSequence(u64),
    /// Alignment padding (`CTA_PROTOINFO_DCCP_PAD`).
    Padding(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfProtoInfoDccp {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_PROTOINFO_DCCP_UNSPEC,
            Self::State(_) => CTA_PROTOINFO_DCCP_STATE,
            Self::Role(_) => CTA_PROTOINFO_DCCP_ROLE,
            Self::HandshakeSequence(_) => CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ,
            Self::Padding(_) => CTA_PROTOINFO_DCCP_PAD,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::State(state) => out.push((*state).into()),
            Self::Role(role) => out.push((*role).into()),
            Self::HandshakeSequence(sequence) => append_u64_be(out, *sequence),
            Self::Padding(padding) => append_bytes(out, padding),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfProtoInfoDccp {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_PROTOINFO_DCCP_UNSPEC if payload.is_empty() => {
                Self::Unspecified
            }
            CTA_PROTOINFO_DCCP_UNSPEC => {
                return Err(DecodeError::new(
                    DecodeErrorKind::InvalidLength,
                    "CTA_PROTOINFO_DCCP_UNSPEC must be empty",
                ));
            }
            CTA_PROTOINFO_DCCP_STATE => Self::State(
                parse_u8(payload)
                    .context("invalid CTA_PROTOINFO_DCCP_STATE value")?
                    .into(),
            ),
            CTA_PROTOINFO_DCCP_ROLE => Self::Role(
                parse_u8(payload)
                    .context("invalid CTA_PROTOINFO_DCCP_ROLE value")?
                    .into(),
            ),
            CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ => {
                Self::HandshakeSequence(parse_u64_be(payload).context(
                    "invalid CTA_PROTOINFO_DCCP_HANDSHAKE_SEQ value",
                )?)
            }
            CTA_PROTOINFO_DCCP_PAD => Self::Padding(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
