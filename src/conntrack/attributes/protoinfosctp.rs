// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, parse_u8, DecodeError, DecodeErrorKind,
    DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::conntrack::attributes::sctp_state::NfSctpState;
use netlink_packet_core::EncodeError;

const CTA_PROTOINFO_SCTP_UNSPEC: u16 = 0;
const CTA_PROTOINFO_SCTP_STATE: u16 = 1;
const CTA_PROTOINFO_SCTP_VTAG_ORIGINAL: u16 = 2;
const CTA_PROTOINFO_SCTP_VTAG_REPLY: u16 = 3;

/// SCTP connection tracking information (`CTA_PROTOINFO_SCTP_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoInfoSctp {
    /// Unspecified attribute (`CTA_PROTOINFO_SCTP_UNSPEC`).
    Unspecified,
    /// SCTP connection state (`CTA_PROTOINFO_SCTP_STATE`).
    State(NfSctpState),
    /// Original-direction verification tag
    /// (`CTA_PROTOINFO_SCTP_VTAG_ORIGINAL`).
    OriginalVerificationTag(u32),
    /// Reply-direction verification tag
    /// (`CTA_PROTOINFO_SCTP_VTAG_REPLY`).
    ReplyVerificationTag(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfProtoInfoSctp {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_PROTOINFO_SCTP_UNSPEC,
            Self::State(_) => CTA_PROTOINFO_SCTP_STATE,
            Self::OriginalVerificationTag(_) => {
                CTA_PROTOINFO_SCTP_VTAG_ORIGINAL
            }
            Self::ReplyVerificationTag(_) => CTA_PROTOINFO_SCTP_VTAG_REPLY,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::State(state) => out.push((*state).into()),
            Self::OriginalVerificationTag(tag)
            | Self::ReplyVerificationTag(tag) => append_u32_be(out, *tag),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfProtoInfoSctp {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_PROTOINFO_SCTP_UNSPEC if payload.is_empty() => {
                Self::Unspecified
            }
            CTA_PROTOINFO_SCTP_UNSPEC => {
                return Err(DecodeError::new(
                    DecodeErrorKind::InvalidLength,
                    "CTA_PROTOINFO_SCTP_UNSPEC must be empty",
                ));
            }
            CTA_PROTOINFO_SCTP_STATE => Self::State(
                parse_u8(payload)
                    .context("invalid CTA_PROTOINFO_SCTP_STATE value")?
                    .into(),
            ),
            CTA_PROTOINFO_SCTP_VTAG_ORIGINAL => {
                Self::OriginalVerificationTag(parse_u32_be(payload).context(
                    "invalid CTA_PROTOINFO_SCTP_VTAG_ORIGINAL value",
                )?)
            }
            CTA_PROTOINFO_SCTP_VTAG_REPLY => Self::ReplyVerificationTag(
                parse_u32_be(payload)
                    .context("invalid CTA_PROTOINFO_SCTP_VTAG_REPLY value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
