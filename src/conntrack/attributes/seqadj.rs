// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_SEQADJ_UNSPEC: u16 = 0;
const CTA_SEQADJ_CORRECTION_POS: u16 = 1;
const CTA_SEQADJ_OFFSET_BEFORE: u16 = 2;
const CTA_SEQADJ_OFFSET_AFTER: u16 = 3;

/// Connection tracking sequence adjustment attribute (`ctattr_seqadj`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackSequenceAdjustAttribute {
    /// Unspecified attribute (`CTA_SEQADJ_UNSPEC`).
    Unspecified,
    /// Position of the last sequence number modification
    /// (`CTA_SEQADJ_CORRECTION_POS`).
    CorrectionPosition(u32),
    /// Sequence number offset before the modification
    /// (`CTA_SEQADJ_OFFSET_BEFORE`).
    OffsetBefore(i32),
    /// Sequence number offset after the modification
    /// (`CTA_SEQADJ_OFFSET_AFTER`).
    OffsetAfter(i32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackSequenceAdjustAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_SEQADJ_UNSPEC,
            Self::CorrectionPosition(_) => CTA_SEQADJ_CORRECTION_POS,
            Self::OffsetBefore(_) => CTA_SEQADJ_OFFSET_BEFORE,
            Self::OffsetAfter(_) => CTA_SEQADJ_OFFSET_AFTER,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::CorrectionPosition(value) => append_u32_be(out, *value),
            Self::OffsetBefore(value) | Self::OffsetAfter(value) => {
                append_u32_be(out, *value as u32)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackSequenceAdjustAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_SEQADJ_UNSPEC => {
                validate_empty_payload(payload, "CTA_SEQADJ_UNSPEC")?;
                Self::Unspecified
            }
            CTA_SEQADJ_CORRECTION_POS => Self::CorrectionPosition(
                parse_u32_be(payload)
                    .context("invalid CTA_SEQADJ_CORRECTION_POS value")?,
            ),
            CTA_SEQADJ_OFFSET_BEFORE => Self::OffsetBefore(
                parse_u32_be(payload)
                    .context("invalid CTA_SEQADJ_OFFSET_BEFORE value")?
                    as i32,
            ),
            CTA_SEQADJ_OFFSET_AFTER => Self::OffsetAfter(
                parse_u32_be(payload)
                    .context("invalid CTA_SEQADJ_OFFSET_AFTER value")?
                    as i32,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
