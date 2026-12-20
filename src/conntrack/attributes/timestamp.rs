// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u64_be, parse_u64_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_TIMESTAMP_UNSPEC: u16 = 0;
const CTA_TIMESTAMP_START: u16 = 1;
const CTA_TIMESTAMP_STOP: u16 = 2;

/// Connection tracking timestamp attribute (`ctattr_tstamp`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackTimestampAttribute {
    /// Unspecified attribute (`CTA_TIMESTAMP_UNSPEC`).
    Unspecified,
    /// Start timestamp in nanoseconds (`CTA_TIMESTAMP_START`).
    Start(u64),
    /// Stop timestamp in nanoseconds (`CTA_TIMESTAMP_STOP`).
    Stop(u64),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackTimestampAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_TIMESTAMP_UNSPEC,
            Self::Start(_) => CTA_TIMESTAMP_START,
            Self::Stop(_) => CTA_TIMESTAMP_STOP,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Start(value) | Self::Stop(value) => {
                append_u64_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackTimestampAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_TIMESTAMP_UNSPEC => {
                validate_empty_payload(payload, "CTA_TIMESTAMP_UNSPEC")?;
                Self::Unspecified
            }
            CTA_TIMESTAMP_START => Self::Start(
                parse_u64_be(payload)
                    .context("invalid CTA_TIMESTAMP_START value")?,
            ),
            CTA_TIMESTAMP_STOP => Self::Stop(
                parse_u64_be(payload)
                    .context("invalid CTA_TIMESTAMP_STOP value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
