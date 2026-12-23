// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u64_be, parse_u32_be, parse_u64_be, DecodeError,
    DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_COUNTERS_UNSPEC: u16 = 0;
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;
const CTA_COUNTERS32_PACKETS: u16 = 3;
const CTA_COUNTERS32_BYTES: u16 = 4;

/// Connection tracking counter attribute (`ctattr_counters`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackCounterAttribute {
    /// Unspecified attribute (`CTA_COUNTERS_UNSPEC`).
    Unspecified,
    /// 64-bit packet counter (`CTA_COUNTERS_PACKETS`).
    Packets(u64),
    /// 64-bit byte counter (`CTA_COUNTERS_BYTES`).
    Bytes(u64),
    /// Obsolete 32-bit packet counter (`CTA_COUNTERS32_PACKETS`).
    Packets32(u32),
    /// Obsolete 32-bit byte counter (`CTA_COUNTERS32_BYTES`).
    Bytes32(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackCounterAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_COUNTERS_UNSPEC,
            Self::Packets(_) => CTA_COUNTERS_PACKETS,
            Self::Bytes(_) => CTA_COUNTERS_BYTES,
            Self::Packets32(_) => CTA_COUNTERS32_PACKETS,
            Self::Bytes32(_) => CTA_COUNTERS32_BYTES,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Packets(value) | Self::Bytes(value) => {
                append_u64_be(out, *value)
            }
            Self::Packets32(value) | Self::Bytes32(value) => {
                append_u32_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackCounterAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_COUNTERS_UNSPEC => {
                validate_empty_payload(payload, "CTA_COUNTERS_UNSPEC")?;
                Self::Unspecified
            }
            CTA_COUNTERS_PACKETS => Self::Packets(
                parse_u64_be(payload)
                    .context("invalid CTA_COUNTERS_PACKETS value")?,
            ),
            CTA_COUNTERS_BYTES => Self::Bytes(
                parse_u64_be(payload)
                    .context("invalid CTA_COUNTERS_BYTES value")?,
            ),
            CTA_COUNTERS32_PACKETS => Self::Packets32(
                parse_u32_be(payload)
                    .context("invalid CTA_COUNTERS32_PACKETS value")?,
            ),
            CTA_COUNTERS32_BYTES => Self::Bytes32(
                parse_u32_be(payload)
                    .context("invalid CTA_COUNTERS32_BYTES value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
