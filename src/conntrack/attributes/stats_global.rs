// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use crate::nlas::validate_fixed_payload_len;
use netlink_packet_core::EncodeError;

const CTA_STATS_GLOBAL_UNSPEC: u16 = 0;
const CTA_STATS_GLOBAL_ENTRIES: u16 = 1;
const CTA_STATS_GLOBAL_MAX_ENTRIES: u16 = 2;

/// Global connection tracking statistics (`CTA_STATS_GLOBAL_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackStatsGlobalAttribute {
    /// Unspecified attribute (`CTA_STATS_GLOBAL_UNSPEC`).
    Unspecified,
    /// Current number of conntrack entries (`CTA_STATS_GLOBAL_ENTRIES`).
    Entries(u32),
    /// Maximum number of conntrack entries (`CTA_STATS_GLOBAL_MAX_ENTRIES`).
    MaxEntries(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackStatsGlobalAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_STATS_GLOBAL_UNSPEC,
            Self::Entries(_) => CTA_STATS_GLOBAL_ENTRIES,
            Self::MaxEntries(_) => CTA_STATS_GLOBAL_MAX_ENTRIES,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Entries(value) | Self::MaxEntries(value) => {
                append_u32_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackStatsGlobalAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_STATS_GLOBAL_UNSPEC => {
                validate_fixed_payload_len(
                    payload,
                    0,
                    "CTA_STATS_GLOBAL_UNSPEC",
                )?;
                Self::Unspecified
            }
            CTA_STATS_GLOBAL_ENTRIES => Self::Entries(
                parse_u32_be(payload)
                    .context("invalid CTA_STATS_GLOBAL_ENTRIES value")?,
            ),
            CTA_STATS_GLOBAL_MAX_ENTRIES => Self::MaxEntries(
                parse_u32_be(payload)
                    .context("invalid CTA_STATS_GLOBAL_MAX_ENTRIES value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
