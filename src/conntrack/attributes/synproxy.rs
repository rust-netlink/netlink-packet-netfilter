// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_SYNPROXY_UNSPEC: u16 = 0;
const CTA_SYNPROXY_ISN: u16 = 1;
const CTA_SYNPROXY_ITS: u16 = 2;
const CTA_SYNPROXY_TSOFF: u16 = 3;

/// Connection tracking SYN proxy attribute (`ctattr_synproxy`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackSynProxyAttribute {
    /// Unspecified attribute (`CTA_SYNPROXY_UNSPEC`).
    Unspecified,
    /// Initial sequence number (`CTA_SYNPROXY_ISN`).
    Isn(u32),
    /// Initial timestamp (`CTA_SYNPROXY_ITS`).
    Its(u32),
    /// Timestamp offset (`CTA_SYNPROXY_TSOFF`).
    Tsoff(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackSynProxyAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_SYNPROXY_UNSPEC,
            Self::Isn(_) => CTA_SYNPROXY_ISN,
            Self::Its(_) => CTA_SYNPROXY_ITS,
            Self::Tsoff(_) => CTA_SYNPROXY_TSOFF,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Isn(value) | Self::Its(value) | Self::Tsoff(value) => {
                append_u32_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackSynProxyAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_SYNPROXY_UNSPEC => {
                validate_empty_payload(payload, "CTA_SYNPROXY_UNSPEC")?;
                Self::Unspecified
            }
            CTA_SYNPROXY_ISN => Self::Isn(
                parse_u32_be(payload)
                    .context("invalid CTA_SYNPROXY_ISN value")?,
            ),
            CTA_SYNPROXY_ITS => Self::Its(
                parse_u32_be(payload)
                    .context("invalid CTA_SYNPROXY_ITS value")?,
            ),
            CTA_SYNPROXY_TSOFF => Self::Tsoff(
                parse_u32_be(payload)
                    .context("invalid CTA_SYNPROXY_TSOFF value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
