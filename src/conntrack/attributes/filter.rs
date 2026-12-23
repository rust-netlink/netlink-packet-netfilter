// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32, parse_u32, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

const CTA_FILTER_UNSPEC: u16 = 0;
const CTA_FILTER_ORIG_FLAGS: u16 = 1;
const CTA_FILTER_REPLY_FLAGS: u16 = 2;
const CTA_FILTER_ZONE: u16 = 3;

bitflags! {
    /// Tuple fields selected by `CTA_FILTER_*_FLAGS`.
    #[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
    #[non_exhaustive]
    pub struct NfConntrackFilterFlags: u32 {
        /// Source IP address (`CTA_FILTER_F_CTA_IP_SRC`).
        const IpSrc = 1 << 0;
        /// Destination IP address (`CTA_FILTER_F_CTA_IP_DST`).
        const IpDst = 1 << 1;
        /// Tuple zone (`CTA_FILTER_F_CTA_TUPLE_ZONE`).
        const TupleZone = 1 << 2;
        /// L4 protocol number (`CTA_FILTER_F_CTA_PROTO_NUM`).
        const Protocol = 1 << 3;
        /// Source port (`CTA_FILTER_F_CTA_PROTO_SRC_PORT`).
        const SourcePort = 1 << 4;
        /// Destination port (`CTA_FILTER_F_CTA_PROTO_DST_PORT`).
        const DestinationPort = 1 << 5;
        /// ICMP type (`CTA_FILTER_F_CTA_PROTO_ICMP_TYPE`).
        const IcmpType = 1 << 6;
        /// ICMP code (`CTA_FILTER_F_CTA_PROTO_ICMP_CODE`).
        const IcmpCode = 1 << 7;
        /// ICMP ID (`CTA_FILTER_F_CTA_PROTO_ICMP_ID`).
        const IcmpId = 1 << 8;
        /// ICMPv6 type (`CTA_FILTER_F_CTA_PROTO_ICMPV6_TYPE`).
        const Icmpv6Type = 1 << 9;
        /// ICMPv6 code (`CTA_FILTER_F_CTA_PROTO_ICMPV6_CODE`).
        const Icmpv6Code = 1 << 10;
        /// ICMPv6 ID (`CTA_FILTER_F_CTA_PROTO_ICMPV6_ID`).
        const Icmpv6Id = 1 << 11;
        const _ = !0;
    }
}

/// Conntrack tuple filter attribute (`ctattr_filter`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackFilterAttribute {
    /// Unspecified attribute (`CTA_FILTER_UNSPEC`).
    Unspecified,
    /// Original-direction field selector (`CTA_FILTER_ORIG_FLAGS`).
    OriginalFlags(NfConntrackFilterFlags),
    /// Reply-direction field selector (`CTA_FILTER_REPLY_FLAGS`).
    ReplyFlags(NfConntrackFilterFlags),
    /// Match the tuple zone (`CTA_FILTER_ZONE`).
    Zone,
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackFilterAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_FILTER_UNSPEC,
            Self::OriginalFlags(_) => CTA_FILTER_ORIG_FLAGS,
            Self::ReplyFlags(_) => CTA_FILTER_REPLY_FLAGS,
            Self::Zone => CTA_FILTER_ZONE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified | Self::Zone => {}
            Self::OriginalFlags(flags) | Self::ReplyFlags(flags) => {
                append_u32(out, flags.bits())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackFilterAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            CTA_FILTER_UNSPEC => {
                validate_empty_payload(payload, "CTA_FILTER_UNSPEC")?;
                Self::Unspecified
            }
            CTA_FILTER_ORIG_FLAGS => {
                Self::OriginalFlags(NfConntrackFilterFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid CTA_FILTER_ORIG_FLAGS value")?,
                ))
            }
            CTA_FILTER_REPLY_FLAGS => {
                Self::ReplyFlags(NfConntrackFilterFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid CTA_FILTER_REPLY_FLAGS value")?,
                ))
            }
            CTA_FILTER_ZONE => {
                validate_empty_payload(payload, "CTA_FILTER_ZONE")?;
                Self::Zone
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
