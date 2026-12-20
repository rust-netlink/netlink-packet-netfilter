// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    append_u16_be, parse_u16_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;

const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_IGMP: u8 = 2;
const IPPROTO_IPIP: u8 = 4;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_EGP: u8 = 8;
const IPPROTO_PUP: u8 = 12;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_IDP: u8 = 22;
const IPPROTO_TP: u8 = 29;
const IPPROTO_DCCP: u8 = 33;
const IPPROTO_IPV6: u8 = 41;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_RSVP: u8 = 46;
const IPPROTO_GRE: u8 = 47;
const IPPROTO_ESP: u8 = 50;
const IPPROTO_AH: u8 = 51;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_NONE: u8 = 59;
const IPPROTO_DSTOPTS: u8 = 60;
const IPPROTO_MTP: u8 = 92;
const IPPROTO_BEETPH: u8 = 94;
const IPPROTO_ENCAP: u8 = 98;
const IPPROTO_PIM: u8 = 103;
const IPPROTO_COMP: u8 = 108;
const IPPROTO_L2TP: u8 = 115;
const IPPROTO_SCTP: u8 = 132;
const IPPROTO_MH: u8 = 135;
const IPPROTO_UDPLITE: u8 = 136;
const IPPROTO_MPLS: u8 = 137;
const IPPROTO_ETHERNET: u8 = 143;
const IPPROTO_AGGFRAG: u8 = 144;
const IPPROTO_RAW: u8 = 255;

/// IP protocol number in a connection tracking tuple (`CTA_PROTO_NUM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtocol {
    /// IPv6 hop-by-hop options, also `IPPROTO_IP`
    /// (`IPPROTO_HOPOPTS`).
    Hopopts,
    /// ICMP (`IPPROTO_ICMP`).
    Icmp,
    /// IGMP (`IPPROTO_IGMP`).
    Igmp,
    /// IPv4-in-IP (`IPPROTO_IPIP`).
    Ipip,
    /// TCP (`IPPROTO_TCP`).
    Tcp,
    /// Exterior Gateway Protocol (`IPPROTO_EGP`).
    Egp,
    /// PUP protocol (`IPPROTO_PUP`).
    Pup,
    /// UDP (`IPPROTO_UDP`).
    Udp,
    /// XNS IDP protocol (`IPPROTO_IDP`).
    Idp,
    /// ISO Transport Protocol Class 4 (`IPPROTO_TP`).
    Tp,
    /// DCCP (`IPPROTO_DCCP`).
    Dccp,
    /// IPv6-in-IPv4 (`IPPROTO_IPV6`).
    Ipv6,
    /// IPv6 routing header (`IPPROTO_ROUTING`).
    Routing,
    /// IPv6 fragment header (`IPPROTO_FRAGMENT`).
    Fragment,
    /// RSVP (`IPPROTO_RSVP`).
    Rsvp,
    /// GRE (`IPPROTO_GRE`).
    Gre,
    /// IPsec ESP (`IPPROTO_ESP`).
    Esp,
    /// IPsec AH (`IPPROTO_AH`).
    Ah,
    /// ICMPv6 (`IPPROTO_ICMPV6`).
    Icmpv6,
    /// IPv6 no-next-header (`IPPROTO_NONE`).
    NoNextHeader,
    /// IPv6 destination options (`IPPROTO_DSTOPTS`).
    DstOpts,
    /// Multicast Transport Protocol (`IPPROTO_MTP`).
    Mtp,
    /// BEET pseudo header (`IPPROTO_BEETPH`).
    Beetph,
    /// Encapsulation Header (`IPPROTO_ENCAP`).
    Encap,
    /// Protocol Independent Multicast (`IPPROTO_PIM`).
    Pim,
    /// Compression Header Protocol (`IPPROTO_COMP`).
    Comp,
    /// L2TP (`IPPROTO_L2TP`).
    L2tp,
    /// SCTP (`IPPROTO_SCTP`).
    Sctp,
    /// IPv6 mobility header (`IPPROTO_MH`).
    MobilityHeader,
    /// UDP-Lite (`IPPROTO_UDPLITE`).
    Udplite,
    /// MPLS in IP (`IPPROTO_MPLS`).
    Mpls,
    /// Ethernet within IPv6 (`IPPROTO_ETHERNET`).
    Ethernet,
    /// AGGFRAG in ESP (`IPPROTO_AGGFRAG`).
    AggFrag,
    /// Raw IP packets (`IPPROTO_RAW`).
    Raw,
    /// Unknown or unsupported protocol number.
    Other(u8),
}

impl From<NfProtocol> for u8 {
    fn from(protocol: NfProtocol) -> Self {
        match protocol {
            NfProtocol::Hopopts => IPPROTO_HOPOPTS,
            NfProtocol::Icmp => IPPROTO_ICMP,
            NfProtocol::Igmp => IPPROTO_IGMP,
            NfProtocol::Ipip => IPPROTO_IPIP,
            NfProtocol::Tcp => IPPROTO_TCP,
            NfProtocol::Egp => IPPROTO_EGP,
            NfProtocol::Pup => IPPROTO_PUP,
            NfProtocol::Udp => IPPROTO_UDP,
            NfProtocol::Idp => IPPROTO_IDP,
            NfProtocol::Tp => IPPROTO_TP,
            NfProtocol::Dccp => IPPROTO_DCCP,
            NfProtocol::Ipv6 => IPPROTO_IPV6,
            NfProtocol::Routing => IPPROTO_ROUTING,
            NfProtocol::Fragment => IPPROTO_FRAGMENT,
            NfProtocol::Rsvp => IPPROTO_RSVP,
            NfProtocol::Gre => IPPROTO_GRE,
            NfProtocol::Esp => IPPROTO_ESP,
            NfProtocol::Ah => IPPROTO_AH,
            NfProtocol::Icmpv6 => IPPROTO_ICMPV6,
            NfProtocol::NoNextHeader => IPPROTO_NONE,
            NfProtocol::DstOpts => IPPROTO_DSTOPTS,
            NfProtocol::Mtp => IPPROTO_MTP,
            NfProtocol::Beetph => IPPROTO_BEETPH,
            NfProtocol::Encap => IPPROTO_ENCAP,
            NfProtocol::Pim => IPPROTO_PIM,
            NfProtocol::Comp => IPPROTO_COMP,
            NfProtocol::L2tp => IPPROTO_L2TP,
            NfProtocol::Sctp => IPPROTO_SCTP,
            NfProtocol::MobilityHeader => IPPROTO_MH,
            NfProtocol::Udplite => IPPROTO_UDPLITE,
            NfProtocol::Mpls => IPPROTO_MPLS,
            NfProtocol::Ethernet => IPPROTO_ETHERNET,
            NfProtocol::AggFrag => IPPROTO_AGGFRAG,
            NfProtocol::Raw => IPPROTO_RAW,
            NfProtocol::Other(p) => p,
        }
    }
}

impl From<u8> for NfProtocol {
    fn from(protocol_num: u8) -> Self {
        match protocol_num {
            IPPROTO_HOPOPTS => NfProtocol::Hopopts,
            IPPROTO_ICMP => NfProtocol::Icmp,
            IPPROTO_IGMP => NfProtocol::Igmp,
            IPPROTO_IPIP => NfProtocol::Ipip,
            IPPROTO_TCP => NfProtocol::Tcp,
            IPPROTO_EGP => NfProtocol::Egp,
            IPPROTO_PUP => NfProtocol::Pup,
            IPPROTO_UDP => NfProtocol::Udp,
            IPPROTO_IDP => NfProtocol::Idp,
            IPPROTO_TP => NfProtocol::Tp,
            IPPROTO_DCCP => NfProtocol::Dccp,
            IPPROTO_IPV6 => NfProtocol::Ipv6,
            IPPROTO_ROUTING => NfProtocol::Routing,
            IPPROTO_FRAGMENT => NfProtocol::Fragment,
            IPPROTO_RSVP => NfProtocol::Rsvp,
            IPPROTO_GRE => NfProtocol::Gre,
            IPPROTO_ESP => NfProtocol::Esp,
            IPPROTO_AH => NfProtocol::Ah,
            IPPROTO_ICMPV6 => NfProtocol::Icmpv6,
            IPPROTO_NONE => NfProtocol::NoNextHeader,
            IPPROTO_DSTOPTS => NfProtocol::DstOpts,
            IPPROTO_MTP => NfProtocol::Mtp,
            IPPROTO_BEETPH => NfProtocol::Beetph,
            IPPROTO_ENCAP => NfProtocol::Encap,
            IPPROTO_PIM => NfProtocol::Pim,
            IPPROTO_COMP => NfProtocol::Comp,
            IPPROTO_L2TP => NfProtocol::L2tp,
            IPPROTO_SCTP => NfProtocol::Sctp,
            IPPROTO_MH => NfProtocol::MobilityHeader,
            IPPROTO_UDPLITE => NfProtocol::Udplite,
            IPPROTO_MPLS => NfProtocol::Mpls,
            IPPROTO_ETHERNET => NfProtocol::Ethernet,
            IPPROTO_AGGFRAG => NfProtocol::AggFrag,
            IPPROTO_RAW => NfProtocol::Raw,
            _ => NfProtocol::Other(protocol_num),
        }
    }
}

const CTA_PROTO_UNSPEC: u16 = 0;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMP_TYPE: u16 = 5;
const CTA_PROTO_ICMP_CODE: u16 = 6;
const CTA_PROTO_ICMPV6_ID: u16 = 7;
const CTA_PROTO_ICMPV6_TYPE: u16 = 8;
const CTA_PROTO_ICMPV6_CODE: u16 = 9;

/// Protocol attribute in a connection tracking tuple (`CTA_PROTO_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoTuple {
    /// Unspecified attribute (`CTA_PROTO_UNSPEC`).
    Unspecified,
    /// IP protocol number (`CTA_PROTO_NUM`).
    Protocol(NfProtocol),
    /// Source port (`CTA_PROTO_SRC_PORT`).
    SourcePort(u16),
    /// Destination port (`CTA_PROTO_DST_PORT`).
    DestinationPort(u16),
    /// ICMP identifier (`CTA_PROTO_ICMP_ID`).
    IcmpId(u16),
    /// ICMP type (`CTA_PROTO_ICMP_TYPE`).
    IcmpType(u8),
    /// ICMP code (`CTA_PROTO_ICMP_CODE`).
    IcmpCode(u8),
    /// ICMPv6 identifier (`CTA_PROTO_ICMPV6_ID`).
    Icmpv6Id(u16),
    /// ICMPv6 type (`CTA_PROTO_ICMPV6_TYPE`).
    Icmpv6Type(u8),
    /// ICMPv6 code (`CTA_PROTO_ICMPV6_CODE`).
    Icmpv6Code(u8),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfProtoTuple {
    fn kind(&self) -> u16 {
        match self {
            NfProtoTuple::Unspecified => CTA_PROTO_UNSPEC,
            NfProtoTuple::Protocol(_) => CTA_PROTO_NUM,
            NfProtoTuple::SourcePort(_) => CTA_PROTO_SRC_PORT,
            NfProtoTuple::DestinationPort(_) => CTA_PROTO_DST_PORT,
            NfProtoTuple::IcmpId(_) => CTA_PROTO_ICMP_ID,
            NfProtoTuple::IcmpType(_) => CTA_PROTO_ICMP_TYPE,
            NfProtoTuple::IcmpCode(_) => CTA_PROTO_ICMP_CODE,
            NfProtoTuple::Icmpv6Id(_) => CTA_PROTO_ICMPV6_ID,
            NfProtoTuple::Icmpv6Type(_) => CTA_PROTO_ICMPV6_TYPE,
            NfProtoTuple::Icmpv6Code(_) => CTA_PROTO_ICMPV6_CODE,
            NfProtoTuple::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfProtoTuple::Unspecified => {}
            NfProtoTuple::Protocol(attr) => out.push((*attr).into()),
            NfProtoTuple::SourcePort(attr) => append_u16_be(out, *attr),
            NfProtoTuple::DestinationPort(attr) => append_u16_be(out, *attr),
            NfProtoTuple::IcmpId(value) => append_u16_be(out, *value),
            NfProtoTuple::IcmpType(value) | NfProtoTuple::IcmpCode(value) => {
                out.push(*value)
            }
            NfProtoTuple::Icmpv6Id(value) => append_u16_be(out, *value),
            NfProtoTuple::Icmpv6Type(value)
            | NfProtoTuple::Icmpv6Code(value) => out.push(*value),
            NfProtoTuple::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfProtoTuple {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            CTA_PROTO_UNSPEC => {
                validate_empty_payload(payload, "CTA_PROTO_UNSPEC")?;
                NfProtoTuple::Unspecified
            }
            CTA_PROTO_NUM => NfProtoTuple::Protocol(
                parse_u8(payload)
                    .context("invalid CTA_PROTO_NUM value")?
                    .into(),
            ),
            CTA_PROTO_SRC_PORT => NfProtoTuple::SourcePort(
                parse_u16_be(payload)
                    .context("invalid CTA_PROTO_SRC_PORT value")?,
            ),
            CTA_PROTO_DST_PORT => NfProtoTuple::DestinationPort(
                parse_u16_be(payload)
                    .context("invalid CTA_PROTO_DST_PORT value")?,
            ),
            CTA_PROTO_ICMP_ID => NfProtoTuple::IcmpId(
                parse_u16_be(payload)
                    .context("invalid CTA_PROTO_ICMP_ID value")?,
            ),
            CTA_PROTO_ICMP_TYPE => NfProtoTuple::IcmpType(
                parse_u8(payload)
                    .context("invalid CTA_PROTO_ICMP_TYPE value")?,
            ),
            CTA_PROTO_ICMP_CODE => NfProtoTuple::IcmpCode(
                parse_u8(payload)
                    .context("invalid CTA_PROTO_ICMP_CODE value")?,
            ),
            CTA_PROTO_ICMPV6_ID => NfProtoTuple::Icmpv6Id(
                parse_u16_be(payload)
                    .context("invalid CTA_PROTO_ICMPV6_ID value")?,
            ),
            CTA_PROTO_ICMPV6_TYPE => NfProtoTuple::Icmpv6Type(
                parse_u8(payload)
                    .context("invalid CTA_PROTO_ICMPV6_TYPE value")?,
            ),
            CTA_PROTO_ICMPV6_CODE => NfProtoTuple::Icmpv6Code(
                parse_u8(payload)
                    .context("invalid CTA_PROTO_ICMPV6_CODE value")?,
            ),
            _ => NfProtoTuple::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}
