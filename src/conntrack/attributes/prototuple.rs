// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    append_u16_be, parse_u16_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_IGMP: u8 = 2;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_DCCP: u8 = 33;
const IPPROTO_GRE: u8 = 47;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_IPIP: u8 = 4;
const IPPROTO_L2TP: u8 = 115;
const IPPROTO_SCTP: u8 = 132;
const IPPROTO_UDPLITE: u8 = 136;

/// IP protocol number in a connection tracking tuple (`CTA_PROTO_NUM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtocol {
    /// ICMP (`IPPROTO_ICMP`).
    Icmp,
    /// IGMP (`IPPROTO_IGMP`).
    Igmp,
    /// TCP (`IPPROTO_TCP`).
    Tcp,
    /// UDP (`IPPROTO_UDP`).
    Udp,
    /// DCCP (`IPPROTO_DCCP`).
    Dccp,
    /// GRE (`IPPROTO_GRE`).
    Gre,
    /// ICMPv6 (`IPPROTO_ICMPV6`).
    Ipv6Icmp,
    /// IPv4-in-IP (`IPPROTO_IPIP`).
    IpIp,
    /// L2TP (`IPPROTO_L2TP`).
    L2tp,
    /// SCTP (`IPPROTO_SCTP`).
    Sctp,
    /// UDP-Lite (`IPPROTO_UDPLITE`).
    UdpLite,
    /// Unknown or unsupported protocol number.
    Other(u8),
}

impl From<NfProtocol> for u8 {
    fn from(protocol: NfProtocol) -> Self {
        match protocol {
            NfProtocol::Icmp => IPPROTO_ICMP,
            NfProtocol::Igmp => IPPROTO_IGMP,
            NfProtocol::Tcp => IPPROTO_TCP,
            NfProtocol::Udp => IPPROTO_UDP,
            NfProtocol::Dccp => IPPROTO_DCCP,
            NfProtocol::Gre => IPPROTO_GRE,
            NfProtocol::Ipv6Icmp => IPPROTO_ICMPV6,
            NfProtocol::IpIp => IPPROTO_IPIP,
            NfProtocol::L2tp => IPPROTO_L2TP,
            NfProtocol::Sctp => IPPROTO_SCTP,
            NfProtocol::UdpLite => IPPROTO_UDPLITE,
            NfProtocol::Other(p) => p,
        }
    }
}

impl From<u8> for NfProtocol {
    fn from(protocol_num: u8) -> Self {
        match protocol_num {
            IPPROTO_ICMP => NfProtocol::Icmp,
            IPPROTO_IGMP => NfProtocol::Igmp,
            IPPROTO_TCP => NfProtocol::Tcp,
            IPPROTO_UDP => NfProtocol::Udp,
            IPPROTO_DCCP => NfProtocol::Dccp,
            IPPROTO_GRE => NfProtocol::Gre,
            IPPROTO_ICMPV6 => NfProtocol::Ipv6Icmp,
            IPPROTO_IPIP => NfProtocol::IpIp,
            IPPROTO_L2TP => NfProtocol::L2tp,
            IPPROTO_SCTP => NfProtocol::Sctp,
            IPPROTO_UDPLITE => NfProtocol::UdpLite,
            _ => NfProtocol::Other(protocol_num),
        }
    }
}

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
