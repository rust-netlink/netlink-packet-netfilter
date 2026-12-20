// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use netlink_packet_core::EncodeError;

const IPPROTO_ICMP: u32 = 1;
const IPPROTO_IGMP: u32 = 2;
const IPPROTO_IPIP: u32 = 4;
const IPPROTO_TCP: u32 = 6;
const IPPROTO_UDP: u32 = 17;
const IPPROTO_DCCP: u32 = 33;
const IPPROTO_GRE: u32 = 47;
const IPPROTO_ICMPV6: u32 = 58;
const IPPROTO_L2TP: u32 = 115;
const IPPROTO_SCTP: u32 = 132;
const IPPROTO_UDPLITE: u32 = 136;

const NFTA_RULE_COMPAT_UNSPEC: u16 = 0;
const NFTA_RULE_COMPAT_PROTO: u16 = 1;
const NFTA_RULE_COMPAT_FLAGS: u16 = 2;

/// Protocol matched by an nftables compatibility rule
/// (`NFTA_RULE_COMPAT_PROTO`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRuleCompatProtocol {
    /// ICMP (`IPPROTO_ICMP`).
    Icmp,
    /// IGMP (`IPPROTO_IGMP`).
    Igmp,
    /// IPv4-in-IP (`IPPROTO_IPIP`).
    IpIp,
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
    /// L2TP (`IPPROTO_L2TP`).
    L2tp,
    /// SCTP (`IPPROTO_SCTP`).
    Sctp,
    /// UDP-Lite (`IPPROTO_UDPLITE`).
    UdpLite,
    /// Unknown or unsupported protocol number.
    Other(u32),
}

impl From<NfRuleCompatProtocol> for u32 {
    fn from(protocol: NfRuleCompatProtocol) -> Self {
        match protocol {
            NfRuleCompatProtocol::Icmp => IPPROTO_ICMP,
            NfRuleCompatProtocol::Igmp => IPPROTO_IGMP,
            NfRuleCompatProtocol::IpIp => IPPROTO_IPIP,
            NfRuleCompatProtocol::Tcp => IPPROTO_TCP,
            NfRuleCompatProtocol::Udp => IPPROTO_UDP,
            NfRuleCompatProtocol::Dccp => IPPROTO_DCCP,
            NfRuleCompatProtocol::Gre => IPPROTO_GRE,
            NfRuleCompatProtocol::Ipv6Icmp => IPPROTO_ICMPV6,
            NfRuleCompatProtocol::L2tp => IPPROTO_L2TP,
            NfRuleCompatProtocol::Sctp => IPPROTO_SCTP,
            NfRuleCompatProtocol::UdpLite => IPPROTO_UDPLITE,
            NfRuleCompatProtocol::Other(protocol) => protocol,
        }
    }
}

impl From<u32> for NfRuleCompatProtocol {
    fn from(protocol: u32) -> Self {
        match protocol {
            IPPROTO_ICMP => Self::Icmp,
            IPPROTO_IGMP => Self::Igmp,
            IPPROTO_IPIP => Self::IpIp,
            IPPROTO_TCP => Self::Tcp,
            IPPROTO_UDP => Self::Udp,
            IPPROTO_DCCP => Self::Dccp,
            IPPROTO_GRE => Self::Gre,
            IPPROTO_ICMPV6 => Self::Ipv6Icmp,
            IPPROTO_L2TP => Self::L2tp,
            IPPROTO_SCTP => Self::Sctp,
            IPPROTO_UDPLITE => Self::UdpLite,
            protocol => Self::Other(protocol),
        }
    }
}

bitflags! {
    /// nftables compatibility rule flags (`nft_rule_compat_flags`).
    #[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
    #[non_exhaustive]
    pub struct NfRuleCompatFlags: u32 {
        /// Unused compatibility flag (`NFT_RULE_COMPAT_F_UNUSED`).
        const Unused = 1 << 0;
        /// Invert the compatibility check (`NFT_RULE_COMPAT_F_INV`).
        const Invert = 1 << 1;
        const _ = !0;
    }
}

/// Attribute of an nftables compatibility rule
/// (`nft_rule_compat_attributes`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfRuleCompatAttribute {
    /// Unspecified attribute (`NFTA_RULE_COMPAT_UNSPEC`).
    Unspecified,
    /// Numeric protocol value (`NFTA_RULE_COMPAT_PROTO`).
    Protocol(NfRuleCompatProtocol),
    /// Compatibility flags (`NFTA_RULE_COMPAT_FLAGS`).
    Flags(NfRuleCompatFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfRuleCompatAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_RULE_COMPAT_UNSPEC,
            Self::Protocol(_) => NFTA_RULE_COMPAT_PROTO,
            Self::Flags(_) => NFTA_RULE_COMPAT_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Protocol(protocol) => append_u32_be(out, (*protocol).into()),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfRuleCompatAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_RULE_COMPAT_UNSPEC => Self::Unspecified,
            NFTA_RULE_COMPAT_PROTO => Self::Protocol(
                parse_u32_be(payload)
                    .context("invalid NFTA_RULE_COMPAT_PROTO value")?
                    .into(),
            ),
            NFTA_RULE_COMPAT_FLAGS => {
                Self::Flags(NfRuleCompatFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_RULE_COMPAT_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
