// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_RULE_COMPAT_UNSPEC: u16 = 0;
const NFTA_RULE_COMPAT_PROTO: u16 = 1;
const NFTA_RULE_COMPAT_FLAGS: u16 = 2;

macro_rules! rule_compat_protocol {
    ($(($variant:ident, $constant:ident, $value:expr, $doc:literal)),+ $(,)?) => {
        $(const $constant: u32 = $value;)+

        /// Protocol matched by an nftables compatibility rule
        /// (`NFTA_RULE_COMPAT_PROTO`).
        #[derive(Debug, Clone, Copy, Eq, PartialEq)]
        #[non_exhaustive]
        pub enum NfRuleCompatProtocol {
            $(
                #[doc = $doc]
                $variant,
            )+
            /// Unknown or unsupported protocol number.
            Other(u32),
        }

        impl From<NfRuleCompatProtocol> for u32 {
            fn from(protocol: NfRuleCompatProtocol) -> Self {
                match protocol {
                    $(NfRuleCompatProtocol::$variant => $constant,)+
                    NfRuleCompatProtocol::Other(protocol) => protocol,
                }
            }
        }

        impl From<u32> for NfRuleCompatProtocol {
            fn from(protocol: u32) -> Self {
                match protocol {
                    $($constant => Self::$variant,)+
                    protocol => Self::Other(protocol),
                }
            }
        }
    };
}

rule_compat_protocol! {
    (Hopopts, IPPROTO_HOPOPTS, 0, "IPv6 hop-by-hop options (`IPPROTO_HOPOPTS`)."),
    (Icmp, IPPROTO_ICMP, 1, "ICMP (`IPPROTO_ICMP`)."),
    (Igmp, IPPROTO_IGMP, 2, "IGMP (`IPPROTO_IGMP`)."),
    (Ipip, IPPROTO_IPIP, 4, "IPv4-in-IP (`IPPROTO_IPIP`)."),
    (Tcp, IPPROTO_TCP, 6, "TCP (`IPPROTO_TCP`)."),
    (Egp, IPPROTO_EGP, 8, "Exterior Gateway Protocol (`IPPROTO_EGP`)."),
    (Pup, IPPROTO_PUP, 12, "PUP protocol (`IPPROTO_PUP`)."),
    (Udp, IPPROTO_UDP, 17, "UDP (`IPPROTO_UDP`)."),
    (Idp, IPPROTO_IDP, 22, "XNS IDP protocol (`IPPROTO_IDP`)."),
    (Tp, IPPROTO_TP, 29, "ISO Transport Protocol Class 4 (`IPPROTO_TP`)."),
    (Dccp, IPPROTO_DCCP, 33, "DCCP (`IPPROTO_DCCP`)."),
    (Ipv6, IPPROTO_IPV6, 41, "IPv6-in-IPv4 (`IPPROTO_IPV6`)."),
    (Routing, IPPROTO_ROUTING, 43, "IPv6 routing header (`IPPROTO_ROUTING`)."),
    (Fragment, IPPROTO_FRAGMENT, 44, "IPv6 fragment header (`IPPROTO_FRAGMENT`)."),
    (Rsvp, IPPROTO_RSVP, 46, "RSVP (`IPPROTO_RSVP`)."),
    (Gre, IPPROTO_GRE, 47, "GRE (`IPPROTO_GRE`)."),
    (Esp, IPPROTO_ESP, 50, "IPsec ESP (`IPPROTO_ESP`)."),
    (Ah, IPPROTO_AH, 51, "IPsec AH (`IPPROTO_AH`)."),
    (Icmpv6, IPPROTO_ICMPV6, 58, "ICMPv6 (`IPPROTO_ICMPV6`)."),
    (NoNextHeader, IPPROTO_NONE, 59, "IPv6 no-next-header (`IPPROTO_NONE`)."),
    (DstOpts, IPPROTO_DSTOPTS, 60, "IPv6 destination options (`IPPROTO_DSTOPTS`)."),
    (Mtp, IPPROTO_MTP, 92, "Multicast Transport Protocol (`IPPROTO_MTP`)."),
    (Beetph, IPPROTO_BEETPH, 94, "BEET pseudo header (`IPPROTO_BEETPH`)."),
    (Encap, IPPROTO_ENCAP, 98, "Encapsulation Header (`IPPROTO_ENCAP`)."),
    (Pim, IPPROTO_PIM, 103, "Protocol Independent Multicast (`IPPROTO_PIM`)."),
    (Comp, IPPROTO_COMP, 108, "Compression Header Protocol (`IPPROTO_COMP`)."),
    (L2tp, IPPROTO_L2TP, 115, "L2TP (`IPPROTO_L2TP`)."),
    (Sctp, IPPROTO_SCTP, 132, "SCTP (`IPPROTO_SCTP`)."),
    (MobilityHeader, IPPROTO_MH, 135, "IPv6 mobility header (`IPPROTO_MH`)."),
    (Udplite, IPPROTO_UDPLITE, 136, "UDP-Lite (`IPPROTO_UDPLITE`)."),
    (Mpls, IPPROTO_MPLS, 137, "MPLS in IP (`IPPROTO_MPLS`)."),
    (Ethernet, IPPROTO_ETHERNET, 143, "Ethernet within IPv6 (`IPPROTO_ETHERNET`)."),
    (AggFrag, IPPROTO_AGGFRAG, 144, "AGGFRAG in ESP (`IPPROTO_AGGFRAG`)."),
    (Raw, IPPROTO_RAW, 255, "Raw IP packets (`IPPROTO_RAW`)."),
    (Smc, IPPROTO_SMC, 256, "Shared Memory Communications (`IPPROTO_SMC`)."),
    (Mptcp, IPPROTO_MPTCP, 262, "Multipath TCP (`IPPROTO_MPTCP`)."),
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
            NFTA_RULE_COMPAT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_RULE_COMPAT_UNSPEC")?;
                Self::Unspecified
            }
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
