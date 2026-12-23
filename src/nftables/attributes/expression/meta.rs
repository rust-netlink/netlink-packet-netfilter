// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use netlink_packet_core::EncodeError;

use crate::nlas::validate_empty_payload;

// SPDX-License-Identifier: MIT

const NFT_META_LEN: u32 = 0;
const NFT_META_PROTOCOL: u32 = 1;
const NFT_META_PRIORITY: u32 = 2;
const NFT_META_MARK: u32 = 3;
const NFT_META_IIF: u32 = 4;
const NFT_META_OIF: u32 = 5;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_META_IFTYPE: u32 = 8;
const NFT_META_OIFTYPE: u32 = 9;
const NFT_META_SKUID: u32 = 10;
const NFT_META_SKGID: u32 = 11;
const NFT_META_NFTRACE: u32 = 12;
const NFT_META_RTCLASSID: u32 = 13;
const NFT_META_SECMARK: u32 = 14;
const NFT_META_NFPROTO: u32 = 15;
const NFT_META_L4PROTO: u32 = 16;
const NFT_META_BRI_IIFNAME: u32 = 17;
const NFT_META_BRI_OIFNAME: u32 = 18;
const NFT_META_PKTTYPE: u32 = 19;
const NFT_META_CPU: u32 = 20;
const NFT_META_IIFGROUP: u32 = 21;
const NFT_META_OIFGROUP: u32 = 22;
const NFT_META_CGROUP: u32 = 23;
const NFT_META_PRANDOM: u32 = 24;
const NFT_META_SECPATH: u32 = 25;
const NFT_META_IIFKIND: u32 = 26;
const NFT_META_OIFKIND: u32 = 27;
const NFT_META_BRI_IIFPVID: u32 = 28;
const NFT_META_BRI_IIFVPROTO: u32 = 29;
const NFT_META_TIME_NS: u32 = 30;
const NFT_META_TIME_DAY: u32 = 31;
const NFT_META_TIME_HOUR: u32 = 32;
const NFT_META_SDIF: u32 = 33;
const NFT_META_SDIFNAME: u32 = 34;
const NFT_META_BRI_BROUTE: u32 = 35;
//const __NFT_META_IIFTYPE: u32 = 36;
const NFT_META_BRI_IIFHWADDR: u32 = 37;

/// Packet metadata key (`NFT_META_*`).
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfMetaKey {
    /// Packet length (`NFT_META_LEN`).
    Length,
    /// EtherType protocol (`NFT_META_PROTOCOL`).
    EtherTypeProtocol,
    /// Packet priority (`NFT_META_PRIORITY`).
    Priority,
    /// Packet mark (`NFT_META_MARK`).
    Mark,
    /// Packet input interface index
    Iif,
    /// Packet output interface index
    Oif,
    /// Packet input interface name
    Iifname,
    /// Packet output interface name
    Oifname,
    /// Packet input interface type
    Iftype,
    /// Packet output interface type
    Oiftype,
    /// Socket user ID (`NFT_META_SKUID`).
    SocketUserId,
    /// Socket group ID (`NFT_META_SKGID`).
    SocketGroupId,
    /// nftrace bit (`NFT_META_NFTRACE`).
    NftraceBit,
    /// Realm value of packet's route (skb->dst->tclassid)
    Rtclassid,
    /// Security mark (`NFT_META_SECMARK`).
    Secmark,
    /// Netfilter protocol family (`NFT_META_NFPROTO`).
    Nfproto,
    /// Layer 4 protocol number
    L4Proto,
    /// Packet input bridge interface name
    BriIifname,
    /// Packet output bridge interface name
    BriOifname,
    /// Packet type (`NFT_META_PKTTYPE`).
    PacketType,
    /// CPU number (`NFT_META_CPU`).
    Cpu,
    /// Input interface group (`NFT_META_IIFGROUP`).
    Iifgroup,
    /// Output interface group (`NFT_META_OIFGROUP`).
    Oifgroup,
    /// Socket control group
    Cgroup,
    /// A 32bit pseudo-random number
    PseudoRandom,
    /// Security path (`NFT_META_SECPATH`).
    Secpath,
    /// Input interface kind (`NFT_META_IIFKIND`).
    Iifkind,
    /// Output interface kind (`NFT_META_OIFKIND`).
    Oifkind,
    /// Bridge input interface PVID (`NFT_META_BRI_IIFPVID`).
    BriIifpvid,
    /// Bridge input interface VLAN protocol (`NFT_META_BRI_IIFVPROTO`).
    BriIifvproto,
    /// Packet timestamp in nanoseconds (`NFT_META_TIME_NS`).
    TimeNs,
    /// Packet timestamp day (`NFT_META_TIME_DAY`).
    TimeDay,
    /// Packet timestamp hour (`NFT_META_TIME_HOUR`).
    TimeHour,
    /// Slave device interface index
    Sdif,
    /// Slave device interface name
    Sdifname,
    /// Bridge route flag (`NFT_META_BRI_BROUTE`).
    BriBroute,
    /// Packet input bridge interface ethernet address
    BriIifhwaddr,
    /// Unknown or unsupported metadata key.
    Other(u32),
}

impl From<NfMetaKey> for u32 {
    fn from(key: NfMetaKey) -> Self {
        match key {
            NfMetaKey::Length => NFT_META_LEN,
            NfMetaKey::EtherTypeProtocol => NFT_META_PROTOCOL,
            NfMetaKey::Priority => NFT_META_PRIORITY,
            NfMetaKey::Mark => NFT_META_MARK,
            NfMetaKey::Iif => NFT_META_IIF,
            NfMetaKey::Oif => NFT_META_OIF,
            NfMetaKey::Iifname => NFT_META_IIFNAME,
            NfMetaKey::Oifname => NFT_META_OIFNAME,
            NfMetaKey::Iftype => NFT_META_IFTYPE,
            NfMetaKey::Oiftype => NFT_META_OIFTYPE,
            NfMetaKey::SocketUserId => NFT_META_SKUID,
            NfMetaKey::SocketGroupId => NFT_META_SKGID,
            NfMetaKey::NftraceBit => NFT_META_NFTRACE,
            NfMetaKey::Rtclassid => NFT_META_RTCLASSID,
            NfMetaKey::Secmark => NFT_META_SECMARK,
            NfMetaKey::Nfproto => NFT_META_NFPROTO,
            NfMetaKey::L4Proto => NFT_META_L4PROTO,
            NfMetaKey::BriIifname => NFT_META_BRI_IIFNAME,
            NfMetaKey::BriOifname => NFT_META_BRI_OIFNAME,
            NfMetaKey::PacketType => NFT_META_PKTTYPE,
            NfMetaKey::Cpu => NFT_META_CPU,
            NfMetaKey::Iifgroup => NFT_META_IIFGROUP,
            NfMetaKey::Oifgroup => NFT_META_OIFGROUP,
            NfMetaKey::Cgroup => NFT_META_CGROUP,
            NfMetaKey::PseudoRandom => NFT_META_PRANDOM,
            NfMetaKey::Secpath => NFT_META_SECPATH,
            NfMetaKey::Iifkind => NFT_META_IIFKIND,
            NfMetaKey::Oifkind => NFT_META_OIFKIND,
            NfMetaKey::BriIifpvid => NFT_META_BRI_IIFPVID,
            NfMetaKey::BriIifvproto => NFT_META_BRI_IIFVPROTO,
            NfMetaKey::TimeNs => NFT_META_TIME_NS,
            NfMetaKey::TimeDay => NFT_META_TIME_DAY,
            NfMetaKey::TimeHour => NFT_META_TIME_HOUR,
            NfMetaKey::Sdif => NFT_META_SDIF,
            NfMetaKey::Sdifname => NFT_META_SDIFNAME,
            NfMetaKey::BriBroute => NFT_META_BRI_BROUTE,
            NfMetaKey::BriIifhwaddr => NFT_META_BRI_IIFHWADDR,
            NfMetaKey::Other(key_num) => key_num,
        }
    }
}

impl From<u32> for NfMetaKey {
    fn from(key_num: u32) -> Self {
        match key_num {
            NFT_META_LEN => NfMetaKey::Length,
            NFT_META_PROTOCOL => NfMetaKey::EtherTypeProtocol,
            NFT_META_PRIORITY => NfMetaKey::Priority,
            NFT_META_MARK => NfMetaKey::Mark,
            NFT_META_IIF => NfMetaKey::Iif,
            NFT_META_OIF => NfMetaKey::Oif,
            NFT_META_IIFNAME => NfMetaKey::Iifname,
            NFT_META_OIFNAME => NfMetaKey::Oifname,
            NFT_META_IFTYPE => NfMetaKey::Iftype,
            NFT_META_OIFTYPE => NfMetaKey::Oiftype,
            NFT_META_SKUID => NfMetaKey::SocketUserId,
            NFT_META_SKGID => NfMetaKey::SocketGroupId,
            NFT_META_NFTRACE => NfMetaKey::NftraceBit,
            NFT_META_RTCLASSID => NfMetaKey::Rtclassid,
            NFT_META_SECMARK => NfMetaKey::Secmark,
            NFT_META_NFPROTO => NfMetaKey::Nfproto,
            NFT_META_L4PROTO => NfMetaKey::L4Proto,
            NFT_META_BRI_IIFNAME => NfMetaKey::BriIifname,
            NFT_META_BRI_OIFNAME => NfMetaKey::BriOifname,
            NFT_META_PKTTYPE => NfMetaKey::PacketType,
            NFT_META_CPU => NfMetaKey::Cpu,
            NFT_META_IIFGROUP => NfMetaKey::Iifgroup,
            NFT_META_OIFGROUP => NfMetaKey::Oifgroup,
            NFT_META_CGROUP => NfMetaKey::Cgroup,
            NFT_META_PRANDOM => NfMetaKey::PseudoRandom,
            NFT_META_SECPATH => NfMetaKey::Secpath,
            NFT_META_IIFKIND => NfMetaKey::Iifkind,
            NFT_META_OIFKIND => NfMetaKey::Oifkind,
            NFT_META_BRI_IIFPVID => NfMetaKey::BriIifpvid,
            NFT_META_BRI_IIFVPROTO => NfMetaKey::BriIifvproto,
            NFT_META_TIME_NS => NfMetaKey::TimeNs,
            NFT_META_TIME_DAY => NfMetaKey::TimeDay,
            NFT_META_TIME_HOUR => NfMetaKey::TimeHour,
            NFT_META_SDIF => NfMetaKey::Sdif,
            NFT_META_SDIFNAME => NfMetaKey::Sdifname,
            NFT_META_BRI_BROUTE => NfMetaKey::BriBroute,
            NFT_META_BRI_IIFHWADDR => NfMetaKey::BriIifhwaddr,
            key_num => NfMetaKey::Other(key_num),
        }
    }
}

const NFTA_META_UNSPEC: u16 = 0;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_META_SREG: u16 = 3;

/// Attribute of an nftables `meta` expression (`NFTA_META_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfMeta {
    /// Unspecified attribute (`NFTA_META_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_META_DREG`).
    DestinationRegister(NfRegister),
    /// Metadata key (`NFTA_META_KEY`).
    Key(NfMetaKey),
    /// Source register (`NFTA_META_SREG`).
    SourceRegister(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfMeta {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_META_UNSPEC,
            Self::DestinationRegister(_) => NFTA_META_DREG,
            Self::Key(_) => NFTA_META_KEY,
            Self::SourceRegister(_) => NFTA_META_SREG,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(reg) | Self::SourceRegister(reg) => {
                append_u32_be(out, (*reg).into())
            }
            Self::Key(value) => append_u32_be(out, (*value).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfMeta {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_META_UNSPEC => {
                validate_empty_payload(payload, "NFTA_META_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_META_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_META_DREG value")?
                    .into(),
            ),
            NFTA_META_KEY => Self::Key(
                parse_u32_be(payload)
                    .context("invalid NFTA_META_KEY value")?
                    .into(),
            ),
            NFTA_META_SREG => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_META_SREG value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
