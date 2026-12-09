// SPDX-License-Identifier: MIT

use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    append_u32_be, parse_u32_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::Register;

const NFT_CT_STATE: u32 = 0;
const NFT_CT_DIRECTION: u32 = 1;
const NFT_CT_STATUS: u32 = 2;
const NFT_CT_MARK: u32 = 3;
const NFT_CT_SECMARK: u32 = 4;
const NFT_CT_EXPIRATION: u32 = 5;
const NFT_CT_HELPER: u32 = 6;
const NFT_CT_L3PROTOCOL: u32 = 7;
const NFT_CT_SRC: u32 = 8;
const NFT_CT_DST: u32 = 9;
const NFT_CT_PROTOCOL: u32 = 10;
const NFT_CT_PROTO_SRC: u32 = 11;
const NFT_CT_PROTO_DST: u32 = 12;
const NFT_CT_LABELS: u32 = 13;
const NFT_CT_PKTS: u32 = 14;
const NFT_CT_BYTES: u32 = 15;
const NFT_CT_AVGPKT: u32 = 16;
const NFT_CT_ZONE: u32 = 17;
const NFT_CT_EVENTMASK: u32 = 18;
const NFT_CT_SRC_IP: u32 = 19;
const NFT_CT_DST_IP: u32 = 20;
const NFT_CT_SRC_IP6: u32 = 21;
const NFT_CT_DST_IP6: u32 = 22;
const NFT_CT_ID: u32 = 23;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConntrackExpressionKey {
    /// Conntrack state (bitmask of enum ip_conntrack_info)
    State,
    /// Conntrack direction (enum ip_conntrack_dir)
    Direction,
    /// Conntrack status (bitmask of enum ip_conntrack_status)
    Status,
    Mark,
    Secmark,
    /// Relative conntrack expiration time in ms
    Expiration,
    /// Connection tracking helper assigned to conntrack
    Helper,
    L3Protocol,
    /// Layer 3 source address (IPv4/IPv6, deprecated)
    Src,
    /// Layer 3 destination address (IPv4/IPv6, deprecated)
    Dst,
    /// Layer 4 protocol number
    Protocol,
    /// Layer 4 source port
    ProtoSrc,
    /// Layer 4 destination port
    ProtoDst,
    Labels,
    Packets,
    Bytes,
    /// Average bytes per packet
    AvgPacket,
    Zone,
    /// ctnetlink events to be generated for this conntrack
    EventMask,
    /// Layer 3 source address (IPv4)
    SrcIp,
    /// Layer 3 destination address (IPv4)
    DstIp,
    /// Layer 3 source address (IPv6)
    SrcIp6,
    /// Layer 3 destination address (IPv6)
    DstIp6,
    Id,
    Other(u32),
}

impl From<ConntrackExpressionKey> for u32 {
    fn from(key: ConntrackExpressionKey) -> Self {
        match key {
            ConntrackExpressionKey::State => NFT_CT_STATE,
            ConntrackExpressionKey::Direction => NFT_CT_DIRECTION,
            ConntrackExpressionKey::Status => NFT_CT_STATUS,
            ConntrackExpressionKey::Mark => NFT_CT_MARK,
            ConntrackExpressionKey::Secmark => NFT_CT_SECMARK,
            ConntrackExpressionKey::Expiration => NFT_CT_EXPIRATION,
            ConntrackExpressionKey::Helper => NFT_CT_HELPER,
            ConntrackExpressionKey::L3Protocol => NFT_CT_L3PROTOCOL,
            ConntrackExpressionKey::Src => NFT_CT_SRC,
            ConntrackExpressionKey::Dst => NFT_CT_DST,
            ConntrackExpressionKey::Protocol => NFT_CT_PROTOCOL,
            ConntrackExpressionKey::ProtoSrc => NFT_CT_PROTO_SRC,
            ConntrackExpressionKey::ProtoDst => NFT_CT_PROTO_DST,
            ConntrackExpressionKey::Labels => NFT_CT_LABELS,
            ConntrackExpressionKey::Packets => NFT_CT_PKTS,
            ConntrackExpressionKey::Bytes => NFT_CT_BYTES,
            ConntrackExpressionKey::AvgPacket => NFT_CT_AVGPKT,
            ConntrackExpressionKey::Zone => NFT_CT_ZONE,
            ConntrackExpressionKey::EventMask => NFT_CT_EVENTMASK,
            ConntrackExpressionKey::SrcIp => NFT_CT_SRC_IP,
            ConntrackExpressionKey::DstIp => NFT_CT_DST_IP,
            ConntrackExpressionKey::SrcIp6 => NFT_CT_SRC_IP6,
            ConntrackExpressionKey::DstIp6 => NFT_CT_DST_IP6,
            ConntrackExpressionKey::Id => NFT_CT_ID,
            ConntrackExpressionKey::Other(key_num) => key_num,
        }
    }
}

impl From<u32> for ConntrackExpressionKey {
    fn from(key_num: u32) -> Self {
        match key_num {
            NFT_CT_STATE => ConntrackExpressionKey::State,
            NFT_CT_DIRECTION => ConntrackExpressionKey::Direction,
            NFT_CT_STATUS => ConntrackExpressionKey::Status,
            NFT_CT_MARK => ConntrackExpressionKey::Mark,
            NFT_CT_SECMARK => ConntrackExpressionKey::Secmark,
            NFT_CT_EXPIRATION => ConntrackExpressionKey::Expiration,
            NFT_CT_HELPER => ConntrackExpressionKey::Helper,
            NFT_CT_L3PROTOCOL => ConntrackExpressionKey::L3Protocol,
            NFT_CT_SRC => ConntrackExpressionKey::Src,
            NFT_CT_DST => ConntrackExpressionKey::Dst,
            NFT_CT_PROTOCOL => ConntrackExpressionKey::Protocol,
            NFT_CT_PROTO_SRC => ConntrackExpressionKey::ProtoSrc,
            NFT_CT_PROTO_DST => ConntrackExpressionKey::ProtoDst,
            NFT_CT_LABELS => ConntrackExpressionKey::Labels,
            NFT_CT_PKTS => ConntrackExpressionKey::Packets,
            NFT_CT_BYTES => ConntrackExpressionKey::Bytes,
            NFT_CT_AVGPKT => ConntrackExpressionKey::AvgPacket,
            NFT_CT_ZONE => ConntrackExpressionKey::Zone,
            NFT_CT_EVENTMASK => ConntrackExpressionKey::EventMask,
            NFT_CT_SRC_IP => ConntrackExpressionKey::SrcIp,
            NFT_CT_DST_IP => ConntrackExpressionKey::DstIp,
            NFT_CT_SRC_IP6 => ConntrackExpressionKey::SrcIp6,
            NFT_CT_DST_IP6 => ConntrackExpressionKey::DstIp6,
            NFT_CT_ID => ConntrackExpressionKey::Id,
            key_num => ConntrackExpressionKey::Other(key_num),
        }
    }
}

// Defined in Linux kernel:
// include/uapi/linux/netfilter/nf_conntrack_tuple_common.h
const IP_CT_DIR_ORIGINAL: u8 = 0;
const IP_CT_DIR_REPLY: u8 = 1;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConntrackExpressionDirection {
    Original,
    Reply,
    Other(u8),
}

impl From<ConntrackExpressionDirection> for u8 {
    fn from(dir: ConntrackExpressionDirection) -> Self {
        match dir {
            ConntrackExpressionDirection::Original => IP_CT_DIR_ORIGINAL,
            ConntrackExpressionDirection::Reply => IP_CT_DIR_REPLY,
            ConntrackExpressionDirection::Other(num) => num,
        }
    }
}

impl From<u8> for ConntrackExpressionDirection {
    fn from(num: u8) -> Self {
        match num {
            IP_CT_DIR_ORIGINAL => Self::Original,
            IP_CT_DIR_REPLY => Self::Reply,
            _ => Self::Other(num),
        }
    }
}

const NFTA_CT_UNSPEC: u16 = 0;
const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;
const NFTA_CT_DIRECTION: u16 = 3;
const NFTA_CT_SREG: u16 = 4;

#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConntrackExpressionAttribute {
    Unspecified,
    DestinationRegister(Register),
    /// Conntrack data item to load.
    Key(ConntrackExpressionKey),
    /// Direction for the directional keys (addresses, ports, packet and byte
    /// counters). Omitted when the key is not directional.
    Direction(ConntrackExpressionDirection),
    SourceRegister(Register),
    Other(DefaultNla),
}

impl Nla for ConntrackExpressionAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CT_UNSPEC,
            Self::DestinationRegister(_) => NFTA_CT_DREG,
            Self::Key(_) => NFTA_CT_KEY,
            Self::Direction(_) => NFTA_CT_DIRECTION,
            Self::SourceRegister(_) => NFTA_CT_SREG,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(reg) | Self::SourceRegister(reg) => {
                append_u32_be(out, (*reg).into())
            }
            Self::Key(key) => append_u32_be(out, (*key).into()),
            Self::Direction(dir) => out.push((*dir).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for ConntrackExpressionAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind() {
            NFTA_CT_UNSPEC => Self::Unspecified,
            NFTA_CT_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_CT_DREG value")?
                    .into(),
            ),
            NFTA_CT_KEY => Self::Key(
                parse_u32_be(payload)
                    .context("invalid NFTA_CT_KEY value")?
                    .into(),
            ),
            NFTA_CT_DIRECTION => Self::Direction(
                parse_u8(payload)
                    .context("invalid NFTA_CT_DIRECTION value")?
                    .into(),
            ),
            NFTA_CT_SREG => Self::SourceRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_CT_SREG value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
