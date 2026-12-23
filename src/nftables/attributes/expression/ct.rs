// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u8, parse_u32_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_CT_UNSPEC: u16 = 0;
const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;
const NFTA_CT_DIRECTION: u16 = 3;
const NFTA_CT_SREG: u16 = 4;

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

const IP_CT_DIR_ORIGINAL: u8 = 0;
const IP_CT_DIR_REPLY: u8 = 1;

/// Conntrack key loaded by an nftables `ct` expression (`NFT_CT_*`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtKey {
    /// Connection tracking state (`NFT_CT_STATE`).
    State,
    /// Connection tracking direction (`NFT_CT_DIRECTION`).
    Direction,
    /// Connection tracking status (`NFT_CT_STATUS`).
    Status,
    /// Connection tracking mark (`NFT_CT_MARK`).
    Mark,
    /// Connection tracking security mark (`NFT_CT_SECMARK`).
    Secmark,
    /// Relative expiration in milliseconds (`NFT_CT_EXPIRATION`).
    Expiration,
    /// Assigned helper name (`NFT_CT_HELPER`).
    Helper,
    /// Layer 3 protocol (`NFT_CT_L3PROTOCOL`).
    L3Protocol,
    /// Deprecated source address (`NFT_CT_SRC`).
    Source,
    /// Deprecated destination address (`NFT_CT_DST`).
    Destination,
    /// Layer 4 protocol (`NFT_CT_PROTOCOL`).
    Protocol,
    /// Layer 4 source port (`NFT_CT_PROTO_SRC`).
    SourcePort,
    /// Layer 4 destination port (`NFT_CT_PROTO_DST`).
    DestinationPort,
    /// Connection tracking labels (`NFT_CT_LABELS`).
    Labels,
    /// Packet counter (`NFT_CT_PKTS`).
    Packets,
    /// Byte counter (`NFT_CT_BYTES`).
    Bytes,
    /// Average bytes per packet (`NFT_CT_AVGPKT`).
    AveragePacketSize,
    /// Connection tracking zone (`NFT_CT_ZONE`).
    Zone,
    /// ctnetlink event mask (`NFT_CT_EVENTMASK`).
    EventMask,
    /// IPv4 source address (`NFT_CT_SRC_IP`).
    SourceIp,
    /// IPv4 destination address (`NFT_CT_DST_IP`).
    DestinationIp,
    /// IPv6 source address (`NFT_CT_SRC_IP6`).
    SourceIp6,
    /// IPv6 destination address (`NFT_CT_DST_IP6`).
    DestinationIp6,
    /// Connection tracking ID (`NFT_CT_ID`).
    Id,
    /// Unknown or unsupported key.
    Other(u32),
}

impl From<NfCtKey> for u32 {
    fn from(value: NfCtKey) -> Self {
        match value {
            NfCtKey::State => NFT_CT_STATE,
            NfCtKey::Direction => NFT_CT_DIRECTION,
            NfCtKey::Status => NFT_CT_STATUS,
            NfCtKey::Mark => NFT_CT_MARK,
            NfCtKey::Secmark => NFT_CT_SECMARK,
            NfCtKey::Expiration => NFT_CT_EXPIRATION,
            NfCtKey::Helper => NFT_CT_HELPER,
            NfCtKey::L3Protocol => NFT_CT_L3PROTOCOL,
            NfCtKey::Source => NFT_CT_SRC,
            NfCtKey::Destination => NFT_CT_DST,
            NfCtKey::Protocol => NFT_CT_PROTOCOL,
            NfCtKey::SourcePort => NFT_CT_PROTO_SRC,
            NfCtKey::DestinationPort => NFT_CT_PROTO_DST,
            NfCtKey::Labels => NFT_CT_LABELS,
            NfCtKey::Packets => NFT_CT_PKTS,
            NfCtKey::Bytes => NFT_CT_BYTES,
            NfCtKey::AveragePacketSize => NFT_CT_AVGPKT,
            NfCtKey::Zone => NFT_CT_ZONE,
            NfCtKey::EventMask => NFT_CT_EVENTMASK,
            NfCtKey::SourceIp => NFT_CT_SRC_IP,
            NfCtKey::DestinationIp => NFT_CT_DST_IP,
            NfCtKey::SourceIp6 => NFT_CT_SRC_IP6,
            NfCtKey::DestinationIp6 => NFT_CT_DST_IP6,
            NfCtKey::Id => NFT_CT_ID,
            NfCtKey::Other(value) => value,
        }
    }
}

impl From<u32> for NfCtKey {
    fn from(value: u32) -> Self {
        match value {
            NFT_CT_STATE => Self::State,
            NFT_CT_DIRECTION => Self::Direction,
            NFT_CT_STATUS => Self::Status,
            NFT_CT_MARK => Self::Mark,
            NFT_CT_SECMARK => Self::Secmark,
            NFT_CT_EXPIRATION => Self::Expiration,
            NFT_CT_HELPER => Self::Helper,
            NFT_CT_L3PROTOCOL => Self::L3Protocol,
            NFT_CT_SRC => Self::Source,
            NFT_CT_DST => Self::Destination,
            NFT_CT_PROTOCOL => Self::Protocol,
            NFT_CT_PROTO_SRC => Self::SourcePort,
            NFT_CT_PROTO_DST => Self::DestinationPort,
            NFT_CT_LABELS => Self::Labels,
            NFT_CT_PKTS => Self::Packets,
            NFT_CT_BYTES => Self::Bytes,
            NFT_CT_AVGPKT => Self::AveragePacketSize,
            NFT_CT_ZONE => Self::Zone,
            NFT_CT_EVENTMASK => Self::EventMask,
            NFT_CT_SRC_IP => Self::SourceIp,
            NFT_CT_DST_IP => Self::DestinationIp,
            NFT_CT_SRC_IP6 => Self::SourceIp6,
            NFT_CT_DST_IP6 => Self::DestinationIp6,
            NFT_CT_ID => Self::Id,
            value => Self::Other(value),
        }
    }
}

/// Direction used by directional `ct` expression keys
/// (`enum ip_conntrack_dir`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtDirection {
    /// Original direction (`IP_CT_DIR_ORIGINAL`).
    Original,
    /// Reply direction (`IP_CT_DIR_REPLY`).
    Reply,
    /// Unknown or unsupported direction.
    Other(u8),
}

impl From<NfCtDirection> for u8 {
    fn from(value: NfCtDirection) -> Self {
        match value {
            NfCtDirection::Original => IP_CT_DIR_ORIGINAL,
            NfCtDirection::Reply => IP_CT_DIR_REPLY,
            NfCtDirection::Other(value) => value,
        }
    }
}

impl From<u8> for NfCtDirection {
    fn from(value: u8) -> Self {
        match value {
            IP_CT_DIR_ORIGINAL => Self::Original,
            IP_CT_DIR_REPLY => Self::Reply,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables `ct` expression (`NFTA_CT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtAttribute {
    /// Unspecified attribute (`NFTA_CT_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_CT_DREG`).
    DestinationRegister(NfRegister),
    /// Connection tracking key (`NFTA_CT_KEY`).
    Key(NfCtKey),
    /// Direction for directional keys (`NFTA_CT_DIRECTION`).
    Direction(NfCtDirection),
    /// Source register (`NFTA_CT_SREG`).
    SourceRegister(NfRegister),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtAttribute {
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

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(register)
            | Self::SourceRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Key(key) => append_u32_be(out, (*key).into()),
            Self::Direction(direction) => append_u8(out, (*direction).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CT_UNSPEC")?;
                Self::Unspecified
            }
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
