// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, DecodeError, DefaultMessage, Emitable, EncodeError,
    ErrorContext, NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    conntrack::NfConntrackMessage, nflog::NfULogMessage,
    nftables::NfTablesMessage, none::NfControlMessage,
};

// NfProtoFamily represents a protocol family in the netfilter header
// (nfgenmsg).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoFamily {
    Unspec,
    Inet,
    Ipv4,
    ARP,
    NetDev,
    Bridge,
    Ipv6,
    Decnet,
    Other(u8),
}

const NFPROTO_UNSPEC: u8 = 0;
const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_ARP: u8 = 3;
const NFPROTO_NETDEV: u8 = 5;
const NFPROTO_BRIDGE: u8 = 7;
const NFPROTO_IPV6: u8 = 10;
const NFPROTO_DECNET: u8 = 12;

impl From<NfProtoFamily> for u8 {
    fn from(proto_family: NfProtoFamily) -> Self {
        match proto_family {
            NfProtoFamily::Unspec => NFPROTO_UNSPEC,
            NfProtoFamily::Inet => NFPROTO_INET,
            NfProtoFamily::Ipv4 => NFPROTO_IPV4,
            NfProtoFamily::ARP => NFPROTO_ARP,
            NfProtoFamily::NetDev => NFPROTO_NETDEV,
            NfProtoFamily::Bridge => NFPROTO_BRIDGE,
            NfProtoFamily::Ipv6 => NFPROTO_IPV6,
            NfProtoFamily::Decnet => NFPROTO_DECNET,
            NfProtoFamily::Other(p) => p,
        }
    }
}

impl From<u8> for NfProtoFamily {
    fn from(proto_family_num: u8) -> Self {
        match proto_family_num {
            NFPROTO_UNSPEC => NfProtoFamily::Unspec,
            NFPROTO_INET => NfProtoFamily::Inet,
            NFPROTO_IPV4 => NfProtoFamily::Ipv4,
            NFPROTO_ARP => NfProtoFamily::ARP,
            NFPROTO_NETDEV => NfProtoFamily::NetDev,
            NFPROTO_BRIDGE => NfProtoFamily::Bridge,
            NFPROTO_IPV6 => NfProtoFamily::Ipv6,
            NFPROTO_DECNET => NfProtoFamily::Decnet,
            _ => NfProtoFamily::Other(proto_family_num),
        }
    }
}

pub(crate) const NETFILTER_HEADER_LEN: usize = 4;

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct NetfilterHeaderBuffer {
    family: u8,
    version: u8,
    res_id: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfHeader {
    pub family: NfProtoFamily,
    pub version: u8,
    pub res_id: u16,
}

impl NfHeader {
    pub fn new(family: NfProtoFamily, version: u8, res_id: u16) -> Self {
        Self {
            family,
            version,
            res_id,
        }
    }

    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = NetfilterHeaderBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    NETFILTER_HEADER_LEN,
                )
            })?;
        Ok(Self {
            family: raw.family.into(),
            version: raw.version,
            res_id: u16::from_be(raw.res_id),
        })
    }
}

impl From<&NfHeader> for NetfilterHeaderBuffer {
    fn from(header: &NfHeader) -> Self {
        Self {
            family: header.family.into(),
            version: header.version,
            res_id: header.res_id.to_be(),
        }
    }
}

impl Emitable for NfHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = NetfilterHeaderBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

// Defined in Linux kernel: include/uapi/linux/netfilter/nfnetlink.h
const NFNL_SUBSYS_NONE: u8 = 0;
const NFNL_SUBSYS_CTNETLINK: u8 = 1;
const NFNL_SUBSYS_ULOG: u8 = 4;
const NFNL_SUBSYS_NFTABLES: u8 = 10;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfSubsystem {
    None,
    ULog,
    Conntrack,
    NfTables,
    Other(u8),
}

impl From<u8> for NfSubsystem {
    fn from(value: u8) -> Self {
        match value {
            NFNL_SUBSYS_NONE => Self::None,
            NFNL_SUBSYS_ULOG => Self::ULog,
            NFNL_SUBSYS_CTNETLINK => Self::Conntrack,
            NFNL_SUBSYS_NFTABLES => Self::NfTables,
            v => Self::Other(v),
        }
    }
}

impl From<NfSubsystem> for u8 {
    fn from(value: NfSubsystem) -> Self {
        match value {
            NfSubsystem::None => NFNL_SUBSYS_NONE,
            NfSubsystem::ULog => NFNL_SUBSYS_ULOG,
            NfSubsystem::Conntrack => NFNL_SUBSYS_CTNETLINK,
            NfSubsystem::NfTables => NFNL_SUBSYS_NFTABLES,
            NfSubsystem::Other(v) => v,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfMessageInner {
    None(NfControlMessage),
    ULog(NfULogMessage),
    Conntrack(NfConntrackMessage),
    NfTables(NfTablesMessage),
    /// A message from a subsystem unknown to this crate.
    ///
    /// The message type is the full netlink message type:
    /// `(subsystem << 8) | subsystem_message_type`. The payload contains the
    /// raw bytes after the netfilter header.
    Other(DefaultMessage),
}

impl From<NfULogMessage> for NfMessageInner {
    fn from(message: NfULogMessage) -> Self {
        Self::ULog(message)
    }
}

impl From<NfConntrackMessage> for NfMessageInner {
    fn from(message: NfConntrackMessage) -> Self {
        Self::Conntrack(message)
    }
}

impl From<NfTablesMessage> for NfMessageInner {
    fn from(message: NfTablesMessage) -> Self {
        Self::NfTables(message)
    }
}

impl From<NfControlMessage> for NfMessageInner {
    fn from(message: NfControlMessage) -> Self {
        Self::None(message)
    }
}

impl Emitable for NfMessageInner {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfMessageInner::None(message) => message.emit_nested(out)?,
            NfMessageInner::ULog(message) => message.emit_nested(out)?,
            NfMessageInner::Conntrack(message) => message.emit_nested(out)?,
            NfMessageInner::NfTables(message) => message.emit_nested(out)?,
            NfMessageInner::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NfMessage {
    pub header: NfHeader,
    pub inner: NfMessageInner,
}

impl NfMessage {
    pub fn new<T: Into<NfMessageInner>>(header: NfHeader, inner: T) -> Self {
        Self {
            header,
            inner: inner.into(),
        }
    }

    pub fn sub_system(&self) -> NfSubsystem {
        match &self.inner {
            NfMessageInner::None(_) => NfSubsystem::None,
            NfMessageInner::ULog(_) => NfSubsystem::ULog,
            NfMessageInner::Conntrack(_) => NfSubsystem::Conntrack,
            NfMessageInner::NfTables(_) => NfSubsystem::NfTables,
            NfMessageInner::Other(message) => {
                NfSubsystem::from((message.message_type() >> 8) as u8)
            }
        }
    }

    pub fn message_type(&self) -> u16 {
        ((u8::from(self.sub_system()) as u16) << 8)
            | self.inner_message_type() as u16
    }

    fn inner_message_type(&self) -> u8 {
        match &self.inner {
            NfMessageInner::None(message) => message.message_type().into(),
            NfMessageInner::ULog(message) => message.message_type().into(),
            NfMessageInner::Conntrack(message) => message.message_type().into(),
            NfMessageInner::NfTables(message) => message.message_type().into(),
            NfMessageInner::Other(message) => message.message_type() as u8,
        }
    }
}

impl ParseableParametrized<[u8], u16> for NfMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        let header =
            NfHeader::parse(buf).context("failed to parse netfilter header")?;
        let raw_message_type = message_type;
        let subsys = (raw_message_type >> 8) as u8;
        let message_type = raw_message_type as u8;
        let inner = match NfSubsystem::from(subsys) {
            NfSubsystem::None => NfMessageInner::None(
                NfControlMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse nfnetlink control message payload")?,
            ),
            NfSubsystem::ULog => NfMessageInner::ULog(
                NfULogMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse nflog payload")?,
            ),
            NfSubsystem::Conntrack => NfMessageInner::Conntrack(
                NfConntrackMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse conntrack payload")?,
            ),
            NfSubsystem::NfTables => NfMessageInner::NfTables(
                NfTablesMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse nftables payload")?,
            ),
            NfSubsystem::Other(_) => {
                NfMessageInner::Other(DefaultMessage::new(
                    raw_message_type,
                    buf[NETFILTER_HEADER_LEN..].to_vec(),
                ))
            }
        };
        Ok(NfMessage::new(header, inner))
    }
}

impl Emitable for NfMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        self.inner.emit_nested(out)
    }
}

impl NetlinkMessagePayload for NfMessage {
    fn message_type(&self) -> u16 {
        self.message_type()
    }
}

impl NetlinkDeserializable for NfMessage {
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        NfMessage::parse_with_param(payload, header.message_type)
    }
}
