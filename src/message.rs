// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use crate::NfNlaParseMode;

use netlink_packet_core::{
    append_bytes, DecodeError, DefaultMessage, Emitable, EncodeError,
    ErrorContext, NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[cfg(feature = "acct")]
use crate::acct::NfAcctMessage;
#[cfg(feature = "conntrack")]
use crate::conntrack::NfConntrackMessage;
#[cfg(feature = "conntrack-expectation")]
use crate::conntrack_expectation::NfConntrackExpectationMessage;
#[cfg(feature = "conntrack-helper")]
use crate::conntrack_helper::NfConntrackHelperMessage;
#[cfg(feature = "conntrack-timeout")]
use crate::conntrack_timeout::NfConntrackTimeoutMessage;
#[cfg(feature = "control")]
use crate::control::NfControlMessage;
#[cfg(feature = "hook")]
use crate::hook::NfHookMessage;
#[cfg(feature = "ipset")]
use crate::ipset::NfIpSetMessage;
#[cfg(feature = "nflog")]
use crate::nflog::NfUlogMessage;
#[cfg(feature = "nft-compat")]
use crate::nft_compat::NfNftCompatMessage;
#[cfg(feature = "nftables")]
use crate::nftables::NftablesMessage;
#[cfg(feature = "osf")]
use crate::osf::NfOsfMessage;
#[cfg(feature = "queue")]
use crate::queue::NfQueueMessage;

/// Protocol family in the netfilter header (`nfgenmsg.nfgen_family`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfProtoFamily {
    /// Unspecified protocol family (`NFPROTO_UNSPEC`).
    Unspec,
    /// IPv4 and IPv6 (`NFPROTO_INET`).
    Inet,
    /// IPv4 (`NFPROTO_IPV4`).
    Ipv4,
    /// ARP (`NFPROTO_ARP`).
    Arp,
    /// Ingress and egress netdevice hooks (`NFPROTO_NETDEV`).
    NetDev,
    /// Bridge family (`NFPROTO_BRIDGE`).
    Bridge,
    /// IPv6 (`NFPROTO_IPV6`).
    Ipv6,
    /// DECnet (`NFPROTO_DECNET`).
    Decnet,
    /// Unknown or unsupported protocol family value.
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
            NfProtoFamily::Arp => NFPROTO_ARP,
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
            NFPROTO_ARP => NfProtoFamily::Arp,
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

/// Netfilter message header (`struct nfgenmsg`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfHeader {
    /// Protocol family.
    pub family: NfProtoFamily,
    /// Netfilter protocol version; currently `0`.
    pub version: u8,
    /// 16-bit resource ID stored in host byte order.
    ///
    /// It is encoded in network byte order on the wire. It carries the
    /// subsystem ID for control batch messages and the group number for
    /// NFLOG messages.
    pub res_id: u16,
}

impl NfHeader {
    /// Create a new netfilter header.
    pub fn new(family: NfProtoFamily, version: u8, res_id: u16) -> Self {
        Self {
            family,
            version,
            res_id,
        }
    }

    /// Parse a 4-byte netfilter header from `payload`.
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
const NFNL_SUBSYS_CTNETLINK_EXP: u8 = 2;
const NFNL_SUBSYS_QUEUE: u8 = 3;
const NFNL_SUBSYS_ULOG: u8 = 4;
const NFNL_SUBSYS_OSF: u8 = 5;
const NFNL_SUBSYS_IPSET: u8 = 6;
const NFNL_SUBSYS_ACCT: u8 = 7;
const NFNL_SUBSYS_CTNETLINK_TIMEOUT: u8 = 8;
const NFNL_SUBSYS_CTHELPER: u8 = 9;
const NFNL_SUBSYS_NFTABLES: u8 = 10;
const NFNL_SUBSYS_NFT_COMPAT: u8 = 11;
const NFNL_SUBSYS_HOOK: u8 = 12;

/// Netfilter subsystem identifier encoded in the high byte of the netlink
/// message type.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum NfSubsystem {
    /// nfnetlink control and batch messages (`NFNL_SUBSYS_NONE`).
    Control,
    /// NFLOG packet logging (`NFNL_SUBSYS_ULOG`).
    Ulog,
    /// Connection tracking (`NFNL_SUBSYS_CTNETLINK`).
    Conntrack,
    /// Connection tracking expectations (`NFNL_SUBSYS_CTNETLINK_EXP`).
    ConntrackExpectation,
    /// Packet queueing (`NFNL_SUBSYS_QUEUE`).
    Queue,
    /// nftables (`NFNL_SUBSYS_NFTABLES`).
    Nftables,
    /// OS fingerprinting (`NFNL_SUBSYS_OSF`).
    Osf,
    /// ipset (`NFNL_SUBSYS_IPSET`).
    IpSet,
    /// Netfilter accounting (`NFNL_SUBSYS_ACCT`).
    Acct,
    /// Connection tracking timeouts (`NFNL_SUBSYS_CTNETLINK_TIMEOUT`).
    ConntrackTimeout,
    /// Connection tracking helpers (`NFNL_SUBSYS_CTHELPER`).
    ConntrackHelper,
    /// Legacy iptables compatibility (`NFNL_SUBSYS_NFT_COMPAT`).
    NftCompat,
    /// Netfilter hooks (`NFNL_SUBSYS_HOOK`).
    Hook,
    /// Unknown subsystem ID.
    Other(u8),
}

impl From<u8> for NfSubsystem {
    fn from(value: u8) -> Self {
        match value {
            NFNL_SUBSYS_NONE => Self::Control,
            NFNL_SUBSYS_ULOG => Self::Ulog,
            NFNL_SUBSYS_CTNETLINK => Self::Conntrack,
            NFNL_SUBSYS_CTNETLINK_EXP => Self::ConntrackExpectation,
            NFNL_SUBSYS_QUEUE => Self::Queue,
            NFNL_SUBSYS_OSF => Self::Osf,
            NFNL_SUBSYS_IPSET => Self::IpSet,
            NFNL_SUBSYS_ACCT => Self::Acct,
            NFNL_SUBSYS_CTNETLINK_TIMEOUT => Self::ConntrackTimeout,
            NFNL_SUBSYS_CTHELPER => Self::ConntrackHelper,
            NFNL_SUBSYS_NFTABLES => Self::Nftables,
            NFNL_SUBSYS_NFT_COMPAT => Self::NftCompat,
            NFNL_SUBSYS_HOOK => Self::Hook,
            v => Self::Other(v),
        }
    }
}

impl From<NfSubsystem> for u8 {
    fn from(value: NfSubsystem) -> Self {
        match value {
            NfSubsystem::Control => NFNL_SUBSYS_NONE,
            NfSubsystem::Ulog => NFNL_SUBSYS_ULOG,
            NfSubsystem::Conntrack => NFNL_SUBSYS_CTNETLINK,
            NfSubsystem::ConntrackExpectation => NFNL_SUBSYS_CTNETLINK_EXP,
            NfSubsystem::Queue => NFNL_SUBSYS_QUEUE,
            NfSubsystem::Osf => NFNL_SUBSYS_OSF,
            NfSubsystem::IpSet => NFNL_SUBSYS_IPSET,
            NfSubsystem::Acct => NFNL_SUBSYS_ACCT,
            NfSubsystem::ConntrackTimeout => NFNL_SUBSYS_CTNETLINK_TIMEOUT,
            NfSubsystem::ConntrackHelper => NFNL_SUBSYS_CTHELPER,
            NfSubsystem::Nftables => NFNL_SUBSYS_NFTABLES,
            NfSubsystem::NftCompat => NFNL_SUBSYS_NFT_COMPAT,
            NfSubsystem::Hook => NFNL_SUBSYS_HOOK,
            NfSubsystem::Other(v) => v,
        }
    }
}

/// Subsystem-specific netfilter message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfMessageInner {
    /// Netfilter accounting message.
    #[cfg(feature = "acct")]
    Acct(NfAcctMessage),
    /// nfnetlink control message.
    #[cfg(feature = "control")]
    Control(NfControlMessage),
    /// Netfilter hook message.
    #[cfg(feature = "hook")]
    Hook(NfHookMessage),
    /// NFLOG message.
    #[cfg(feature = "nflog")]
    Ulog(NfUlogMessage),
    /// Connection tracking expectation message.
    #[cfg(feature = "conntrack-expectation")]
    ConntrackExpectation(NfConntrackExpectationMessage),
    /// Connection tracking helper message.
    #[cfg(feature = "conntrack-helper")]
    ConntrackHelper(NfConntrackHelperMessage),
    /// Connection tracking message.
    #[cfg(feature = "conntrack")]
    Conntrack(NfConntrackMessage),
    /// Connection tracking timeout message.
    #[cfg(feature = "conntrack-timeout")]
    ConntrackTimeout(NfConntrackTimeoutMessage),
    /// ipset message.
    #[cfg(feature = "ipset")]
    IpSet(NfIpSetMessage),
    /// OS fingerprint message.
    #[cfg(feature = "osf")]
    Osf(NfOsfMessage),
    /// Netfilter queue message.
    #[cfg(feature = "queue")]
    Queue(NfQueueMessage),
    /// nftables compatibility message.
    #[cfg(feature = "nft-compat")]
    NftCompat(NfNftCompatMessage),
    /// nftables message.
    #[cfg(feature = "nftables")]
    Nftables(NftablesMessage),
    /// A message from a subsystem without a typed message representation.
    ///
    /// The message type is the full netlink message type:
    /// `(subsystem << 8) | subsystem_message_type`. The payload contains the
    /// raw bytes after the netfilter header. This includes known subsystem IDs
    /// that do not yet have a typed module and IDs unknown to this crate.
    Other(DefaultMessage),
}

#[cfg(feature = "acct")]
impl From<NfAcctMessage> for NfMessageInner {
    fn from(message: NfAcctMessage) -> Self {
        Self::Acct(message)
    }
}

#[cfg(feature = "hook")]
impl From<NfHookMessage> for NfMessageInner {
    fn from(message: NfHookMessage) -> Self {
        Self::Hook(message)
    }
}

#[cfg(feature = "nflog")]
impl From<NfUlogMessage> for NfMessageInner {
    fn from(message: NfUlogMessage) -> Self {
        Self::Ulog(message)
    }
}

#[cfg(feature = "conntrack")]
impl From<NfConntrackMessage> for NfMessageInner {
    fn from(message: NfConntrackMessage) -> Self {
        Self::Conntrack(message)
    }
}

#[cfg(feature = "conntrack-expectation")]
impl From<NfConntrackExpectationMessage> for NfMessageInner {
    fn from(message: NfConntrackExpectationMessage) -> Self {
        Self::ConntrackExpectation(message)
    }
}

#[cfg(feature = "conntrack-helper")]
impl From<NfConntrackHelperMessage> for NfMessageInner {
    fn from(message: NfConntrackHelperMessage) -> Self {
        Self::ConntrackHelper(message)
    }
}

#[cfg(feature = "conntrack-timeout")]
impl From<NfConntrackTimeoutMessage> for NfMessageInner {
    fn from(message: NfConntrackTimeoutMessage) -> Self {
        Self::ConntrackTimeout(message)
    }
}

#[cfg(feature = "ipset")]
impl From<NfIpSetMessage> for NfMessageInner {
    fn from(message: NfIpSetMessage) -> Self {
        Self::IpSet(message)
    }
}

#[cfg(feature = "osf")]
impl From<NfOsfMessage> for NfMessageInner {
    fn from(message: NfOsfMessage) -> Self {
        Self::Osf(message)
    }
}

#[cfg(feature = "queue")]
impl From<NfQueueMessage> for NfMessageInner {
    fn from(message: NfQueueMessage) -> Self {
        Self::Queue(message)
    }
}

#[cfg(feature = "nft-compat")]
impl From<NfNftCompatMessage> for NfMessageInner {
    fn from(message: NfNftCompatMessage) -> Self {
        Self::NftCompat(message)
    }
}

#[cfg(feature = "nftables")]
impl From<NftablesMessage> for NfMessageInner {
    fn from(message: NftablesMessage) -> Self {
        Self::Nftables(message)
    }
}

#[cfg(feature = "control")]
impl From<NfControlMessage> for NfMessageInner {
    fn from(message: NfControlMessage) -> Self {
        Self::Control(message)
    }
}

impl Emitable for NfMessageInner {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            #[cfg(feature = "acct")]
            NfMessageInner::Acct(message) => message.emit_nested(out)?,
            #[cfg(feature = "control")]
            NfMessageInner::Control(message) => message.emit_nested(out)?,
            #[cfg(feature = "hook")]
            NfMessageInner::Hook(message) => message.emit_nested(out)?,
            #[cfg(feature = "nflog")]
            NfMessageInner::Ulog(message) => message.emit_nested(out)?,
            #[cfg(feature = "conntrack-expectation")]
            NfMessageInner::ConntrackExpectation(message) => {
                message.emit_nested(out)?
            }
            #[cfg(feature = "conntrack-helper")]
            NfMessageInner::ConntrackHelper(message) => {
                message.emit_nested(out)?
            }
            #[cfg(feature = "conntrack")]
            NfMessageInner::Conntrack(message) => message.emit_nested(out)?,
            #[cfg(feature = "conntrack-timeout")]
            NfMessageInner::ConntrackTimeout(message) => {
                message.emit_nested(out)?
            }
            #[cfg(feature = "ipset")]
            NfMessageInner::IpSet(message) => message.emit_nested(out)?,
            #[cfg(feature = "osf")]
            NfMessageInner::Osf(message) => message.emit_nested(out)?,
            #[cfg(feature = "queue")]
            NfMessageInner::Queue(message) => message.emit_nested(out)?,
            #[cfg(feature = "nft-compat")]
            NfMessageInner::NftCompat(message) => message.emit_nested(out)?,
            #[cfg(feature = "nftables")]
            NfMessageInner::Nftables(message) => message.emit_nested(out)?,
            NfMessageInner::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

/// A netfilter netlink message.
///
/// The message consists of the netfilter header followed by a
/// subsystem-specific payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NfMessage {
    /// Netfilter header.
    pub header: NfHeader,
    /// Subsystem-specific message payload.
    pub inner: NfMessageInner,
}

impl NfMessage {
    /// Create a new netfilter message from a header and a payload that is
    /// convertible into [`NfMessageInner`].
    pub fn new<T: Into<NfMessageInner>>(header: NfHeader, inner: T) -> Self {
        Self {
            header,
            inner: inner.into(),
        }
    }

    /// Return the netfilter subsystem inferred from the message payload or
    /// opaque message type.
    pub fn subsystem(&self) -> NfSubsystem {
        match &self.inner {
            #[cfg(feature = "acct")]
            NfMessageInner::Acct(_) => NfSubsystem::Acct,
            #[cfg(feature = "control")]
            NfMessageInner::Control(_) => NfSubsystem::Control,
            #[cfg(feature = "hook")]
            NfMessageInner::Hook(_) => NfSubsystem::Hook,
            #[cfg(feature = "nflog")]
            NfMessageInner::Ulog(_) => NfSubsystem::Ulog,
            #[cfg(feature = "conntrack-expectation")]
            NfMessageInner::ConntrackExpectation(_) => {
                NfSubsystem::ConntrackExpectation
            }
            #[cfg(feature = "conntrack-helper")]
            NfMessageInner::ConntrackHelper(_) => NfSubsystem::ConntrackHelper,
            #[cfg(feature = "conntrack")]
            NfMessageInner::Conntrack(_) => NfSubsystem::Conntrack,
            #[cfg(feature = "conntrack-timeout")]
            NfMessageInner::ConntrackTimeout(_) => {
                NfSubsystem::ConntrackTimeout
            }
            #[cfg(feature = "ipset")]
            NfMessageInner::IpSet(_) => NfSubsystem::IpSet,
            #[cfg(feature = "osf")]
            NfMessageInner::Osf(_) => NfSubsystem::Osf,
            #[cfg(feature = "queue")]
            NfMessageInner::Queue(_) => NfSubsystem::Queue,
            #[cfg(feature = "nft-compat")]
            NfMessageInner::NftCompat(_) => NfSubsystem::NftCompat,
            #[cfg(feature = "nftables")]
            NfMessageInner::Nftables(_) => NfSubsystem::Nftables,
            NfMessageInner::Other(message) => {
                NfSubsystem::from((message.message_type() >> 8) as u8)
            }
        }
    }

    /// Return the combined 16-bit netlink message type:
    /// `(subsystem << 8) | subsystem_message_type`.
    pub fn message_type(&self) -> u16 {
        ((u8::from(self.subsystem()) as u16) << 8)
            | self.inner_message_type() as u16
    }

    fn inner_message_type(&self) -> u8 {
        match &self.inner {
            #[cfg(feature = "acct")]
            NfMessageInner::Acct(message) => message.message_type().into(),
            #[cfg(feature = "control")]
            NfMessageInner::Control(message) => message.message_type().into(),
            #[cfg(feature = "hook")]
            NfMessageInner::Hook(message) => message.message_type().into(),
            #[cfg(feature = "nflog")]
            NfMessageInner::Ulog(message) => message.message_type().into(),
            #[cfg(feature = "conntrack-expectation")]
            NfMessageInner::ConntrackExpectation(message) => {
                message.message_type().into()
            }
            #[cfg(feature = "conntrack-helper")]
            NfMessageInner::ConntrackHelper(message) => {
                message.message_type().into()
            }
            #[cfg(feature = "conntrack")]
            NfMessageInner::Conntrack(message) => message.message_type().into(),
            #[cfg(feature = "conntrack-timeout")]
            NfMessageInner::ConntrackTimeout(message) => {
                message.message_type().into()
            }
            #[cfg(feature = "ipset")]
            NfMessageInner::IpSet(message) => message.message_type().into(),
            #[cfg(feature = "osf")]
            NfMessageInner::Osf(message) => message.message_type().into(),
            #[cfg(feature = "queue")]
            NfMessageInner::Queue(message) => message.message_type().into(),
            #[cfg(feature = "nft-compat")]
            NfMessageInner::NftCompat(message) => message.message_type().into(),
            #[cfg(feature = "nftables")]
            NfMessageInner::Nftables(message) => message.message_type().into(),
            NfMessageInner::Other(message) => message.message_type() as u8,
        }
    }
}

impl NfMessage {
    /// Parse a netfilter message using an explicit `NLA_F_NESTED` mode.
    ///
    /// The mode currently applies to nftables payloads; other subsystems are
    /// parsed as before.
    pub fn parse_with_param_mode(
        buf: &[u8],
        message_type: u16,
        mode: NfNlaParseMode,
    ) -> Result<Self, DecodeError> {
        let message = Self::parse_with_param(buf, message_type)?;
        message.validate_nested_mode(mode)?;
        Ok(message)
    }

    /// Parse a netfilter message in strict `NLA_F_NESTED` mode.
    pub fn parse_with_param_strict(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_param_mode(buf, message_type, NfNlaParseMode::Strict)
    }

    /// Parse a netfilter message in legacy `NLA_F_NESTED` mode.
    pub fn parse_with_param_legacy(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        Self::parse_with_param_mode(buf, message_type, NfNlaParseMode::Legacy)
    }

    /// Validate the payload using an explicit `NLA_F_NESTED` mode.
    pub fn validate_nested_mode(
        &self,
        mode: NfNlaParseMode,
    ) -> Result<(), DecodeError> {
        match &self.inner {
            #[cfg(feature = "nftables")]
            NfMessageInner::Nftables(message) => {
                message.validate_nested_mode(mode)
            }
            _ => Ok(()),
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
        let _ = message_type;
        let inner = match NfSubsystem::from(subsys) {
            #[cfg(feature = "acct")]
            NfSubsystem::Acct => NfMessageInner::Acct(
                NfAcctMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse netfilter accounting payload")?,
            ),
            #[cfg(feature = "control")]
            NfSubsystem::Control => NfMessageInner::Control(
                NfControlMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse nfnetlink control message payload")?,
            ),
            #[cfg(feature = "hook")]
            NfSubsystem::Hook => NfMessageInner::Hook(
                NfHookMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse netfilter hook payload")?,
            ),
            #[cfg(feature = "nflog")]
            NfSubsystem::Ulog => NfMessageInner::Ulog(
                NfUlogMessage::parse_with_family(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                    header.family,
                )
                .context("failed to parse nflog payload")?,
            ),
            #[cfg(feature = "conntrack")]
            NfSubsystem::Conntrack => NfMessageInner::Conntrack(
                NfConntrackMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse conntrack payload")?,
            ),
            #[cfg(feature = "conntrack-expectation")]
            NfSubsystem::ConntrackExpectation => {
                NfMessageInner::ConntrackExpectation(
                    NfConntrackExpectationMessage::parse_with_param(
                        &buf[NETFILTER_HEADER_LEN..],
                        message_type,
                    )
                    .context("failed to parse conntrack expectation payload")?,
                )
            }
            #[cfg(feature = "conntrack-helper")]
            NfSubsystem::ConntrackHelper => NfMessageInner::ConntrackHelper(
                NfConntrackHelperMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse conntrack helper payload")?,
            ),
            #[cfg(feature = "conntrack-timeout")]
            NfSubsystem::ConntrackTimeout => NfMessageInner::ConntrackTimeout(
                NfConntrackTimeoutMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse conntrack timeout payload")?,
            ),
            #[cfg(feature = "ipset")]
            NfSubsystem::IpSet => NfMessageInner::IpSet(
                NfIpSetMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse ipset payload")?,
            ),
            #[cfg(feature = "osf")]
            NfSubsystem::Osf => NfMessageInner::Osf(
                NfOsfMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse OS fingerprint payload")?,
            ),
            #[cfg(feature = "queue")]
            NfSubsystem::Queue => NfMessageInner::Queue(
                NfQueueMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse netfilter queue payload")?,
            ),
            #[cfg(feature = "nft-compat")]
            NfSubsystem::NftCompat => NfMessageInner::NftCompat(
                NfNftCompatMessage::parse_with_param(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                )
                .context("failed to parse nftables compatibility payload")?,
            ),
            #[cfg(feature = "nftables")]
            NfSubsystem::Nftables => NfMessageInner::Nftables(
                NftablesMessage::parse_with_family(
                    &buf[NETFILTER_HEADER_LEN..],
                    message_type,
                    header.family,
                )
                .context("failed to parse nftables payload")?,
            ),
            _ => NfMessageInner::Other(DefaultMessage::new(
                raw_message_type,
                buf[NETFILTER_HEADER_LEN..].to_vec(),
            )),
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
