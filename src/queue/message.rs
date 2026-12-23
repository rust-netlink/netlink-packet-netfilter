// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, append_u64_be, parse_string,
    parse_u16_be, parse_u32_be, parse_u64_be, DecodeError, DecodeErrorKind,
    DefaultNla, Emitable, EncodeError, ErrorContext, EthernetProtocol, Nla,
    NlaBuffer, Parseable, ParseableParametrized, NLA_F_NESTED,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::conntrack::{NfConntrackAttribute, NfConntrackInfo};
use crate::conntrack_expectation::NfConntrackExpectationAttribute;
use crate::nlas::validate_fixed_payload_len;
use crate::{NfDefaultMessage, NfNlaList};

// Defined in Linux kernel: include/uapi/linux/netfilter/nfnetlink_queue.h
const NFQNL_MSG_PACKET: u8 = 0;
const NFQNL_MSG_VERDICT: u8 = 1;
const NFQNL_MSG_CONFIG: u8 = 2;
const NFQNL_MSG_VERDICT_BATCH: u8 = 3;

const NFQA_UNSPEC: u16 = 0;
const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_TIMESTAMP: u16 = 4;
const NFQA_IFINDEX_INDEV: u16 = 5;
const NFQA_IFINDEX_OUTDEV: u16 = 6;
const NFQA_IFINDEX_PHYSINDEV: u16 = 7;
const NFQA_IFINDEX_PHYSOUTDEV: u16 = 8;
const NFQA_HWADDR: u16 = 9;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CT: u16 = 11;
const NFQA_CT_INFO: u16 = 12;
const NFQA_CAP_LEN: u16 = 13;
const NFQA_SKB_INFO: u16 = 14;
const NFQA_EXP: u16 = 15;
const NFQA_UID: u16 = 16;
const NFQA_GID: u16 = 17;
const NFQA_SECCTX: u16 = 18;
const NFQA_VLAN: u16 = 19;
const NFQA_L2HDR: u16 = 20;
const NFQA_PRIORITY: u16 = 21;
const NFQA_CGROUP_CLASSID: u16 = 22;

const NFQA_CFG_UNSPEC: u16 = 0;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

const NFQA_VLAN_UNSPEC: u16 = 0;
const NFQA_VLAN_PROTO: u16 = 1;
const NFQA_VLAN_TCI: u16 = 2;

const NFQNL_CFG_CMD_NONE: u8 = 0;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_CFG_CMD_UNBIND: u8 = 2;
const NFQNL_CFG_CMD_PF_BIND: u8 = 3;
const NFQNL_CFG_CMD_PF_UNBIND: u8 = 4;

const NFQNL_COPY_NONE: u8 = 0;
const NFQNL_COPY_META: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;

const NFQA_CFG_F_FAIL_OPEN: u32 = 1 << 0;
const NFQA_CFG_F_CONNTRACK: u32 = 1 << 1;
const NFQA_CFG_F_GSO: u32 = 1 << 2;
const NFQA_CFG_F_UID_GID: u32 = 1 << 3;
const NFQA_CFG_F_SECCTX: u32 = 1 << 4;

const NFQA_SKB_CSUMNOTREADY: u32 = 1 << 0;
const NFQA_SKB_GSO: u32 = 1 << 1;
const NFQA_SKB_CSUM_NOTVERIFIED: u32 = 1 << 2;

const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NF_STOLEN: u32 = 2;
const NF_QUEUE: u32 = 3;
const NF_REPEAT: u32 = 4;
const NF_STOP: u32 = 5;

const MAX_HW_ADDR_LEN: usize = 8;

/// Netfilter queue message type (`enum nfqnl_msg_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueMessageType {
    /// Packet delivered from the kernel to userspace (`NFQNL_MSG_PACKET`).
    Packet,
    /// Verdict from userspace to the kernel (`NFQNL_MSG_VERDICT`).
    Verdict,
    /// Queue configuration request (`NFQNL_MSG_CONFIG`).
    Config,
    /// Batch of verdicts from userspace to the kernel
    /// (`NFQNL_MSG_VERDICT_BATCH`).
    VerdictBatch,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfQueueMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFQNL_MSG_PACKET => Self::Packet,
            NFQNL_MSG_VERDICT => Self::Verdict,
            NFQNL_MSG_CONFIG => Self::Config,
            NFQNL_MSG_VERDICT_BATCH => Self::VerdictBatch,
            value => Self::Other(value),
        }
    }
}

impl From<NfQueueMessageType> for u8 {
    fn from(value: NfQueueMessageType) -> Self {
        match value {
            NfQueueMessageType::Packet => NFQNL_MSG_PACKET,
            NfQueueMessageType::Verdict => NFQNL_MSG_VERDICT,
            NfQueueMessageType::Config => NFQNL_MSG_CONFIG,
            NfQueueMessageType::VerdictBatch => NFQNL_MSG_VERDICT_BATCH,
            NfQueueMessageType::Other(value) => value,
        }
    }
}

/// Verdict code in an `NFQA_VERDICT_HDR` attribute (`NF_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueVerdict {
    /// Drop the packet (`NF_DROP`).
    Drop,
    /// Accept the packet (`NF_ACCEPT`).
    Accept,
    /// The packet is owned by someone else (`NF_STOLEN`).
    Stolen,
    /// Queue the packet again (`NF_QUEUE`).
    Queue,
    /// Repeat the current hook (`NF_REPEAT`).
    Repeat,
    /// Stop traversing the current hook (`NF_STOP`).
    Stop,
    /// Unknown or unsupported verdict code.
    Other(u32),
}

impl From<u32> for NfQueueVerdict {
    fn from(value: u32) -> Self {
        match value {
            NF_DROP => Self::Drop,
            NF_ACCEPT => Self::Accept,
            NF_STOLEN => Self::Stolen,
            NF_QUEUE => Self::Queue,
            NF_REPEAT => Self::Repeat,
            NF_STOP => Self::Stop,
            value => Self::Other(value),
        }
    }
}

impl From<NfQueueVerdict> for u32 {
    fn from(value: NfQueueVerdict) -> Self {
        match value {
            NfQueueVerdict::Drop => NF_DROP,
            NfQueueVerdict::Accept => NF_ACCEPT,
            NfQueueVerdict::Stolen => NF_STOLEN,
            NfQueueVerdict::Queue => NF_QUEUE,
            NfQueueVerdict::Repeat => NF_REPEAT,
            NfQueueVerdict::Stop => NF_STOP,
            NfQueueVerdict::Other(value) => value,
        }
    }
}

/// Queue configuration command (`enum nfqnl_msg_config_cmds`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueConfigCommandType {
    /// No command (`NFQNL_CFG_CMD_NONE`).
    None,
    /// Bind to a queue (`NFQNL_CFG_CMD_BIND`).
    Bind,
    /// Unbind from a queue (`NFQNL_CFG_CMD_UNBIND`).
    Unbind,
    /// Bind to a protocol family (`NFQNL_CFG_CMD_PF_BIND`).
    PfBind,
    /// Unbind from a protocol family (`NFQNL_CFG_CMD_PF_UNBIND`).
    PfUnbind,
    /// Unknown or unsupported command.
    Other(u8),
}

impl From<u8> for NfQueueConfigCommandType {
    fn from(value: u8) -> Self {
        match value {
            NFQNL_CFG_CMD_NONE => Self::None,
            NFQNL_CFG_CMD_BIND => Self::Bind,
            NFQNL_CFG_CMD_UNBIND => Self::Unbind,
            NFQNL_CFG_CMD_PF_BIND => Self::PfBind,
            NFQNL_CFG_CMD_PF_UNBIND => Self::PfUnbind,
            value => Self::Other(value),
        }
    }
}

impl From<NfQueueConfigCommandType> for u8 {
    fn from(value: NfQueueConfigCommandType) -> Self {
        match value {
            NfQueueConfigCommandType::None => NFQNL_CFG_CMD_NONE,
            NfQueueConfigCommandType::Bind => NFQNL_CFG_CMD_BIND,
            NfQueueConfigCommandType::Unbind => NFQNL_CFG_CMD_UNBIND,
            NfQueueConfigCommandType::PfBind => NFQNL_CFG_CMD_PF_BIND,
            NfQueueConfigCommandType::PfUnbind => NFQNL_CFG_CMD_PF_UNBIND,
            NfQueueConfigCommandType::Other(value) => value,
        }
    }
}

/// Packet copy mode in an `NFQA_CFG_PARAMS` attribute
/// (`enum nfqnl_config_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueCopyMode {
    /// Do not copy packets (`NFQNL_COPY_NONE`).
    None,
    /// Copy packet metadata only (`NFQNL_COPY_META`).
    Meta,
    /// Copy packets up to the configured range (`NFQNL_COPY_PACKET`).
    Packet,
    /// Unknown or unsupported copy mode.
    Other(u8),
}

impl From<u8> for NfQueueCopyMode {
    fn from(value: u8) -> Self {
        match value {
            NFQNL_COPY_NONE => Self::None,
            NFQNL_COPY_META => Self::Meta,
            NFQNL_COPY_PACKET => Self::Packet,
            value => Self::Other(value),
        }
    }
}

impl From<NfQueueCopyMode> for u8 {
    fn from(value: NfQueueCopyMode) -> Self {
        match value {
            NfQueueCopyMode::None => NFQNL_COPY_NONE,
            NfQueueCopyMode::Meta => NFQNL_COPY_META,
            NfQueueCopyMode::Packet => NFQNL_COPY_PACKET,
            NfQueueCopyMode::Other(value) => value,
        }
    }
}

bitflags! {
    /// Queue configuration flags (`NFQA_CFG_F_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfQueueConfigFlags: u32 {
        /// Accept packets if userspace is unavailable
        /// (`NFQA_CFG_F_FAIL_OPEN`).
        const FailOpen = NFQA_CFG_F_FAIL_OPEN;
        /// Include connection tracking information
        /// (`NFQA_CFG_F_CONNTRACK`).
        const Conntrack = NFQA_CFG_F_CONNTRACK;
        /// Deliver large packets without segmentation
        /// (`NFQA_CFG_F_GSO`).
        const Gso = NFQA_CFG_F_GSO;
        /// Include socket UID and GID (`NFQA_CFG_F_UID_GID`).
        const UidGid = NFQA_CFG_F_UID_GID;
        /// Include the security context (`NFQA_CFG_F_SECCTX`).
        const SecCtx = NFQA_CFG_F_SECCTX;
        const _ = !0;
    }
}

bitflags! {
    /// Socket buffer metadata flags in an `NFQA_SKB_INFO` attribute
    /// (`NFQA_SKB_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfQueueSkbInfoFlags: u32 {
        /// The packet checksum is not ready yet (`NFQA_SKB_CSUMNOTREADY`).
        const ChecksumNotReady = NFQA_SKB_CSUMNOTREADY;
        /// The packet is a GSO packet (`NFQA_SKB_GSO`).
        const Gso = NFQA_SKB_GSO;
        /// The checksum was not validated (`NFQA_SKB_CSUM_NOTVERIFIED`).
        const ChecksumNotVerified = NFQA_SKB_CSUM_NOTVERIFIED;
        const _ = !0;
    }
}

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
pub(crate) struct PacketHeaderBuffer {
    packet_id: u32,
    hw_protocol: u16,
    hook: u8,
}

/// Packet header of a queued packet (`NFQA_PACKET_HDR`).
///
/// The hook is the raw `nfqnl_msg_packet_hdr.hook` byte. Its meaning depends
/// on the protocol family in the enclosing [`NfHeader`](crate::NfHeader).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfQueuePacketHeader {
    packet_id: u32,
    hw_protocol: EthernetProtocol,
    hook: u8,
}

impl NfQueuePacketHeader {
    /// Create a packet header.
    pub const fn new(
        packet_id: u32,
        hw_protocol: EthernetProtocol,
        hook: u8,
    ) -> Self {
        Self {
            packet_id,
            hw_protocol,
            hook,
        }
    }

    /// Return the unique packet ID.
    pub const fn packet_id(&self) -> u32 {
        self.packet_id
    }

    /// Return the hardware protocol.
    pub const fn hw_protocol(&self) -> EthernetProtocol {
        self.hw_protocol
    }

    /// Return the raw netfilter hook number.
    pub const fn hook(&self) -> u8 {
        self.hook
    }

    /// Parse a packet header from its 7-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<PacketHeaderBuffer>();
        validate_fixed_payload_len(payload, expected, "NFQA_PACKET_HDR")?;
        let (raw, _) =
            PacketHeaderBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        Ok(Self {
            packet_id: u32::from_be(raw.packet_id),
            hw_protocol: EthernetProtocol::from(u16::from_be(raw.hw_protocol)),
            hook: raw.hook,
        })
    }
}

impl From<&NfQueuePacketHeader> for PacketHeaderBuffer {
    fn from(value: &NfQueuePacketHeader) -> Self {
        Self {
            packet_id: value.packet_id.to_be(),
            hw_protocol: u16::from(value.hw_protocol).to_be(),
            hook: value.hook,
        }
    }
}

impl Nla for NfQueuePacketHeader {
    fn kind(&self) -> u16 {
        NFQA_PACKET_HDR
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = PacketHeaderBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// Verdict header of a queued packet (`NFQA_VERDICT_HDR`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfQueueVerdictHeader {
    verdict: NfQueueVerdict,
    packet_id: u32,
}

impl NfQueueVerdictHeader {
    /// Create a verdict header.
    pub const fn new(verdict: NfQueueVerdict, packet_id: u32) -> Self {
        Self { verdict, packet_id }
    }

    /// Return the verdict.
    pub const fn verdict(&self) -> NfQueueVerdict {
        self.verdict
    }

    /// Return the unique packet ID.
    pub const fn packet_id(&self) -> u32 {
        self.packet_id
    }

    /// Parse a verdict header from its 8-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        validate_fixed_payload_len(payload, 8, "NFQA_VERDICT_HDR")?;
        Ok(Self {
            verdict: NfQueueVerdict::from(
                parse_u32_be(&payload[..4])
                    .context("invalid NFQA_VERDICT_HDR verdict")?,
            ),
            packet_id: parse_u32_be(&payload[4..])
                .context("invalid NFQA_VERDICT_HDR packet ID")?,
        })
    }
}

impl Nla for NfQueueVerdictHeader {
    fn kind(&self) -> u16 {
        NFQA_VERDICT_HDR
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32_be(out, self.verdict.into());
        append_u32_be(out, self.packet_id);
        Ok(())
    }
}

/// Timestamp of a queued packet (`NFQA_TIMESTAMP`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfQueuePacketTimestamp {
    sec: u64,
    usec: u64,
}

impl NfQueuePacketTimestamp {
    /// Create a timestamp from seconds and microseconds since the Unix epoch.
    pub const fn new(sec: u64, usec: u64) -> Self {
        Self { sec, usec }
    }

    /// Return the seconds component.
    pub const fn sec(&self) -> u64 {
        self.sec
    }

    /// Return the microseconds component.
    pub const fn usec(&self) -> u64 {
        self.usec
    }

    /// Parse a timestamp from its 16-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        validate_fixed_payload_len(payload, 16, "NFQA_TIMESTAMP")?;
        Ok(Self {
            sec: parse_u64_be(&payload[..8])
                .context("invalid NFQA_TIMESTAMP seconds")?,
            usec: parse_u64_be(&payload[8..])
                .context("invalid NFQA_TIMESTAMP microseconds")?,
        })
    }
}

impl Nla for NfQueuePacketTimestamp {
    fn kind(&self) -> u16 {
        NFQA_TIMESTAMP
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u64_be(out, self.sec);
        append_u64_be(out, self.usec);
        Ok(())
    }
}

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
pub(crate) struct HwAddrBuffer {
    hw_addr_len: u16,
    pad: u16,
    hw_addr: [u8; MAX_HW_ADDR_LEN],
}

/// Hardware address of a queued packet (`NFQA_HWADDR`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfQueuePacketHwAddr {
    len: usize,
    pad: u16,
    address: [u8; MAX_HW_ADDR_LEN],
}

impl NfQueuePacketHwAddr {
    /// Create a hardware address from zero to eight bytes.
    pub fn new(address: impl AsRef<[u8]>) -> Result<Self, EncodeError> {
        let address = address.as_ref();
        if address.len() > MAX_HW_ADDR_LEN {
            return Err(EncodeError::too_large(format!(
                "hardware address is {} bytes; maximum is {MAX_HW_ADDR_LEN}",
                address.len()
            )));
        }
        let mut hw_addr = [0; MAX_HW_ADDR_LEN];
        let len = address.len();
        hw_addr[..len].copy_from_slice(&address[..len]);
        Ok(Self {
            len,
            pad: 0,
            address: hw_addr,
        })
    }

    /// Return the hardware address length in bytes.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return whether the hardware address is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the hardware address bytes.
    pub fn address(&self) -> &[u8] {
        &self.address[..self.len]
    }

    /// Return the raw padding word preserved from the wire.
    pub const fn pad(&self) -> u16 {
        self.pad
    }

    /// Parse a hardware address from its 12-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<HwAddrBuffer>();
        validate_fixed_payload_len(payload, expected, "NFQA_HWADDR")?;
        let (raw, _) =
            HwAddrBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        let len = usize::from(u16::from_be(raw.hw_addr_len));
        if len > MAX_HW_ADDR_LEN {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidLength,
                format!(
                    "hardware address length {len} exceeds the maximum of \
                     {MAX_HW_ADDR_LEN} bytes"
                ),
            ));
        }
        Ok(Self {
            len,
            pad: raw.pad,
            address: raw.hw_addr,
        })
    }
}

impl From<&NfQueuePacketHwAddr> for HwAddrBuffer {
    fn from(value: &NfQueuePacketHwAddr) -> Self {
        Self {
            hw_addr_len: (value.len as u16).to_be(),
            pad: value.pad,
            hw_addr: value.address,
        }
    }
}

impl Nla for NfQueuePacketHwAddr {
    fn kind(&self) -> u16 {
        NFQA_HWADDR
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = HwAddrBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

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
pub(crate) struct ConfigCommandBuffer {
    command: u8,
    pad: u8,
    pf: u16,
}

/// Queue configuration command (`NFQA_CFG_CMD`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfQueueConfigCommand {
    command: NfQueueConfigCommandType,
    pad: u8,
    pf: u16,
}

impl NfQueueConfigCommand {
    /// Create a configuration command for a protocol family.
    pub const fn new(command: NfQueueConfigCommandType, pf: u16) -> Self {
        Self {
            command,
            pad: 0,
            pf,
        }
    }

    /// Return the command.
    pub const fn command(&self) -> NfQueueConfigCommandType {
        self.command
    }

    /// Return the protocol family value.
    pub const fn pf(&self) -> u16 {
        self.pf
    }

    /// Return the raw padding byte preserved from the wire.
    pub const fn pad(&self) -> u8 {
        self.pad
    }

    /// Parse a configuration command from its 4-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<ConfigCommandBuffer>();
        validate_fixed_payload_len(payload, expected, "NFQA_CFG_CMD")?;
        let (raw, _) =
            ConfigCommandBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        Ok(Self {
            command: raw.command.into(),
            pad: raw.pad,
            pf: u16::from_be(raw.pf),
        })
    }
}

impl From<&NfQueueConfigCommand> for ConfigCommandBuffer {
    fn from(value: &NfQueueConfigCommand) -> Self {
        Self {
            command: value.command.into(),
            pad: value.pad,
            pf: value.pf.to_be(),
        }
    }
}

impl Nla for NfQueueConfigCommand {
    fn kind(&self) -> u16 {
        NFQA_CFG_CMD
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = ConfigCommandBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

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
pub(crate) struct ConfigParamsBuffer {
    copy_range: u32,
    copy_mode: u8,
}

/// Packet copy configuration (`NFQA_CFG_PARAMS`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfQueueConfigParams {
    copy_range: u32,
    copy_mode: NfQueueCopyMode,
}

impl NfQueueConfigParams {
    /// Create packet copy configuration.
    pub const fn new(copy_range: u32, copy_mode: NfQueueCopyMode) -> Self {
        Self {
            copy_range,
            copy_mode,
        }
    }

    /// Return the maximum number of packet bytes to copy.
    pub const fn copy_range(&self) -> u32 {
        self.copy_range
    }

    /// Return the packet copy mode.
    pub const fn copy_mode(&self) -> NfQueueCopyMode {
        self.copy_mode
    }

    /// Parse packet copy configuration from its 5-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<ConfigParamsBuffer>();
        validate_fixed_payload_len(payload, expected, "NFQA_CFG_PARAMS")?;
        let (raw, _) =
            ConfigParamsBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        Ok(Self {
            copy_range: u32::from_be(raw.copy_range),
            copy_mode: raw.copy_mode.into(),
        })
    }
}

impl From<&NfQueueConfigParams> for ConfigParamsBuffer {
    fn from(value: &NfQueueConfigParams) -> Self {
        Self {
            copy_range: value.copy_range.to_be(),
            copy_mode: value.copy_mode.into(),
        }
    }
}

impl Nla for NfQueueConfigParams {
    fn kind(&self) -> u16 {
        NFQA_CFG_PARAMS
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = ConfigParamsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// VLAN metadata attached to a queued packet (`NFQA_VLAN_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueVlanAttribute {
    /// Unspecified attribute (`NFQA_VLAN_UNSPEC`).
    Unspecified,
    /// VLAN protocol (`NFQA_VLAN_PROTO`).
    Protocol(EthernetProtocol),
    /// VLAN tag control information (`NFQA_VLAN_TCI`).
    Tci(u16),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfQueueVlanAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFQA_VLAN_UNSPEC,
            Self::Protocol(_) => NFQA_VLAN_PROTO,
            Self::Tci(_) => NFQA_VLAN_TCI,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Protocol(value) => append_u16_be(out, (*value).into()),
            Self::Tci(value) => append_u16_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfQueueVlanAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFQA_VLAN_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "NFQA_VLAN_UNSPEC")?;
                Self::Unspecified
            }
            NFQA_VLAN_PROTO => Self::Protocol(
                parse_u16_be(payload)
                    .context("invalid NFQA_VLAN_PROTO value")?
                    .into(),
            ),
            NFQA_VLAN_TCI => Self::Tci(
                parse_u16_be(payload).context("invalid NFQA_VLAN_TCI value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of a queued packet or verdict (`NFQA_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueAttribute {
    /// Unspecified attribute (`NFQA_UNSPEC`).
    Unspecified,
    /// Packet header (`NFQA_PACKET_HDR`).
    PacketHeader(NfQueuePacketHeader),
    /// Verdict header (`NFQA_VERDICT_HDR`).
    VerdictHeader(NfQueueVerdictHeader),
    /// Packet mark (`NFQA_MARK`).
    Mark(u32),
    /// Packet timestamp (`NFQA_TIMESTAMP`).
    Timestamp(NfQueuePacketTimestamp),
    /// Input interface index (`NFQA_IFINDEX_INDEV`).
    IfIndexInDev(u32),
    /// Output interface index (`NFQA_IFINDEX_OUTDEV`).
    IfIndexOutDev(u32),
    /// Physical input interface index (`NFQA_IFINDEX_PHYSINDEV`).
    IfIndexPhysInDev(u32),
    /// Physical output interface index (`NFQA_IFINDEX_PHYSOUTDEV`).
    IfIndexPhysOutDev(u32),
    /// Hardware address (`NFQA_HWADDR`).
    HwAddr(NfQueuePacketHwAddr),
    /// Packet payload (`NFQA_PAYLOAD`).
    Payload(Vec<u8>),
    /// Connection tracking information (`NFQA_CT`).
    Conntrack(NfNlaList<NfConntrackAttribute>),
    /// Connection tracking direction and state (`NFQA_CT_INFO`).
    ConntrackInfo(NfConntrackInfo),
    /// Length of the captured packet (`NFQA_CAP_LEN`).
    CaptureLength(u32),
    /// Socket buffer metadata (`NFQA_SKB_INFO`).
    SkbInfo(NfQueueSkbInfoFlags),
    /// Connection tracking expectation information (`NFQA_EXP`).
    Expectation(NfNlaList<NfConntrackExpectationAttribute>),
    /// Socket UID (`NFQA_UID`).
    Uid(u32),
    /// Socket GID (`NFQA_GID`).
    Gid(u32),
    /// Security context string (`NFQA_SECCTX`).
    SecCtx(String),
    /// VLAN metadata (`NFQA_VLAN`).
    Vlan(NfNlaList<NfQueueVlanAttribute>),
    /// Full layer 2 header (`NFQA_L2HDR`).
    L2Header(Vec<u8>),
    /// Packet priority (`NFQA_PRIORITY`).
    Priority(u32),
    /// Cgroup class ID (`NFQA_CGROUP_CLASSID`).
    CgroupClassId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfQueueAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFQA_UNSPEC,
            Self::PacketHeader(_) => NFQA_PACKET_HDR,
            Self::VerdictHeader(_) => NFQA_VERDICT_HDR,
            Self::Mark(_) => NFQA_MARK,
            Self::Timestamp(_) => NFQA_TIMESTAMP,
            Self::IfIndexInDev(_) => NFQA_IFINDEX_INDEV,
            Self::IfIndexOutDev(_) => NFQA_IFINDEX_OUTDEV,
            Self::IfIndexPhysInDev(_) => NFQA_IFINDEX_PHYSINDEV,
            Self::IfIndexPhysOutDev(_) => NFQA_IFINDEX_PHYSOUTDEV,
            Self::HwAddr(_) => NFQA_HWADDR,
            Self::Payload(_) => NFQA_PAYLOAD,
            Self::Conntrack(_) => NFQA_CT | NLA_F_NESTED,
            Self::ConntrackInfo(_) => NFQA_CT_INFO,
            Self::CaptureLength(_) => NFQA_CAP_LEN,
            Self::SkbInfo(_) => NFQA_SKB_INFO,
            Self::Expectation(_) => NFQA_EXP | NLA_F_NESTED,
            Self::Uid(_) => NFQA_UID,
            Self::Gid(_) => NFQA_GID,
            Self::SecCtx(_) => NFQA_SECCTX,
            Self::Vlan(_) => NFQA_VLAN | NLA_F_NESTED,
            Self::L2Header(_) => NFQA_L2HDR,
            Self::Priority(_) => NFQA_PRIORITY,
            Self::CgroupClassId(_) => NFQA_CGROUP_CLASSID,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::PacketHeader(value) => value.emit_value(out)?,
            Self::VerdictHeader(value) => value.emit_value(out)?,
            Self::Mark(value)
            | Self::IfIndexInDev(value)
            | Self::IfIndexOutDev(value)
            | Self::IfIndexPhysInDev(value)
            | Self::IfIndexPhysOutDev(value)
            | Self::CaptureLength(value)
            | Self::Uid(value)
            | Self::Gid(value)
            | Self::Priority(value)
            | Self::CgroupClassId(value) => append_u32_be(out, *value),
            Self::Timestamp(value) => value.emit_value(out)?,
            Self::HwAddr(value) => value.emit_value(out)?,
            Self::Payload(payload) | Self::L2Header(payload) => {
                append_bytes(out, payload)
            }
            Self::Conntrack(attributes) => attributes.emit_nested(out)?,
            Self::ConntrackInfo(info) => append_u32_be(out, (*info).into()),
            Self::SkbInfo(flags) => append_u32_be(out, flags.bits()),
            Self::Expectation(attributes) => attributes.emit_nested(out)?,
            Self::SecCtx(value) => {
                append_bytes(out, value.as_bytes());
                out.push(0);
            }
            Self::Vlan(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfQueueAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFQA_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "NFQA_UNSPEC")?;
                Self::Unspecified
            }
            NFQA_PACKET_HDR => {
                Self::PacketHeader(NfQueuePacketHeader::parse(payload)?)
            }
            NFQA_VERDICT_HDR => {
                Self::VerdictHeader(NfQueueVerdictHeader::parse(payload)?)
            }
            NFQA_MARK => Self::Mark(
                parse_u32_be(payload).context("invalid NFQA_MARK value")?,
            ),
            NFQA_TIMESTAMP => {
                Self::Timestamp(NfQueuePacketTimestamp::parse(payload)?)
            }
            NFQA_IFINDEX_INDEV => Self::IfIndexInDev(
                parse_u32_be(payload)
                    .context("invalid NFQA_IFINDEX_INDEV value")?,
            ),
            NFQA_IFINDEX_OUTDEV => Self::IfIndexOutDev(
                parse_u32_be(payload)
                    .context("invalid NFQA_IFINDEX_OUTDEV value")?,
            ),
            NFQA_IFINDEX_PHYSINDEV => Self::IfIndexPhysInDev(
                parse_u32_be(payload)
                    .context("invalid NFQA_IFINDEX_PHYSINDEV value")?,
            ),
            NFQA_IFINDEX_PHYSOUTDEV => Self::IfIndexPhysOutDev(
                parse_u32_be(payload)
                    .context("invalid NFQA_IFINDEX_PHYSOUTDEV value")?,
            ),
            NFQA_HWADDR => Self::HwAddr(NfQueuePacketHwAddr::parse(payload)?),
            NFQA_PAYLOAD => Self::Payload(payload.to_vec()),
            NFQA_CT => Self::Conntrack(
                NfNlaList::parse(payload).context("invalid NFQA_CT value")?,
            ),
            NFQA_CT_INFO => Self::ConntrackInfo(
                parse_u32_be(payload)
                    .context("invalid NFQA_CT_INFO value")?
                    .into(),
            ),
            NFQA_CAP_LEN => Self::CaptureLength(
                parse_u32_be(payload).context("invalid NFQA_CAP_LEN value")?,
            ),
            NFQA_SKB_INFO => {
                Self::SkbInfo(NfQueueSkbInfoFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFQA_SKB_INFO value")?,
                ))
            }
            NFQA_EXP => Self::Expectation(
                NfNlaList::parse(payload).context("invalid NFQA_EXP value")?,
            ),
            NFQA_UID => Self::Uid(
                parse_u32_be(payload).context("invalid NFQA_UID value")?,
            ),
            NFQA_GID => Self::Gid(
                parse_u32_be(payload).context("invalid NFQA_GID value")?,
            ),
            NFQA_SECCTX => Self::SecCtx(
                parse_string(payload).context("invalid NFQA_SECCTX value")?,
            ),
            NFQA_VLAN => Self::Vlan(
                NfNlaList::parse(payload).context("invalid NFQA_VLAN value")?,
            ),
            NFQA_L2HDR => Self::L2Header(payload.to_vec()),
            NFQA_PRIORITY => Self::Priority(
                parse_u32_be(payload).context("invalid NFQA_PRIORITY value")?,
            ),
            NFQA_CGROUP_CLASSID => Self::CgroupClassId(
                parse_u32_be(payload)
                    .context("invalid NFQA_CGROUP_CLASSID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Queue configuration attribute (`NFQA_CFG_*`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfQueueConfigAttribute {
    /// Unspecified attribute (`NFQA_CFG_UNSPEC`).
    Unspecified,
    /// Configuration command (`NFQA_CFG_CMD`).
    Command(NfQueueConfigCommand),
    /// Packet copy configuration (`NFQA_CFG_PARAMS`).
    Params(NfQueueConfigParams),
    /// Maximum queue length (`NFQA_CFG_QUEUE_MAXLEN`).
    QueueMaxLen(u32),
    /// Flags mask (`NFQA_CFG_MASK`).
    Mask(NfQueueConfigFlags),
    /// Configuration flags (`NFQA_CFG_FLAGS`).
    Flags(NfQueueConfigFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfQueueConfigAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFQA_CFG_UNSPEC,
            Self::Command(_) => NFQA_CFG_CMD,
            Self::Params(_) => NFQA_CFG_PARAMS,
            Self::QueueMaxLen(_) => NFQA_CFG_QUEUE_MAXLEN,
            Self::Mask(_) => NFQA_CFG_MASK,
            Self::Flags(_) => NFQA_CFG_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Command(value) => value.emit_value(out)?,
            Self::Params(value) => value.emit_value(out)?,
            Self::QueueMaxLen(value) => append_u32_be(out, *value),
            Self::Mask(value) | Self::Flags(value) => {
                append_u32_be(out, value.bits())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfQueueConfigAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFQA_CFG_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "NFQA_CFG_UNSPEC")?;
                Self::Unspecified
            }
            NFQA_CFG_CMD => {
                Self::Command(NfQueueConfigCommand::parse(payload)?)
            }
            NFQA_CFG_PARAMS => {
                Self::Params(NfQueueConfigParams::parse(payload)?)
            }
            NFQA_CFG_QUEUE_MAXLEN => Self::QueueMaxLen(
                parse_u32_be(payload)
                    .context("invalid NFQA_CFG_QUEUE_MAXLEN value")?,
            ),
            NFQA_CFG_MASK => Self::Mask(NfQueueConfigFlags::from_bits_retain(
                parse_u32_be(payload).context("invalid NFQA_CFG_MASK value")?,
            )),
            NFQA_CFG_FLAGS => {
                Self::Flags(NfQueueConfigFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFQA_CFG_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Netfilter queue (`NFNL_SUBSYS_QUEUE`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfQueueMessage {
    /// Packet delivered from the kernel to userspace (`NFQNL_MSG_PACKET`).
    Packet(NfNlaList<NfQueueAttribute>),
    /// Verdict from userspace to the kernel (`NFQNL_MSG_VERDICT`).
    Verdict(NfNlaList<NfQueueAttribute>),
    /// Queue configuration request (`NFQNL_MSG_CONFIG`).
    Config(NfNlaList<NfQueueConfigAttribute>),
    /// Batch of verdicts from userspace to the kernel
    /// (`NFQNL_MSG_VERDICT_BATCH`).
    VerdictBatch(NfNlaList<NfQueueAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

impl NfQueueMessage {
    /// Return the queue message type.
    pub fn message_type(&self) -> NfQueueMessageType {
        match self {
            Self::Packet(_) => NfQueueMessageType::Packet,
            Self::Verdict(_) => NfQueueMessageType::Verdict,
            Self::Config(_) => NfQueueMessageType::Config,
            Self::VerdictBatch(_) => NfQueueMessageType::VerdictBatch,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfQueueMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Packet(attributes)
            | Self::Verdict(attributes)
            | Self::VerdictBatch(attributes) => attributes.emit_nested(out)?,
            Self::Config(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfQueueMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfQueueMessageType::from(message_type) {
            NfQueueMessageType::Packet => Self::Packet(NfNlaList::parse(buf)?),
            NfQueueMessageType::Verdict => {
                Self::Verdict(NfNlaList::parse(buf)?)
            }
            NfQueueMessageType::Config => Self::Config(NfNlaList::parse(buf)?),
            NfQueueMessageType::VerdictBatch => {
                Self::VerdictBatch(NfNlaList::parse(buf)?)
            }
            NfQueueMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{
        Emitable, Nla, ParseableParametrized, NLA_F_NESTED,
    };

    use super::*;
    use crate::conntrack::NfConntrackAttribute;

    fn emit<T: Nla>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.emit(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn packet_header_round_trips() {
        let header =
            NfQueuePacketHeader::new(0x1234_5678, EthernetProtocol::Ip, 3);
        let bytes = emit(&header);
        assert_eq!(
            bytes,
            [
                0x0b, 0x00, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78, 0x08, 0x00,
                0x03, 0x00,
            ]
        );
        assert_eq!(
            NfQueuePacketHeader::parse(&bytes[4..usize::from(bytes[0])])
                .unwrap(),
            header
        );
    }

    #[test]
    fn verdict_header_round_trips() {
        let header =
            NfQueueVerdictHeader::new(NfQueueVerdict::Accept, 0x0102_0304);
        let bytes = emit(&header);
        assert_eq!(
            bytes,
            [
                0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02,
                0x03, 0x04
            ]
        );
        assert_eq!(NfQueueVerdictHeader::parse(&bytes[4..]).unwrap(), header);
    }

    #[test]
    fn hardware_address_preserves_padding() {
        let raw = [
            0x10, 0x00, 0x09, 0x00, 0x00, 0x06, 0xaa, 0xbb, 0x02, 0x11, 0x22,
            0x33, 0x44, 0x55, 0x00, 0x00,
        ];
        let parsed =
            NfQueueAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
        match parsed {
            NfQueueAttribute::HwAddr(address) => {
                assert_eq!(address.len(), 6);
                assert_eq!(
                    address.address(),
                    &[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]
                );
                assert_eq!(address.pad(), u16::from_ne_bytes([0xaa, 0xbb]));
            }
            parsed => panic!("unexpected attribute: {parsed:?}"),
        }
    }

    #[test]
    fn hardware_address_rejects_oversized_length() {
        let mut raw = [0u8; 16];
        raw[0] = 0x10;
        raw[2] = 0x09;
        raw[5] = 9;
        assert!(
            NfQueueAttribute::parse(&NlaBuffer::new(&raw).unwrap()).is_err()
        );
    }

    #[test]
    fn config_command_and_params_round_trip() {
        let command = NfQueueConfigCommand::new(
            NfQueueConfigCommandType::Bind,
            libc::AF_INET as u16,
        );
        let bytes = emit(&command);
        assert_eq!(bytes, [0x08, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02]);
        assert_eq!(NfQueueConfigCommand::parse(&bytes[4..]).unwrap(), command);

        let params = NfQueueConfigParams::new(0x1000, NfQueueCopyMode::Packet);
        let bytes = emit(&params);
        assert_eq!(
            bytes,
            [
                0x09, 0x00, 0x02, 0x00, 0x00, 0x00, 0x10, 0x00, 0x02, 0x00,
                0x00, 0x00,
            ]
        );
        assert_eq!(
            NfQueueConfigParams::parse(&bytes[4..usize::from(bytes[0])])
                .unwrap(),
            params
        );
    }

    #[test]
    fn attribute_type_words_match_kernel_conventions() {
        assert_eq!(NfQueueAttribute::Mark(1).kind(), NFQA_MARK);
        assert_eq!(
            NfQueueAttribute::Conntrack(vec![].into()).kind(),
            NFQA_CT | NLA_F_NESTED
        );
        assert_eq!(
            NfQueueConfigAttribute::Flags(NfQueueConfigFlags::Gso).kind(),
            NFQA_CFG_FLAGS
        );

        let mut bytes = Vec::new();
        NfQueueAttribute::Mark(0x1122_3344)
            .emit(&mut bytes)
            .unwrap();
        assert_eq!(bytes, [0x08, 0x00, 0x03, 0x00, 0x11, 0x22, 0x33, 0x44]);
    }

    #[test]
    fn messages_round_trip() {
        let packet_attrs = vec![
            NfQueueAttribute::PacketHeader(NfQueuePacketHeader::new(
                7,
                EthernetProtocol::Ipv6,
                1,
            )),
            NfQueueAttribute::Mark(0x100),
            NfQueueAttribute::Timestamp(NfQueuePacketTimestamp::new(
                1_700_000_000,
                123_456,
            )),
            NfQueueAttribute::IfIndexInDev(2),
            NfQueueAttribute::IfIndexOutDev(3),
            NfQueueAttribute::IfIndexPhysInDev(4),
            NfQueueAttribute::IfIndexPhysOutDev(5),
            NfQueueAttribute::HwAddr(
                NfQueuePacketHwAddr::new([2, 0, 0, 0, 0, 1]).unwrap(),
            ),
            NfQueueAttribute::Payload(vec![0xde, 0xad, 0xbe, 0xef]),
            NfQueueAttribute::Conntrack(
                vec![NfConntrackAttribute::Mark(0x42)].into(),
            ),
            NfQueueAttribute::ConntrackInfo(NfConntrackInfo::New),
            NfQueueAttribute::CaptureLength(1500),
            NfQueueAttribute::SkbInfo(
                NfQueueSkbInfoFlags::ChecksumNotReady
                    | NfQueueSkbInfoFlags::Gso,
            ),
            NfQueueAttribute::Uid(1000),
            NfQueueAttribute::Gid(1000),
            NfQueueAttribute::SecCtx(
                "system_u:system_r:unconfined_t:s0".to_string(),
            ),
            NfQueueAttribute::Vlan(
                vec![
                    NfQueueVlanAttribute::Protocol(EthernetProtocol::E8021Q),
                    NfQueueVlanAttribute::Tci(0x2064),
                ]
                .into(),
            ),
            NfQueueAttribute::L2Header(vec![0xff; 6]),
            NfQueueAttribute::Priority(7),
            NfQueueAttribute::CgroupClassId(0x100001),
        ];
        let packet = NfQueueMessage::Packet(packet_attrs.clone().into());
        let mut raw = Vec::new();
        packet.emit(&mut raw).unwrap();
        assert_eq!(NfQueueMessage::parse_with_param(&raw, 0).unwrap(), packet);

        let verdict_attrs = vec![
            NfQueueAttribute::VerdictHeader(NfQueueVerdictHeader::new(
                NfQueueVerdict::Drop,
                0xabcdef,
            )),
            NfQueueAttribute::Mark(1),
            NfQueueAttribute::Payload(vec![1, 2, 3]),
            NfQueueAttribute::Priority(2),
        ];
        for (message_type, message) in [
            (1, NfQueueMessage::Verdict(verdict_attrs.clone().into())),
            (3, NfQueueMessage::VerdictBatch(verdict_attrs.into())),
        ] {
            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            assert_eq!(
                NfQueueMessage::parse_with_param(&raw, message_type).unwrap(),
                message
            );
        }

        let config = NfQueueMessage::Config(
            vec![
                NfQueueConfigAttribute::Command(NfQueueConfigCommand::new(
                    NfQueueConfigCommandType::Bind,
                    libc::AF_INET as u16,
                )),
                NfQueueConfigAttribute::Params(NfQueueConfigParams::new(
                    0xffff,
                    NfQueueCopyMode::Packet,
                )),
                NfQueueConfigAttribute::QueueMaxLen(1024),
                NfQueueConfigAttribute::Mask(NfQueueConfigFlags::all()),
                NfQueueConfigAttribute::Flags(
                    NfQueueConfigFlags::FailOpen
                        | NfQueueConfigFlags::Conntrack,
                ),
            ]
            .into(),
        );
        let mut raw = Vec::new();
        config.emit(&mut raw).unwrap();
        assert_eq!(NfQueueMessage::parse_with_param(&raw, 2).unwrap(), config);

        let other = NfQueueMessage::Other(NfDefaultMessage::new(
            0xfe,
            vec![0xaa, 0xbb],
        ));
        let mut raw = Vec::new();
        other.emit(&mut raw).unwrap();
        assert_eq!(
            NfQueueMessage::parse_with_param(&raw, 0xfe).unwrap(),
            other
        );
    }

    #[test]
    fn empty_unspecified_attributes_are_rejected() {
        let raw = [0x08, 0x00, 0x00, 0x00, 0xaa, 0, 0, 0];
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(NfQueueAttribute::parse(&buf).is_err());
        assert!(NfQueueConfigAttribute::parse(&buf).is_err());
        assert!(NfQueueVlanAttribute::parse(&buf).is_err());
    }
}
