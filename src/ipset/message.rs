// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32, append_u32_be, append_u64_be,
    append_u8, parse_string, parse_u16_be, parse_u32, parse_u32_be,
    parse_u64_be, parse_u8, DecodeError, DecodeErrorKind, DefaultNla, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
};

use crate::nlas::validate_fixed_payload_len;
use crate::{NfDefaultMessage, NfNlaList, NfProtoFamily};

// Defined in Linux kernel:
// include/uapi/linux/netfilter/ipset/ip_set.h
const IPSET_CMD_NONE: u8 = 0;
const IPSET_CMD_PROTOCOL: u8 = 1;
const IPSET_CMD_CREATE: u8 = 2;
const IPSET_CMD_DESTROY: u8 = 3;
const IPSET_CMD_FLUSH: u8 = 4;
const IPSET_CMD_RENAME: u8 = 5;
const IPSET_CMD_SWAP: u8 = 6;
const IPSET_CMD_LIST: u8 = 7;
const IPSET_CMD_SAVE: u8 = 8;
const IPSET_CMD_ADD: u8 = 9;
const IPSET_CMD_DEL: u8 = 10;
const IPSET_CMD_TEST: u8 = 11;
const IPSET_CMD_HEADER: u8 = 12;
const IPSET_CMD_TYPE: u8 = 13;
const IPSET_CMD_GET_BYNAME: u8 = 14;
const IPSET_CMD_GET_BYINDEX: u8 = 15;

const IPSET_ATTR_UNSPEC: u16 = 0;
const IPSET_ATTR_PROTOCOL: u16 = 1;
const IPSET_ATTR_SETNAME: u16 = 2;
const IPSET_ATTR_TYPENAME: u16 = 3;
const IPSET_ATTR_REVISION: u16 = 4;
const IPSET_ATTR_FAMILY: u16 = 5;
const IPSET_ATTR_FLAGS: u16 = 6;
const IPSET_ATTR_DATA: u16 = 7;
const IPSET_ATTR_ADT: u16 = 8;
const IPSET_ATTR_LINENO: u16 = 9;
const IPSET_ATTR_PROTOCOL_MIN: u16 = 10;
const IPSET_ATTR_INDEX: u16 = 11;

const IPSET_ATTR_IP: u16 = 1;
const IPSET_ATTR_IP_TO: u16 = 2;
const IPSET_ATTR_CIDR: u16 = 3;
const IPSET_ATTR_PORT: u16 = 4;
const IPSET_ATTR_PORT_TO: u16 = 5;
const IPSET_ATTR_TIMEOUT: u16 = 6;
const IPSET_ATTR_PROTO: u16 = 7;
const IPSET_ATTR_CADT_FLAGS: u16 = 8;
const IPSET_ATTR_CADT_LINENO: u16 = 9;
const IPSET_ATTR_MARK: u16 = 10;
const IPSET_ATTR_MARKMASK: u16 = 11;
const IPSET_ATTR_BITMASK: u16 = 12;

const IPSET_ATTR_INITVAL: u16 = 17;
const IPSET_ATTR_HASHSIZE: u16 = 18;
const IPSET_ATTR_MAXELEM: u16 = 19;
const IPSET_ATTR_NETMASK: u16 = 20;
const IPSET_ATTR_BUCKETSIZE: u16 = 21;
const IPSET_ATTR_RESIZE: u16 = 22;
const IPSET_ATTR_SIZE: u16 = 23;
const IPSET_ATTR_ELEMENTS: u16 = 24;
const IPSET_ATTR_REFERENCES: u16 = 25;
const IPSET_ATTR_MEMSIZE: u16 = 26;

const IPSET_ATTR_ETHER: u16 = 17;
const IPSET_ATTR_NAME: u16 = 18;
const IPSET_ATTR_NAMEREF: u16 = 19;
const IPSET_ATTR_IP2: u16 = 20;
const IPSET_ATTR_CIDR2: u16 = 21;
const IPSET_ATTR_IP2_TO: u16 = 22;
const IPSET_ATTR_IFACE: u16 = 23;
const IPSET_ATTR_BYTES: u16 = 24;
const IPSET_ATTR_PACKETS: u16 = 25;
const IPSET_ATTR_COMMENT: u16 = 26;
const IPSET_ATTR_SKBMARK: u16 = 27;
const IPSET_ATTR_SKBPRIO: u16 = 28;
const IPSET_ATTR_SKBQUEUE: u16 = 29;
const IPSET_ATTR_PAD: u16 = 30;

const IPSET_ATTR_IPADDR_UNSPEC: u16 = 0;
const IPSET_ATTR_IPADDR_IPV4: u16 = 1;
const IPSET_ATTR_IPADDR_IPV6: u16 = 2;

bitflags! {
    /// ipset command flags (`enum ipset_cmd_flags`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfIpSetCommandFlags: u32 {
        /// Ignore existing elements (`IPSET_FLAG_EXIST`).
        const Exist = 1 << 0;
        /// List set names only (`IPSET_FLAG_LIST_SETNAME`).
        const ListSetName = 1 << 1;
        /// List set headers only (`IPSET_FLAG_LIST_HEADER`).
        const ListHeader = 1 << 2;
        /// Do not update counters (`IPSET_FLAG_SKIP_COUNTER_UPDATE`).
        const SkipCounterUpdate = 1 << 3;
        /// Do not update subcounters
        /// (`IPSET_FLAG_SKIP_SUBCOUNTER_UPDATE`).
        const SkipSubcounterUpdate = 1 << 4;
        /// Match counters (`IPSET_FLAG_MATCH_COUNTERS`).
        const MatchCounters = 1 << 5;
        /// Return no match (`IPSET_FLAG_RETURN_NOMATCH`).
        const ReturnNoMatch = 1 << 7;
        /// Map skb mark (`IPSET_FLAG_MAP_SKBMARK`).
        const MapSkbMark = 1 << 8;
        /// Map skb priority (`IPSET_FLAG_MAP_SKBPRIO`).
        const MapSkbPrio = 1 << 9;
        /// Map skb queue (`IPSET_FLAG_MAP_SKBQUEUE`).
        const MapSkbQueue = 1 << 10;
        const _ = !0;
    }
}

bitflags! {
    /// ipset element flags (`enum ipset_cadt_flags`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfIpSetCadtFlags: u32 {
        /// Add the element before an existing one (`IPSET_FLAG_BEFORE`).
        const Before = 1 << 0;
        /// Match the physical device (`IPSET_FLAG_PHYSDEV`).
        const PhysDev = 1 << 1;
        /// Do not match the element (`IPSET_FLAG_NOMATCH`).
        const NoMatch = 1 << 2;
        /// The set has counters (`IPSET_FLAG_WITH_COUNTERS`).
        const WithCounters = 1 << 3;
        /// The set has comments (`IPSET_FLAG_WITH_COMMENT`).
        const WithComment = 1 << 4;
        /// Force adding existing elements (`IPSET_FLAG_WITH_FORCEADD`).
        const WithForceAdd = 1 << 5;
        /// The set has skbinfo (`IPSET_FLAG_WITH_SKBINFO`).
        const WithSkbInfo = 1 << 6;
        /// Match wildcard interfaces (`IPSET_FLAG_IFACE_WILDCARD`).
        const IfaceWildcard = 1 << 7;
        const _ = !0;
    }
}

/// ipset message type (`enum ipset_cmd`).
///
/// Only the kernel-facing commands are represented. The higher values in
/// `enum ipset_cmd` are userspace-only command-line operations and are not
/// sent over netlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpSetMessageType {
    /// No command (`IPSET_CMD_NONE`).
    None,
    /// Query the protocol version (`IPSET_CMD_PROTOCOL`).
    Protocol,
    /// Create a set (`IPSET_CMD_CREATE`).
    Create,
    /// Destroy a set (`IPSET_CMD_DESTROY`).
    Destroy,
    /// Remove all elements from a set (`IPSET_CMD_FLUSH`).
    Flush,
    /// Rename a set (`IPSET_CMD_RENAME`).
    Rename,
    /// Swap two sets (`IPSET_CMD_SWAP`).
    Swap,
    /// List sets or elements (`IPSET_CMD_LIST`).
    List,
    /// Save sets (`IPSET_CMD_SAVE`).
    Save,
    /// Add an element (`IPSET_CMD_ADD`).
    Add,
    /// Delete an element (`IPSET_CMD_DEL`).
    Delete,
    /// Test an element (`IPSET_CMD_TEST`).
    Test,
    /// Get set header data (`IPSET_CMD_HEADER`).
    Header,
    /// Get set type information (`IPSET_CMD_TYPE`).
    Type,
    /// Get a set index by name (`IPSET_CMD_GET_BYNAME`).
    GetByName,
    /// Get a set name by index (`IPSET_CMD_GET_BYINDEX`).
    GetByIndex,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfIpSetMessageType {
    fn from(value: u8) -> Self {
        match value {
            IPSET_CMD_NONE => Self::None,
            IPSET_CMD_PROTOCOL => Self::Protocol,
            IPSET_CMD_CREATE => Self::Create,
            IPSET_CMD_DESTROY => Self::Destroy,
            IPSET_CMD_FLUSH => Self::Flush,
            IPSET_CMD_RENAME => Self::Rename,
            IPSET_CMD_SWAP => Self::Swap,
            IPSET_CMD_LIST => Self::List,
            IPSET_CMD_SAVE => Self::Save,
            IPSET_CMD_ADD => Self::Add,
            IPSET_CMD_DEL => Self::Delete,
            IPSET_CMD_TEST => Self::Test,
            IPSET_CMD_HEADER => Self::Header,
            IPSET_CMD_TYPE => Self::Type,
            IPSET_CMD_GET_BYNAME => Self::GetByName,
            IPSET_CMD_GET_BYINDEX => Self::GetByIndex,
            value => Self::Other(value),
        }
    }
}

impl From<NfIpSetMessageType> for u8 {
    fn from(value: NfIpSetMessageType) -> Self {
        match value {
            NfIpSetMessageType::None => IPSET_CMD_NONE,
            NfIpSetMessageType::Protocol => IPSET_CMD_PROTOCOL,
            NfIpSetMessageType::Create => IPSET_CMD_CREATE,
            NfIpSetMessageType::Destroy => IPSET_CMD_DESTROY,
            NfIpSetMessageType::Flush => IPSET_CMD_FLUSH,
            NfIpSetMessageType::Rename => IPSET_CMD_RENAME,
            NfIpSetMessageType::Swap => IPSET_CMD_SWAP,
            NfIpSetMessageType::List => IPSET_CMD_LIST,
            NfIpSetMessageType::Save => IPSET_CMD_SAVE,
            NfIpSetMessageType::Add => IPSET_CMD_ADD,
            NfIpSetMessageType::Delete => IPSET_CMD_DEL,
            NfIpSetMessageType::Test => IPSET_CMD_TEST,
            NfIpSetMessageType::Header => IPSET_CMD_HEADER,
            NfIpSetMessageType::Type => IPSET_CMD_TYPE,
            NfIpSetMessageType::GetByName => IPSET_CMD_GET_BYNAME,
            NfIpSetMessageType::GetByIndex => IPSET_CMD_GET_BYINDEX,
            NfIpSetMessageType::Other(value) => value,
        }
    }
}

/// Address inside a nested ipset IP attribute (`IPSET_ATTR_IPADDR_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpSetAddressAttribute {
    /// Unspecified attribute (`IPSET_ATTR_IPADDR_UNSPEC`).
    Unspecified,
    /// IPv4 address (`IPSET_ATTR_IPADDR_IPV4`).
    Ipv4(Ipv4Addr),
    /// IPv6 address (`IPSET_ATTR_IPADDR_IPV6`).
    Ipv6(Ipv6Addr),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfIpSetAddressAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => IPSET_ATTR_IPADDR_UNSPEC,
            Self::Ipv4(_) => IPSET_ATTR_IPADDR_IPV4 | NLA_F_NET_BYTEORDER,
            Self::Ipv6(_) => IPSET_ATTR_IPADDR_IPV6 | NLA_F_NET_BYTEORDER,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Ipv4(address) => append_bytes(out, &address.octets()),
            Self::Ipv6(address) => append_bytes(out, &address.octets()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfIpSetAddressAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IPSET_ATTR_IPADDR_UNSPEC => {
                validate_fixed_payload_len(
                    payload,
                    0,
                    "IPSET_ATTR_IPADDR_UNSPEC",
                )?;
                Self::Unspecified
            }
            IPSET_ATTR_IPADDR_IPV4 => {
                let octets: [u8; 4] = payload.try_into().map_err(|_| {
                    DecodeError::new(
                        DecodeErrorKind::InvalidLength,
                        "invalid IPSET_ATTR_IPADDR_IPV4 value: expected 4 \
                         bytes",
                    )
                })?;
                Self::Ipv4(Ipv4Addr::from(octets))
            }
            IPSET_ATTR_IPADDR_IPV6 => {
                let octets: [u8; 16] = payload.try_into().map_err(|_| {
                    DecodeError::new(
                        DecodeErrorKind::InvalidLength,
                        "invalid IPSET_ATTR_IPADDR_IPV6 value: expected 16 \
                         bytes",
                    )
                })?;
                Self::Ipv6(Ipv6Addr::from(octets))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Create-time data attribute (`IPSET_ATTR_*` in `DATA` for `CREATE`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpSetCreateAttribute {
    /// Unspecified attribute (`IPSET_ATTR_UNSPEC`).
    Unspecified,
    /// IP address (`IPSET_ATTR_IP`).
    Ip(NfNlaList<NfIpSetAddressAttribute>),
    /// End of an IP range (`IPSET_ATTR_IP_TO`).
    IpTo(NfNlaList<NfIpSetAddressAttribute>),
    /// CIDR prefix length (`IPSET_ATTR_CIDR`).
    Cidr(u8),
    /// Port number (`IPSET_ATTR_PORT`).
    Port(u16),
    /// End of a port range (`IPSET_ATTR_PORT_TO`).
    PortTo(u16),
    /// Timeout in seconds (`IPSET_ATTR_TIMEOUT`).
    Timeout(u32),
    /// IP protocol (`IPSET_ATTR_PROTO`).
    Protocol(u8),
    /// CADT flags (`IPSET_ATTR_CADT_FLAGS`).
    CadtFlags(NfIpSetCadtFlags),
    /// Restore line number (`IPSET_ATTR_CADT_LINENO`).
    LineNo(u32),
    /// Mark value (`IPSET_ATTR_MARK`).
    Mark(u32),
    /// Mark mask (`IPSET_ATTR_MARKMASK`).
    MarkMask(u32),
    /// Address bitmask (`IPSET_ATTR_BITMASK`).
    Bitmask(NfNlaList<NfIpSetAddressAttribute>),
    /// Initial hash value (`IPSET_ATTR_INITVAL`).
    InitVal(u32),
    /// Initial hash size (`IPSET_ATTR_HASHSIZE`).
    HashSize(u32),
    /// Maximum number of elements (`IPSET_ATTR_MAXELEM`).
    MaxElem(u32),
    /// Network mask (`IPSET_ATTR_NETMASK`).
    Netmask(u8),
    /// Hash bucket size (`IPSET_ATTR_BUCKETSIZE`).
    BucketSize(u8),
    /// Resize threshold (`IPSET_ATTR_RESIZE`).
    Resize(u8),
    /// Maximum number of elements for a list set (`IPSET_ATTR_SIZE`).
    Size(u32),
    /// Number of elements (`IPSET_ATTR_ELEMENTS`).
    Elements(u32),
    /// Reference count (`IPSET_ATTR_REFERENCES`).
    References(u32),
    /// Memory size (`IPSET_ATTR_MEMSIZE`).
    MemSize(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfIpSetCreateAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => IPSET_ATTR_UNSPEC,
            Self::Ip(_) => IPSET_ATTR_IP | NLA_F_NESTED,
            Self::IpTo(_) => IPSET_ATTR_IP_TO | NLA_F_NESTED,
            Self::Cidr(_) => IPSET_ATTR_CIDR,
            Self::Port(_) => IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER,
            Self::PortTo(_) => IPSET_ATTR_PORT_TO | NLA_F_NET_BYTEORDER,
            Self::Timeout(_) => IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER,
            Self::Protocol(_) => IPSET_ATTR_PROTO,
            Self::CadtFlags(_) => IPSET_ATTR_CADT_FLAGS | NLA_F_NET_BYTEORDER,
            Self::LineNo(_) => IPSET_ATTR_CADT_LINENO,
            Self::Mark(_) => IPSET_ATTR_MARK | NLA_F_NET_BYTEORDER,
            Self::MarkMask(_) => IPSET_ATTR_MARKMASK | NLA_F_NET_BYTEORDER,
            Self::Bitmask(_) => IPSET_ATTR_BITMASK | NLA_F_NESTED,
            Self::InitVal(_) => IPSET_ATTR_INITVAL | NLA_F_NET_BYTEORDER,
            Self::HashSize(_) => IPSET_ATTR_HASHSIZE | NLA_F_NET_BYTEORDER,
            Self::MaxElem(_) => IPSET_ATTR_MAXELEM | NLA_F_NET_BYTEORDER,
            Self::Netmask(_) => IPSET_ATTR_NETMASK,
            Self::BucketSize(_) => IPSET_ATTR_BUCKETSIZE,
            Self::Resize(_) => IPSET_ATTR_RESIZE,
            Self::Size(_) => IPSET_ATTR_SIZE | NLA_F_NET_BYTEORDER,
            Self::Elements(_) => IPSET_ATTR_ELEMENTS | NLA_F_NET_BYTEORDER,
            Self::References(_) => IPSET_ATTR_REFERENCES | NLA_F_NET_BYTEORDER,
            Self::MemSize(_) => IPSET_ATTR_MEMSIZE | NLA_F_NET_BYTEORDER,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Ip(addresses)
            | Self::IpTo(addresses)
            | Self::Bitmask(addresses) => addresses.emit_nested(out)?,
            Self::Cidr(value)
            | Self::Protocol(value)
            | Self::Netmask(value)
            | Self::BucketSize(value)
            | Self::Resize(value) => append_u8(out, *value),
            Self::Port(value) | Self::PortTo(value) => {
                append_u16_be(out, *value)
            }
            Self::Timeout(value)
            | Self::Mark(value)
            | Self::MarkMask(value)
            | Self::InitVal(value)
            | Self::HashSize(value)
            | Self::MaxElem(value)
            | Self::Size(value)
            | Self::Elements(value)
            | Self::References(value)
            | Self::MemSize(value) => append_u32_be(out, *value),
            Self::CadtFlags(flags) => append_u32_be(out, flags.bits()),
            Self::LineNo(value) => append_u32(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfIpSetCreateAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IPSET_ATTR_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "IPSET_ATTR_UNSPEC")?;
                Self::Unspecified
            }
            IPSET_ATTR_IP => Self::Ip(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_IP value")?,
            ),
            IPSET_ATTR_IP_TO => Self::IpTo(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_IP_TO value")?,
            ),
            IPSET_ATTR_CIDR => Self::Cidr(
                parse_u8(payload).context("invalid IPSET_ATTR_CIDR value")?,
            ),
            IPSET_ATTR_PORT => Self::Port(
                parse_u16_be(payload)
                    .context("invalid IPSET_ATTR_PORT value")?,
            ),
            IPSET_ATTR_PORT_TO => Self::PortTo(
                parse_u16_be(payload)
                    .context("invalid IPSET_ATTR_PORT_TO value")?,
            ),
            IPSET_ATTR_TIMEOUT => Self::Timeout(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_TIMEOUT value")?,
            ),
            IPSET_ATTR_PROTO => Self::Protocol(
                parse_u8(payload).context("invalid IPSET_ATTR_PROTO value")?,
            ),
            IPSET_ATTR_CADT_FLAGS => {
                Self::CadtFlags(NfIpSetCadtFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid IPSET_ATTR_CADT_FLAGS value")?,
                ))
            }
            IPSET_ATTR_CADT_LINENO => Self::LineNo(
                parse_u32(payload)
                    .context("invalid IPSET_ATTR_CADT_LINENO value")?,
            ),
            IPSET_ATTR_MARK => Self::Mark(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_MARK value")?,
            ),
            IPSET_ATTR_MARKMASK => Self::MarkMask(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_MARKMASK value")?,
            ),
            IPSET_ATTR_BITMASK => Self::Bitmask(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_BITMASK value")?,
            ),
            IPSET_ATTR_INITVAL => Self::InitVal(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_INITVAL value")?,
            ),
            IPSET_ATTR_HASHSIZE => Self::HashSize(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_HASHSIZE value")?,
            ),
            IPSET_ATTR_MAXELEM => Self::MaxElem(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_MAXELEM value")?,
            ),
            IPSET_ATTR_NETMASK => Self::Netmask(
                parse_u8(payload)
                    .context("invalid IPSET_ATTR_NETMASK value")?,
            ),
            IPSET_ATTR_BUCKETSIZE => Self::BucketSize(
                parse_u8(payload)
                    .context("invalid IPSET_ATTR_BUCKETSIZE value")?,
            ),
            IPSET_ATTR_RESIZE => Self::Resize(
                parse_u8(payload).context("invalid IPSET_ATTR_RESIZE value")?,
            ),
            IPSET_ATTR_SIZE => Self::Size(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_SIZE value")?,
            ),
            IPSET_ATTR_ELEMENTS => Self::Elements(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_ELEMENTS value")?,
            ),
            IPSET_ATTR_REFERENCES => Self::References(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_REFERENCES value")?,
            ),
            IPSET_ATTR_MEMSIZE => Self::MemSize(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_MEMSIZE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Element data attribute (`IPSET_ATTR_*` in `DATA` for `ADD`, `DEL`, and
/// `TEST`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpSetElementAttribute {
    /// Unspecified attribute (`IPSET_ATTR_UNSPEC`).
    Unspecified,
    /// IP address (`IPSET_ATTR_IP`).
    Ip(NfNlaList<NfIpSetAddressAttribute>),
    /// End of an IP range (`IPSET_ATTR_IP_TO`).
    IpTo(NfNlaList<NfIpSetAddressAttribute>),
    /// CIDR prefix length (`IPSET_ATTR_CIDR`).
    Cidr(u8),
    /// Port number (`IPSET_ATTR_PORT`).
    Port(u16),
    /// End of a port range (`IPSET_ATTR_PORT_TO`).
    PortTo(u16),
    /// Timeout in seconds (`IPSET_ATTR_TIMEOUT`).
    Timeout(u32),
    /// IP protocol (`IPSET_ATTR_PROTO`).
    Protocol(u8),
    /// CADT flags (`IPSET_ATTR_CADT_FLAGS`).
    CadtFlags(NfIpSetCadtFlags),
    /// Restore line number (`IPSET_ATTR_CADT_LINENO`).
    LineNo(u32),
    /// Mark value (`IPSET_ATTR_MARK`).
    Mark(u32),
    /// Mark mask (`IPSET_ATTR_MARKMASK`).
    MarkMask(u32),
    /// Address bitmask (`IPSET_ATTR_BITMASK`).
    Bitmask(NfNlaList<NfIpSetAddressAttribute>),
    /// Ethernet address (`IPSET_ATTR_ETHER`).
    Ether([u8; 6]),
    /// Set name (`IPSET_ATTR_NAME`).
    Name(String),
    /// Referenced set name (`IPSET_ATTR_NAMEREF`).
    NameRef(String),
    /// Second IP address (`IPSET_ATTR_IP2`).
    Ip2(NfNlaList<NfIpSetAddressAttribute>),
    /// CIDR prefix length for the second address (`IPSET_ATTR_CIDR2`).
    Cidr2(u8),
    /// End of the second IP range (`IPSET_ATTR_IP2_TO`).
    Ip2To(NfNlaList<NfIpSetAddressAttribute>),
    /// Interface name (`IPSET_ATTR_IFACE`).
    Iface(String),
    /// Byte counter (`IPSET_ATTR_BYTES`).
    Bytes(u64),
    /// Packet counter (`IPSET_ATTR_PACKETS`).
    Packets(u64),
    /// Comment (`IPSET_ATTR_COMMENT`).
    Comment(String),
    /// skb mark and mask (`IPSET_ATTR_SKBMARK`).
    SkbMark(u64),
    /// skb priority (`IPSET_ATTR_SKBPRIO`).
    SkbPriority(u32),
    /// skb queue (`IPSET_ATTR_SKBQUEUE`).
    SkbQueue(u16),
    /// Padding attribute (`IPSET_ATTR_PAD`).
    Pad,
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfIpSetElementAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => IPSET_ATTR_UNSPEC,
            Self::Ip(_) => IPSET_ATTR_IP | NLA_F_NESTED,
            Self::IpTo(_) => IPSET_ATTR_IP_TO | NLA_F_NESTED,
            Self::Cidr(_) => IPSET_ATTR_CIDR,
            Self::Port(_) => IPSET_ATTR_PORT | NLA_F_NET_BYTEORDER,
            Self::PortTo(_) => IPSET_ATTR_PORT_TO | NLA_F_NET_BYTEORDER,
            Self::Timeout(_) => IPSET_ATTR_TIMEOUT | NLA_F_NET_BYTEORDER,
            Self::Protocol(_) => IPSET_ATTR_PROTO,
            Self::CadtFlags(_) => IPSET_ATTR_CADT_FLAGS | NLA_F_NET_BYTEORDER,
            Self::LineNo(_) => IPSET_ATTR_CADT_LINENO,
            Self::Mark(_) => IPSET_ATTR_MARK | NLA_F_NET_BYTEORDER,
            Self::MarkMask(_) => IPSET_ATTR_MARKMASK | NLA_F_NET_BYTEORDER,
            Self::Bitmask(_) => IPSET_ATTR_BITMASK | NLA_F_NESTED,
            Self::Ether(_) => IPSET_ATTR_ETHER,
            Self::Name(_) => IPSET_ATTR_NAME,
            Self::NameRef(_) => IPSET_ATTR_NAMEREF,
            Self::Ip2(_) => IPSET_ATTR_IP2 | NLA_F_NESTED,
            Self::Cidr2(_) => IPSET_ATTR_CIDR2,
            Self::Ip2To(_) => IPSET_ATTR_IP2_TO | NLA_F_NESTED,
            Self::Iface(_) => IPSET_ATTR_IFACE,
            Self::Bytes(_) => IPSET_ATTR_BYTES | NLA_F_NET_BYTEORDER,
            Self::Packets(_) => IPSET_ATTR_PACKETS | NLA_F_NET_BYTEORDER,
            Self::Comment(_) => IPSET_ATTR_COMMENT,
            Self::SkbMark(_) => IPSET_ATTR_SKBMARK | NLA_F_NET_BYTEORDER,
            Self::SkbPriority(_) => IPSET_ATTR_SKBPRIO | NLA_F_NET_BYTEORDER,
            Self::SkbQueue(_) => IPSET_ATTR_SKBQUEUE | NLA_F_NET_BYTEORDER,
            Self::Pad => IPSET_ATTR_PAD,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified | Self::Pad => {}
            Self::Ip(addresses)
            | Self::IpTo(addresses)
            | Self::Bitmask(addresses)
            | Self::Ip2(addresses)
            | Self::Ip2To(addresses) => addresses.emit_nested(out)?,
            Self::Cidr(value) | Self::Protocol(value) | Self::Cidr2(value) => {
                append_u8(out, *value)
            }
            Self::Port(value) | Self::PortTo(value) | Self::SkbQueue(value) => {
                append_u16_be(out, *value)
            }
            Self::Timeout(value)
            | Self::Mark(value)
            | Self::MarkMask(value)
            | Self::SkbPriority(value) => append_u32_be(out, *value),
            Self::CadtFlags(flags) => append_u32_be(out, flags.bits()),
            Self::LineNo(value) => append_u32(out, *value),
            Self::Ether(address) => append_bytes(out, address),
            Self::Name(value)
            | Self::NameRef(value)
            | Self::Iface(value)
            | Self::Comment(value) => {
                append_bytes(out, value.as_bytes());
                out.push(0);
            }
            Self::Bytes(value)
            | Self::Packets(value)
            | Self::SkbMark(value) => append_u64_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfIpSetElementAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IPSET_ATTR_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "IPSET_ATTR_UNSPEC")?;
                Self::Unspecified
            }
            IPSET_ATTR_IP => Self::Ip(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_IP value")?,
            ),
            IPSET_ATTR_IP_TO => Self::IpTo(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_IP_TO value")?,
            ),
            IPSET_ATTR_CIDR => Self::Cidr(
                parse_u8(payload).context("invalid IPSET_ATTR_CIDR value")?,
            ),
            IPSET_ATTR_PORT => Self::Port(
                parse_u16_be(payload)
                    .context("invalid IPSET_ATTR_PORT value")?,
            ),
            IPSET_ATTR_PORT_TO => Self::PortTo(
                parse_u16_be(payload)
                    .context("invalid IPSET_ATTR_PORT_TO value")?,
            ),
            IPSET_ATTR_TIMEOUT => Self::Timeout(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_TIMEOUT value")?,
            ),
            IPSET_ATTR_PROTO => Self::Protocol(
                parse_u8(payload).context("invalid IPSET_ATTR_PROTO value")?,
            ),
            IPSET_ATTR_CADT_FLAGS => {
                Self::CadtFlags(NfIpSetCadtFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid IPSET_ATTR_CADT_FLAGS value")?,
                ))
            }
            IPSET_ATTR_CADT_LINENO => Self::LineNo(
                parse_u32(payload)
                    .context("invalid IPSET_ATTR_CADT_LINENO value")?,
            ),
            IPSET_ATTR_MARK => Self::Mark(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_MARK value")?,
            ),
            IPSET_ATTR_MARKMASK => Self::MarkMask(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_MARKMASK value")?,
            ),
            IPSET_ATTR_BITMASK => Self::Bitmask(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_BITMASK value")?,
            ),
            IPSET_ATTR_ETHER => {
                let address: [u8; 6] = payload.try_into().map_err(|_| {
                    DecodeError::new(
                        DecodeErrorKind::InvalidLength,
                        "invalid IPSET_ATTR_ETHER value: expected 6 bytes",
                    )
                })?;
                Self::Ether(address)
            }
            IPSET_ATTR_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid IPSET_ATTR_NAME value")?,
            ),
            IPSET_ATTR_NAMEREF => Self::NameRef(
                parse_string(payload)
                    .context("invalid IPSET_ATTR_NAMEREF value")?,
            ),
            IPSET_ATTR_IP2 => Self::Ip2(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_IP2 value")?,
            ),
            IPSET_ATTR_CIDR2 => Self::Cidr2(
                parse_u8(payload).context("invalid IPSET_ATTR_CIDR2 value")?,
            ),
            IPSET_ATTR_IP2_TO => Self::Ip2To(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_IP2_TO value")?,
            ),
            IPSET_ATTR_IFACE => Self::Iface(
                parse_string(payload)
                    .context("invalid IPSET_ATTR_IFACE value")?,
            ),
            IPSET_ATTR_BYTES => Self::Bytes(
                parse_u64_be(payload)
                    .context("invalid IPSET_ATTR_BYTES value")?,
            ),
            IPSET_ATTR_PACKETS => Self::Packets(
                parse_u64_be(payload)
                    .context("invalid IPSET_ATTR_PACKETS value")?,
            ),
            IPSET_ATTR_COMMENT => Self::Comment(
                parse_string(payload)
                    .context("invalid IPSET_ATTR_COMMENT value")?,
            ),
            IPSET_ATTR_SKBMARK => Self::SkbMark(
                parse_u64_be(payload)
                    .context("invalid IPSET_ATTR_SKBMARK value")?,
            ),
            IPSET_ATTR_SKBPRIO => Self::SkbPriority(
                parse_u32_be(payload)
                    .context("invalid IPSET_ATTR_SKBPRIO value")?,
            ),
            IPSET_ATTR_SKBQUEUE => Self::SkbQueue(
                parse_u16_be(payload)
                    .context("invalid IPSET_ATTR_SKBQUEUE value")?,
            ),
            IPSET_ATTR_PAD => {
                validate_fixed_payload_len(payload, 0, "IPSET_ATTR_PAD")?;
                Self::Pad
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Nested ipset data container (`IPSET_ATTR_DATA`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfIpSetData<D> {
    attributes: NfNlaList<D>,
}

impl<D> NfIpSetData<D> {
    /// Return the nested attributes.
    pub const fn attributes(&self) -> &NfNlaList<D> {
        &self.attributes
    }

    /// Consume the container and return the nested attributes.
    pub fn into_attributes(self) -> NfNlaList<D> {
        self.attributes
    }
}

impl<D: Nla> From<Vec<D>> for NfIpSetData<D> {
    fn from(values: Vec<D>) -> Self {
        Self {
            attributes: values.into(),
        }
    }
}

impl<D: Nla> From<NfNlaList<D>> for NfIpSetData<D> {
    fn from(attributes: NfNlaList<D>) -> Self {
        Self { attributes }
    }
}

impl<D> core::ops::Deref for NfIpSetData<D> {
    type Target = [D];

    fn deref(&self) -> &Self::Target {
        &self.attributes
    }
}

impl<D: Nla> Nla for NfIpSetData<D> {
    fn kind(&self) -> u16 {
        IPSET_ATTR_DATA | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.emit_nested(out)
    }
}

impl<'a, D> Parseable<NlaBuffer<'a>> for NfIpSetData<D>
where
    D: for<'b> Parseable<NlaBuffer<'b>>,
{
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        if buf.kind_bare() != IPSET_ATTR_DATA {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidValue,
                format!(
                    "invalid ipset data attribute type {}; expected \
                     IPSET_ATTR_DATA",
                    buf.kind_bare()
                ),
            ));
        }
        Ok(Self {
            attributes: NfNlaList::parse(buf.value())
                .context("invalid IPSET_ATTR_DATA value")?,
        })
    }
}

/// ipset create data container (`IPSET_ATTR_DATA` for `IPSET_CMD_CREATE`).
pub type NfIpSetCreateData = NfIpSetData<NfIpSetCreateAttribute>;
/// ipset element data container (`IPSET_ATTR_DATA` for element commands).
pub type NfIpSetElementData = NfIpSetData<NfIpSetElementAttribute>;

/// ipset command attribute (`IPSET_ATTR_*`).
///
/// The `D` parameter selects create-time or element-time interpretation for
/// the nested `DATA` attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfIpSetAttribute<D> {
    /// Unspecified attribute (`IPSET_ATTR_UNSPEC`).
    Unspecified,
    /// Protocol version (`IPSET_ATTR_PROTOCOL`).
    Protocol(u8),
    /// Set name (`IPSET_ATTR_SETNAME`).
    SetName(String),
    /// Set type name (`IPSET_ATTR_TYPENAME`, also `SETNAME2`).
    TypeName(String),
    /// Set type revision (`IPSET_ATTR_REVISION`).
    Revision(u8),
    /// Protocol family (`IPSET_ATTR_FAMILY`).
    Family(NfProtoFamily),
    /// Command flags (`IPSET_ATTR_FLAGS`).
    Flags(NfIpSetCommandFlags),
    /// Nested data (`IPSET_ATTR_DATA`).
    Data(NfIpSetData<D>),
    /// Nested list of element data containers (`IPSET_ATTR_ADT`).
    Adt(NfNlaList<NfIpSetElementData>),
    /// Restore line number (`IPSET_ATTR_LINENO`).
    LineNo(u32),
    /// Minimal supported protocol version (`IPSET_ATTR_PROTOCOL_MIN`).
    ProtocolMin(u8),
    /// Set index (`IPSET_ATTR_INDEX`).
    Index(u16),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

/// Command attributes for commands whose `DATA` carries create-time or set
/// header attributes.
pub type NfIpSetCreateMessageAttribute =
    NfIpSetAttribute<NfIpSetCreateAttribute>;
/// Command attributes for commands whose `DATA` carries element attributes.
pub type NfIpSetElementMessageAttribute =
    NfIpSetAttribute<NfIpSetElementAttribute>;

impl<D: Nla> Nla for NfIpSetAttribute<D> {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => IPSET_ATTR_UNSPEC,
            Self::Protocol(_) => IPSET_ATTR_PROTOCOL,
            Self::SetName(_) => IPSET_ATTR_SETNAME,
            Self::TypeName(_) => IPSET_ATTR_TYPENAME,
            Self::Revision(_) => IPSET_ATTR_REVISION,
            Self::Family(_) => IPSET_ATTR_FAMILY,
            Self::Flags(_) => IPSET_ATTR_FLAGS | NLA_F_NET_BYTEORDER,
            Self::Data(_) => IPSET_ATTR_DATA | NLA_F_NESTED,
            Self::Adt(_) => IPSET_ATTR_ADT | NLA_F_NESTED,
            Self::LineNo(_) => IPSET_ATTR_LINENO,
            Self::ProtocolMin(_) => IPSET_ATTR_PROTOCOL_MIN,
            Self::Index(_) => IPSET_ATTR_INDEX | NLA_F_NET_BYTEORDER,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Protocol(value) | Self::Revision(value) => {
                append_u8(out, *value)
            }
            Self::SetName(value) | Self::TypeName(value) => {
                append_bytes(out, value.as_bytes());
                out.push(0);
            }
            Self::Family(family) => append_u8(out, (*family).into()),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Data(data) => data.emit_value(out)?,
            Self::Adt(elements) => elements.emit_nested(out)?,
            Self::LineNo(value) => append_u32(out, *value),
            Self::ProtocolMin(value) => append_u8(out, *value),
            Self::Index(value) => append_u16_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a, D> Parseable<NlaBuffer<'a>> for NfIpSetAttribute<D>
where
    D: for<'b> Parseable<NlaBuffer<'b>>,
{
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            IPSET_ATTR_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "IPSET_ATTR_UNSPEC")?;
                Self::Unspecified
            }
            IPSET_ATTR_PROTOCOL => Self::Protocol(
                parse_u8(payload)
                    .context("invalid IPSET_ATTR_PROTOCOL value")?,
            ),
            IPSET_ATTR_SETNAME => Self::SetName(
                parse_string(payload)
                    .context("invalid IPSET_ATTR_SETNAME value")?,
            ),
            IPSET_ATTR_TYPENAME => Self::TypeName(
                parse_string(payload)
                    .context("invalid IPSET_ATTR_TYPENAME value")?,
            ),
            IPSET_ATTR_REVISION => Self::Revision(
                parse_u8(payload)
                    .context("invalid IPSET_ATTR_REVISION value")?,
            ),
            IPSET_ATTR_FAMILY => Self::Family(
                parse_u8(payload)
                    .context("invalid IPSET_ATTR_FAMILY value")?
                    .into(),
            ),
            IPSET_ATTR_FLAGS => {
                Self::Flags(NfIpSetCommandFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid IPSET_ATTR_FLAGS value")?,
                ))
            }
            IPSET_ATTR_DATA => Self::Data(
                NfIpSetData::parse(buf)
                    .context("invalid IPSET_ATTR_DATA value")?,
            ),
            IPSET_ATTR_ADT => Self::Adt(
                NfNlaList::parse(payload)
                    .context("invalid IPSET_ATTR_ADT value")?,
            ),
            IPSET_ATTR_LINENO => Self::LineNo(
                parse_u32(payload)
                    .context("invalid IPSET_ATTR_LINENO value")?,
            ),
            IPSET_ATTR_PROTOCOL_MIN => Self::ProtocolMin(
                parse_u8(payload)
                    .context("invalid IPSET_ATTR_PROTOCOL_MIN value")?,
            ),
            IPSET_ATTR_INDEX => Self::Index(
                parse_u16_be(payload)
                    .context("invalid IPSET_ATTR_INDEX value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// ipset (`NFNL_SUBSYS_IPSET`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfIpSetMessage {
    /// No command (`IPSET_CMD_NONE`).
    None(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Query the protocol version (`IPSET_CMD_PROTOCOL`).
    Protocol(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Create a set (`IPSET_CMD_CREATE`).
    Create(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Destroy a set (`IPSET_CMD_DESTROY`).
    Destroy(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Flush a set (`IPSET_CMD_FLUSH`).
    Flush(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Rename a set (`IPSET_CMD_RENAME`).
    Rename(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Swap two sets (`IPSET_CMD_SWAP`).
    Swap(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// List sets or elements (`IPSET_CMD_LIST`).
    List(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Save sets (`IPSET_CMD_SAVE`).
    Save(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Add an element (`IPSET_CMD_ADD`).
    Add(NfNlaList<NfIpSetElementMessageAttribute>),
    /// Delete an element (`IPSET_CMD_DEL`).
    Delete(NfNlaList<NfIpSetElementMessageAttribute>),
    /// Test an element (`IPSET_CMD_TEST`).
    Test(NfNlaList<NfIpSetElementMessageAttribute>),
    /// Get set header data (`IPSET_CMD_HEADER`).
    Header(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Get set type information (`IPSET_CMD_TYPE`).
    Type(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Get a set index by name (`IPSET_CMD_GET_BYNAME`).
    GetByName(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Get a set name by index (`IPSET_CMD_GET_BYINDEX`).
    GetByIndex(NfNlaList<NfIpSetCreateMessageAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

impl NfIpSetMessage {
    /// Return the ipset message type.
    pub fn message_type(&self) -> NfIpSetMessageType {
        match self {
            Self::None(_) => NfIpSetMessageType::None,
            Self::Protocol(_) => NfIpSetMessageType::Protocol,
            Self::Create(_) => NfIpSetMessageType::Create,
            Self::Destroy(_) => NfIpSetMessageType::Destroy,
            Self::Flush(_) => NfIpSetMessageType::Flush,
            Self::Rename(_) => NfIpSetMessageType::Rename,
            Self::Swap(_) => NfIpSetMessageType::Swap,
            Self::List(_) => NfIpSetMessageType::List,
            Self::Save(_) => NfIpSetMessageType::Save,
            Self::Add(_) => NfIpSetMessageType::Add,
            Self::Delete(_) => NfIpSetMessageType::Delete,
            Self::Test(_) => NfIpSetMessageType::Test,
            Self::Header(_) => NfIpSetMessageType::Header,
            Self::Type(_) => NfIpSetMessageType::Type,
            Self::GetByName(_) => NfIpSetMessageType::GetByName,
            Self::GetByIndex(_) => NfIpSetMessageType::GetByIndex,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfIpSetMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::None(attributes)
            | Self::Protocol(attributes)
            | Self::Create(attributes)
            | Self::Destroy(attributes)
            | Self::Flush(attributes)
            | Self::Rename(attributes)
            | Self::Swap(attributes)
            | Self::List(attributes)
            | Self::Save(attributes)
            | Self::Header(attributes)
            | Self::Type(attributes)
            | Self::GetByName(attributes)
            | Self::GetByIndex(attributes) => attributes.emit_nested(out)?,
            Self::Add(attributes)
            | Self::Delete(attributes)
            | Self::Test(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfIpSetMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfIpSetMessageType::from(message_type) {
            NfIpSetMessageType::None => Self::None(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Protocol => {
                Self::Protocol(NfNlaList::parse(buf)?)
            }
            NfIpSetMessageType::Create => Self::Create(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Destroy => {
                Self::Destroy(NfNlaList::parse(buf)?)
            }
            NfIpSetMessageType::Flush => Self::Flush(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Rename => Self::Rename(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Swap => Self::Swap(NfNlaList::parse(buf)?),
            NfIpSetMessageType::List => Self::List(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Save => Self::Save(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Add => Self::Add(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Delete => Self::Delete(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Test => Self::Test(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Header => Self::Header(NfNlaList::parse(buf)?),
            NfIpSetMessageType::Type => Self::Type(NfNlaList::parse(buf)?),
            NfIpSetMessageType::GetByName => {
                Self::GetByName(NfNlaList::parse(buf)?)
            }
            NfIpSetMessageType::GetByIndex => {
                Self::GetByIndex(NfNlaList::parse(buf)?)
            }
            NfIpSetMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, ParseableParametrized};

    use super::*;

    #[test]
    fn create_message_round_trips() {
        let message = NfIpSetMessage::Create(
            vec![
                NfIpSetCreateMessageAttribute::Protocol(7),
                NfIpSetCreateMessageAttribute::SetName("nftest".to_string()),
                NfIpSetCreateMessageAttribute::TypeName("hash:ip".to_string()),
                NfIpSetCreateMessageAttribute::Revision(6),
                NfIpSetCreateMessageAttribute::Family(NfProtoFamily::Ipv4),
                NfIpSetCreateMessageAttribute::Data(
                    vec![
                        NfIpSetCreateAttribute::HashSize(1024),
                        NfIpSetCreateAttribute::MaxElem(1024),
                        NfIpSetCreateAttribute::Timeout(60),
                        NfIpSetCreateAttribute::CadtFlags(
                            NfIpSetCadtFlags::WithCounters
                                | NfIpSetCadtFlags::WithComment,
                        ),
                        NfIpSetCreateAttribute::BucketSize(1),
                    ]
                    .into(),
                ),
            ]
            .into(),
        );
        let mut raw = Vec::new();
        message.emit(&mut raw).unwrap();
        assert_eq!(NfIpSetMessage::parse_with_param(&raw, 2).unwrap(), message);
    }

    #[test]
    fn add_message_round_trips() {
        let message = NfIpSetMessage::Add(
            vec![
                NfIpSetElementMessageAttribute::Protocol(7),
                NfIpSetElementMessageAttribute::SetName("nftest".to_string()),
                NfIpSetElementMessageAttribute::Data(
                    vec![
                        NfIpSetElementAttribute::Ip(
                            vec![NfIpSetAddressAttribute::Ipv4(Ipv4Addr::new(
                                192, 0, 2, 10,
                            ))]
                            .into(),
                        ),
                        NfIpSetElementAttribute::Timeout(30),
                        NfIpSetElementAttribute::Bytes(10),
                        NfIpSetElementAttribute::Packets(2),
                        NfIpSetElementAttribute::Comment("test".to_string()),
                        NfIpSetElementAttribute::Pad,
                    ]
                    .into(),
                ),
            ]
            .into(),
        );
        let mut raw = Vec::new();
        message.emit(&mut raw).unwrap();
        assert_eq!(NfIpSetMessage::parse_with_param(&raw, 9).unwrap(), message);
    }

    #[test]
    fn adt_list_round_trips() {
        let message = NfIpSetMessage::Add(
            vec![
                NfIpSetElementMessageAttribute::Protocol(7),
                NfIpSetElementMessageAttribute::SetName("nftest".to_string()),
                NfIpSetElementMessageAttribute::LineNo(1),
                NfIpSetElementMessageAttribute::Adt(
                    vec![
                        vec![NfIpSetElementAttribute::Ip(
                            vec![NfIpSetAddressAttribute::Ipv4(Ipv4Addr::new(
                                192, 0, 2, 10,
                            ))]
                            .into(),
                        )]
                        .into(),
                        vec![NfIpSetElementAttribute::Ip(
                            vec![NfIpSetAddressAttribute::Ipv6(Ipv6Addr::new(
                                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
                            ))]
                            .into(),
                        )]
                        .into(),
                    ]
                    .into(),
                ),
            ]
            .into(),
        );
        let mut raw = Vec::new();
        message.emit(&mut raw).unwrap();
        assert_eq!(NfIpSetMessage::parse_with_param(&raw, 9).unwrap(), message);
    }

    #[test]
    fn create_and_element_type_numbers_are_context_specific() {
        let create = NfIpSetCreateAttribute::HashSize(1);
        let element = NfIpSetElementAttribute::Name("set".to_string());
        assert_eq!(create.kind(), 0x4012);
        assert_eq!(element.kind(), 0x0012);
        assert_eq!(create.kind_bare(), element.kind_bare());
    }

    #[test]
    fn empty_attributes_are_rejected() {
        let raw = [0x08, 0x00, 0x00, 0x00, 0xaa, 0, 0, 0];
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(NfIpSetCreateAttribute::parse(&buf).is_err());
        assert!(NfIpSetElementAttribute::parse(&buf).is_err());
        assert!(NfIpSetAddressAttribute::parse(&buf).is_err());

        let raw = [0x08, 0x00, 0x1e, 0x00, 0xaa, 0, 0, 0];
        let buf = NlaBuffer::new(&raw).unwrap();
        assert!(NfIpSetElementAttribute::parse(&buf).is_err());
    }

    #[test]
    fn messages_round_trip_for_all_command_types() {
        for (message_type, message) in [
            (0, NfIpSetMessage::None(vec![].into())),
            (1, NfIpSetMessage::Protocol(vec![].into())),
            (2, NfIpSetMessage::Create(vec![].into())),
            (3, NfIpSetMessage::Destroy(vec![].into())),
            (4, NfIpSetMessage::Flush(vec![].into())),
            (5, NfIpSetMessage::Rename(vec![].into())),
            (6, NfIpSetMessage::Swap(vec![].into())),
            (7, NfIpSetMessage::List(vec![].into())),
            (8, NfIpSetMessage::Save(vec![].into())),
            (9, NfIpSetMessage::Add(vec![].into())),
            (10, NfIpSetMessage::Delete(vec![].into())),
            (11, NfIpSetMessage::Test(vec![].into())),
            (12, NfIpSetMessage::Header(vec![].into())),
            (13, NfIpSetMessage::Type(vec![].into())),
            (14, NfIpSetMessage::GetByName(vec![].into())),
            (15, NfIpSetMessage::GetByIndex(vec![].into())),
        ] {
            assert_eq!(u8::from(message.message_type()), message_type);
            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            assert_eq!(
                NfIpSetMessage::parse_with_param(&raw, message_type).unwrap(),
                message
            );
        }
    }
}
