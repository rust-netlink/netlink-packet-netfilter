// SPDX-License-Identifier: MIT

use std::net::{Ipv4Addr, Ipv6Addr};

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, append_u64_be, append_u8,
    parse_string, parse_u16_be, parse_u32_be, parse_u64_be, parse_u8,
    DecodeError, DecodeErrorKind, DefaultNla, Emitable, EncodeError,
    ErrorContext as _, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::NfCounterAttribute;
use crate::nftables::NfObjectType;
use crate::nlas::{validate_empty_payload, validate_fixed_payload_len};
use crate::{NfNlaList, NfProtoFamily};

const NFTA_QUOTA_UNSPEC: u16 = 0;
const NFTA_QUOTA_BYTES: u16 = 1;
const NFTA_QUOTA_FLAGS: u16 = 2;
const NFTA_QUOTA_CONSUMED: u16 = 4;

const NFTA_LIMIT_UNSPEC: u16 = 0;
const NFTA_LIMIT_RATE: u16 = 1;
const NFTA_LIMIT_UNIT: u16 = 2;
const NFTA_LIMIT_BURST: u16 = 3;
const NFTA_LIMIT_TYPE: u16 = 4;
const NFTA_LIMIT_FLAGS: u16 = 5;

const NFTA_CONNLIMIT_UNSPEC: u16 = 0;
const NFTA_CONNLIMIT_COUNT: u16 = 1;
const NFTA_CONNLIMIT_FLAGS: u16 = 2;

const NFTA_CT_HELPER_UNSPEC: u16 = 0;
const NFTA_CT_HELPER_NAME: u16 = 1;
const NFTA_CT_HELPER_L3PROTO: u16 = 2;
const NFTA_CT_HELPER_L4PROTO: u16 = 3;

const NFTA_CT_TIMEOUT_UNSPEC: u16 = 0;
const NFTA_CT_TIMEOUT_L3PROTO: u16 = 1;
const NFTA_CT_TIMEOUT_L4PROTO: u16 = 2;
const NFTA_CT_TIMEOUT_DATA: u16 = 3;

const NFTA_CT_EXPECT_UNSPEC: u16 = 0;
const NFTA_CT_EXPECT_L3PROTO: u16 = 1;
const NFTA_CT_EXPECT_L4PROTO: u16 = 2;
const NFTA_CT_EXPECT_DPORT: u16 = 3;
const NFTA_CT_EXPECT_TIMEOUT: u16 = 4;
const NFTA_CT_EXPECT_SIZE: u16 = 5;

const NFTA_SECMARK_UNSPEC: u16 = 0;
const NFTA_SECMARK_CTX: u16 = 1;

const NFTA_SYNPROXY_UNSPEC: u16 = 0;
const NFTA_SYNPROXY_MSS: u16 = 1;
const NFTA_SYNPROXY_WSCALE: u16 = 2;
const NFTA_SYNPROXY_FLAGS: u16 = 3;

const NFTA_TUNNEL_KEY_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_ID: u16 = 1;
const NFTA_TUNNEL_KEY_IP: u16 = 2;
const NFTA_TUNNEL_KEY_IP6: u16 = 3;
const NFTA_TUNNEL_KEY_FLAGS: u16 = 4;
const NFTA_TUNNEL_KEY_TOS: u16 = 5;
const NFTA_TUNNEL_KEY_TTL: u16 = 6;
const NFTA_TUNNEL_KEY_SPORT: u16 = 7;
const NFTA_TUNNEL_KEY_DPORT: u16 = 8;
const NFTA_TUNNEL_KEY_OPTS: u16 = 9;

const NFTA_TUNNEL_KEY_IP_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_IP_SRC: u16 = 1;
const NFTA_TUNNEL_KEY_IP_DST: u16 = 2;

const NFTA_TUNNEL_KEY_IP6_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_IP6_SRC: u16 = 1;
const NFTA_TUNNEL_KEY_IP6_DST: u16 = 2;
const NFTA_TUNNEL_KEY_IP6_FLOWLABEL: u16 = 3;

const NFTA_TUNNEL_KEY_OPTS_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_OPTS_VXLAN: u16 = 1;
const NFTA_TUNNEL_KEY_OPTS_ERSPAN: u16 = 2;
const NFTA_TUNNEL_KEY_OPTS_GENEVE: u16 = 3;

const NFTA_TUNNEL_KEY_VXLAN_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_VXLAN_GBP: u16 = 1;

const NFTA_TUNNEL_KEY_ERSPAN_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_ERSPAN_VERSION: u16 = 1;
const NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX: u16 = 2;
const NFTA_TUNNEL_KEY_ERSPAN_V2_HWID: u16 = 3;
const NFTA_TUNNEL_KEY_ERSPAN_V2_DIR: u16 = 4;

const NFTA_TUNNEL_KEY_GENEVE_UNSPEC: u16 = 0;
const NFTA_TUNNEL_KEY_GENEVE_CLASS: u16 = 1;
const NFTA_TUNNEL_KEY_GENEVE_TYPE: u16 = 2;
const NFTA_TUNNEL_KEY_GENEVE_DATA: u16 = 3;

const NFT_TUNNEL_F_ZERO_CSUM_TX: u32 = 1 << 0;
const NFT_TUNNEL_F_DONT_FRAGMENT: u32 = 1 << 1;
const NFT_TUNNEL_F_SEQ_NUMBER: u32 = 1 << 2;

const NFT_LIMIT_PKTS: u32 = 0;
const NFT_LIMIT_PKT_BYTES: u32 = 1;

const NFT_LIMIT_F_INV: u32 = 1 << 0;
const NFT_QUOTA_F_INV: u32 = 1 << 0;
const NFT_QUOTA_F_DEPLETED: u32 = 1 << 1;
const NFT_CONNLIMIT_F_INV: u32 = 1 << 0;

const NF_SYNPROXY_OPT_MSS: u32 = 0x01;
const NF_SYNPROXY_OPT_WSCALE: u32 = 0x02;
const NF_SYNPROXY_OPT_SACK_PERM: u32 = 0x04;
const NF_SYNPROXY_OPT_TIMESTAMP: u32 = 0x08;
const NF_SYNPROXY_OPT_ECN: u32 = 0x10;

bitflags! {
    /// Flags of an nftables quota object (`NFT_QUOTA_F_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfQuotaFlags: u32 {
        /// Invert the quota result (`NFT_QUOTA_F_INV`).
        const Invert = NFT_QUOTA_F_INV;
        /// The quota has been exhausted (`NFT_QUOTA_F_DEPLETED`).
        const Depleted = NFT_QUOTA_F_DEPLETED;
        const _ = !0;
    }
}

bitflags! {
    /// Flags of an nftables limit object (`NFT_LIMIT_F_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfLimitFlags: u32 {
        /// Invert the limit result (`NFT_LIMIT_F_INV`).
        const Invert = NFT_LIMIT_F_INV;
        const _ = !0;
    }
}

bitflags! {
    /// Flags of an nftables connection limit object (`NFT_CONNLIMIT_F_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfConnLimitFlags: u32 {
        /// Invert the connection limit result (`NFT_CONNLIMIT_F_INV`).
        const Invert = NFT_CONNLIMIT_F_INV;
        const _ = !0;
    }
}

bitflags! {
    /// Options of an nftables SYN proxy object (`NF_SYNPROXY_OPT_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfSynproxyFlags: u32 {
        /// Advertise the configured MSS (`NF_SYNPROXY_OPT_MSS`).
        const Mss = NF_SYNPROXY_OPT_MSS;
        /// Advertise the configured window scale (`NF_SYNPROXY_OPT_WSCALE`).
        const Wscale = NF_SYNPROXY_OPT_WSCALE;
        /// Advertise SACK permitted (`NF_SYNPROXY_OPT_SACK_PERM`).
        const SackPerm = NF_SYNPROXY_OPT_SACK_PERM;
        /// Advertise TCP timestamps (`NF_SYNPROXY_OPT_TIMESTAMP`).
        const Timestamp = NF_SYNPROXY_OPT_TIMESTAMP;
        /// Negotiate ECN (`NF_SYNPROXY_OPT_ECN`).
        const Ecn = NF_SYNPROXY_OPT_ECN;
        const _ = !0;
    }
}

bitflags! {
    /// Flags of an nftables tunnel object (`NFT_TUNNEL_F_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfTunnelFlags: u32 {
        /// Compute the transmit checksum (`NFT_TUNNEL_F_ZERO_CSUM_TX`).
        const ZeroChecksumTx = NFT_TUNNEL_F_ZERO_CSUM_TX;
        /// Set the don't-fragment bit (`NFT_TUNNEL_F_DONT_FRAGMENT`).
        const DontFragment = NFT_TUNNEL_F_DONT_FRAGMENT;
        /// Use a sequence number (`NFT_TUNNEL_F_SEQ_NUMBER`).
        const SequenceNumber = NFT_TUNNEL_F_SEQ_NUMBER;
        const _ = !0;
    }
}

/// Type of an nftables limit object (`enum nft_limit_type`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfLimitType {
    /// Limit packets (`NFT_LIMIT_PKTS`).
    Packets,
    /// Limit packet bytes (`NFT_LIMIT_PKT_BYTES`).
    PacketBytes,
    /// Unknown or unsupported limit type.
    Other(u32),
}

impl From<NfLimitType> for u32 {
    fn from(value: NfLimitType) -> Self {
        match value {
            NfLimitType::Packets => NFT_LIMIT_PKTS,
            NfLimitType::PacketBytes => NFT_LIMIT_PKT_BYTES,
            NfLimitType::Other(value) => value,
        }
    }
}

impl From<u32> for NfLimitType {
    fn from(value: u32) -> Self {
        match value {
            NFT_LIMIT_PKTS => Self::Packets,
            NFT_LIMIT_PKT_BYTES => Self::PacketBytes,
            value => Self::Other(value),
        }
    }
}

/// Attribute of an nftables quota object (`NFTA_QUOTA_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfQuotaAttribute {
    /// Unspecified attribute (`NFTA_QUOTA_UNSPEC`).
    Unspecified,
    /// Quota limit in bytes (`NFTA_QUOTA_BYTES`).
    Bytes(u64),
    /// Quota flags (`NFTA_QUOTA_FLAGS`).
    Flags(NfQuotaFlags),
    /// Bytes consumed from the quota (`NFTA_QUOTA_CONSUMED`).
    Consumed(u64),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfQuotaAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_QUOTA_UNSPEC,
            Self::Bytes(_) => NFTA_QUOTA_BYTES,
            Self::Flags(_) => NFTA_QUOTA_FLAGS,
            Self::Consumed(_) => NFTA_QUOTA_CONSUMED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Bytes(value) | Self::Consumed(value) => {
                append_u64_be(out, *value)
            }
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfQuotaAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_QUOTA_UNSPEC => {
                validate_empty_payload(payload, "NFTA_QUOTA_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_QUOTA_BYTES => Self::Bytes(
                parse_u64_be(payload)
                    .context("invalid NFTA_QUOTA_BYTES value")?,
            ),
            NFTA_QUOTA_FLAGS => Self::Flags(NfQuotaFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_QUOTA_FLAGS value")?,
            )),
            NFTA_QUOTA_CONSUMED => Self::Consumed(
                parse_u64_be(payload)
                    .context("invalid NFTA_QUOTA_CONSUMED value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables limit object (`NFTA_LIMIT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfLimitAttribute {
    /// Unspecified attribute (`NFTA_LIMIT_UNSPEC`).
    Unspecified,
    /// Refill rate (`NFTA_LIMIT_RATE`).
    Rate(u64),
    /// Refill unit in seconds (`NFTA_LIMIT_UNIT`).
    Unit(u64),
    /// Burst size (`NFTA_LIMIT_BURST`).
    Burst(u32),
    /// Limit type (`NFTA_LIMIT_TYPE`).
    Type(NfLimitType),
    /// Limit flags (`NFTA_LIMIT_FLAGS`).
    Flags(NfLimitFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfLimitAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_LIMIT_UNSPEC,
            Self::Rate(_) => NFTA_LIMIT_RATE,
            Self::Unit(_) => NFTA_LIMIT_UNIT,
            Self::Burst(_) => NFTA_LIMIT_BURST,
            Self::Type(_) => NFTA_LIMIT_TYPE,
            Self::Flags(_) => NFTA_LIMIT_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Rate(value) | Self::Unit(value) => append_u64_be(out, *value),
            Self::Burst(value) => append_u32_be(out, *value),
            Self::Type(value) => append_u32_be(out, (*value).into()),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfLimitAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_LIMIT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_LIMIT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_LIMIT_RATE => Self::Rate(
                parse_u64_be(payload)
                    .context("invalid NFTA_LIMIT_RATE value")?,
            ),
            NFTA_LIMIT_UNIT => Self::Unit(
                parse_u64_be(payload)
                    .context("invalid NFTA_LIMIT_UNIT value")?,
            ),
            NFTA_LIMIT_BURST => Self::Burst(
                parse_u32_be(payload)
                    .context("invalid NFTA_LIMIT_BURST value")?,
            ),
            NFTA_LIMIT_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_LIMIT_TYPE value")?
                    .into(),
            ),
            NFTA_LIMIT_FLAGS => Self::Flags(NfLimitFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_LIMIT_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables connection limit object (`NFTA_CONNLIMIT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConnLimitAttribute {
    /// Unspecified attribute (`NFTA_CONNLIMIT_UNSPEC`).
    Unspecified,
    /// Maximum number of connections (`NFTA_CONNLIMIT_COUNT`).
    Count(u32),
    /// Connection limit flags (`NFTA_CONNLIMIT_FLAGS`).
    Flags(NfConnLimitFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConnLimitAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CONNLIMIT_UNSPEC,
            Self::Count(_) => NFTA_CONNLIMIT_COUNT,
            Self::Flags(_) => NFTA_CONNLIMIT_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Count(value) => append_u32_be(out, *value),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConnLimitAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CONNLIMIT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CONNLIMIT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_CONNLIMIT_COUNT => Self::Count(
                parse_u32_be(payload)
                    .context("invalid NFTA_CONNLIMIT_COUNT value")?,
            ),
            NFTA_CONNLIMIT_FLAGS => {
                Self::Flags(NfConnLimitFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_CONNLIMIT_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

fn parse_l3proto(
    payload: &[u8],
    field: &'static str,
) -> Result<NfProtoFamily, DecodeError> {
    let value = parse_u16_be(payload).context(field)?;
    let family = u8::try_from(value).map_err(|_| {
        DecodeError::new(
            DecodeErrorKind::InvalidValue,
            format!("invalid {field}: expected an 8-bit protocol family, got {value}"),
        )
    })?;
    Ok(family.into())
}

fn append_l3proto(out: &mut EmitWriter<'_>, family: NfProtoFamily) {
    append_u16_be(out, u16::from(u8::from(family)));
}

/// Attribute of an nftables connection tracking helper object
/// (`NFTA_CT_HELPER_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtHelperAttribute {
    /// Unspecified attribute (`NFTA_CT_HELPER_UNSPEC`).
    Unspecified,
    /// Helper name (`NFTA_CT_HELPER_NAME`).
    Name(String),
    /// Layer 3 protocol family (`NFTA_CT_HELPER_L3PROTO`).
    L3Proto(NfProtoFamily),
    /// Layer 4 protocol number (`NFTA_CT_HELPER_L4PROTO`).
    L4Proto(u8),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtHelperAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CT_HELPER_UNSPEC,
            Self::Name(_) => NFTA_CT_HELPER_NAME,
            Self::L3Proto(_) => NFTA_CT_HELPER_L3PROTO,
            Self::L4Proto(_) => NFTA_CT_HELPER_L4PROTO,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::L3Proto(family) => append_l3proto(out, *family),
            Self::L4Proto(proto) => append_u8(out, *proto),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtHelperAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CT_HELPER_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CT_HELPER_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_CT_HELPER_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_CT_HELPER_NAME value")?,
            ),
            NFTA_CT_HELPER_L3PROTO => {
                Self::L3Proto(parse_l3proto(payload, "NFTA_CT_HELPER_L3PROTO")?)
            }
            NFTA_CT_HELPER_L4PROTO => Self::L4Proto(
                parse_u8(payload)
                    .context("invalid NFTA_CT_HELPER_L4PROTO value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables connection tracking timeout object
/// (`NFTA_CT_TIMEOUT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtTimeoutAttribute {
    /// Unspecified attribute (`NFTA_CT_TIMEOUT_UNSPEC`).
    Unspecified,
    /// Layer 3 protocol family (`NFTA_CT_TIMEOUT_L3PROTO`).
    L3Proto(NfProtoFamily),
    /// Layer 4 protocol number (`NFTA_CT_TIMEOUT_L4PROTO`).
    L4Proto(u8),
    /// Protocol-specific timeout values (`NFTA_CT_TIMEOUT_DATA`).
    Data(NfNlaList<DefaultNla>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtTimeoutAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CT_TIMEOUT_UNSPEC,
            Self::L3Proto(_) => NFTA_CT_TIMEOUT_L3PROTO,
            Self::L4Proto(_) => NFTA_CT_TIMEOUT_L4PROTO,
            Self::Data(_) => NFTA_CT_TIMEOUT_DATA,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::L3Proto(family) => append_l3proto(out, *family),
            Self::L4Proto(proto) => append_u8(out, *proto),
            Self::Data(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtTimeoutAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CT_TIMEOUT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CT_TIMEOUT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_CT_TIMEOUT_L3PROTO => Self::L3Proto(parse_l3proto(
                payload,
                "NFTA_CT_TIMEOUT_L3PROTO",
            )?),
            NFTA_CT_TIMEOUT_L4PROTO => Self::L4Proto(
                parse_u8(payload)
                    .context("invalid NFTA_CT_TIMEOUT_L4PROTO value")?,
            ),
            NFTA_CT_TIMEOUT_DATA => Self::Data(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_CT_TIMEOUT_DATA value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables connection tracking expectation object
/// (`NFTA_CT_EXPECT_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtExpectAttribute {
    /// Unspecified attribute (`NFTA_CT_EXPECT_UNSPEC`).
    Unspecified,
    /// Layer 3 protocol family (`NFTA_CT_EXPECT_L3PROTO`).
    L3Proto(NfProtoFamily),
    /// Layer 4 protocol number (`NFTA_CT_EXPECT_L4PROTO`).
    L4Proto(u8),
    /// Expected destination port (`NFTA_CT_EXPECT_DPORT`).
    DestinationPort(u16),
    /// Expectation timeout (`NFTA_CT_EXPECT_TIMEOUT`).
    Timeout(u32),
    /// Expectation size (`NFTA_CT_EXPECT_SIZE`).
    Size(u8),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtExpectAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CT_EXPECT_UNSPEC,
            Self::L3Proto(_) => NFTA_CT_EXPECT_L3PROTO,
            Self::L4Proto(_) => NFTA_CT_EXPECT_L4PROTO,
            Self::DestinationPort(_) => NFTA_CT_EXPECT_DPORT,
            Self::Timeout(_) => NFTA_CT_EXPECT_TIMEOUT,
            Self::Size(_) => NFTA_CT_EXPECT_SIZE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::L3Proto(family) => append_l3proto(out, *family),
            Self::L4Proto(proto) | Self::Size(proto) => append_u8(out, *proto),
            Self::DestinationPort(port) => append_u16_be(out, *port),
            Self::Timeout(timeout) => append_u32_be(out, *timeout),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtExpectAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CT_EXPECT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CT_EXPECT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_CT_EXPECT_L3PROTO => {
                Self::L3Proto(parse_l3proto(payload, "NFTA_CT_EXPECT_L3PROTO")?)
            }
            NFTA_CT_EXPECT_L4PROTO => Self::L4Proto(
                parse_u8(payload)
                    .context("invalid NFTA_CT_EXPECT_L4PROTO value")?,
            ),
            NFTA_CT_EXPECT_DPORT => Self::DestinationPort(
                parse_u16_be(payload)
                    .context("invalid NFTA_CT_EXPECT_DPORT value")?,
            ),
            NFTA_CT_EXPECT_TIMEOUT => Self::Timeout(
                parse_u32_be(payload)
                    .context("invalid NFTA_CT_EXPECT_TIMEOUT value")?,
            ),
            NFTA_CT_EXPECT_SIZE => Self::Size(
                parse_u8(payload)
                    .context("invalid NFTA_CT_EXPECT_SIZE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables security mark object (`NFTA_SECMARK_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSecmarkAttribute {
    /// Unspecified attribute (`NFTA_SECMARK_UNSPEC`).
    Unspecified,
    /// Security context string (`NFTA_SECMARK_CTX`).
    Context(String),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSecmarkAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_SECMARK_UNSPEC,
            Self::Context(_) => NFTA_SECMARK_CTX,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Context(context) => {
                append_bytes(out, context.as_bytes());
                out.push(0);
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfSecmarkAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_SECMARK_UNSPEC => {
                validate_empty_payload(payload, "NFTA_SECMARK_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_SECMARK_CTX => Self::Context(
                parse_string(payload)
                    .context("invalid NFTA_SECMARK_CTX value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables SYN proxy object (`NFTA_SYNPROXY_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfSynproxyAttribute {
    /// Unspecified attribute (`NFTA_SYNPROXY_UNSPEC`).
    Unspecified,
    /// MSS advertised to the backend (`NFTA_SYNPROXY_MSS`).
    Mss(u16),
    /// Window scale advertised to the backend (`NFTA_SYNPROXY_WSCALE`).
    Wscale(u8),
    /// SYN proxy options (`NFTA_SYNPROXY_FLAGS`).
    Flags(NfSynproxyFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfSynproxyAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_SYNPROXY_UNSPEC,
            Self::Mss(_) => NFTA_SYNPROXY_MSS,
            Self::Wscale(_) => NFTA_SYNPROXY_WSCALE,
            Self::Flags(_) => NFTA_SYNPROXY_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Mss(mss) => append_u16_be(out, *mss),
            Self::Wscale(wscale) => append_u8(out, *wscale),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfSynproxyAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_SYNPROXY_UNSPEC => {
                validate_empty_payload(payload, "NFTA_SYNPROXY_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_SYNPROXY_MSS => Self::Mss(
                parse_u16_be(payload)
                    .context("invalid NFTA_SYNPROXY_MSS value")?,
            ),
            NFTA_SYNPROXY_WSCALE => Self::Wscale(
                parse_u8(payload)
                    .context("invalid NFTA_SYNPROXY_WSCALE value")?,
            ),
            NFTA_SYNPROXY_FLAGS => {
                Self::Flags(NfSynproxyFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_SYNPROXY_FLAGS value")?,
                ))
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// IPv4 address attribute of an nftables tunnel object
/// (`NFTA_TUNNEL_KEY_IP_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelIpAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_IP_UNSPEC`).
    Unspecified,
    /// Source address (`NFTA_TUNNEL_KEY_IP_SRC`).
    Source(Ipv4Addr),
    /// Destination address (`NFTA_TUNNEL_KEY_IP_DST`).
    Destination(Ipv4Addr),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelIpAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_IP_UNSPEC,
            Self::Source(_) => NFTA_TUNNEL_KEY_IP_SRC,
            Self::Destination(_) => NFTA_TUNNEL_KEY_IP_DST,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Source(address) | Self::Destination(address) => {
                append_bytes(out, &address.octets())
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelIpAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_IP_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TUNNEL_KEY_IP_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_IP_SRC => {
                Self::Source(parse_ipv4(payload, "NFTA_TUNNEL_KEY_IP_SRC")?)
            }
            NFTA_TUNNEL_KEY_IP_DST => Self::Destination(parse_ipv4(
                payload,
                "NFTA_TUNNEL_KEY_IP_DST",
            )?),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// IPv6 address attribute of an nftables tunnel object
/// (`NFTA_TUNNEL_KEY_IP6_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelIp6Attribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_IP6_UNSPEC`).
    Unspecified,
    /// Source address (`NFTA_TUNNEL_KEY_IP6_SRC`).
    Source(Ipv6Addr),
    /// Destination address (`NFTA_TUNNEL_KEY_IP6_DST`).
    Destination(Ipv6Addr),
    /// Flow label (`NFTA_TUNNEL_KEY_IP6_FLOWLABEL`).
    FlowLabel(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelIp6Attribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_IP6_UNSPEC,
            Self::Source(_) => NFTA_TUNNEL_KEY_IP6_SRC,
            Self::Destination(_) => NFTA_TUNNEL_KEY_IP6_DST,
            Self::FlowLabel(_) => NFTA_TUNNEL_KEY_IP6_FLOWLABEL,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Source(address) | Self::Destination(address) => {
                append_bytes(out, &address.octets())
            }
            Self::FlowLabel(label) => append_u32_be(out, *label),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelIp6Attribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_IP6_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TUNNEL_KEY_IP6_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_IP6_SRC => {
                Self::Source(parse_ipv6(payload, "NFTA_TUNNEL_KEY_IP6_SRC")?)
            }
            NFTA_TUNNEL_KEY_IP6_DST => Self::Destination(parse_ipv6(
                payload,
                "NFTA_TUNNEL_KEY_IP6_DST",
            )?),
            NFTA_TUNNEL_KEY_IP6_FLOWLABEL => Self::FlowLabel(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_IP6_FLOWLABEL value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// VXLAN option attribute of an nftables tunnel object
/// (`NFTA_TUNNEL_KEY_VXLAN_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelVxlanAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_VXLAN_UNSPEC`).
    Unspecified,
    /// VXLAN group-based policy ID (`NFTA_TUNNEL_KEY_VXLAN_GBP`).
    GroupPolicyId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelVxlanAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_VXLAN_UNSPEC,
            Self::GroupPolicyId(_) => NFTA_TUNNEL_KEY_VXLAN_GBP,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::GroupPolicyId(value) => append_u32_be(out, *value),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelVxlanAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_VXLAN_UNSPEC => {
                validate_empty_payload(
                    payload,
                    "NFTA_TUNNEL_KEY_VXLAN_UNSPEC",
                )?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_VXLAN_GBP => Self::GroupPolicyId(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_VXLAN_GBP value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// ERSPAN option attribute of an nftables tunnel object
/// (`NFTA_TUNNEL_KEY_ERSPAN_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelErspanAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_ERSPAN_UNSPEC`).
    Unspecified,
    /// ERSPAN version (`NFTA_TUNNEL_KEY_ERSPAN_VERSION`).
    Version(u32),
    /// ERSPAN v1 index (`NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX`).
    V1Index(u32),
    /// ERSPAN v2 hardware ID (`NFTA_TUNNEL_KEY_ERSPAN_V2_HWID`).
    V2HardwareId(u8),
    /// ERSPAN v2 direction (`NFTA_TUNNEL_KEY_ERSPAN_V2_DIR`).
    V2Direction(u8),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelErspanAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_ERSPAN_UNSPEC,
            Self::Version(_) => NFTA_TUNNEL_KEY_ERSPAN_VERSION,
            Self::V1Index(_) => NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX,
            Self::V2HardwareId(_) => NFTA_TUNNEL_KEY_ERSPAN_V2_HWID,
            Self::V2Direction(_) => NFTA_TUNNEL_KEY_ERSPAN_V2_DIR,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Version(value) | Self::V1Index(value) => {
                append_u32_be(out, *value)
            }
            Self::V2HardwareId(value) | Self::V2Direction(value) => {
                append_u8(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelErspanAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_ERSPAN_UNSPEC => {
                validate_empty_payload(
                    payload,
                    "NFTA_TUNNEL_KEY_ERSPAN_UNSPEC",
                )?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_ERSPAN_VERSION => Self::Version(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_ERSPAN_VERSION value")?,
            ),
            NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX => Self::V1Index(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_ERSPAN_V1_INDEX value")?,
            ),
            NFTA_TUNNEL_KEY_ERSPAN_V2_HWID => Self::V2HardwareId(
                parse_u8(payload)
                    .context("invalid NFTA_TUNNEL_KEY_ERSPAN_V2_HWID value")?,
            ),
            NFTA_TUNNEL_KEY_ERSPAN_V2_DIR => Self::V2Direction(
                parse_u8(payload)
                    .context("invalid NFTA_TUNNEL_KEY_ERSPAN_V2_DIR value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Geneve option attribute of an nftables tunnel object
/// (`NFTA_TUNNEL_KEY_GENEVE_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelGeneveAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_GENEVE_UNSPEC`).
    Unspecified,
    /// Geneve option class (`NFTA_TUNNEL_KEY_GENEVE_CLASS`).
    Class(u16),
    /// Geneve option type (`NFTA_TUNNEL_KEY_GENEVE_TYPE`).
    Type(u8),
    /// Geneve option data (`NFTA_TUNNEL_KEY_GENEVE_DATA`).
    Data(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelGeneveAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_GENEVE_UNSPEC,
            Self::Class(_) => NFTA_TUNNEL_KEY_GENEVE_CLASS,
            Self::Type(_) => NFTA_TUNNEL_KEY_GENEVE_TYPE,
            Self::Data(_) => NFTA_TUNNEL_KEY_GENEVE_DATA,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Class(value) => append_u16_be(out, *value),
            Self::Type(value) => append_u8(out, *value),
            Self::Data(data) => append_bytes(out, data.as_slice()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelGeneveAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_GENEVE_UNSPEC => {
                validate_empty_payload(
                    payload,
                    "NFTA_TUNNEL_KEY_GENEVE_UNSPEC",
                )?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_GENEVE_CLASS => Self::Class(
                parse_u16_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_GENEVE_CLASS value")?,
            ),
            NFTA_TUNNEL_KEY_GENEVE_TYPE => Self::Type(
                parse_u8(payload)
                    .context("invalid NFTA_TUNNEL_KEY_GENEVE_TYPE value")?,
            ),
            NFTA_TUNNEL_KEY_GENEVE_DATA => Self::Data(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Tunnel option attribute of an nftables tunnel object
/// (`NFTA_TUNNEL_KEY_OPTS_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelOptionAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_OPTS_UNSPEC`).
    Unspecified,
    /// VXLAN option (`NFTA_TUNNEL_KEY_OPTS_VXLAN`).
    Vxlan(NfNlaList<NfTunnelVxlanAttribute>),
    /// ERSPAN option (`NFTA_TUNNEL_KEY_OPTS_ERSPAN`).
    Erspan(NfNlaList<NfTunnelErspanAttribute>),
    /// Geneve option (`NFTA_TUNNEL_KEY_OPTS_GENEVE`).
    Geneve(NfNlaList<NfTunnelGeneveAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelOptionAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_OPTS_UNSPEC,
            Self::Vxlan(_) => NFTA_TUNNEL_KEY_OPTS_VXLAN,
            Self::Erspan(_) => NFTA_TUNNEL_KEY_OPTS_ERSPAN,
            // nft_tunnel_obj_geneve_init() uses nla_parse_nested(), which
            // requires NLA_F_NESTED on userspace input even though the
            // kernel dump emits this attribute with nla_nest_start_noflag().
            Self::Geneve(_) => NFTA_TUNNEL_KEY_OPTS_GENEVE | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Vxlan(attributes) => attributes.emit_nested(out)?,
            Self::Erspan(attributes) => attributes.emit_nested(out)?,
            Self::Geneve(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelOptionAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_OPTS_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TUNNEL_KEY_OPTS_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_OPTS_VXLAN => Self::Vxlan(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TUNNEL_KEY_OPTS_VXLAN value")?,
            ),
            NFTA_TUNNEL_KEY_OPTS_ERSPAN => Self::Erspan(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TUNNEL_KEY_OPTS_ERSPAN value")?,
            ),
            NFTA_TUNNEL_KEY_OPTS_GENEVE => Self::Geneve(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TUNNEL_KEY_OPTS_GENEVE value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of an nftables tunnel object (`NFTA_TUNNEL_KEY_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfTunnelAttribute {
    /// Unspecified attribute (`NFTA_TUNNEL_KEY_UNSPEC`).
    Unspecified,
    /// Tunnel ID (`NFTA_TUNNEL_KEY_ID`).
    Id(u32),
    /// IPv4 tunnel addresses (`NFTA_TUNNEL_KEY_IP`).
    Ipv4(NfNlaList<NfTunnelIpAttribute>),
    /// IPv6 tunnel addresses (`NFTA_TUNNEL_KEY_IP6`).
    Ipv6(NfNlaList<NfTunnelIp6Attribute>),
    /// Tunnel flags (`NFTA_TUNNEL_KEY_FLAGS`).
    Flags(NfTunnelFlags),
    /// Tunnel TOS (`NFTA_TUNNEL_KEY_TOS`).
    Tos(u8),
    /// Tunnel TTL (`NFTA_TUNNEL_KEY_TTL`).
    Ttl(u8),
    /// Source port (`NFTA_TUNNEL_KEY_SPORT`).
    SourcePort(u16),
    /// Destination port (`NFTA_TUNNEL_KEY_DPORT`).
    DestinationPort(u16),
    /// Tunnel options (`NFTA_TUNNEL_KEY_OPTS`).
    Options(NfNlaList<NfTunnelOptionAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfTunnelAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_TUNNEL_KEY_UNSPEC,
            Self::Id(_) => NFTA_TUNNEL_KEY_ID,
            Self::Ipv4(_) => NFTA_TUNNEL_KEY_IP,
            Self::Ipv6(_) => NFTA_TUNNEL_KEY_IP6,
            Self::Flags(_) => NFTA_TUNNEL_KEY_FLAGS,
            Self::Tos(_) => NFTA_TUNNEL_KEY_TOS,
            Self::Ttl(_) => NFTA_TUNNEL_KEY_TTL,
            Self::SourcePort(_) => NFTA_TUNNEL_KEY_SPORT,
            Self::DestinationPort(_) => NFTA_TUNNEL_KEY_DPORT,
            Self::Options(_) => NFTA_TUNNEL_KEY_OPTS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Id(value) => append_u32_be(out, *value),
            Self::Ipv4(attributes) => attributes.emit_nested(out)?,
            Self::Ipv6(attributes) => attributes.emit_nested(out)?,
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Tos(value) | Self::Ttl(value) => append_u8(out, *value),
            Self::SourcePort(port) | Self::DestinationPort(port) => {
                append_u16_be(out, *port)
            }
            Self::Options(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfTunnelAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_TUNNEL_KEY_UNSPEC => {
                validate_empty_payload(payload, "NFTA_TUNNEL_KEY_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_TUNNEL_KEY_ID => Self::Id(
                parse_u32_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_ID value")?,
            ),
            NFTA_TUNNEL_KEY_IP => Self::Ipv4(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TUNNEL_KEY_IP value")?,
            ),
            NFTA_TUNNEL_KEY_IP6 => Self::Ipv6(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TUNNEL_KEY_IP6 value")?,
            ),
            NFTA_TUNNEL_KEY_FLAGS => {
                Self::Flags(NfTunnelFlags::from_bits_retain(
                    parse_u32_be(payload)
                        .context("invalid NFTA_TUNNEL_KEY_FLAGS value")?,
                ))
            }
            NFTA_TUNNEL_KEY_TOS => Self::Tos(
                parse_u8(payload)
                    .context("invalid NFTA_TUNNEL_KEY_TOS value")?,
            ),
            NFTA_TUNNEL_KEY_TTL => Self::Ttl(
                parse_u8(payload)
                    .context("invalid NFTA_TUNNEL_KEY_TTL value")?,
            ),
            NFTA_TUNNEL_KEY_SPORT => Self::SourcePort(
                parse_u16_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_SPORT value")?,
            ),
            NFTA_TUNNEL_KEY_DPORT => Self::DestinationPort(
                parse_u16_be(payload)
                    .context("invalid NFTA_TUNNEL_KEY_DPORT value")?,
            ),
            NFTA_TUNNEL_KEY_OPTS => Self::Options(
                NfNlaList::parse(payload)
                    .context("invalid NFTA_TUNNEL_KEY_OPTS value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

fn parse_ipv4(
    payload: &[u8],
    field: &'static str,
) -> Result<Ipv4Addr, DecodeError> {
    validate_fixed_payload_len(payload, 4, field)?;
    let mut octets = [0u8; 4];
    octets.copy_from_slice(payload);
    Ok(Ipv4Addr::from(octets))
}

fn parse_ipv6(
    payload: &[u8],
    field: &'static str,
) -> Result<Ipv6Addr, DecodeError> {
    validate_fixed_payload_len(payload, 16, field)?;
    let mut octets = [0u8; 16];
    octets.copy_from_slice(payload);
    Ok(Ipv6Addr::from(octets))
}

/// Payload of the `NFTA_OBJ_DATA` attribute.
///
/// nftables uses a different nested attribute layout for every stateful
/// object type.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfObjectData {
    /// Stateful counter data (`NFT_OBJECT_COUNTER`).
    Counter(NfNlaList<NfCounterAttribute>),
    /// Quota data (`NFT_OBJECT_QUOTA`).
    Quota(NfNlaList<NfQuotaAttribute>),
    /// Connection tracking helper data (`NFT_OBJECT_CT_HELPER`).
    CtHelper(NfNlaList<NfCtHelperAttribute>),
    /// Limit data (`NFT_OBJECT_LIMIT`).
    Limit(NfNlaList<NfLimitAttribute>),
    /// Connection limit data (`NFT_OBJECT_CONNLIMIT`).
    ConnLimit(NfNlaList<NfConnLimitAttribute>),
    /// Tunnel data (`NFT_OBJECT_TUNNEL`).
    Tunnel(NfNlaList<NfTunnelAttribute>),
    /// Connection tracking timeout data (`NFT_OBJECT_CT_TIMEOUT`).
    CtTimeout(NfNlaList<NfCtTimeoutAttribute>),
    /// Security mark data (`NFT_OBJECT_SECMARK`).
    Secmark(NfNlaList<NfSecmarkAttribute>),
    /// Connection tracking expectation data (`NFT_OBJECT_CT_EXPECT`).
    CtExpect(NfNlaList<NfCtExpectAttribute>),
    /// SYN proxy data (`NFT_OBJECT_SYNPROXY`).
    Synproxy(NfNlaList<NfSynproxyAttribute>),
    /// Object data for a type this crate does not decode.
    Unknown(NfNlaList<DefaultNla>),
}

impl NfObjectData {
    pub(crate) fn parse(
        payload: &[u8],
        object_type: Option<NfObjectType>,
    ) -> Result<Self, DecodeError> {
        Ok(match object_type {
            Some(NfObjectType::Counter) => {
                Self::Counter(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::Quota) => {
                Self::Quota(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::CtHelper) => {
                Self::CtHelper(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::Limit) => {
                Self::Limit(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::ConnLimit) => {
                Self::ConnLimit(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::Tunnel) => {
                Self::Tunnel(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::CtTimeout) => {
                Self::CtTimeout(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::Secmark) => {
                Self::Secmark(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::CtExpect) => {
                Self::CtExpect(NfNlaList::parse(payload)?)
            }
            Some(NfObjectType::Synproxy) => {
                Self::Synproxy(NfNlaList::parse(payload)?)
            }
            _ => Self::Unknown(NfNlaList::parse(payload)?),
        })
    }
}

impl Emitable for NfObjectData {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Counter(attributes) => attributes.emit_nested(out),
            Self::Quota(attributes) => attributes.emit_nested(out),
            Self::CtHelper(attributes) => attributes.emit_nested(out),
            Self::Limit(attributes) => attributes.emit_nested(out),
            Self::ConnLimit(attributes) => attributes.emit_nested(out),
            Self::Tunnel(attributes) => attributes.emit_nested(out),
            Self::CtTimeout(attributes) => attributes.emit_nested(out),
            Self::Secmark(attributes) => attributes.emit_nested(out),
            Self::CtExpect(attributes) => attributes.emit_nested(out),
            Self::Synproxy(attributes) => attributes.emit_nested(out),
            Self::Unknown(attributes) => attributes.emit_nested(out),
        }
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DefaultNla, Emitable};

    use crate::nftables::NfObjectType;
    use crate::NfNlaList;

    use super::{
        NfConnLimitAttribute, NfConnLimitFlags, NfCtExpectAttribute,
        NfCtHelperAttribute, NfCtTimeoutAttribute, NfLimitAttribute,
        NfLimitFlags, NfLimitType, NfObjectData, NfProtoFamily,
        NfQuotaAttribute, NfQuotaFlags, NfSecmarkAttribute,
        NfSynproxyAttribute, NfSynproxyFlags, NfTunnelAttribute,
        NfTunnelErspanAttribute, NfTunnelFlags, NfTunnelGeneveAttribute,
        NfTunnelIpAttribute, NfTunnelOptionAttribute, NfTunnelVxlanAttribute,
    };

    #[test]
    fn geneve_tunnel_option_sets_nested_flag() {
        use netlink_packet_core::Nla as _;

        let attribute = NfTunnelOptionAttribute::Geneve(vec![].into());
        assert_eq!(attribute.kind(), 0x8003);
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert_eq!(&raw[2..4], &[0x03, 0x80]);

        let list = NfNlaList::from(vec![attribute]);
        let mut raw = Vec::new();
        list.emit(&mut raw).unwrap();
        assert_eq!(&raw[2..4], &[0x03, 0x80]);
        assert!(
            NfNlaList::<NfTunnelOptionAttribute>::parse_strict(&raw).is_ok()
        );

        // A missing flag is accepted by legacy parsing but rejected by
        // strict parsing, matching the kernel's nla_parse_nested() rule.
        let no_flag = [0x04, 0x00, 0x03, 0x00];
        assert!(NfNlaList::<NfTunnelOptionAttribute>::parse_strict(&no_flag)
            .is_err());
        assert!(NfNlaList::<NfTunnelOptionAttribute>::parse_legacy(&no_flag)
            .is_ok());
    }

    fn emitted<T: netlink_packet_core::Nla>(
        attributes: &NfNlaList<T>,
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        attributes.emit(&mut raw).unwrap();
        raw
    }

    #[test]
    fn object_data_variants_round_trip() {
        let quota = NfNlaList::from(vec![
            NfQuotaAttribute::Bytes(1 << 20),
            NfQuotaAttribute::Flags(
                NfQuotaFlags::Invert | NfQuotaFlags::Depleted,
            ),
            NfQuotaAttribute::Consumed(512),
        ]);
        let ct_helper = NfNlaList::from(vec![
            NfCtHelperAttribute::Name("ftp".to_string()),
            NfCtHelperAttribute::L3Proto(NfProtoFamily::Ipv4),
            NfCtHelperAttribute::L4Proto(6),
        ]);
        let limit = NfNlaList::from(vec![
            NfLimitAttribute::Rate(10),
            NfLimitAttribute::Unit(1),
            NfLimitAttribute::Burst(5),
            NfLimitAttribute::Type(NfLimitType::Packets),
            NfLimitAttribute::Flags(NfLimitFlags::Invert),
        ]);
        let conn_limit = NfNlaList::from(vec![
            NfConnLimitAttribute::Count(100),
            NfConnLimitAttribute::Flags(NfConnLimitFlags::Invert),
        ]);
        let ct_timeout = NfNlaList::from(vec![
            NfCtTimeoutAttribute::L3Proto(NfProtoFamily::Ipv6),
            NfCtTimeoutAttribute::L4Proto(17),
            NfCtTimeoutAttribute::Data(
                vec![DefaultNla::new(1, vec![0, 0, 0, 30])].into(),
            ),
        ]);
        let secmark = NfNlaList::from(vec![NfSecmarkAttribute::Context(
            "system_u:object_r:foo_t:s0".to_string(),
        )]);
        let ct_expect = NfNlaList::from(vec![
            NfCtExpectAttribute::L3Proto(NfProtoFamily::Ipv4),
            NfCtExpectAttribute::L4Proto(6),
            NfCtExpectAttribute::DestinationPort(21),
            NfCtExpectAttribute::Timeout(300),
            NfCtExpectAttribute::Size(1),
        ]);
        let synproxy = NfNlaList::from(vec![
            NfSynproxyAttribute::Mss(1460),
            NfSynproxyAttribute::Wscale(7),
            NfSynproxyAttribute::Flags(
                NfSynproxyFlags::Mss
                    | NfSynproxyFlags::Wscale
                    | NfSynproxyFlags::SackPerm
                    | NfSynproxyFlags::Timestamp,
            ),
        ]);
        let tunnel = NfNlaList::from(vec![
            NfTunnelAttribute::Id(42),
            NfTunnelAttribute::Ipv4(
                vec![
                    NfTunnelIpAttribute::Source("192.0.2.1".parse().unwrap()),
                    NfTunnelIpAttribute::Destination(
                        "198.51.100.1".parse().unwrap(),
                    ),
                ]
                .into(),
            ),
            NfTunnelAttribute::Flags(
                NfTunnelFlags::ZeroChecksumTx | NfTunnelFlags::DontFragment,
            ),
            NfTunnelAttribute::Tos(1),
            NfTunnelAttribute::Ttl(64),
            NfTunnelAttribute::SourcePort(1000),
            NfTunnelAttribute::DestinationPort(2000),
            NfTunnelAttribute::Options(
                vec![
                    NfTunnelOptionAttribute::Vxlan(
                        vec![NfTunnelVxlanAttribute::GroupPolicyId(7)].into(),
                    ),
                    NfTunnelOptionAttribute::Erspan(
                        vec![
                            NfTunnelErspanAttribute::Version(2),
                            NfTunnelErspanAttribute::V2HardwareId(3),
                            NfTunnelErspanAttribute::V2Direction(1),
                        ]
                        .into(),
                    ),
                    NfTunnelOptionAttribute::Geneve(
                        vec![
                            NfTunnelGeneveAttribute::Class(0x1234),
                            NfTunnelGeneveAttribute::Type(1),
                            NfTunnelGeneveAttribute::Data(vec![
                                0xaa, 0xbb, 0xcc, 0xdd,
                            ]),
                        ]
                        .into(),
                    ),
                ]
                .into(),
            ),
        ]);

        let cases = vec![
            (
                NfObjectType::Quota,
                emitted(&quota),
                NfObjectData::Quota(quota),
            ),
            (
                NfObjectType::CtHelper,
                emitted(&ct_helper),
                NfObjectData::CtHelper(ct_helper),
            ),
            (
                NfObjectType::Limit,
                emitted(&limit),
                NfObjectData::Limit(limit),
            ),
            (
                NfObjectType::ConnLimit,
                emitted(&conn_limit),
                NfObjectData::ConnLimit(conn_limit),
            ),
            (
                NfObjectType::Tunnel,
                emitted(&tunnel),
                NfObjectData::Tunnel(tunnel),
            ),
            (
                NfObjectType::CtTimeout,
                emitted(&ct_timeout),
                NfObjectData::CtTimeout(ct_timeout),
            ),
            (
                NfObjectType::Secmark,
                emitted(&secmark),
                NfObjectData::Secmark(secmark),
            ),
            (
                NfObjectType::CtExpect,
                emitted(&ct_expect),
                NfObjectData::CtExpect(ct_expect),
            ),
            (
                NfObjectType::Synproxy,
                emitted(&synproxy),
                NfObjectData::Synproxy(synproxy),
            ),
        ];

        for (object_type, raw, expected) in cases {
            let parsed = NfObjectData::parse(&raw, Some(object_type)).unwrap();
            assert_eq!(parsed, expected);

            let mut emitted = Vec::new();
            expected.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw);
        }
    }
}
