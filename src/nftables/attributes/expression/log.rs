// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, parse_string, parse_u16_be,
    parse_u32_be, DecodeError, DefaultNla, ErrorContext as _, Nla, NlaBuffer,
    Parseable,
};

use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_LOG_UNSPEC: u16 = 0;
const NFTA_LOG_GROUP: u16 = 1;
const NFTA_LOG_PREFIX: u16 = 2;
const NFTA_LOG_SNAPLEN: u16 = 3;
const NFTA_LOG_QTHRESHOLD: u16 = 4;
const NFTA_LOG_LEVEL: u16 = 5;
const NFTA_LOG_FLAGS: u16 = 6;

const NFT_LOGLEVEL_EMERG: u32 = 0;
const NFT_LOGLEVEL_ALERT: u32 = 1;
const NFT_LOGLEVEL_CRIT: u32 = 2;
const NFT_LOGLEVEL_ERR: u32 = 3;
const NFT_LOGLEVEL_WARNING: u32 = 4;
const NFT_LOGLEVEL_NOTICE: u32 = 5;
const NFT_LOGLEVEL_INFO: u32 = 6;
const NFT_LOGLEVEL_DEBUG: u32 = 7;
const NFT_LOGLEVEL_AUDIT: u32 = 8;

const NF_LOG_TCPSEQ: u32 = 0x01;
const NF_LOG_TCPOPT: u32 = 0x02;
const NF_LOG_IPOPT: u32 = 0x04;
const NF_LOG_UID: u32 = 0x08;
const NF_LOG_MACDECODE: u32 = 0x20;

/// Log level of an nftables `log` expression (`enum nft_log_level`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfLogLevel {
    /// System is unusable (`NFT_LOGLEVEL_EMERG`).
    Emergency,
    /// Action must be taken immediately (`NFT_LOGLEVEL_ALERT`).
    Alert,
    /// Critical condition (`NFT_LOGLEVEL_CRIT`).
    Critical,
    /// Error condition (`NFT_LOGLEVEL_ERR`).
    Error,
    /// Warning condition (`NFT_LOGLEVEL_WARNING`).
    Warning,
    /// Normal but significant condition (`NFT_LOGLEVEL_NOTICE`).
    Notice,
    /// Informational message (`NFT_LOGLEVEL_INFO`).
    Info,
    /// Debug message (`NFT_LOGLEVEL_DEBUG`).
    Debug,
    /// Audit logging (`NFT_LOGLEVEL_AUDIT`).
    Audit,
    /// Unknown or unsupported log level.
    Other(u32),
}

impl From<NfLogLevel> for u32 {
    fn from(value: NfLogLevel) -> Self {
        match value {
            NfLogLevel::Emergency => NFT_LOGLEVEL_EMERG,
            NfLogLevel::Alert => NFT_LOGLEVEL_ALERT,
            NfLogLevel::Critical => NFT_LOGLEVEL_CRIT,
            NfLogLevel::Error => NFT_LOGLEVEL_ERR,
            NfLogLevel::Warning => NFT_LOGLEVEL_WARNING,
            NfLogLevel::Notice => NFT_LOGLEVEL_NOTICE,
            NfLogLevel::Info => NFT_LOGLEVEL_INFO,
            NfLogLevel::Debug => NFT_LOGLEVEL_DEBUG,
            NfLogLevel::Audit => NFT_LOGLEVEL_AUDIT,
            NfLogLevel::Other(value) => value,
        }
    }
}

impl From<u32> for NfLogLevel {
    fn from(value: u32) -> Self {
        match value {
            NFT_LOGLEVEL_EMERG => Self::Emergency,
            NFT_LOGLEVEL_ALERT => Self::Alert,
            NFT_LOGLEVEL_CRIT => Self::Critical,
            NFT_LOGLEVEL_ERR => Self::Error,
            NFT_LOGLEVEL_WARNING => Self::Warning,
            NFT_LOGLEVEL_NOTICE => Self::Notice,
            NFT_LOGLEVEL_INFO => Self::Info,
            NFT_LOGLEVEL_DEBUG => Self::Debug,
            NFT_LOGLEVEL_AUDIT => Self::Audit,
            value => Self::Other(value),
        }
    }
}

bitflags! {
    /// Logging flags of an nftables `log` expression (`NF_LOG_*`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfLogFlags: u32 {
        /// Log TCP sequence numbers (`NF_LOG_TCPSEQ`).
        const TcpSequence = NF_LOG_TCPSEQ;
        /// Log TCP options (`NF_LOG_TCPOPT`).
        const TcpOptions = NF_LOG_TCPOPT;
        /// Log IP options (`NF_LOG_IPOPT`).
        const IpOptions = NF_LOG_IPOPT;
        /// Log the UID owning the local socket (`NF_LOG_UID`).
        const Uid = NF_LOG_UID;
        /// Decode the MAC header (`NF_LOG_MACDECODE`).
        const MacDecode = NF_LOG_MACDECODE;
        const _ = !0;
    }
}

/// Attribute of an nftables `log` expression (`NFTA_LOG_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfLogAttribute {
    /// Unspecified attribute (`NFTA_LOG_UNSPEC`).
    Unspecified,
    /// NFLOG group (`NFTA_LOG_GROUP`).
    Group(u16),
    /// Prefix prepended to log messages (`NFTA_LOG_PREFIX`).
    Prefix(String),
    /// Payload snap length (`NFTA_LOG_SNAPLEN`).
    SnapLength(u32),
    /// NFLOG queue threshold (`NFTA_LOG_QTHRESHOLD`).
    QueueThreshold(u16),
    /// Kernel log level (`NFTA_LOG_LEVEL`).
    Level(NfLogLevel),
    /// Logging flags (`NFTA_LOG_FLAGS`).
    Flags(NfLogFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfLogAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_LOG_UNSPEC,
            Self::Group(_) => NFTA_LOG_GROUP,
            Self::Prefix(_) => NFTA_LOG_PREFIX,
            Self::SnapLength(_) => NFTA_LOG_SNAPLEN,
            Self::QueueThreshold(_) => NFTA_LOG_QTHRESHOLD,
            Self::Level(_) => NFTA_LOG_LEVEL,
            Self::Flags(_) => NFTA_LOG_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Group(value) | Self::QueueThreshold(value) => {
                append_u16_be(out, *value)
            }
            Self::Prefix(prefix) => {
                append_bytes(out, prefix.as_bytes());
                out.push(0);
            }
            Self::SnapLength(value) => append_u32_be(out, *value),
            Self::Level(level) => append_u32_be(out, (*level).into()),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfLogAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_LOG_UNSPEC => {
                validate_empty_payload(payload, "NFTA_LOG_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_LOG_GROUP => Self::Group(
                parse_u16_be(payload)
                    .context("invalid NFTA_LOG_GROUP value")?,
            ),
            NFTA_LOG_PREFIX => Self::Prefix(
                parse_string(payload)
                    .context("invalid NFTA_LOG_PREFIX value")?,
            ),
            NFTA_LOG_SNAPLEN => Self::SnapLength(
                parse_u32_be(payload)
                    .context("invalid NFTA_LOG_SNAPLEN value")?,
            ),
            NFTA_LOG_QTHRESHOLD => Self::QueueThreshold(
                parse_u16_be(payload)
                    .context("invalid NFTA_LOG_QTHRESHOLD value")?,
            ),
            NFTA_LOG_LEVEL => Self::Level(
                parse_u32_be(payload)
                    .context("invalid NFTA_LOG_LEVEL value")?
                    .into(),
            ),
            NFTA_LOG_FLAGS => Self::Flags(NfLogFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_LOG_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
