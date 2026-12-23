// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

use crate::nlas::validate_fixed_payload_len;
use netlink_packet_core::EncodeError;

const CTA_STATS_UNSPEC: u16 = 0;
const CTA_STATS_SEARCHED: u16 = 1;
const CTA_STATS_FOUND: u16 = 2;
const CTA_STATS_NEW: u16 = 3;
const CTA_STATS_INVALID: u16 = 4;
const CTA_STATS_IGNORE: u16 = 5;
const CTA_STATS_DELETE: u16 = 6;
const CTA_STATS_DELETE_LIST: u16 = 7;
const CTA_STATS_INSERT: u16 = 8;
const CTA_STATS_INSERT_FAILED: u16 = 9;
const CTA_STATS_DROP: u16 = 10;
const CTA_STATS_EARLY_DROP: u16 = 11;
const CTA_STATS_ERROR: u16 = 12;
const CTA_STATS_SEARCH_RESTART: u16 = 13;
const CTA_STATS_CLASH_RESOLVE: u16 = 14;
const CTA_STATS_CHAIN_TOOLONG: u16 = 15;

/// Per-CPU connection tracking statistics (`CTA_STATS_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackStatsCpuAttribute {
    /// Unspecified attribute (`CTA_STATS_UNSPEC`).
    Unspecified,
    /// Search count (`CTA_STATS_SEARCHED`), no longer emitted by kernels.
    Searched(u32),
    /// Conntrack entries found (`CTA_STATS_FOUND`).
    Found(u32),
    /// New entries (`CTA_STATS_NEW`), no longer emitted by kernels.
    New(u32),
    /// Invalid packets (`CTA_STATS_INVALID`).
    Invalid(u32),
    /// Ignored packets (`CTA_STATS_IGNORE`), no longer emitted by kernels.
    Ignore(u32),
    /// Deleted entries (`CTA_STATS_DELETE`), no longer emitted by kernels.
    Delete(u32),
    /// Entries deleted from lists (`CTA_STATS_DELETE_LIST`), obsolete.
    DeleteList(u32),
    /// Inserted entries (`CTA_STATS_INSERT`).
    Insert(u32),
    /// Failed inserts (`CTA_STATS_INSERT_FAILED`).
    InsertFailed(u32),
    /// Dropped entries (`CTA_STATS_DROP`).
    Drop(u32),
    /// Entries dropped early (`CTA_STATS_EARLY_DROP`).
    EarlyDrop(u32),
    /// Errors (`CTA_STATS_ERROR`).
    Error(u32),
    /// Search restarts (`CTA_STATS_SEARCH_RESTART`).
    SearchRestart(u32),
    /// Clash resolutions (`CTA_STATS_CLASH_RESOLVE`).
    ClashResolve(u32),
    /// Chains exceeding the configured limit (`CTA_STATS_CHAIN_TOOLONG`).
    ChainTooLong(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackStatsCpuAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => CTA_STATS_UNSPEC,
            Self::Searched(_) => CTA_STATS_SEARCHED,
            Self::Found(_) => CTA_STATS_FOUND,
            Self::New(_) => CTA_STATS_NEW,
            Self::Invalid(_) => CTA_STATS_INVALID,
            Self::Ignore(_) => CTA_STATS_IGNORE,
            Self::Delete(_) => CTA_STATS_DELETE,
            Self::DeleteList(_) => CTA_STATS_DELETE_LIST,
            Self::Insert(_) => CTA_STATS_INSERT,
            Self::InsertFailed(_) => CTA_STATS_INSERT_FAILED,
            Self::Drop(_) => CTA_STATS_DROP,
            Self::EarlyDrop(_) => CTA_STATS_EARLY_DROP,
            Self::Error(_) => CTA_STATS_ERROR,
            Self::SearchRestart(_) => CTA_STATS_SEARCH_RESTART,
            Self::ClashResolve(_) => CTA_STATS_CLASH_RESOLVE,
            Self::ChainTooLong(_) => CTA_STATS_CHAIN_TOOLONG,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let value = match self {
            Self::Unspecified => return Ok(()),
            Self::Searched(value)
            | Self::Found(value)
            | Self::New(value)
            | Self::Invalid(value)
            | Self::Ignore(value)
            | Self::Delete(value)
            | Self::DeleteList(value)
            | Self::Insert(value)
            | Self::InsertFailed(value)
            | Self::Drop(value)
            | Self::EarlyDrop(value)
            | Self::Error(value)
            | Self::SearchRestart(value)
            | Self::ClashResolve(value)
            | Self::ChainTooLong(value) => value,
            Self::Other(attr) => return attr.emit_value(out),
        };
        append_u32_be(out, *value);
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackStatsCpuAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        if buf.kind_bare() == CTA_STATS_UNSPEC {
            validate_fixed_payload_len(payload, 0, "CTA_STATS_UNSPEC")?;
            return Ok(Self::Unspecified);
        }

        let value = || {
            parse_u32_be(payload)
                .context("invalid conntrack CPU statistic value")
        };
        Ok(match buf.kind_bare() {
            CTA_STATS_SEARCHED => Self::Searched(value()?),
            CTA_STATS_FOUND => Self::Found(value()?),
            CTA_STATS_NEW => Self::New(value()?),
            CTA_STATS_INVALID => Self::Invalid(value()?),
            CTA_STATS_IGNORE => Self::Ignore(value()?),
            CTA_STATS_DELETE => Self::Delete(value()?),
            CTA_STATS_DELETE_LIST => Self::DeleteList(value()?),
            CTA_STATS_INSERT => Self::Insert(value()?),
            CTA_STATS_INSERT_FAILED => Self::InsertFailed(value()?),
            CTA_STATS_DROP => Self::Drop(value()?),
            CTA_STATS_EARLY_DROP => Self::EarlyDrop(value()?),
            CTA_STATS_ERROR => Self::Error(value()?),
            CTA_STATS_SEARCH_RESTART => Self::SearchRestart(value()?),
            CTA_STATS_CLASH_RESOLVE => Self::ClashResolve(value()?),
            CTA_STATS_CHAIN_TOOLONG => Self::ChainTooLong(value()?),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
