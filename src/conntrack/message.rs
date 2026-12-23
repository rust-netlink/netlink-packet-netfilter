// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use crate::conntrack::attributes::{
    NfConntrackAttribute, NfConntrackStatsCpuAttribute,
    NfConntrackStatsGlobalAttribute,
};
use crate::nlas::validate_fixed_payload_len;
use crate::NfDefaultMessage;
use crate::NfNlaList;
use netlink_packet_core::EncodeError;
use netlink_packet_core::{
    DecodeError, Emitable, Parseable, ParseableParametrized,
};

/// Connection tracking (`NFNL_SUBSYS_CTNETLINK`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfConntrackMessage {
    /// Create or update a connection tracking entry.
    New(NfNlaList<NfConntrackAttribute>),
    /// Query connection tracking entries.
    Get(NfNlaList<NfConntrackAttribute>),
    /// Delete a connection tracking entry.
    Delete(NfNlaList<NfConntrackAttribute>),
    /// Query entries and zero their counters (`IPCTNL_MSG_CT_GET_CTRZERO`).
    GetCounterZero(NfNlaList<NfConntrackAttribute>),
    /// Per-CPU connection tracking statistics
    /// (`IPCTNL_MSG_CT_GET_STATS_CPU`).
    GetStatsCpu(NfNlaList<NfConntrackStatsCpuAttribute>),
    /// Global connection tracking statistics
    /// (`IPCTNL_MSG_CT_GET_STATS`).
    GetStats(NfNlaList<NfConntrackStatsGlobalAttribute>),
    /// Query dying connection tracking entries
    /// (`IPCTNL_MSG_CT_GET_DYING`).
    GetDying,
    /// Query unconfirmed connection tracking entries
    /// (`IPCTNL_MSG_CT_GET_UNCONFIRMED`).
    GetUnconfirmed,
    /// A conntrack message whose payload is preserved as opaque bytes.
    ///
    /// Message types unknown to this crate are preserved here. The
    /// subsystem-specific message type is available from
    /// [`NfDefaultMessage::message_type`].
    Other(NfDefaultMessage),
}

const IPCTNL_MSG_CT_NEW: u8 = 0;
const IPCTNL_MSG_CT_GET: u8 = 1;
const IPCTNL_MSG_CT_DELETE: u8 = 2;
const IPCTNL_MSG_CT_GET_CTRZERO: u8 = 3;
const IPCTNL_MSG_CT_GET_STATS_CPU: u8 = 4;
const IPCTNL_MSG_CT_GET_STATS: u8 = 5;
const IPCTNL_MSG_CT_GET_DYING: u8 = 6;
const IPCTNL_MSG_CT_GET_UNCONFIRMED: u8 = 7;

/// Connection tracking message type (`IPCTNL_MSG_CT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackMessageType {
    /// Create or update a connection tracking entry.
    New,
    /// Query connection tracking entries.
    Get,
    /// Delete a connection tracking entry.
    Delete,
    /// Query entries and zero their counters (`IPCTNL_MSG_CT_GET_CTRZERO`).
    GetCounterZero,
    /// Query per-CPU connection tracking statistics
    /// (`IPCTNL_MSG_CT_GET_STATS_CPU`).
    GetStatsCpu,
    /// Query global connection tracking statistics
    /// (`IPCTNL_MSG_CT_GET_STATS`).
    GetStats,
    /// Query dying connection tracking entries
    /// (`IPCTNL_MSG_CT_GET_DYING`).
    GetDying,
    /// Query unconfirmed connection tracking entries
    /// (`IPCTNL_MSG_CT_GET_UNCONFIRMED`).
    GetUnconfirmed,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfConntrackMessageType {
    fn from(value: u8) -> Self {
        match value {
            IPCTNL_MSG_CT_NEW => Self::New,
            IPCTNL_MSG_CT_GET => Self::Get,
            IPCTNL_MSG_CT_DELETE => Self::Delete,
            IPCTNL_MSG_CT_GET_CTRZERO => Self::GetCounterZero,
            IPCTNL_MSG_CT_GET_STATS_CPU => Self::GetStatsCpu,
            IPCTNL_MSG_CT_GET_STATS => Self::GetStats,
            IPCTNL_MSG_CT_GET_DYING => Self::GetDying,
            IPCTNL_MSG_CT_GET_UNCONFIRMED => Self::GetUnconfirmed,
            v => Self::Other(v),
        }
    }
}

impl From<NfConntrackMessageType> for u8 {
    fn from(value: NfConntrackMessageType) -> Self {
        match value {
            NfConntrackMessageType::New => IPCTNL_MSG_CT_NEW,
            NfConntrackMessageType::Get => IPCTNL_MSG_CT_GET,
            NfConntrackMessageType::Delete => IPCTNL_MSG_CT_DELETE,
            NfConntrackMessageType::GetCounterZero => IPCTNL_MSG_CT_GET_CTRZERO,
            NfConntrackMessageType::GetStatsCpu => IPCTNL_MSG_CT_GET_STATS_CPU,
            NfConntrackMessageType::GetStats => IPCTNL_MSG_CT_GET_STATS,
            NfConntrackMessageType::GetDying => IPCTNL_MSG_CT_GET_DYING,
            NfConntrackMessageType::GetUnconfirmed => {
                IPCTNL_MSG_CT_GET_UNCONFIRMED
            }
            NfConntrackMessageType::Other(v) => v,
        }
    }
}

impl NfConntrackMessage {
    /// Return the connection tracking message type.
    pub fn message_type(&self) -> NfConntrackMessageType {
        match self {
            NfConntrackMessage::New(_) => NfConntrackMessageType::New,
            NfConntrackMessage::Get(_) => NfConntrackMessageType::Get,
            NfConntrackMessage::Delete(_) => NfConntrackMessageType::Delete,
            NfConntrackMessage::GetCounterZero(_) => {
                NfConntrackMessageType::GetCounterZero
            }
            NfConntrackMessage::GetStatsCpu(_) => {
                NfConntrackMessageType::GetStatsCpu
            }
            NfConntrackMessage::GetStats(_) => NfConntrackMessageType::GetStats,
            NfConntrackMessage::GetDying => NfConntrackMessageType::GetDying,
            NfConntrackMessage::GetUnconfirmed => {
                NfConntrackMessageType::GetUnconfirmed
            }
            NfConntrackMessage::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfConntrackMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfConntrackMessage::New(attributes) => {
                attributes.emit_nested(out)?
            }
            NfConntrackMessage::Get(attributes) => {
                attributes.emit_nested(out)?
            }
            NfConntrackMessage::Delete(attributes) => {
                attributes.emit_nested(out)?
            }
            NfConntrackMessage::GetCounterZero(attributes) => {
                attributes.emit_nested(out)?
            }
            NfConntrackMessage::GetStatsCpu(attributes) => {
                attributes.emit_nested(out)?
            }
            NfConntrackMessage::GetStats(attributes) => {
                attributes.emit_nested(out)?
            }
            NfConntrackMessage::GetDying
            | NfConntrackMessage::GetUnconfirmed => {}
            NfConntrackMessage::Other(message) => message.emit_nested(out)?,
        };
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfConntrackMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfConntrackMessageType::from(message_type) {
            NfConntrackMessageType::New => {
                NfConntrackMessage::New(NfNlaList::parse(buf)?)
            }
            NfConntrackMessageType::Get => {
                NfConntrackMessage::Get(NfNlaList::parse(buf)?)
            }
            NfConntrackMessageType::Delete => {
                NfConntrackMessage::Delete(NfNlaList::parse(buf)?)
            }
            NfConntrackMessageType::GetCounterZero => {
                NfConntrackMessage::GetCounterZero(NfNlaList::parse(buf)?)
            }
            NfConntrackMessageType::GetStatsCpu => {
                NfConntrackMessage::GetStatsCpu(NfNlaList::parse(buf)?)
            }
            NfConntrackMessageType::GetStats => {
                NfConntrackMessage::GetStats(NfNlaList::parse(buf)?)
            }
            NfConntrackMessageType::GetDying => {
                validate_fixed_payload_len(buf, 0, "IPCTNL_MSG_CT_GET_DYING")?;
                NfConntrackMessage::GetDying
            }
            NfConntrackMessageType::GetUnconfirmed => {
                validate_fixed_payload_len(
                    buf,
                    0,
                    "IPCTNL_MSG_CT_GET_UNCONFIRMED",
                )?;
                NfConntrackMessage::GetUnconfirmed
            }
            NfConntrackMessageType::Other(_) => NfConntrackMessage::Other(
                NfDefaultMessage::new(message_type, buf.to_vec()),
            ),
        })
    }
}
