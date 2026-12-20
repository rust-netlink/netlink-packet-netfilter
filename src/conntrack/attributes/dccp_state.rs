// SPDX-License-Identifier: MIT

const CT_DCCP_NONE: u8 = 0;
const CT_DCCP_REQUEST: u8 = 1;
const CT_DCCP_RESPOND: u8 = 2;
const CT_DCCP_PARTOPEN: u8 = 3;
const CT_DCCP_OPEN: u8 = 4;
const CT_DCCP_CLOSEREQ: u8 = 5;
const CT_DCCP_CLOSING: u8 = 6;
const CT_DCCP_TIMEWAIT: u8 = 7;
const CT_DCCP_IGNORE: u8 = 8;
const CT_DCCP_INVALID: u8 = 9;

/// DCCP connection tracking state (`CT_DCCP_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfDccpState {
    /// No state (`CT_DCCP_NONE`).
    None,
    /// Request state (`CT_DCCP_REQUEST`).
    Request,
    /// Respond state (`CT_DCCP_RESPOND`).
    Respond,
    /// Part-open state (`CT_DCCP_PARTOPEN`).
    PartOpen,
    /// Open state (`CT_DCCP_OPEN`).
    Open,
    /// Close-request state (`CT_DCCP_CLOSEREQ`).
    CloseReq,
    /// Closing state (`CT_DCCP_CLOSING`).
    Closing,
    /// Time-wait state (`CT_DCCP_TIMEWAIT`).
    TimeWait,
    /// Ignored packet state (`CT_DCCP_IGNORE`).
    Ignore,
    /// Invalid state (`CT_DCCP_INVALID`).
    Invalid,
    /// Unknown or unsupported DCCP connection tracking state.
    Other(u8),
}

impl From<u8> for NfDccpState {
    fn from(value: u8) -> Self {
        match value {
            CT_DCCP_NONE => Self::None,
            CT_DCCP_REQUEST => Self::Request,
            CT_DCCP_RESPOND => Self::Respond,
            CT_DCCP_PARTOPEN => Self::PartOpen,
            CT_DCCP_OPEN => Self::Open,
            CT_DCCP_CLOSEREQ => Self::CloseReq,
            CT_DCCP_CLOSING => Self::Closing,
            CT_DCCP_TIMEWAIT => Self::TimeWait,
            CT_DCCP_IGNORE => Self::Ignore,
            CT_DCCP_INVALID => Self::Invalid,
            value => Self::Other(value),
        }
    }
}

impl From<NfDccpState> for u8 {
    fn from(value: NfDccpState) -> Self {
        match value {
            NfDccpState::None => CT_DCCP_NONE,
            NfDccpState::Request => CT_DCCP_REQUEST,
            NfDccpState::Respond => CT_DCCP_RESPOND,
            NfDccpState::PartOpen => CT_DCCP_PARTOPEN,
            NfDccpState::Open => CT_DCCP_OPEN,
            NfDccpState::CloseReq => CT_DCCP_CLOSEREQ,
            NfDccpState::Closing => CT_DCCP_CLOSING,
            NfDccpState::TimeWait => CT_DCCP_TIMEWAIT,
            NfDccpState::Ignore => CT_DCCP_IGNORE,
            NfDccpState::Invalid => CT_DCCP_INVALID,
            NfDccpState::Other(value) => value,
        }
    }
}
