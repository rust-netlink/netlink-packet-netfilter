// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{
    append_u32_be, parse_string, parse_u32_be, DecodeError, DefaultNla,
    ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::nlas::validate_empty_payload;

const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NFT_CONTINUE: u32 = -1 as _;
const NFT_BREAK: u32 = -2 as _;
const NFT_JUMP: u32 = -3 as _;
const NFT_GOTO: u32 = -4 as _;
const NFT_RETURN: u32 = -5 as _;

/// nftables verdict code.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfVerdict {
    /// Drop the packet (`NF_DROP`).
    Drop,
    /// Accept the packet (`NF_ACCEPT`).
    Accept,
    /// Continue evaluation of the current rule
    Continue,
    /// Terminate evaluation of the current rule
    Break,
    /// Push the current chain on the jump stack and jump to a chain
    Jump,
    /// Jump to a chain without pushing the current chain on the jump
    Goto,
    /// Return to the topmost chain on the jump stack
    Return,
    /// Unknown or unsupported verdict code.
    Other(u32),
}

impl From<NfVerdict> for u32 {
    fn from(v: NfVerdict) -> Self {
        match v {
            NfVerdict::Drop => NF_DROP,
            NfVerdict::Accept => NF_ACCEPT,
            NfVerdict::Continue => NFT_CONTINUE,
            NfVerdict::Break => NFT_BREAK,
            NfVerdict::Jump => NFT_JUMP,
            NfVerdict::Goto => NFT_GOTO,
            NfVerdict::Return => NFT_RETURN,
            NfVerdict::Other(code) => code,
        }
    }
}

impl From<u32> for NfVerdict {
    fn from(code: u32) -> Self {
        match code {
            NF_DROP => NfVerdict::Drop,
            NF_ACCEPT => NfVerdict::Accept,
            NFT_CONTINUE => NfVerdict::Continue,
            NFT_BREAK => NfVerdict::Break,
            NFT_JUMP => NfVerdict::Jump,
            NFT_GOTO => NfVerdict::Goto,
            NFT_RETURN => NfVerdict::Return,
            _ => NfVerdict::Other(code),
        }
    }
}

const NFTA_VERDICT_UNSPEC: u16 = 0;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;
const NFTA_VERDICT_CHAIN_ID: u16 = 3;

/// Verdict data attribute (`NFTA_VERDICT_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfVerdictAttribute {
    /// Unspecified attribute (`NFTA_VERDICT_UNSPEC`).
    Unspecified,
    /// Verdict code (`NFTA_VERDICT_CODE`).
    Code(NfVerdict),
    /// Target chain name (`NFTA_VERDICT_CHAIN`).
    Chain(String),
    /// Target chain ID (`NFTA_VERDICT_CHAIN_ID`).
    ChainId(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfVerdictAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_VERDICT_UNSPEC,
            Self::Code(_) => NFTA_VERDICT_CODE,
            Self::Chain(_) => NFTA_VERDICT_CHAIN,
            Self::ChainId(_) => NFTA_VERDICT_CHAIN_ID,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Code(code) => append_u32_be(out, (*code).into()),
            Self::Chain(chain) => {
                append_bytes(out, chain.as_bytes());
                out.push(0);
            }
            Self::ChainId(id) => append_u32_be(out, *id),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfVerdictAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_VERDICT_UNSPEC => {
                validate_empty_payload(payload, "NFTA_VERDICT_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_VERDICT_CODE => Self::Code(
                parse_u32_be(payload)
                    .context("invalid NFTA_VERDICT_CODE value")?
                    .into(),
            ),
            NFTA_VERDICT_CHAIN => Self::Chain(
                parse_string(payload)
                    .context("invalid NFTA_VERDICT_CHAIN value")?,
            ),
            NFTA_VERDICT_CHAIN_ID => Self::ChainId(
                parse_u32_be(payload)
                    .context("invalid NFTA_VERDICT_CHAIN_ID value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
