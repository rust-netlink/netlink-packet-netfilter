// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, parse_string, parse_u32_be, DecodeError,
    DefaultNla, Emitable, ErrorContext as _, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};

use crate::nlas::validate_empty_payload;
use crate::{NfDefaultMessage, NfNlaList};
use netlink_packet_core::EncodeError;

const NFNL_MSG_HOOK_GET: u8 = 0;

const NFNLA_HOOK_UNSPEC: u16 = 0;
const NFNLA_HOOK_HOOKNUM: u16 = 1;
const NFNLA_HOOK_PRIORITY: u16 = 2;
const NFNLA_HOOK_DEV: u16 = 3;
const NFNLA_HOOK_FUNCTION_NAME: u16 = 4;
const NFNLA_HOOK_MODULE_NAME: u16 = 5;
const NFNLA_HOOK_CHAIN_INFO: u16 = 6;

const NFNLA_HOOK_INFO_UNSPEC: u16 = 0;
const NFNLA_HOOK_INFO_DESC: u16 = 1;
const NFNLA_HOOK_INFO_TYPE: u16 = 2;

const NFNL_HOOK_TYPE_NFTABLES: u32 = 1;
const NFNL_HOOK_TYPE_BPF: u32 = 2;
const NFNL_HOOK_TYPE_NFT_FLOWTABLE: u32 = 3;

/// Type of the chain registered at a hook (`enum nfnl_hook_chaintype`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfHookChainType {
    /// nftables base chain (`NFNL_HOOK_TYPE_NFTABLES`).
    Nftables,
    /// BPF program (`NFNL_HOOK_TYPE_BPF`).
    Bpf,
    /// nftables flow table (`NFNL_HOOK_TYPE_NFT_FLOWTABLE`).
    NftablesFlowTable,
    /// Unknown or unsupported chain type.
    Other(u32),
}

impl From<NfHookChainType> for u32 {
    fn from(value: NfHookChainType) -> Self {
        match value {
            NfHookChainType::Nftables => NFNL_HOOK_TYPE_NFTABLES,
            NfHookChainType::Bpf => NFNL_HOOK_TYPE_BPF,
            NfHookChainType::NftablesFlowTable => NFNL_HOOK_TYPE_NFT_FLOWTABLE,
            NfHookChainType::Other(value) => value,
        }
    }
}

impl From<u32> for NfHookChainType {
    fn from(value: u32) -> Self {
        match value {
            NFNL_HOOK_TYPE_NFTABLES => Self::Nftables,
            NFNL_HOOK_TYPE_BPF => Self::Bpf,
            NFNL_HOOK_TYPE_NFT_FLOWTABLE => Self::NftablesFlowTable,
            value => Self::Other(value),
        }
    }
}

/// Attribute of nested hook chain information (`NFNLA_HOOK_INFO_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfHookChainInfoAttribute {
    /// Unspecified attribute (`NFNLA_HOOK_INFO_UNSPEC`).
    Unspecified,
    /// Chain description (`NFNLA_HOOK_INFO_DESC`).
    Description(NfNlaList<DefaultNla>),
    /// Chain type (`NFNLA_HOOK_INFO_TYPE`).
    ChainType(NfHookChainType),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfHookChainInfoAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFNLA_HOOK_INFO_UNSPEC,
            Self::Description(_) => NFNLA_HOOK_INFO_DESC | NLA_F_NESTED,
            Self::ChainType(_) => NFNLA_HOOK_INFO_TYPE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Description(attributes) => attributes.emit_nested(out)?,
            Self::ChainType(value) => append_u32_be(out, (*value).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfHookChainInfoAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFNLA_HOOK_INFO_UNSPEC => {
                validate_empty_payload(payload, "NFNLA_HOOK_INFO_UNSPEC")?;
                Self::Unspecified
            }
            NFNLA_HOOK_INFO_DESC => Self::Description(
                NfNlaList::parse(payload)
                    .context("invalid NFNLA_HOOK_INFO_DESC value")?,
            ),
            NFNLA_HOOK_INFO_TYPE => Self::ChainType(
                parse_u32_be(payload)
                    .context("invalid NFNLA_HOOK_INFO_TYPE value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of a netfilter hook (`NFNLA_HOOK_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfHookMessageAttribute {
    /// Unspecified attribute (`NFNLA_HOOK_UNSPEC`).
    Unspecified,
    /// Hook number (`NFNLA_HOOK_HOOKNUM`).
    HookNumber(u32),
    /// Hook priority (`NFNLA_HOOK_PRIORITY`).
    Priority(i32),
    /// Device name (`NFNLA_HOOK_DEV`).
    Device(String),
    /// Hook function name (`NFNLA_HOOK_FUNCTION_NAME`).
    FunctionName(String),
    /// Module name (`NFNLA_HOOK_MODULE_NAME`).
    ModuleName(String),
    /// Nested chain information (`NFNLA_HOOK_CHAIN_INFO`).
    ChainInfo(NfNlaList<NfHookChainInfoAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfHookMessageAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFNLA_HOOK_UNSPEC,
            Self::HookNumber(_) => NFNLA_HOOK_HOOKNUM,
            Self::Priority(_) => NFNLA_HOOK_PRIORITY,
            Self::Device(_) => NFNLA_HOOK_DEV,
            Self::FunctionName(_) => NFNLA_HOOK_FUNCTION_NAME,
            Self::ModuleName(_) => NFNLA_HOOK_MODULE_NAME,
            Self::ChainInfo(_) => NFNLA_HOOK_CHAIN_INFO | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::HookNumber(value) => append_u32_be(out, *value),
            Self::Priority(value) => append_u32_be(out, *value as u32),
            Self::Device(name)
            | Self::FunctionName(name)
            | Self::ModuleName(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::ChainInfo(attributes) => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfHookMessageAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFNLA_HOOK_UNSPEC => {
                validate_empty_payload(payload, "NFNLA_HOOK_UNSPEC")?;
                Self::Unspecified
            }
            NFNLA_HOOK_HOOKNUM => Self::HookNumber(
                parse_u32_be(payload)
                    .context("invalid NFNLA_HOOK_HOOKNUM value")?,
            ),
            NFNLA_HOOK_PRIORITY => Self::Priority(
                parse_u32_be(payload)
                    .context("invalid NFNLA_HOOK_PRIORITY value")?
                    as i32,
            ),
            NFNLA_HOOK_DEV => Self::Device(
                parse_string(payload)
                    .context("invalid NFNLA_HOOK_DEV value")?,
            ),
            NFNLA_HOOK_FUNCTION_NAME => Self::FunctionName(
                parse_string(payload)
                    .context("invalid NFNLA_HOOK_FUNCTION_NAME value")?,
            ),
            NFNLA_HOOK_MODULE_NAME => Self::ModuleName(
                parse_string(payload)
                    .context("invalid NFNLA_HOOK_MODULE_NAME value")?,
            ),
            NFNLA_HOOK_CHAIN_INFO => Self::ChainInfo(
                NfNlaList::parse(payload)
                    .context("invalid NFNLA_HOOK_CHAIN_INFO value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Netfilter hook inspection message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfHookMessage {
    /// Query netfilter hooks (`NFNL_MSG_HOOK_GET`).
    Get(NfNlaList<NfHookMessageAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

/// Netfilter hook message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfHookMessageType {
    /// Query netfilter hooks.
    Get,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfHookMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFNL_MSG_HOOK_GET => Self::Get,
            value => Self::Other(value),
        }
    }
}

impl From<NfHookMessageType> for u8 {
    fn from(value: NfHookMessageType) -> Self {
        match value {
            NfHookMessageType::Get => NFNL_MSG_HOOK_GET,
            NfHookMessageType::Other(value) => value,
        }
    }
}

impl NfHookMessage {
    /// Return the netfilter hook message type.
    pub fn message_type(&self) -> NfHookMessageType {
        match self {
            Self::Get(_) => NfHookMessageType::Get,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfHookMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Get(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfHookMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfHookMessageType::from(message_type) {
            NfHookMessageType::Get => Self::Get(NfNlaList::parse(buf)?),
            NfHookMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DefaultNla, Emitable, ParseableParametrized};

    use super::{
        NfHookChainInfoAttribute, NfHookChainType, NfHookMessage,
        NfHookMessageAttribute,
    };
    use crate::NfNlaList;

    #[test]
    fn get_message_round_trip() {
        let message = NfHookMessage::Get(NfNlaList::from(vec![
            NfHookMessageAttribute::HookNumber(1),
            NfHookMessageAttribute::Priority(-100),
            NfHookMessageAttribute::Device("eth0".to_string()),
            NfHookMessageAttribute::FunctionName("hook_fn".to_string()),
            NfHookMessageAttribute::ModuleName("nf_tables".to_string()),
            NfHookMessageAttribute::ChainInfo(NfNlaList::from(vec![
                NfHookChainInfoAttribute::ChainType(NfHookChainType::Nftables),
                NfHookChainInfoAttribute::Description(
                    vec![DefaultNla::new(1, b"filter\0".to_vec())].into(),
                ),
            ])),
        ]));
        let mut raw = Vec::new();
        message.emit(&mut raw).unwrap();
        assert_eq!(NfHookMessage::parse_with_param(&raw, 0).unwrap(), message);
    }
}
