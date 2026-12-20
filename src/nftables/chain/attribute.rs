// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u64_be, parse_string, parse_u32_be, parse_u64_be,
    DecodeError, DefaultNla, Emitable, ErrorContext as _, Nla, NlaBuffer,
    NlasIterator, Parseable, ParseableParametrized, NLA_F_NESTED,
};

use crate::nftables::{
    attributes::{NfCounterAttribute, NfVerdict},
    chain::{
        hook::{HookType, NFTA_HOOK_DEV, NFTA_HOOK_DEVS},
        NfChainFlags, NfHook,
    },
};
use crate::nlas::validate_empty_payload;
use netlink_packet_core::{append_bytes, EncodeError};

const NFTA_CHAIN_UNSPEC: u16 = 0;
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_HANDLE: u16 = 2;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_USE: u16 = 6;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_CHAIN_COUNTERS: u16 = 8;
//const NFTA_CHAIN_PAD: u16 = 9;
const NFTA_CHAIN_FLAGS: u16 = 10;
const NFTA_CHAIN_ID: u16 = 11;
const NFTA_CHAIN_USERDATA: u16 = 12;

/// nftables chain attribute (`NFTA_CHAIN_*`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfChainAttribute {
    /// Unspecified attribute (`NFTA_CHAIN_UNSPEC`).
    Unspecified,
    /// Name of the table containing the chain.
    Table(String),
    /// Numeric handle of the chain.
    Handle(u64),
    /// Name of the chain.
    Name(String),
    /// Hook specification for basechains.
    Hook(Vec<NfHook>),
    /// Policy verdict of the chain.
    Policy(NfVerdict),
    /// Number of references to this chain.
    Use(u32),
    /// Type name of the string.
    Type(String),
    /// Counter specification of the chain (`NFTA_CHAIN_COUNTERS`).
    Counter(Vec<NfCounterAttribute>),
    /// Chain flags (`NFTA_CHAIN_FLAGS`).
    Flags(NfChainFlags),
    /// Uniquely identifies a chain in a transaction.
    Id(u32),
    /// Custom user data attached to the rule.
    UserData(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfChainAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_CHAIN_UNSPEC,
            Self::Table(_) => NFTA_CHAIN_TABLE,
            Self::Handle(_) => NFTA_CHAIN_HANDLE,
            Self::Name(_) => NFTA_CHAIN_NAME,
            Self::Hook(_) => NFTA_CHAIN_HOOK | NLA_F_NESTED,
            Self::Policy(_) => NFTA_CHAIN_POLICY,
            Self::Use(_) => NFTA_CHAIN_USE,
            Self::Type(_) => NFTA_CHAIN_TYPE,
            Self::Counter(_) => NFTA_CHAIN_COUNTERS | NLA_F_NESTED,
            Self::Flags(_) => NFTA_CHAIN_FLAGS,
            Self::Id(_) => NFTA_CHAIN_ID,
            Self::UserData(_) => NFTA_CHAIN_USERDATA,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Table(string) | Self::Name(string) | Self::Type(string) => {
                append_bytes(out, string.as_bytes());
                out.push(0);
            }
            Self::Handle(value) => append_u64_be(out, *value),
            Self::Hook(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::Policy(value) => append_u32_be(out, (*value).into()),
            Self::Use(value) | Self::Id(value) => append_u32_be(out, *value),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Counter(attrs) => attrs.as_slice().emit_nested(out)?,
            Self::UserData(bytes) => append_bytes(out, bytes.as_slice()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::Hook(_) | Self::Counter(_))
            || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl NfChainAttribute {
    pub(crate) fn parse_with_hook_type<'a>(
        buf: &NlaBuffer<'a>,
        hook_type: HookType,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_CHAIN_UNSPEC => {
                validate_empty_payload(payload, "NFTA_CHAIN_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_CHAIN_TABLE => Self::Table(
                parse_string(payload)
                    .context("invalid NFTA_CHAIN_TABLE value")?,
            ),
            NFTA_CHAIN_HANDLE => Self::Handle(
                parse_u64_be(payload)
                    .context("invalid NFTA_CHAIN_HANDLE value")?,
            ),
            NFTA_CHAIN_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFTA_CHAIN_NAME value")?,
            ),
            NFTA_CHAIN_HOOK => {
                let has_devices = NlasIterator::new(payload)?.any(|nla| {
                    matches!(nla.kind_bare(), NFTA_HOOK_DEV | NFTA_HOOK_DEVS)
                });
                let effective_hook_type = match hook_type {
                    HookType::Infer if has_devices => HookType::InetOrDev,
                    HookType::Infer => HookType::Inet,
                    hook_type => hook_type,
                };
                let mut nlas = vec![];
                for nla in NlasIterator::new(payload)? {
                    nlas.push(NfHook::parse_with_param(
                        &nla,
                        effective_hook_type,
                    )?);
                }
                Self::Hook(nlas)
            }
            NFTA_CHAIN_POLICY => Self::Policy(
                parse_u32_be(payload)
                    .context("invalid NFTA_CHAIN_POLICY value")?
                    .into(),
            ),
            NFTA_CHAIN_USE => Self::Use(
                parse_u32_be(payload)
                    .context("invalid NFTA_CHAIN_USE value")?,
            ),
            NFTA_CHAIN_TYPE => Self::Type(
                parse_string(payload)
                    .context("invalid NFTA_CHAIN_TYPE value")?,
            ),
            NFTA_CHAIN_COUNTERS => {
                let mut attributes = vec![];
                for nla in NlasIterator::new(payload)? {
                    attributes.push(
                        NfCounterAttribute::parse(&nla)
                            .context("invalid NFTA_CHAIN_COUNTERS value")?,
                    );
                }
                Self::Counter(attributes)
            }
            NFTA_CHAIN_FLAGS => Self::Flags(NfChainFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_CHAIN_FLAGS value")?,
            )),
            NFTA_CHAIN_ID => Self::Id(
                parse_u32_be(payload).context("invalid NFTA_CHAIN_ID value")?,
            ),
            NFTA_CHAIN_USERDATA => Self::UserData(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfChainAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Self::parse_with_hook_type(buf, HookType::Infer)
    }
}
