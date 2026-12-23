// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::chain::{hook::HookType, NfChainAttribute};
use crate::nlas::parse_nf_nla_list_with;
use crate::NfProtoFamily;

use crate::NfNlaList;

/// Chain message attributes for `NFT_MSG_NEWCHAIN`, `NFT_MSG_GETCHAIN`, and
/// `NFT_MSG_DELCHAIN`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfChainMessage {
    /// Chain attributes.
    pub attributes: NfNlaList<NfChainAttribute>,
}

impl NfChainMessage {
    /// Parse chain attributes using the message's protocol family.
    ///
    /// The family determines how `NFTA_HOOK_HOOKNUM` values are
    /// interpreted. Use [`Parseable::parse`] when no family is available;
    /// ambiguous hook numbers are then preserved as
    /// [`crate::nftables::NfHookNumber::Other`].
    pub fn parse_with_family(
        buf: &[u8],
        family: NfProtoFamily,
    ) -> Result<Self, DecodeError> {
        let hook_type = match family {
            NfProtoFamily::NetDev => HookType::Dev,
            NfProtoFamily::Bridge => HookType::Bridge,
            NfProtoFamily::Arp => HookType::Arp,
            NfProtoFamily::Unspec => HookType::Infer,
            _ => HookType::Inet,
        };
        let attributes = parse_nf_nla_list_with(buf, |buf| {
            NfChainAttribute::parse_with_hook_type(&buf, hook_type)
        })
        .context("failed to parse chain message nla")?;
        Ok(Self { attributes })
    }
}

impl Parseable<[u8]> for NfChainMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Self::parse_with_family(buf, NfProtoFamily::Unspec)
    }
}
