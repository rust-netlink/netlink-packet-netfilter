// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::rule::NfRuleAttribute;
use crate::nlas::parse_all_nlas;

/// Rule message attributes for `NFT_MSG_NEWRULE`, `NFT_MSG_GETRULE`, and
/// `NFT_MSG_DELRULE`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfRuleMessage {
    /// Rule attributes.
    pub attributes: Vec<NfRuleAttribute>,
}

impl Parseable<[u8]> for NfRuleMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes =
            parse_all_nlas(buf, |buf| NfRuleAttribute::parse(&buf))
                .context("failed to parse rule message nla")?;
        Ok(Self { attributes })
    }
}
