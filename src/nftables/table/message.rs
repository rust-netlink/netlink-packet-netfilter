// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::table::NfTableAttribute;
use crate::nlas::parse_all_nlas;

/// Table message attributes for `NFT_MSG_NEWTABLE`, `NFT_MSG_GETTABLE`, and
/// `NFT_MSG_DELTABLE`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfTableMessage {
    /// Table attributes.
    pub attributes: Vec<NfTableAttribute>,
}

impl Parseable<[u8]> for NfTableMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes =
            parse_all_nlas(buf, |buf| NfTableAttribute::parse(&buf))
                .context("failed to parse table message nla")?;
        Ok(Self { attributes })
    }
}
