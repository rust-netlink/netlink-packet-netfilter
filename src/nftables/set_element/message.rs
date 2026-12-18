// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::set_element::list::NfSetElementList;
use crate::nlas::parse_all_nlas;

/// Set element list message attributes for `NFT_MSG_NEWSETELEM`,
/// `NFT_MSG_GETSETELEM`, and `NFT_MSG_DELSETELEM`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfSetElementMessage {
    // Contrary to the [kernel header doc] SetElementMessages are build out of
    // `nft_set_elem_list_attributes` instead of `nft_set_elem_attributes`
    //
    // [kernel doc]: include/uapi/linux/netfilter/nf_tables.h
    /// Set element list attributes.
    pub attributes: Vec<NfSetElementList>,
}

impl Parseable<[u8]> for NfSetElementMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes =
            parse_all_nlas(buf, |buf| NfSetElementList::parse(&buf))
                .context("failed to parse set element message nla")?;
        Ok(Self { attributes })
    }
}
