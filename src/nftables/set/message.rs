// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::set::NfSetAttribute;
use crate::nlas::parse_all_nlas;

/// Set message attributes for `NFT_MSG_NEWSET`, `NFT_MSG_GETSET`, and
/// `NFT_MSG_DELSET`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfSetMessage {
    /// Set attributes.
    pub attributes: Vec<NfSetAttribute>,
}

impl Parseable<[u8]> for NfSetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes = parse_all_nlas(buf, |buf| NfSetAttribute::parse(&buf))
            .context("failed to parse set message nla")?;
        Ok(Self { attributes })
    }
}
