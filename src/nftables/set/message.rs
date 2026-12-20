// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::set::NfSetAttribute;

use crate::NfNlaList;

/// Set message attributes for `NFT_MSG_NEWSET`, `NFT_MSG_GETSET`, and
/// `NFT_MSG_DELSET`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfSetMessage {
    /// Set attributes.
    pub attributes: NfNlaList<NfSetAttribute>,
}

impl Parseable<[u8]> for NfSetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes = NfNlaList::<NfSetAttribute>::parse(buf)
            .context("failed to parse set message nla")?;
        Ok(Self { attributes })
    }
}
