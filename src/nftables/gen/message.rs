// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::gen::NfGenAttribute;
use crate::nlas::parse_all_nlas;

/// Generation message attributes for `NFT_MSG_NEWGEN` and `NFT_MSG_GETGEN`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfGenMessage {
    /// Generation attributes.
    pub attributes: Vec<NfGenAttribute>,
}

impl Parseable<[u8]> for NfGenMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes = parse_all_nlas(buf, |buf| NfGenAttribute::parse(&buf))
            .context("failed to parse gen message nla")?;
        Ok(Self { attributes })
    }
}
