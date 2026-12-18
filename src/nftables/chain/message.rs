// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::chain::NfChainAttribute;
use crate::nlas::parse_all_nlas;

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfChainMessage {
    pub attributes: Vec<NfChainAttribute>,
}

impl Parseable<[u8]> for NfChainMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes =
            parse_all_nlas(buf, |buf| NfChainAttribute::parse(&buf))
                .context("failed to parse chain message nla")?;
        Ok(Self { attributes })
    }
}
