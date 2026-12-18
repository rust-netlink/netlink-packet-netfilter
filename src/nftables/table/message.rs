// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::table::NfTableAttribute;
use crate::nlas::parse_all_nlas;

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfTableMessage {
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
