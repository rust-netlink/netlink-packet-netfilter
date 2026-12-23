// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::flowtable::NfFlowTableAttribute;
use crate::NfNlaList;

/// Flow table message attributes for `NFT_MSG_NEWFLOWTABLE`,
/// `NFT_MSG_GETFLOWTABLE`, `NFT_MSG_DELFLOWTABLE`, and
/// `NFT_MSG_DESTROYFLOWTABLE`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfFlowTableMessage {
    /// Flow table attributes.
    pub attributes: NfNlaList<NfFlowTableAttribute>,
}

impl Parseable<[u8]> for NfFlowTableMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes = NfNlaList::<NfFlowTableAttribute>::parse(buf)
            .context("failed to parse flow table message nla")?;
        Ok(Self { attributes })
    }
}
