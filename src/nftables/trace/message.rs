// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext as _, Parseable};

use crate::nftables::trace::NfTraceAttribute;
use crate::NfNlaList;

/// Trace event message attributes for `NFT_MSG_TRACE`.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NfTraceMessage {
    /// Trace event attributes.
    pub attributes: NfNlaList<NfTraceAttribute>,
}

impl Parseable<[u8]> for NfTraceMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let attributes = NfNlaList::<NfTraceAttribute>::parse(buf)
            .context("failed to parse trace message nla")?;
        Ok(Self { attributes })
    }
}
