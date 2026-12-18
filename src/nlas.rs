// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, ErrorContext, NlaBuffer, NlasIterator};

pub(crate) fn parse_all_nlas<F, U>(
    payload: &[u8],
    f: F,
) -> Result<Vec<U>, DecodeError>
where
    F: for<'a> Fn(NlaBuffer<'a>) -> Result<U, DecodeError>,
{
    NlasIterator::new(payload)?
        .map(f)
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse NLAs")
}
