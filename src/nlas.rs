// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, DecodeErrorKind, ErrorContext, NlaBuffer, NlasIterator,
};

pub(crate) fn validate_fixed_payload_len(
    payload: &[u8],
    expected: usize,
    field: &str,
) -> Result<(), DecodeError> {
    if payload.len() < expected {
        return Err(DecodeError::buffer_too_small(payload.len(), expected));
    }
    if payload.len() > expected {
        return Err(DecodeError::new(
            DecodeErrorKind::InvalidLength,
            format!(
                "invalid {field} payload length: expected {expected} bytes, got {}",
                payload.len()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn validate_empty_payload(
    payload: &[u8],
    field: &str,
) -> Result<(), DecodeError> {
    validate_fixed_payload_len(payload, 0, field)
}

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
