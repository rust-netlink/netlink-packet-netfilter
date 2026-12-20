// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, DecodeErrorKind, ErrorContext, NlaBuffer, NlasIterator,
};

use crate::NfNlaList;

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

pub(crate) fn parse_nf_nla_list_with<F, T>(
    payload: &[u8],
    mut f: F,
) -> Result<NfNlaList<T>, DecodeError>
where
    F: for<'a> FnMut(NlaBuffer<'a>) -> Result<T, DecodeError>,
{
    let mut values = Vec::new();
    let mut raw_kinds = Vec::new();
    for nla in NlasIterator::new(payload)? {
        raw_kinds.push(nla.kind());
        values.push(f(nla)?);
    }
    Ok(NfNlaList::from_raw_parts(values, raw_kinds))
}
