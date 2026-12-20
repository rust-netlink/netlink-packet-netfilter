// SPDX-License-Identifier: MIT

#![allow(dead_code)]

use netlink_packet_core::{
    parse_u32_be, DecodeError, DecodeErrorKind, NlaBuffer, NlasIterator,
};

use crate::{NfNlaList, NfProtoFamily};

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

pub(crate) fn parse_nfproto_u32(
    payload: &[u8],
    field: &'static str,
) -> Result<NfProtoFamily, DecodeError> {
    let value = parse_u32_be(payload)?;
    let family = u8::try_from(value).map_err(|_| {
        DecodeError::new(
            DecodeErrorKind::InvalidValue,
            format!(
                "invalid {field}: expected an 8-bit protocol family, got {value}"
            ),
        )
    })?;
    Ok(family.into())
}
