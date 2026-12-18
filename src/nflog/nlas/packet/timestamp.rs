// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::mem::size_of;

use netlink_packet_core::{append_bytes, EncodeError};
use netlink_packet_core::{DecodeError, Nla};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const NFULA_TIMESTAMP: u16 = libc::NFULA_TIMESTAMP as u16;

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct TimeStampBuffer {
    sec: u64,
    usec: u64,
}

/// NFLOG packet timestamp (`NFULA_TIMESTAMP`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfTimeStamp {
    sec: u64,
    usec: u64,
}

impl NfTimeStamp {
    /// Create a timestamp from seconds and microseconds since the Unix epoch.
    pub const fn new(sec: u64, usec: u64) -> Self {
        Self { sec, usec }
    }

    /// Return the seconds component.
    pub const fn sec(&self) -> u64 {
        self.sec
    }

    /// Return the microseconds component.
    pub const fn usec(&self) -> u64 {
        self.usec
    }

    /// Parse a timestamp from its 16-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            TimeStampBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<TimeStampBuffer>(),
                )
            })?;
        Ok(Self {
            sec: u64::from_be(raw.sec),
            usec: u64::from_be(raw.usec),
        })
    }
}

impl From<&NfTimeStamp> for TimeStampBuffer {
    fn from(value: &NfTimeStamp) -> Self {
        Self {
            sec: value.sec.to_be(),
            usec: value.usec.to_be(),
        }
    }
}

impl Nla for NfTimeStamp {
    fn kind(&self) -> u16 {
        NFULA_TIMESTAMP
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TimeStampBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_and_accessors_round_trip() {
        let timestamp = NfTimeStamp::new(1_700_000_000, 123_456);
        let mut buffer = Vec::new();

        timestamp
            .emit_value(&mut EmitWriter::new(&mut buffer))
            .unwrap();

        assert_eq!(timestamp.sec(), 1_700_000_000);
        assert_eq!(timestamp.usec(), 123_456);
        assert_eq!(NfTimeStamp::parse(&buffer).unwrap(), timestamp);
    }
}
