// SPDX-License-Identifier: MIT

use netlink_packet_core::{DefaultMessage, EmitWriter, Emitable, EncodeError};

/// An opaque message belonging to a known netfilter subsystem.
///
/// The netfilter netlink message identifier is split into an 8-bit subsystem
/// and an 8-bit subsystem-specific message type. The enclosing
/// [`NetfilterMessage`](crate::NetfilterMessage) already identifies the
/// subsystem, so this type stores only the subsystem-specific message type.
///
/// This wraps [`DefaultMessage`] to reuse its opaque payload handling while
/// guaranteeing that the message type fits in a `u8`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct NfDefaultMessage(DefaultMessage);

impl NfDefaultMessage {
    /// Create an opaque subsystem message from its message type and raw
    /// payload.
    pub fn new(message_type: u8, payload: Vec<u8>) -> Self {
        Self(DefaultMessage::new(u16::from(message_type), payload))
    }

    /// Return the subsystem-specific message type.
    pub fn message_type(&self) -> u8 {
        // The only constructor takes a `u8`, so the wrapped value always fits.
        self.0.message_type() as u8
    }

    /// Return the raw message payload.
    pub fn payload(&self) -> &[u8] {
        self.0.payload()
    }
}

impl Emitable for NfDefaultMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.0.emit_value(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_message_type_and_raw_payload() {
        let payload = vec![0xff, 0x00, 0x01, 0x02, 0x00];
        let message = NfDefaultMessage::new(0xfe, payload.clone());

        assert_eq!(message.message_type(), 0xfe);
        assert_eq!(message.payload(), payload.as_slice());

        let mut emitted = Vec::new();
        message.emit(&mut emitted).unwrap();
        assert_eq!(emitted, payload);
    }
}
