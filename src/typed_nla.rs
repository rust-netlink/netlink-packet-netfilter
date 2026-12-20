// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, EncodeError, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
};

/// A typed netlink attribute together with its raw wire type.
///
/// Parsing an attribute through this wrapper preserves the complete 16-bit
/// NLA type word, including flags such as `NLA_F_NESTED`. Emitting the
/// wrapper writes that raw type word back unchanged, so parse/emit round
/// trips do not silently add or remove flags.
///
/// Use [`NfNla::new`] for values constructed by this crate or by callers. It
/// derives the canonical type word from the wrapped value. Use
/// [`NfNla::with_raw_kind`] only when the exact wire type matters.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfNla<T> {
    raw_kind: u16,
    value: T,
}

impl<T> NfNla<T> {
    /// Create a typed attribute using the canonical type word of `value`.
    pub fn new(value: T) -> Self
    where
        T: Nla,
    {
        Self {
            raw_kind: value.kind(),
            value,
        }
    }

    /// Create a typed attribute with an explicit raw wire type.
    ///
    /// This is primarily useful when reconstructing an attribute from a
    /// captured message or a test fixture.
    pub const fn with_raw_kind(raw_kind: u16, value: T) -> Self {
        Self { raw_kind, value }
    }

    /// Return the complete raw 16-bit NLA type word.
    pub const fn raw_kind(&self) -> u16 {
        self.raw_kind
    }

    /// Return the typed attribute value.
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// Return a mutable reference to the typed attribute value.
    pub fn value_mut(&mut self) -> &mut T {
        &mut self.value
    }

    /// Consume the wrapper and return the typed attribute value.
    pub fn into_inner(self) -> T {
        self.value
    }
}

impl<T> core::ops::Deref for NfNla<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

impl<T> core::ops::DerefMut for NfNla<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.value
    }
}

impl<T> AsRef<T> for NfNla<T> {
    fn as_ref(&self) -> &T {
        &self.value
    }
}

impl<T> AsMut<T> for NfNla<T> {
    fn as_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

impl<T> From<T> for NfNla<T>
where
    T: Nla,
{
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T> Nla for NfNla<T>
where
    T: Nla,
{
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_value(out)
    }

    fn kind(&self) -> u16 {
        self.raw_kind
    }

    fn is_nested(&self) -> bool {
        (self.raw_kind & NLA_F_NESTED) != 0
    }

    fn is_network_byteorder(&self) -> bool {
        (self.raw_kind & NLA_F_NET_BYTEORDER) != 0
    }
}

impl<'a, T> Parseable<NlaBuffer<'a>> for NfNla<T>
where
    T: Parseable<NlaBuffer<'a>>,
{
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let raw_kind = buf.kind();
        Ok(Self {
            raw_kind,
            value: T::parse(buf)?,
        })
    }
}

impl<'a, T, P> ParseableParametrized<NlaBuffer<'a>, P> for NfNla<T>
where
    T: ParseableParametrized<NlaBuffer<'a>, P>,
{
    fn parse_with_param(
        buf: &NlaBuffer<'a>,
        param: P,
    ) -> Result<Self, DecodeError> {
        let raw_kind = buf.kind();
        Ok(Self {
            raw_kind,
            value: T::parse_with_param(buf, param)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::DefaultNla;

    use super::*;

    fn emit<T: Nla>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.emit(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn preserves_raw_nested_flag_absence() {
        let raw = [0x08, 0x00, 0x34, 0x00, 0xaa, 0xbb, 0xcc, 0xdd];
        let buffer = NlaBuffer::new(&raw).unwrap();
        let parsed = NfNla::<DefaultNla>::parse(&buffer).unwrap();

        assert_eq!(parsed.raw_kind(), 0x0034);
        assert!(!Nla::is_nested(&parsed));
        assert_eq!(emit(&parsed), raw);
    }

    #[test]
    fn preserves_raw_nested_flag_presence() {
        let raw = [0x08, 0x00, 0x34, 0x80, 0xaa, 0xbb, 0xcc, 0xdd];
        let buffer = NlaBuffer::new(&raw).unwrap();
        let parsed = NfNla::<DefaultNla>::parse(&buffer).unwrap();

        assert_eq!(parsed.raw_kind(), 0x8034);
        assert!(Nla::is_nested(&parsed));
        assert_eq!(emit(&parsed), raw);
    }

    #[test]
    fn constructed_value_uses_canonical_kind() {
        let attribute = NfNla::new(DefaultNla::new(0x8034, vec![0xaa]));
        assert_eq!(attribute.raw_kind(), 0x8034);
        assert_eq!(
            emit(&attribute),
            [0x05, 0x00, 0x34, 0x80, 0xaa, 0x00, 0x00, 0x00]
        );
    }
}
