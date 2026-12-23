// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, DecodeErrorKind, EmitWriter, EncodeError, Nla, NlaBuffer,
    Parseable, ParseableParametrized, NLA_F_NESTED,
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
///
/// Mutating the value through [`NfNla::value_mut`] or [`core::ops::DerefMut`]
/// does not change the stored raw type word.
fn canonical_kind<T>(value: &T) -> u16
where
    T: Nla + ?Sized,
{
    value.kind()
}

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
            raw_kind: canonical_kind(&value),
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

impl<T> PartialEq<T> for NfNla<T>
where
    T: PartialEq,
{
    fn eq(&self, other: &T) -> bool {
        &self.value == other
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

    struct NestedOnly;

    impl Nla for NestedOnly {
        fn emit_value(
            &self,
            _out: &mut EmitWriter<'_>,
        ) -> Result<(), EncodeError> {
            Ok(())
        }

        fn kind(&self) -> u16 {
            0x8034
        }
    }

    #[test]
    fn canonical_kind_comes_from_nla_kind() {
        let attribute = NfNla::new(NestedOnly);
        assert_eq!(attribute.raw_kind(), 0x8034);
        assert!(Nla::is_nested(&attribute));

        let list = NfNlaList::from(vec![NestedOnly]);
        assert_eq!(list.raw_kinds(), [0x8034]);
    }
}

/// How strictly a parsed NLA list checks the `NLA_F_NESTED` flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfNlaParseMode {
    /// Require the raw `NLA_F_NESTED` flag to match the canonical flag of the
    /// parsed value.
    ///
    /// After the nftables constructors switched to the kernel dump
    /// convention, this rejects `NLA_F_NESTED` on nftables attributes while
    /// requiring it on subsystems whose constructors still set it.
    Strict,
    /// Accept both the kernel dump and userspace `NLA_F_NESTED` conventions.
    Legacy,
}

/// An ordered list of typed netlink attributes with their raw wire types.
///
/// The list keeps one raw 16-bit NLA type word for each value. Parsing a
/// captured attribute list stores the exact type words from the wire.
/// Constructing a list from a `Vec` derives canonical type words from each
/// value.
///
/// The list dereferences to `[T]`, so iteration and indexing expose the typed
/// values. Use [`NfNlaList::raw_kinds`] or [`NfNlaList::raw_kind`] when the
/// wire type is needed.
///
/// Mutating a value through [`core::ops::DerefMut`] does not change its stored
/// raw type word. Reconstruct the list when changed values must use canonical
/// wire types.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfNlaList<T> {
    values: Vec<T>,
    raw_kinds: Vec<u16>,
}

impl<T> NfNlaList<T> {
    /// Create a list using the canonical type word of every value.
    pub fn new(values: Vec<T>) -> Self
    where
        T: Nla,
    {
        let raw_kinds = values.iter().map(canonical_kind).collect();
        Self { values, raw_kinds }
    }

    /// Create a list with explicit raw type words.
    ///
    /// This is useful when constructing a typed value for a captured message
    /// whose kernel emitter used a non-canonical type word. Returns `None` if
    /// the number of values and raw type words differs.
    pub fn with_raw_kinds(values: Vec<T>, raw_kinds: Vec<u16>) -> Option<Self> {
        (values.len() == raw_kinds.len()).then_some(Self { values, raw_kinds })
    }

    fn parse_parts(buf: &[u8]) -> Result<(Vec<T>, Vec<u16>), DecodeError>
    where
        T: for<'a> Parseable<NlaBuffer<'a>>,
    {
        let mut values = Vec::new();
        let mut raw_kinds = Vec::new();
        for nla in netlink_packet_core::NlasIterator::new(buf)? {
            raw_kinds.push(nla.kind());
            values.push(T::parse(&nla)?);
        }
        Ok((values, raw_kinds))
    }

    /// Parse an attribute list using an explicit `NLA_F_NESTED` mode.
    pub fn parse_with_mode(
        buf: &[u8],
        mode: NfNlaParseMode,
    ) -> Result<Self, DecodeError>
    where
        T: Nla + for<'a> Parseable<NlaBuffer<'a>>,
    {
        let (values, raw_kinds) = Self::parse_parts(buf)?;
        let list = Self { values, raw_kinds };
        list.validate_mode(mode)?;
        Ok(list)
    }

    /// Parse an attribute list in strict `NLA_F_NESTED` mode.
    pub fn parse_strict(buf: &[u8]) -> Result<Self, DecodeError>
    where
        T: Nla + for<'a> Parseable<NlaBuffer<'a>>,
    {
        Self::parse_with_mode(buf, NfNlaParseMode::Strict)
    }

    /// Parse an attribute list in legacy mode, accepting both
    /// `NLA_F_NESTED` conventions.
    pub fn parse_legacy(buf: &[u8]) -> Result<Self, DecodeError>
    where
        T: Nla + for<'a> Parseable<NlaBuffer<'a>>,
    {
        Self::parse_with_mode(buf, NfNlaParseMode::Legacy)
    }

    /// Validate the raw `NLA_F_NESTED` flags against the canonical flags of
    /// the parsed values.
    pub fn validate_mode(&self, mode: NfNlaParseMode) -> Result<(), DecodeError>
    where
        T: Nla,
    {
        if mode == NfNlaParseMode::Legacy {
            return Ok(());
        }
        for (value, raw_kind) in
            self.values.iter().zip(self.raw_kinds.iter().copied())
        {
            let canonical = value.kind();
            if (raw_kind ^ canonical) & NLA_F_NESTED != 0 {
                return Err(DecodeError::new(
                    DecodeErrorKind::InvalidValue,
                    format!(
                        "NLA type {} has NLA_F_NESTED {}, but the canonical \
                         type {} requires it {}",
                        raw_kind & !NLA_F_NESTED,
                        if raw_kind & NLA_F_NESTED != 0 {
                            "set"
                        } else {
                            "clear"
                        },
                        canonical & !NLA_F_NESTED,
                        if canonical & NLA_F_NESTED != 0 {
                            "set"
                        } else {
                            "clear"
                        }
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Return the raw type words for every value.
    pub fn raw_kinds(&self) -> &[u16] {
        &self.raw_kinds
    }

    /// Return the raw type word at `index`.
    pub fn raw_kind(&self, index: usize) -> Option<u16> {
        self.raw_kinds.get(index).copied()
    }

    /// Append a value using its canonical type word.
    pub fn push(&mut self, value: T)
    where
        T: Nla,
    {
        self.raw_kinds.push(canonical_kind(&value));
        self.values.push(value);
    }

    /// Remove and return the last value.
    pub fn pop(&mut self) -> Option<T> {
        self.raw_kinds.pop();
        self.values.pop()
    }

    /// Remove all values.
    pub fn clear(&mut self) {
        self.raw_kinds.clear();
        self.values.clear();
    }

    /// Return whether the list is empty.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Return the number of values.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    #[cfg_attr(
        not(any(
            feature = "conntrack",
            feature = "nflog",
            feature = "nftables"
        )),
        allow(dead_code)
    )]
    pub(crate) fn from_raw_parts(values: Vec<T>, raw_kinds: Vec<u16>) -> Self {
        debug_assert_eq!(values.len(), raw_kinds.len());
        Self { values, raw_kinds }
    }
}

impl<T> Default for NfNlaList<T> {
    fn default() -> Self {
        Self {
            values: Vec::new(),
            raw_kinds: Vec::new(),
        }
    }
}

impl<T> core::ops::Deref for NfNlaList<T> {
    type Target = [T];

    fn deref(&self) -> &Self::Target {
        &self.values
    }
}

impl<T> core::ops::DerefMut for NfNlaList<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.values
    }
}

impl<T> AsRef<[T]> for NfNlaList<T> {
    fn as_ref(&self) -> &[T] {
        &self.values
    }
}

impl<T> From<Vec<T>> for NfNlaList<T>
where
    T: Nla,
{
    fn from(values: Vec<T>) -> Self {
        Self::new(values)
    }
}

impl<T> FromIterator<T> for NfNlaList<T>
where
    T: Nla,
{
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::new(iter.into_iter().collect())
    }
}

impl<T> Extend<T> for NfNlaList<T>
where
    T: Nla,
{
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for value in iter {
            self.push(value);
        }
    }
}

impl<'a, T> IntoIterator for &'a NfNlaList<T> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.values.iter()
    }
}

impl<'a, T> IntoIterator for &'a mut NfNlaList<T> {
    type Item = &'a mut T;
    type IntoIter = core::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.values.iter_mut()
    }
}

impl<T> PartialEq<Vec<T>> for NfNlaList<T>
where
    T: PartialEq,
{
    fn eq(&self, other: &Vec<T>) -> bool {
        self.values == *other
    }
}

struct NfNlaRef<'a, T> {
    raw_kind: u16,
    value: &'a T,
}

impl<T> Nla for NfNlaRef<'_, T>
where
    T: Nla,
{
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_value(out)
    }

    fn kind(&self) -> u16 {
        self.raw_kind
    }
}

impl<T> netlink_packet_core::Emitable for NfNlaList<T>
where
    T: Nla,
{
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        for (value, raw_kind) in
            self.values.iter().zip(self.raw_kinds.iter().copied())
        {
            NfNlaRef { raw_kind, value }.emit_nested(out)?;
        }
        Ok(())
    }
}

impl<T> Parseable<[u8]> for NfNlaList<T>
where
    T: for<'a> Parseable<NlaBuffer<'a>>,
{
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let (values, raw_kinds) = Self::parse_parts(buf)?;
        Ok(Self { values, raw_kinds })
    }
}

impl<T, P> ParseableParametrized<[u8], P> for NfNlaList<T>
where
    T: for<'a> ParseableParametrized<NlaBuffer<'a>, P>,
    P: Clone,
{
    fn parse_with_param(buf: &[u8], param: P) -> Result<Self, DecodeError> {
        let mut values = Vec::new();
        let mut raw_kinds = Vec::new();
        for nla in netlink_packet_core::NlasIterator::new(buf)? {
            raw_kinds.push(nla.kind());
            values.push(T::parse_with_param(&nla, param.clone())?);
        }
        Ok(Self { values, raw_kinds })
    }
}

#[cfg(test)]
mod list_tests {
    use netlink_packet_core::{DefaultNla, Emitable};

    use super::*;

    fn emit_emitable<T: Emitable>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        value.emit(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn list_preserves_per_item_raw_kinds() {
        let raw = [
            0x08, 0x00, 0x34, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x08, 0x00, 0x35,
            0x80, 0x11, 0x22, 0x33, 0x44,
        ];
        let parsed = NfNlaList::<DefaultNla>::parse(&raw).unwrap();

        assert_eq!(parsed.raw_kinds(), [0x0034, 0x8035]);
        assert_eq!(parsed.raw_kind(0), Some(0x0034));
        assert_eq!(parsed.raw_kind(1), Some(0x8035));
        assert_eq!(emit_emitable(&parsed), raw);
    }

    #[test]
    fn list_construction_uses_canonical_raw_kinds() {
        let list = NfNlaList::from(vec![
            DefaultNla::new(0x8034, vec![0xaa]),
            DefaultNla::new(0x0035, vec![0xbb]),
        ]);

        assert_eq!(list.raw_kinds(), [0x8034, 0x0035]);
        assert_eq!(
            emit_emitable(&list),
            [
                0x05, 0x00, 0x34, 0x80, 0xaa, 0x00, 0x00, 0x00, 0x05, 0x00,
                0x35, 0x00, 0xbb, 0x00, 0x00, 0x00,
            ]
        );
    }

    #[test]
    fn explicit_raw_kinds_must_match_value_count() {
        let list = NfNlaList::with_raw_kinds(
            vec![DefaultNla::new(0x34, vec![0xaa])],
            vec![0x8034],
        )
        .unwrap();
        assert_eq!(list.raw_kinds(), [0x8034]);

        assert!(NfNlaList::with_raw_kinds(
            vec![DefaultNla::new(0x34, vec![0xaa])],
            vec![],
        )
        .is_none());
    }

    #[test]
    fn list_push_and_pop_keep_raw_kinds_in_sync() {
        let mut list = NfNlaList::new(Vec::<DefaultNla>::new());
        list.push(DefaultNla::new(0x8034, vec![0xaa]));
        list.push(DefaultNla::new(0x0035, vec![0xbb]));

        assert_eq!(list.raw_kinds(), [0x8034, 0x0035]);
        assert_eq!(list.pop().unwrap().kind(), 0x0035);
        assert_eq!(list.raw_kinds(), [0x8034]);
        assert_eq!(list.pop().unwrap().kind(), 0x8034);
        assert!(list.is_empty());
        assert!(list.raw_kinds().is_empty());
    }
}
