// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, DefaultNla, Emitable,
    EncodeError, EncodeErrorKind, Nla, NlaBuffer, Parseable,
    ParseableParametrized,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::nlas::validate_fixed_payload_len;
use crate::{NfDefaultMessage, NfNlaList};

// Defined in Linux kernel:
// include/uapi/linux/netfilter/nfnetlink_osf.h
const OSF_MSG_ADD: u8 = 0;
const OSF_MSG_REMOVE: u8 = 1;
const OSF_ATTR_UNSPEC: u16 = 0;
const OSF_ATTR_FINGER: u16 = 1;

const MAXGENRELEN: usize = 32;
const MAX_IPOPTLEN: usize = 40;

const OSF_WSS_PLAIN: u32 = 0;
const OSF_WSS_MSS: u32 = 1;
const OSF_WSS_MTU: u32 = 2;
const OSF_WSS_MODULO: u32 = 3;

const OSFOPT_EOL: u16 = 0;
const OSFOPT_NOP: u16 = 1;
const OSFOPT_MSS: u16 = 2;
const OSFOPT_WSO: u16 = 3;
const OSFOPT_SACKP: u16 = 4;
const OSFOPT_SACK: u16 = 5;
const OSFOPT_ECHO: u16 = 6;
const OSFOPT_ECHOREPLY: u16 = 7;
const OSFOPT_TS: u16 = 8;
const OSFOPT_POCP: u16 = 9;
const OSFOPT_POSP: u16 = 10;
const OSFOPT_EMPTY: u16 = 255;

/// OS fingerprint message type (`enum nf_osf_msg_types`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfOsfMessageType {
    /// Add a fingerprint (`OSF_MSG_ADD`).
    Add,
    /// Remove a fingerprint (`OSF_MSG_REMOVE`).
    Remove,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfOsfMessageType {
    fn from(value: u8) -> Self {
        match value {
            OSF_MSG_ADD => Self::Add,
            OSF_MSG_REMOVE => Self::Remove,
            value => Self::Other(value),
        }
    }
}

impl From<NfOsfMessageType> for u8 {
    fn from(value: NfOsfMessageType) -> Self {
        match value {
            NfOsfMessageType::Add => OSF_MSG_ADD,
            NfOsfMessageType::Remove => OSF_MSG_REMOVE,
            NfOsfMessageType::Other(value) => value,
        }
    }
}

/// Window size matching mode (`enum nf_osf_window_size_options`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfOsfWindowSizeMode {
    /// Compare against a plain window size (`OSF_WSS_PLAIN`).
    Plain,
    /// Compare against a multiple of the MSS (`OSF_WSS_MSS`).
    Mss,
    /// Compare against a multiple of the MSS plus headers (`OSF_WSS_MTU`).
    Mtu,
    /// Compare against a multiple of the value (`OSF_WSS_MODULO`).
    Modulo,
    /// Unknown or unsupported mode.
    Other(u32),
}

impl From<u32> for NfOsfWindowSizeMode {
    fn from(value: u32) -> Self {
        match value {
            OSF_WSS_PLAIN => Self::Plain,
            OSF_WSS_MSS => Self::Mss,
            OSF_WSS_MTU => Self::Mtu,
            OSF_WSS_MODULO => Self::Modulo,
            value => Self::Other(value),
        }
    }
}

impl From<NfOsfWindowSizeMode> for u32 {
    fn from(value: NfOsfWindowSizeMode) -> Self {
        match value {
            NfOsfWindowSizeMode::Plain => OSF_WSS_PLAIN,
            NfOsfWindowSizeMode::Mss => OSF_WSS_MSS,
            NfOsfWindowSizeMode::Mtu => OSF_WSS_MTU,
            NfOsfWindowSizeMode::Modulo => OSF_WSS_MODULO,
            NfOsfWindowSizeMode::Other(value) => value,
        }
    }
}

/// Window size matching specification (`struct nf_osf_wc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfOsfWindowSize {
    mode: NfOsfWindowSizeMode,
    value: u32,
}

impl NfOsfWindowSize {
    /// Create a window size specification.
    pub const fn new(mode: NfOsfWindowSizeMode, value: u32) -> Self {
        Self { mode, value }
    }

    /// Return the matching mode.
    pub const fn mode(&self) -> NfOsfWindowSizeMode {
        self.mode
    }

    /// Return the comparison value.
    pub const fn value(&self) -> u32 {
        self.value
    }
}

impl Default for NfOsfWindowSize {
    fn default() -> Self {
        Self::new(NfOsfWindowSizeMode::Plain, 0)
    }
}

/// TCP option kind (`enum iana_options`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfOsfOptionKind {
    /// End of option list (`OSFOPT_EOL`).
    EndOfList,
    /// No operation (`OSFOPT_NOP`).
    NoOperation,
    /// Maximum segment size (`OSFOPT_MSS`).
    MaximumSegmentSize,
    /// Window scale (`OSFOPT_WSO`).
    WindowScale,
    /// SACK permitted (`OSFOPT_SACKP`).
    SackPermitted,
    /// SACK (`OSFOPT_SACK`).
    Sack,
    /// Echo (`OSFOPT_ECHO`).
    Echo,
    /// Echo reply (`OSFOPT_ECHOREPLY`).
    EchoReply,
    /// Timestamp (`OSFOPT_TS`).
    Timestamp,
    /// Partial order connection permitted (`OSFOPT_POCP`).
    PartialOrderConnectionPermitted,
    /// Partial order service profile (`OSFOPT_POSP`).
    PartialOrderServiceProfile,
    /// Empty option (`OSFOPT_EMPTY`).
    Empty,
    /// Unknown or unsupported option kind.
    Other(u16),
}

impl From<u16> for NfOsfOptionKind {
    fn from(value: u16) -> Self {
        match value {
            OSFOPT_EOL => Self::EndOfList,
            OSFOPT_NOP => Self::NoOperation,
            OSFOPT_MSS => Self::MaximumSegmentSize,
            OSFOPT_WSO => Self::WindowScale,
            OSFOPT_SACKP => Self::SackPermitted,
            OSFOPT_SACK => Self::Sack,
            OSFOPT_ECHO => Self::Echo,
            OSFOPT_ECHOREPLY => Self::EchoReply,
            OSFOPT_TS => Self::Timestamp,
            OSFOPT_POCP => Self::PartialOrderConnectionPermitted,
            OSFOPT_POSP => Self::PartialOrderServiceProfile,
            OSFOPT_EMPTY => Self::Empty,
            value => Self::Other(value),
        }
    }
}

impl From<NfOsfOptionKind> for u16 {
    fn from(value: NfOsfOptionKind) -> Self {
        match value {
            NfOsfOptionKind::EndOfList => OSFOPT_EOL,
            NfOsfOptionKind::NoOperation => OSFOPT_NOP,
            NfOsfOptionKind::MaximumSegmentSize => OSFOPT_MSS,
            NfOsfOptionKind::WindowScale => OSFOPT_WSO,
            NfOsfOptionKind::SackPermitted => OSFOPT_SACKP,
            NfOsfOptionKind::Sack => OSFOPT_SACK,
            NfOsfOptionKind::Echo => OSFOPT_ECHO,
            NfOsfOptionKind::EchoReply => OSFOPT_ECHOREPLY,
            NfOsfOptionKind::Timestamp => OSFOPT_TS,
            NfOsfOptionKind::PartialOrderConnectionPermitted => OSFOPT_POCP,
            NfOsfOptionKind::PartialOrderServiceProfile => OSFOPT_POSP,
            NfOsfOptionKind::Empty => OSFOPT_EMPTY,
            NfOsfOptionKind::Other(value) => value,
        }
    }
}

/// TCP option in a fingerprint (`struct nf_osf_opt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfOsfOption {
    kind: NfOsfOptionKind,
    length: u16,
    window_size: NfOsfWindowSize,
}

impl NfOsfOption {
    /// Create a TCP option.
    pub const fn new(
        kind: NfOsfOptionKind,
        length: u16,
        window_size: NfOsfWindowSize,
    ) -> Self {
        Self {
            kind,
            length,
            window_size,
        }
    }

    /// Return the option kind.
    pub const fn kind(&self) -> NfOsfOptionKind {
        self.kind
    }

    /// Return the option length.
    pub const fn length(&self) -> u16 {
        self.length
    }

    /// Return the option window size specification.
    pub const fn window_size(&self) -> NfOsfWindowSize {
        self.window_size
    }
}

impl Default for NfOsfOption {
    fn default() -> Self {
        Self::new(NfOsfOptionKind::EndOfList, 0, NfOsfWindowSize::default())
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct OptionBuffer {
    kind: u16,
    length: u16,
    wc: u32,
    val: u32,
}

impl From<&NfOsfOption> for OptionBuffer {
    fn from(value: &NfOsfOption) -> Self {
        Self {
            kind: value.kind.into(),
            length: value.length,
            wc: value.window_size.mode.into(),
            val: value.window_size.value,
        }
    }
}

impl From<&OptionBuffer> for NfOsfOption {
    fn from(value: &OptionBuffer) -> Self {
        Self::new(
            value.kind.into(),
            value.length,
            NfOsfWindowSize::new(value.wc.into(), value.val),
        )
    }
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct FingerprintBuffer {
    wss_wc: u32,
    wss_val: u32,
    ttl: u8,
    df: u8,
    ss: u16,
    mss: u16,
    opt_num: u16,
    genre: [u8; MAXGENRELEN],
    version: [u8; MAXGENRELEN],
    subtype: [u8; MAXGENRELEN],
    opt: [OptionBuffer; MAX_IPOPTLEN],
}

/// OS fingerprint name fields (`genre`, `version`, and `subtype`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfOsfNames {
    genre: [u8; MAXGENRELEN],
    version: [u8; MAXGENRELEN],
    subtype: [u8; MAXGENRELEN],
}

impl NfOsfNames {
    /// Create name fields from UTF-8 strings.
    ///
    /// Every string must be shorter than 32 bytes and must not contain a NUL
    /// byte, because the kernel requires a terminating NUL in each fixed-size
    /// field.
    pub fn new(
        genre: &str,
        version: &str,
        subtype: &str,
    ) -> Result<Self, EncodeError> {
        Ok(Self {
            genre: fixed_name(genre, "genre")?,
            version: fixed_name(version, "version")?,
            subtype: fixed_name(subtype, "subtype")?,
        })
    }

    /// Return the genre bytes without the terminating NUL.
    pub fn genre(&self) -> &[u8] {
        name_bytes(&self.genre)
    }

    /// Return the version bytes without the terminating NUL.
    pub fn version(&self) -> &[u8] {
        name_bytes(&self.version)
    }

    /// Return the subtype bytes without the terminating NUL.
    pub fn subtype(&self) -> &[u8] {
        name_bytes(&self.subtype)
    }

    /// Return the genre as UTF-8, if it is valid.
    pub fn genre_str(&self) -> Option<&str> {
        core::str::from_utf8(self.genre()).ok()
    }

    /// Return the version as UTF-8, if it is valid.
    pub fn version_str(&self) -> Option<&str> {
        core::str::from_utf8(self.version()).ok()
    }

    /// Return the subtype as UTF-8, if it is valid.
    pub fn subtype_str(&self) -> Option<&str> {
        core::str::from_utf8(self.subtype()).ok()
    }

    /// Return the raw genre field, including any bytes after the NUL.
    pub const fn raw_genre(&self) -> &[u8; MAXGENRELEN] {
        &self.genre
    }

    /// Return the raw version field, including any bytes after the NUL.
    pub const fn raw_version(&self) -> &[u8; MAXGENRELEN] {
        &self.version
    }

    /// Return the raw subtype field, including any bytes after the NUL.
    pub const fn raw_subtype(&self) -> &[u8; MAXGENRELEN] {
        &self.subtype
    }
}

fn fixed_name(
    value: &str,
    field: &str,
) -> Result<[u8; MAXGENRELEN], EncodeError> {
    let bytes = value.as_bytes();
    if bytes.len() >= MAXGENRELEN {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "OS fingerprint {field} is {} bytes; maximum is {} bytes \
                 including the terminating NUL",
                bytes.len(),
                MAXGENRELEN
            ),
        ));
    }
    if bytes.contains(&0) {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!("OS fingerprint {field} must not contain a NUL byte"),
        ));
    }
    let mut raw = [0; MAXGENRELEN];
    raw[..bytes.len()].copy_from_slice(bytes);
    Ok(raw)
}

fn name_bytes(raw: &[u8; MAXGENRELEN]) -> &[u8] {
    let len = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
    &raw[..len]
}

/// OS fingerprint (`struct nf_osf_user_finger`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfOsfFingerprint {
    window_size: NfOsfWindowSize,
    ttl: u8,
    df: u8,
    segment_size: u16,
    mss: u16,
    names: NfOsfNames,
    option_count: u16,
    options: Box<[NfOsfOption; MAX_IPOPTLEN]>,
}

impl NfOsfFingerprint {
    /// Create a fingerprint.
    ///
    /// At most 40 TCP options are accepted. Unused option slots are emitted
    /// as zeros.
    pub fn new(
        window_size: NfOsfWindowSize,
        ttl: u8,
        df: u8,
        segment_size: u16,
        mss: u16,
        names: NfOsfNames,
        options: Vec<NfOsfOption>,
    ) -> Result<Self, EncodeError> {
        if options.len() > MAX_IPOPTLEN {
            return Err(EncodeError::too_large(format!(
                "OS fingerprint has {} options; maximum is {MAX_IPOPTLEN}",
                options.len()
            )));
        }
        let option_count = options.len() as u16;
        let mut raw_options = [NfOsfOption::default(); MAX_IPOPTLEN];
        raw_options[..options.len()].copy_from_slice(&options);
        Ok(Self {
            window_size,
            ttl,
            df,
            segment_size,
            mss,
            names,
            option_count,
            options: Box::new(raw_options),
        })
    }

    /// Return the window size specification.
    pub const fn window_size(&self) -> NfOsfWindowSize {
        self.window_size
    }

    /// Return the fingerprint TTL.
    pub const fn ttl(&self) -> u8 {
        self.ttl
    }

    /// Return the raw don't-fragment value.
    pub const fn df(&self) -> u8 {
        self.df
    }

    /// Return whether the don't-fragment bit is set.
    pub const fn dont_fragment(&self) -> bool {
        self.df != 0
    }

    /// Return the expected total IP packet length.
    pub const fn segment_size(&self) -> u16 {
        self.segment_size
    }

    /// Return the expected maximum segment size.
    pub const fn mss(&self) -> u16 {
        self.mss
    }

    /// Return the fingerprint names.
    pub const fn names(&self) -> &NfOsfNames {
        &self.names
    }

    /// Return the number of options in the fingerprint.
    pub const fn option_count(&self) -> u16 {
        self.option_count
    }

    /// Return the options named by the option count.
    pub fn options(&self) -> &[NfOsfOption] {
        &self.options[..usize::from(self.option_count)]
    }

    /// Return all 40 raw option slots, including unused slots.
    pub const fn raw_options(&self) -> &[NfOsfOption; MAX_IPOPTLEN] {
        &self.options
    }

    /// Parse a fingerprint from its 592-byte payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let expected = size_of::<FingerprintBuffer>();
        validate_fixed_payload_len(payload, expected, "OSF_ATTR_FINGER")?;
        let (raw, _) =
            FingerprintBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(payload.len(), expected)
            })?;
        let option_count = raw.opt_num;
        if usize::from(option_count) > MAX_IPOPTLEN {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidValue,
                format!(
                    "OS fingerprint option count {option_count} exceeds the \
                     maximum of {MAX_IPOPTLEN}"
                ),
            ));
        }
        let mut options = [NfOsfOption::default(); MAX_IPOPTLEN];
        for (index, option) in options.iter_mut().enumerate() {
            *option = NfOsfOption::from(&raw.opt[index]);
        }
        Ok(Self {
            window_size: NfOsfWindowSize::new(raw.wss_wc.into(), raw.wss_val),
            ttl: raw.ttl,
            df: raw.df,
            segment_size: raw.ss,
            mss: raw.mss,
            names: NfOsfNames {
                genre: raw.genre,
                version: raw.version,
                subtype: raw.subtype,
            },
            option_count,
            options: Box::new(options),
        })
    }
}

impl From<&NfOsfFingerprint> for FingerprintBuffer {
    fn from(value: &NfOsfFingerprint) -> Self {
        let mut options =
            [OptionBuffer::from(&NfOsfOption::default()); MAX_IPOPTLEN];
        for (index, option) in value.options.iter().enumerate() {
            options[index] = OptionBuffer::from(option);
        }
        Self {
            wss_wc: value.window_size.mode.into(),
            wss_val: value.window_size.value,
            ttl: value.ttl,
            df: value.df,
            ss: value.segment_size,
            mss: value.mss,
            opt_num: value.option_count,
            genre: value.names.genre,
            version: value.names.version,
            subtype: value.names.subtype,
            opt: options,
        }
    }
}

impl Nla for NfOsfFingerprint {
    fn kind(&self) -> u16 {
        OSF_ATTR_FINGER
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = FingerprintBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// OS fingerprint attribute (`OSF_ATTR_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfOsfMessageAttribute {
    /// Unspecified attribute (`OSF_ATTR_UNSPEC`).
    Unspecified,
    /// OS fingerprint (`OSF_ATTR_FINGER`).
    Fingerprint(NfOsfFingerprint),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfOsfMessageAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => OSF_ATTR_UNSPEC,
            Self::Fingerprint(_) => OSF_ATTR_FINGER,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Fingerprint(fingerprint) => fingerprint.emit_value(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfOsfMessageAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            OSF_ATTR_UNSPEC => {
                validate_fixed_payload_len(payload, 0, "OSF_ATTR_UNSPEC")?;
                Self::Unspecified
            }
            OSF_ATTR_FINGER => {
                Self::Fingerprint(NfOsfFingerprint::parse(payload)?)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// OS fingerprint (`NFNL_SUBSYS_OSF`) message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfOsfMessage {
    /// Add a fingerprint (`OSF_MSG_ADD`).
    Add(NfNlaList<NfOsfMessageAttribute>),
    /// Remove a fingerprint (`OSF_MSG_REMOVE`).
    Remove(NfNlaList<NfOsfMessageAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

impl NfOsfMessage {
    /// Return the OS fingerprint message type.
    pub fn message_type(&self) -> NfOsfMessageType {
        match self {
            Self::Add(_) => NfOsfMessageType::Add,
            Self::Remove(_) => NfOsfMessageType::Remove,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfOsfMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Add(attributes) | Self::Remove(attributes) => {
                attributes.emit_nested(out)?
            }
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfOsfMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfOsfMessageType::from(message_type) {
            NfOsfMessageType::Add => Self::Add(NfNlaList::parse(buf)?),
            NfOsfMessageType::Remove => Self::Remove(NfNlaList::parse(buf)?),
            NfOsfMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, ParseableParametrized};

    use super::*;

    fn fingerprint() -> NfOsfFingerprint {
        NfOsfFingerprint::new(
            NfOsfWindowSize::new(NfOsfWindowSizeMode::Plain, 0),
            64,
            0,
            60,
            1460,
            NfOsfNames::new("TestOS", "1.0", "generic").unwrap(),
            vec![
                NfOsfOption::new(
                    NfOsfOptionKind::MaximumSegmentSize,
                    4,
                    NfOsfWindowSize::default(),
                ),
                NfOsfOption::new(
                    NfOsfOptionKind::WindowScale,
                    3,
                    NfOsfWindowSize::default(),
                ),
            ],
        )
        .unwrap()
    }

    fn emit_fingerprint_value(fingerprint: &NfOsfFingerprint) -> Vec<u8> {
        let mut raw = Vec::new();
        fingerprint
            .emit_value(&mut netlink_packet_core::EmitWriter::new(&mut raw))
            .unwrap();
        raw
    }

    #[test]
    fn fingerprint_round_trips() {
        let fingerprint = fingerprint();
        let raw = emit_fingerprint_value(&fingerprint);
        assert_eq!(raw.len(), 592);
        assert_eq!(NfOsfFingerprint::parse(&raw).unwrap(), fingerprint);
    }

    #[test]
    fn fingerprint_preserves_raw_padding() {
        let mut raw = emit_fingerprint_value(&fingerprint());
        // Change bytes after the NUL in the genre field and an unused option.
        raw[20] = 0xaa;
        raw[400] = 0xbb;
        let parsed = NfOsfFingerprint::parse(&raw).unwrap();
        assert_eq!(parsed.names.raw_genre()[4], 0xaa);
        assert_eq!(
            parsed.raw_options()[24].kind(),
            NfOsfOptionKind::Other(0xbb)
        );
        assert_eq!(emit_fingerprint_value(&parsed), raw);
    }

    #[test]
    fn names_reject_oversized_and_embedded_nul() {
        assert!(NfOsfNames::new(&"a".repeat(32), "1", "x").is_err());
        assert!(NfOsfNames::new("a\0b", "1", "x").is_err());
    }

    #[test]
    fn parse_rejects_bad_length_and_option_count() {
        let error = NfOsfFingerprint::parse(&[0; 591]).unwrap_err();
        assert!(error.is_buffer_too_small());

        let mut raw = emit_fingerprint_value(&fingerprint());
        raw[14] = 41;
        raw[15] = 0;
        let error = NfOsfFingerprint::parse(&raw).unwrap_err();
        assert!(matches!(error.kind(), DecodeErrorKind::InvalidValue));
    }

    #[test]
    fn messages_round_trip() {
        for (message_type, message) in [
            (
                0,
                NfOsfMessage::Add(
                    vec![NfOsfMessageAttribute::Fingerprint(fingerprint())]
                        .into(),
                ),
            ),
            (
                1,
                NfOsfMessage::Remove(
                    vec![NfOsfMessageAttribute::Fingerprint(fingerprint())]
                        .into(),
                ),
            ),
        ] {
            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            assert_eq!(
                NfOsfMessage::parse_with_param(&raw, message_type).unwrap(),
                message
            );
        }
        assert_eq!(
            NfOsfMessage::Add(vec![].into()).message_type(),
            NfOsfMessageType::Add
        );
    }
}
