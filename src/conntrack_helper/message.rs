// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u16_be, append_u32_be, append_u8, parse_string,
    parse_u16_be, parse_u32_be, parse_u8, DecodeError, DecodeErrorKind,
    DefaultNla, Emitable, ErrorContext as _, Nla, NlaBuffer, Parseable,
    ParseableParametrized, NLA_F_NESTED,
};

use crate::nlas::validate_empty_payload;
use crate::{NfDefaultMessage, NfNlaList, NfProtoFamily};
use netlink_packet_core::EncodeError;

const NFNL_MSG_CTHELPER_NEW: u8 = 0;
const NFNL_MSG_CTHELPER_GET: u8 = 1;
const NFNL_MSG_CTHELPER_DEL: u8 = 2;

const NFCTH_UNSPEC: u16 = 0;
const NFCTH_NAME: u16 = 1;
const NFCTH_TUPLE: u16 = 2;
const NFCTH_QUEUE_NUM: u16 = 3;
const NFCTH_POLICY: u16 = 4;
const NFCTH_PRIV_DATA_LEN: u16 = 5;
const NFCTH_STATUS: u16 = 6;

const NFCTH_TUPLE_UNSPEC: u16 = 0;
const NFCTH_TUPLE_L3PROTONUM: u16 = 1;
const NFCTH_TUPLE_L4PROTONUM: u16 = 2;

const NFCTH_POLICY_SET_UNSPEC: u16 = 0;
const NFCTH_POLICY_SET_NUM: u16 = 1;
const NFCTH_POLICY_SET1: u16 = 2;
const NFCTH_POLICY_SET4: u16 = 5;

const NFCTH_POLICY_UNSPEC: u16 = 0;
const NFCTH_POLICY_NAME: u16 = 1;
const NFCTH_POLICY_EXPECT_MAX: u16 = 2;
const NFCTH_POLICY_EXPECT_TIMEOUT: u16 = 3;

const NFCT_HELPER_STATUS_DISABLED: u32 = 0;
const NFCT_HELPER_STATUS_ENABLED: u32 = 1;

/// Status of a connection tracking helper (`NFCT_HELPER_STATUS_*`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtHelperStatus {
    /// Helper disabled (`NFCT_HELPER_STATUS_DISABLED`).
    Disabled,
    /// Helper enabled (`NFCT_HELPER_STATUS_ENABLED`).
    Enabled,
    /// Unknown or unsupported status.
    Other(u32),
}

impl From<NfCtHelperStatus> for u32 {
    fn from(value: NfCtHelperStatus) -> Self {
        match value {
            NfCtHelperStatus::Disabled => NFCT_HELPER_STATUS_DISABLED,
            NfCtHelperStatus::Enabled => NFCT_HELPER_STATUS_ENABLED,
            NfCtHelperStatus::Other(value) => value,
        }
    }
}

impl From<u32> for NfCtHelperStatus {
    fn from(value: u32) -> Self {
        match value {
            NFCT_HELPER_STATUS_DISABLED => Self::Disabled,
            NFCT_HELPER_STATUS_ENABLED => Self::Enabled,
            value => Self::Other(value),
        }
    }
}

fn parse_l3proto(
    payload: &[u8],
    field: &'static str,
) -> Result<NfProtoFamily, DecodeError> {
    let value = parse_u16_be(payload)?;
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

/// Attribute of a connection tracking helper tuple
/// (`NFCTH_TUPLE_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtHelperTupleAttribute {
    /// Unspecified attribute (`NFCTH_TUPLE_UNSPEC`).
    Unspecified,
    /// Layer 3 protocol family (`NFCTH_TUPLE_L3PROTONUM`).
    L3Proto(NfProtoFamily),
    /// Layer 4 protocol number (`NFCTH_TUPLE_L4PROTONUM`).
    L4Proto(u8),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtHelperTupleAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFCTH_TUPLE_UNSPEC,
            Self::L3Proto(_) => NFCTH_TUPLE_L3PROTONUM,
            Self::L4Proto(_) => NFCTH_TUPLE_L4PROTONUM,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::L3Proto(family) => {
                append_u16_be(out, u16::from(u8::from(*family)))
            }
            Self::L4Proto(protocol) => append_u8(out, *protocol),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtHelperTupleAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFCTH_TUPLE_UNSPEC => {
                validate_empty_payload(payload, "NFCTH_TUPLE_UNSPEC")?;
                Self::Unspecified
            }
            NFCTH_TUPLE_L3PROTONUM => {
                Self::L3Proto(parse_l3proto(payload, "NFCTH_TUPLE_L3PROTONUM")?)
            }
            NFCTH_TUPLE_L4PROTONUM => Self::L4Proto(
                parse_u8(payload)
                    .context("invalid NFCTH_TUPLE_L4PROTONUM value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Expectation policy inside a connection tracking helper policy set
/// (`NFCTH_POLICY_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtHelperPolicySetAttribute {
    /// Unspecified attribute (`NFCTH_POLICY_UNSPEC`).
    Unspecified,
    /// Expectation class name (`NFCTH_POLICY_NAME`).
    Name(String),
    /// Maximum number of expectations (`NFCTH_POLICY_EXPECT_MAX`).
    ExpectMax(u32),
    /// Expectation timeout (`NFCTH_POLICY_EXPECT_TIMEOUT`).
    ExpectTimeout(u32),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtHelperPolicySetAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFCTH_POLICY_UNSPEC,
            Self::Name(_) => NFCTH_POLICY_NAME,
            Self::ExpectMax(_) => NFCTH_POLICY_EXPECT_MAX,
            Self::ExpectTimeout(_) => NFCTH_POLICY_EXPECT_TIMEOUT,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::ExpectMax(value) | Self::ExpectTimeout(value) => {
                append_u32_be(out, *value)
            }
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtHelperPolicySetAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFCTH_POLICY_UNSPEC => {
                validate_empty_payload(payload, "NFCTH_POLICY_UNSPEC")?;
                Self::Unspecified
            }
            NFCTH_POLICY_NAME => Self::Name(
                parse_string(payload)
                    .context("invalid NFCTH_POLICY_NAME value")?,
            ),
            NFCTH_POLICY_EXPECT_MAX => Self::ExpectMax(
                parse_u32_be(payload)
                    .context("invalid NFCTH_POLICY_EXPECT_MAX value")?,
            ),
            NFCTH_POLICY_EXPECT_TIMEOUT => Self::ExpectTimeout(
                parse_u32_be(payload)
                    .context("invalid NFCTH_POLICY_EXPECT_TIMEOUT value")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of a connection tracking helper policy set
/// (`NFCTH_POLICY_SET_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfCtHelperPolicyAttribute {
    /// Unspecified attribute (`NFCTH_POLICY_SET_UNSPEC`).
    Unspecified,
    /// Number of policy sets (`NFCTH_POLICY_SET_NUM`).
    SetCount(u32),
    /// One expectation policy set (`NFCTH_POLICY_SET1..4`).
    Set {
        /// Raw attribute kind selecting the policy-set slot.
        raw_kind: u16,
        /// Policy-set attributes.
        attributes: NfNlaList<NfCtHelperPolicySetAttribute>,
    },
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfCtHelperPolicyAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFCTH_POLICY_SET_UNSPEC,
            Self::SetCount(_) => NFCTH_POLICY_SET_NUM,
            Self::Set { raw_kind, .. } => *raw_kind,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::SetCount(value) => append_u32_be(out, *value),
            Self::Set { attributes, .. } => attributes.emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfCtHelperPolicyAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        Ok(match kind {
            NFCTH_POLICY_SET_UNSPEC => {
                validate_empty_payload(payload, "NFCTH_POLICY_SET_UNSPEC")?;
                Self::Unspecified
            }
            NFCTH_POLICY_SET_NUM => Self::SetCount(
                parse_u32_be(payload)
                    .context("invalid NFCTH_POLICY_SET_NUM value")?,
            ),
            NFCTH_POLICY_SET1..=NFCTH_POLICY_SET4 => Self::Set {
                raw_kind: kind,
                attributes: NfNlaList::parse(payload)
                    .context("invalid connection tracking helper policy set")?,
            },
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Attribute of a connection tracking helper (`NFCTH_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfConntrackHelperAttribute {
    /// Unspecified attribute (`NFCTH_UNSPEC`).
    Unspecified,
    /// Helper name (`NFCTH_NAME`).
    Name(String),
    /// Helper tuple (`NFCTH_TUPLE`).
    Tuple(NfNlaList<NfCtHelperTupleAttribute>),
    /// NFQUEUE number (`NFCTH_QUEUE_NUM`).
    QueueNumber(u32),
    /// Expectation policies (`NFCTH_POLICY`).
    Policy(NfNlaList<NfCtHelperPolicyAttribute>),
    /// Userspace private data length (`NFCTH_PRIV_DATA_LEN`).
    PrivateDataLength(u32),
    /// Helper status (`NFCTH_STATUS`).
    Status(NfCtHelperStatus),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfConntrackHelperAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFCTH_UNSPEC,
            Self::Name(_) => NFCTH_NAME,
            Self::Tuple(_) => NFCTH_TUPLE | NLA_F_NESTED,
            Self::QueueNumber(_) => NFCTH_QUEUE_NUM,
            Self::Policy(_) => NFCTH_POLICY | NLA_F_NESTED,
            Self::PrivateDataLength(_) => NFCTH_PRIV_DATA_LEN,
            Self::Status(_) => NFCTH_STATUS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Tuple(attributes) => attributes.emit_nested(out)?,
            Self::Policy(attributes) => attributes.emit_nested(out)?,
            Self::QueueNumber(value) | Self::PrivateDataLength(value) => {
                append_u32_be(out, *value)
            }
            Self::Status(status) => append_u32_be(out, (*status).into()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfConntrackHelperAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFCTH_UNSPEC => {
                validate_empty_payload(payload, "NFCTH_UNSPEC")?;
                Self::Unspecified
            }
            NFCTH_NAME => Self::Name(
                parse_string(payload).context("invalid NFCTH_NAME value")?,
            ),
            NFCTH_TUPLE => Self::Tuple(
                NfNlaList::parse(payload)
                    .context("invalid NFCTH_TUPLE value")?,
            ),
            NFCTH_QUEUE_NUM => Self::QueueNumber(
                parse_u32_be(payload)
                    .context("invalid NFCTH_QUEUE_NUM value")?,
            ),
            NFCTH_POLICY => Self::Policy(
                NfNlaList::parse(payload)
                    .context("invalid NFCTH_POLICY value")?,
            ),
            NFCTH_PRIV_DATA_LEN => Self::PrivateDataLength(
                parse_u32_be(payload)
                    .context("invalid NFCTH_PRIV_DATA_LEN value")?,
            ),
            NFCTH_STATUS => Self::Status(
                parse_u32_be(payload)
                    .context("invalid NFCTH_STATUS value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

/// Connection tracking helper message payload.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum NfConntrackHelperMessage {
    /// Create a helper (`NFNL_MSG_CTHELPER_NEW`).
    New(NfNlaList<NfConntrackHelperAttribute>),
    /// Query helpers (`NFNL_MSG_CTHELPER_GET`).
    Get(NfNlaList<NfConntrackHelperAttribute>),
    /// Delete a helper (`NFNL_MSG_CTHELPER_DEL`).
    Delete(NfNlaList<NfConntrackHelperAttribute>),
    /// Unknown message type with raw payload.
    Other(NfDefaultMessage),
}

/// Connection tracking helper message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackHelperMessageType {
    /// Create a helper.
    New,
    /// Query helpers.
    Get,
    /// Delete a helper.
    Delete,
    /// Unknown or unsupported message type.
    Other(u8),
}

impl From<u8> for NfConntrackHelperMessageType {
    fn from(value: u8) -> Self {
        match value {
            NFNL_MSG_CTHELPER_NEW => Self::New,
            NFNL_MSG_CTHELPER_GET => Self::Get,
            NFNL_MSG_CTHELPER_DEL => Self::Delete,
            value => Self::Other(value),
        }
    }
}

impl From<NfConntrackHelperMessageType> for u8 {
    fn from(value: NfConntrackHelperMessageType) -> Self {
        match value {
            NfConntrackHelperMessageType::New => NFNL_MSG_CTHELPER_NEW,
            NfConntrackHelperMessageType::Get => NFNL_MSG_CTHELPER_GET,
            NfConntrackHelperMessageType::Delete => NFNL_MSG_CTHELPER_DEL,
            NfConntrackHelperMessageType::Other(value) => value,
        }
    }
}

impl NfConntrackHelperMessage {
    /// Return the connection tracking helper message type.
    pub fn message_type(&self) -> NfConntrackHelperMessageType {
        match self {
            Self::New(_) => NfConntrackHelperMessageType::New,
            Self::Get(_) => NfConntrackHelperMessageType::Get,
            Self::Delete(_) => NfConntrackHelperMessageType::Delete,
            Self::Other(message) => message.message_type().into(),
        }
    }
}

impl Emitable for NfConntrackHelperMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::New(attributes)
            | Self::Get(attributes)
            | Self::Delete(attributes) => attributes.emit_nested(out)?,
            Self::Other(message) => message.emit_nested(out)?,
        }
        Ok(())
    }
}

impl ParseableParametrized<[u8], u8> for NfConntrackHelperMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u8,
    ) -> Result<Self, DecodeError> {
        Ok(match NfConntrackHelperMessageType::from(message_type) {
            NfConntrackHelperMessageType::New => {
                Self::New(NfNlaList::parse(buf)?)
            }
            NfConntrackHelperMessageType::Get => {
                Self::Get(NfNlaList::parse(buf)?)
            }
            NfConntrackHelperMessageType::Delete => {
                Self::Delete(NfNlaList::parse(buf)?)
            }
            NfConntrackHelperMessageType::Other(message_type) => {
                Self::Other(NfDefaultMessage::new(message_type, buf.to_vec()))
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, ParseableParametrized};

    use super::{
        NfConntrackHelperAttribute, NfConntrackHelperMessage,
        NfConntrackHelperMessageType, NfCtHelperPolicyAttribute,
        NfCtHelperPolicySetAttribute, NfCtHelperStatus,
        NfCtHelperTupleAttribute,
    };
    use crate::{NfNlaList, NfProtoFamily};

    #[test]
    fn attributes_and_messages_round_trip() {
        let attributes = NfNlaList::from(vec![
            NfConntrackHelperAttribute::Name("ftp".to_string()),
            NfConntrackHelperAttribute::Tuple(
                vec![
                    NfCtHelperTupleAttribute::L3Proto(NfProtoFamily::Ipv4),
                    NfCtHelperTupleAttribute::L4Proto(6),
                ]
                .into(),
            ),
            NfConntrackHelperAttribute::QueueNumber(1),
            NfConntrackHelperAttribute::Policy(
                vec![
                    NfCtHelperPolicyAttribute::SetCount(1),
                    NfCtHelperPolicyAttribute::Set {
                        raw_kind: 2,
                        attributes: vec![
                            NfCtHelperPolicySetAttribute::Name(
                                "ftp".to_string(),
                            ),
                            NfCtHelperPolicySetAttribute::ExpectMax(1),
                            NfCtHelperPolicySetAttribute::ExpectTimeout(300),
                        ]
                        .into(),
                    },
                ]
                .into(),
            ),
            NfConntrackHelperAttribute::PrivateDataLength(16),
            NfConntrackHelperAttribute::Status(NfCtHelperStatus::Enabled),
        ]);

        for (message_type, expected_type) in [
            (0, NfConntrackHelperMessageType::New),
            (1, NfConntrackHelperMessageType::Get),
            (2, NfConntrackHelperMessageType::Delete),
        ] {
            let message = match message_type {
                0 => NfConntrackHelperMessage::New(attributes.clone()),
                1 => NfConntrackHelperMessage::Get(attributes.clone()),
                _ => NfConntrackHelperMessage::Delete(attributes.clone()),
            };
            assert_eq!(message.message_type(), expected_type);

            let mut raw = Vec::new();
            message.emit(&mut raw).unwrap();
            let parsed =
                NfConntrackHelperMessage::parse_with_param(&raw, message_type)
                    .unwrap();
            assert_eq!(parsed, message);
        }
    }
}
