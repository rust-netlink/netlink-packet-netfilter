// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_bytes, append_u32_be, append_u64_be, parse_string, parse_u32_be,
    parse_u64_be, DecodeError, DefaultNla, Emitable as _, ErrorContext as _,
    Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nftables::object::NfObjectData;
use crate::nftables::NfObjectType;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_OBJ_UNSPEC: u16 = 0;
const NFTA_OBJ_TABLE: u16 = 1;
const NFTA_OBJ_NAME: u16 = 2;
const NFTA_OBJ_TYPE: u16 = 3;
const NFTA_OBJ_DATA: u16 = 4;
const NFTA_OBJ_USE: u16 = 5;
const NFTA_OBJ_HANDLE: u16 = 6;
const NFTA_OBJ_USERDATA: u16 = 8;

/// nftables stateful object attribute (`NFTA_OBJ_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfObjectAttribute {
    /// Unspecified attribute (`NFTA_OBJ_UNSPEC`).
    Unspecified,
    /// Name of the table containing this object.
    Table(String),
    /// Name of this object.
    Name(String),
    /// Stateful object type (`NFTA_OBJ_TYPE`).
    Type(NfObjectType),
    /// Object-specific data (`NFTA_OBJ_DATA`).
    Data(NfObjectData),
    /// Number of references to this object.
    Use(u32),
    /// Numeric handle of this object.
    Handle(u64),
    /// Custom user data attached to this object.
    UserData(Vec<u8>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl NfObjectAttribute {
    pub(crate) fn parse_with_object_type<'a>(
        buf: &NlaBuffer<'a>,
        object_type: Option<NfObjectType>,
    ) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_OBJ_UNSPEC => {
                validate_empty_payload(payload, "NFTA_OBJ_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_OBJ_TABLE => Self::Table(
                parse_string(payload)
                    .context("invalid NFTA_OBJ_TABLE value")?,
            ),
            NFTA_OBJ_NAME => Self::Name(
                parse_string(payload).context("invalid NFTA_OBJ_NAME value")?,
            ),
            NFTA_OBJ_TYPE => Self::Type(
                parse_u32_be(payload)
                    .context("invalid NFTA_OBJ_TYPE value")?
                    .into(),
            ),
            NFTA_OBJ_DATA => {
                Self::Data(NfObjectData::parse(payload, object_type)?)
            }
            NFTA_OBJ_USE => Self::Use(
                parse_u32_be(payload).context("invalid NFTA_OBJ_USE value")?,
            ),
            NFTA_OBJ_HANDLE => Self::Handle(
                parse_u64_be(payload)
                    .context("invalid NFTA_OBJ_HANDLE value")?,
            ),
            NFTA_OBJ_USERDATA => Self::UserData(payload.to_vec()),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

impl Nla for NfObjectAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_OBJ_UNSPEC,
            Self::Table(_) => NFTA_OBJ_TABLE,
            Self::Name(_) => NFTA_OBJ_NAME,
            Self::Type(_) => NFTA_OBJ_TYPE,
            Self::Data(_) => NFTA_OBJ_DATA | NLA_F_NESTED,
            Self::Use(_) => NFTA_OBJ_USE,
            Self::Handle(_) => NFTA_OBJ_HANDLE,
            Self::UserData(_) => NFTA_OBJ_USERDATA,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Table(name) | Self::Name(name) => {
                append_bytes(out, name.as_bytes());
                out.push(0);
            }
            Self::Type(object_type) => {
                append_u32_be(out, (*object_type).into())
            }
            Self::Data(data) => data.emit_nested(out)?,
            Self::Use(value) => append_u32_be(out, *value),
            Self::Handle(value) => append_u64_be(out, *value),
            Self::UserData(bytes) => append_bytes(out, bytes.as_slice()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfObjectAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Self::parse_with_object_type(buf, None)
    }
}
