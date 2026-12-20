// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::fmt::Debug;

use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable as _, ErrorContext, Nla, NlaBuffer,
    NlasIterator, Parseable, NLA_F_NESTED,
};

use crate::nftables::attributes::NfVerdictAttribute;
use netlink_packet_core::{append_bytes, EncodeError};

use crate::nlas::validate_empty_payload;

const NFTA_DATA_UNSPEC: u16 = 0;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;

/// nftables expression data attribute (`NFTA_DATA_*`).
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfDataAttribute {
    /// Unspecified data (`NFTA_DATA_UNSPEC`).
    Unspecified,
    /// Generic data.
    Value(Vec<u8>),
    /// Verdict data (`NFTA_DATA_VERDICT`).
    Verdict(Vec<NfVerdictAttribute>),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfDataAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_DATA_UNSPEC,
            Self::Value(_) => NFTA_DATA_VALUE,
            Self::Verdict(_) => NFTA_DATA_VERDICT | NLA_F_NESTED,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::Value(bytes) => append_bytes(out, bytes),
            Self::Verdict(attr) => attr.as_slice().emit_nested(out)?,
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }

    fn is_nested(&self) -> bool {
        matches!(self, Self::Verdict(_)) || (self.kind() & NLA_F_NESTED) != 0
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfDataAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_DATA_UNSPEC => {
                validate_empty_payload(payload, "NFTA_DATA_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_DATA_VALUE => Self::Value(payload.to_vec()),
            NFTA_DATA_VERDICT => {
                let error_msg = "invalid NFTA_DATA_VERDICT";
                let mut nlas = vec![];
                for nla in NlasIterator::new(payload)? {
                    let nla = &nla;
                    let parsed =
                        NfVerdictAttribute::parse(nla).context(error_msg)?;
                    nlas.push(parsed);
                }
                Self::Verdict(nlas)
            }
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
