// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, append_u8, parse_u32_be, parse_u8, DecodeError, DefaultNla,
    ErrorContext as _, Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_OSF_UNSPEC: u16 = 0;
const NFTA_OSF_DREG: u16 = 1;
const NFTA_OSF_TTL: u16 = 2;
const NFTA_OSF_FLAGS: u16 = 3;

const NFT_OSF_F_VERSION: u32 = 1 << 0;

bitflags! {
    /// Flags of an nftables `osf` expression (`enum nft_osf_flags`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfOsfFlags: u32 {
        /// Load the OS version instead of the genre (`NFT_OSF_F_VERSION`).
        const Version = NFT_OSF_F_VERSION;
        const _ = !0;
    }
}

/// Attribute of an nftables `osf` expression (`NFTA_OSF_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfOsfAttribute {
    /// Unspecified attribute (`NFTA_OSF_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_OSF_DREG`).
    DestinationRegister(NfRegister),
    /// TTL comparison mode (`NFTA_OSF_TTL`).
    Ttl(u8),
    /// OS fingerprint flags (`NFTA_OSF_FLAGS`).
    Flags(NfOsfFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfOsfAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_OSF_UNSPEC,
            Self::DestinationRegister(_) => NFTA_OSF_DREG,
            Self::Ttl(_) => NFTA_OSF_TTL,
            Self::Flags(_) => NFTA_OSF_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Ttl(value) => append_u8(out, *value),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfOsfAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_OSF_UNSPEC => {
                validate_empty_payload(payload, "NFTA_OSF_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_OSF_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_OSF_DREG value")?
                    .into(),
            ),
            NFTA_OSF_TTL => Self::Ttl(
                parse_u8(payload).context("invalid NFTA_OSF_TTL value")?,
            ),
            NFTA_OSF_FLAGS => Self::Flags(NfOsfFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_OSF_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
