// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::EmitWriter;

use netlink_packet_core::{
    append_u32_be, parse_u32_be, DecodeError, DefaultNla, ErrorContext as _,
    Nla, NlaBuffer, Parseable,
};

use crate::nftables::attributes::expression::NfRegister;
use crate::nlas::validate_empty_payload;
use netlink_packet_core::EncodeError;

const NFTA_FIB_UNSPEC: u16 = 0;
const NFTA_FIB_DREG: u16 = 1;
const NFTA_FIB_RESULT: u16 = 2;
const NFTA_FIB_FLAGS: u16 = 3;

const NFT_FIB_RESULT_UNSPEC: u32 = 0;
const NFT_FIB_RESULT_OIF: u32 = 1;
const NFT_FIB_RESULT_OIFNAME: u32 = 2;
const NFT_FIB_RESULT_ADDRTYPE: u32 = 3;

const NFTA_FIB_F_SADDR: u32 = 1 << 0;
const NFTA_FIB_F_DADDR: u32 = 1 << 1;
const NFTA_FIB_F_MARK: u32 = 1 << 2;
const NFTA_FIB_F_IIF: u32 = 1 << 3;
const NFTA_FIB_F_OIF: u32 = 1 << 4;
const NFTA_FIB_F_PRESENT: u32 = 1 << 5;

/// Result requested from an nftables `fib` expression
/// (`enum nft_fib_result`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfFibResult {
    /// Unspecified result (`NFT_FIB_RESULT_UNSPEC`).
    Unspecified,
    /// Output interface index (`NFT_FIB_RESULT_OIF`).
    OutputInterface,
    /// Output interface name (`NFT_FIB_RESULT_OIFNAME`).
    OutputInterfaceName,
    /// Address type (`NFT_FIB_RESULT_ADDRTYPE`).
    AddressType,
    /// Unknown or unsupported result.
    Other(u32),
}

impl From<NfFibResult> for u32 {
    fn from(value: NfFibResult) -> Self {
        match value {
            NfFibResult::Unspecified => NFT_FIB_RESULT_UNSPEC,
            NfFibResult::OutputInterface => NFT_FIB_RESULT_OIF,
            NfFibResult::OutputInterfaceName => NFT_FIB_RESULT_OIFNAME,
            NfFibResult::AddressType => NFT_FIB_RESULT_ADDRTYPE,
            NfFibResult::Other(value) => value,
        }
    }
}

impl From<u32> for NfFibResult {
    fn from(value: u32) -> Self {
        match value {
            NFT_FIB_RESULT_UNSPEC => Self::Unspecified,
            NFT_FIB_RESULT_OIF => Self::OutputInterface,
            NFT_FIB_RESULT_OIFNAME => Self::OutputInterfaceName,
            NFT_FIB_RESULT_ADDRTYPE => Self::AddressType,
            value => Self::Other(value),
        }
    }
}

bitflags! {
    /// Flow lookup flags of an nftables `fib` expression
    /// (`enum nft_fib_flags`).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[non_exhaustive]
    pub struct NfFibFlags: u32 {
        /// Look up the source address (`NFTA_FIB_F_SADDR`).
        const SourceAddress = NFTA_FIB_F_SADDR;
        /// Look up the destination address (`NFTA_FIB_F_DADDR`).
        const DestinationAddress = NFTA_FIB_F_DADDR;
        /// Use the packet mark (`NFTA_FIB_F_MARK`).
        const Mark = NFTA_FIB_F_MARK;
        /// Restrict to the input interface (`NFTA_FIB_F_IIF`).
        const InputInterface = NFTA_FIB_F_IIF;
        /// Restrict to the output interface (`NFTA_FIB_F_OIF`).
        const OutputInterface = NFTA_FIB_F_OIF;
        /// Check only whether a route exists (`NFTA_FIB_F_PRESENT`).
        const Present = NFTA_FIB_F_PRESENT;
        const _ = !0;
    }
}

/// Attribute of an nftables `fib` expression (`NFTA_FIB_*`).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NfFibAttribute {
    /// Unspecified attribute (`NFTA_FIB_UNSPEC`).
    Unspecified,
    /// Destination register (`NFTA_FIB_DREG`).
    DestinationRegister(NfRegister),
    /// Requested result (`NFTA_FIB_RESULT`).
    Result(NfFibResult),
    /// Flow lookup flags (`NFTA_FIB_FLAGS`).
    Flags(NfFibFlags),
    /// Unknown or unsupported attribute.
    Other(DefaultNla),
}

impl Nla for NfFibAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::Unspecified => NFTA_FIB_UNSPEC,
            Self::DestinationRegister(_) => NFTA_FIB_DREG,
            Self::Result(_) => NFTA_FIB_RESULT,
            Self::Flags(_) => NFTA_FIB_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Unspecified => {}
            Self::DestinationRegister(register) => {
                append_u32_be(out, (*register).into())
            }
            Self::Result(result) => append_u32_be(out, (*result).into()),
            Self::Flags(flags) => append_u32_be(out, flags.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for NfFibAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NFTA_FIB_UNSPEC => {
                validate_empty_payload(payload, "NFTA_FIB_UNSPEC")?;
                Self::Unspecified
            }
            NFTA_FIB_DREG => Self::DestinationRegister(
                parse_u32_be(payload)
                    .context("invalid NFTA_FIB_DREG value")?
                    .into(),
            ),
            NFTA_FIB_RESULT => Self::Result(
                parse_u32_be(payload)
                    .context("invalid NFTA_FIB_RESULT value")?
                    .into(),
            ),
            NFTA_FIB_FLAGS => Self::Flags(NfFibFlags::from_bits_retain(
                parse_u32_be(payload)
                    .context("invalid NFTA_FIB_FLAGS value")?,
            )),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
