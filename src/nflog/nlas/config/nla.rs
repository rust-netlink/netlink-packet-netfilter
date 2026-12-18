// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use derive_more::{From, IsVariant};
use netlink_packet_core::{
    append_u32_be, parse_u16_be, parse_u32_be, parse_u8, DecodeError,
    DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::nflog::nlas::config::{
    NfConfigCmd, NfConfigFlags, NfConfigMode, NfTimeout,
};
use netlink_packet_core::EncodeError;

const NFULA_CFG_CMD: u16 = libc::NFULA_CFG_CMD as u16;
const NFULA_CFG_FLAGS: u16 = libc::NFULA_CFG_FLAGS as u16;
const NFULA_CFG_MODE: u16 = libc::NFULA_CFG_MODE as u16;
const NFULA_CFG_NLBUFSIZ: u16 = libc::NFULA_CFG_NLBUFSIZ as u16;
const NFULA_CFG_QTHRESH: u16 = libc::NFULA_CFG_QTHRESH as u16;
const NFULA_CFG_TIMEOUT: u16 = libc::NFULA_CFG_TIMEOUT as u16;

#[derive(Clone, Debug, PartialEq, Eq, From, IsVariant)]
#[non_exhaustive]
pub enum NfConfigNla {
    Cmd(NfConfigCmd),
    Mode(NfConfigMode),
    #[from(ignore)]
    NlBufSize(u32),
    Timeout(NfTimeout),
    #[from(ignore)]
    QThresh(u32),
    Flags(NfConfigFlags),
    Other(DefaultNla),
}

impl Nla for NfConfigNla {
    fn kind(&self) -> u16 {
        match self {
            NfConfigNla::Cmd(attr) => attr.kind(),
            NfConfigNla::Mode(attr) => attr.kind(),
            NfConfigNla::NlBufSize(_) => NFULA_CFG_NLBUFSIZ,
            NfConfigNla::Timeout(attr) => attr.kind(),
            NfConfigNla::QThresh(_) => NFULA_CFG_QTHRESH,
            NfConfigNla::Flags(attr) => attr.kind(),
            NfConfigNla::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            NfConfigNla::Cmd(attr) => return attr.emit_value(out),
            NfConfigNla::Mode(attr) => return attr.emit_value(out),
            NfConfigNla::NlBufSize(buf_size) => {
                append_u32_be(out, *buf_size);
            }
            NfConfigNla::Timeout(attr) => return attr.emit_value(out),
            NfConfigNla::QThresh(q_thresh) => {
                append_u32_be(out, *q_thresh);
            }
            NfConfigNla::Flags(attr) => return attr.emit_value(out),
            NfConfigNla::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for NfConfigNla {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            NFULA_CFG_CMD => NfConfigCmd::from(
                parse_u8(payload).context("invalid NFULA_CFG_CMD value")?,
            )
            .into(),
            NFULA_CFG_MODE => NfConfigMode::parse(payload)
                .context("invalid NFULA_CFG_MODE value")?
                .into(),
            NFULA_CFG_NLBUFSIZ => NfConfigNla::NlBufSize(
                parse_u32_be(payload)
                    .context("invalid NFULA_CFG_NLBUFSIZ value")?,
            ),
            NFULA_CFG_TIMEOUT => NfTimeout::new(
                parse_u32_be(payload)
                    .context("invalid NFULA_CFG_TIMEOUT value")?,
            )
            .into(),
            NFULA_CFG_QTHRESH => NfConfigNla::QThresh(
                parse_u32_be(payload)
                    .context("invalid NFULA_CFG_QTHRESH value")?,
            ),
            NFULA_CFG_FLAGS => NfConfigFlags::from_bits_retain(
                parse_u16_be(payload)
                    .context("invalid NFULA_CFG_FLAGS value")?,
            )
            .into(),
            _ => NfConfigNla::Other(DefaultNla::parse(buf)?),
        };
        Ok(nla)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_config_flags_are_preserved() {
        let mut buffer = Vec::new();
        NfConfigNla::Flags(NfConfigFlags::from_bits_retain(0x8000))
            .emit(&mut buffer)
            .unwrap();
        let parsed =
            NfConfigNla::parse(&NlaBuffer::new(&buffer).unwrap()).unwrap();

        match parsed {
            NfConfigNla::Flags(flags) => assert_eq!(flags.bits(), 0x8000),
            parsed => {
                panic!("unexpected attribute: {parsed:?}", parsed = parsed)
            }
        }
    }
}
