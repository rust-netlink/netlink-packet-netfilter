// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use derive_more::{From, IsVariant};
use netlink_packet_core::{
    append_u32_be, parse_u16_be, parse_u32_be, parse_u8, DecodeError,
    DefaultNla, ErrorContext, Nla, NlaBuffer, Parseable,
};

use crate::nflog::nlas::config::{ConfigCmd, ConfigFlags, ConfigMode, Timeout};
use netlink_packet_core::EncodeError;

const NFULA_CFG_CMD: u16 = libc::NFULA_CFG_CMD as u16;
const NFULA_CFG_FLAGS: u16 = libc::NFULA_CFG_FLAGS as u16;
const NFULA_CFG_MODE: u16 = libc::NFULA_CFG_MODE as u16;
const NFULA_CFG_NLBUFSIZ: u16 = libc::NFULA_CFG_NLBUFSIZ as u16;
const NFULA_CFG_QTHRESH: u16 = libc::NFULA_CFG_QTHRESH as u16;
const NFULA_CFG_TIMEOUT: u16 = libc::NFULA_CFG_TIMEOUT as u16;

#[derive(Clone, Debug, PartialEq, Eq, From, IsVariant)]
#[non_exhaustive]
pub enum ConfigNla {
    Cmd(ConfigCmd),
    Mode(ConfigMode),
    #[from(ignore)]
    NlBufSize(u32),
    Timeout(Timeout),
    #[from(ignore)]
    QThresh(u32),
    Flags(ConfigFlags),
    Other(DefaultNla),
}

impl Nla for ConfigNla {
    fn kind(&self) -> u16 {
        match self {
            ConfigNla::Cmd(attr) => attr.kind(),
            ConfigNla::Mode(attr) => attr.kind(),
            ConfigNla::NlBufSize(_) => NFULA_CFG_NLBUFSIZ,
            ConfigNla::Timeout(attr) => attr.kind(),
            ConfigNla::QThresh(_) => NFULA_CFG_QTHRESH,
            ConfigNla::Flags(attr) => attr.kind(),
            ConfigNla::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            ConfigNla::Cmd(attr) => return attr.emit_value(out),
            ConfigNla::Mode(attr) => return attr.emit_value(out),
            ConfigNla::NlBufSize(buf_size) => {
                append_u32_be(out, *buf_size);
            }
            ConfigNla::Timeout(attr) => return attr.emit_value(out),
            ConfigNla::QThresh(q_thresh) => {
                append_u32_be(out, *q_thresh);
            }
            ConfigNla::Flags(attr) => return attr.emit_value(out),
            ConfigNla::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'buffer> Parseable<NlaBuffer<'buffer>> for ConfigNla {
    fn parse(buf: &NlaBuffer<'buffer>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let payload = buf.value();
        let nla = match kind {
            NFULA_CFG_CMD => ConfigCmd::from(
                parse_u8(payload).context("invalid NFULA_CFG_CMD value")?,
            )
            .into(),
            NFULA_CFG_MODE => ConfigMode::parse(payload)
                .context("invalid NFULA_CFG_MODE value")?
                .into(),
            NFULA_CFG_NLBUFSIZ => ConfigNla::NlBufSize(
                parse_u32_be(payload)
                    .context("invalid NFULA_CFG_NLBUFSIZ value")?,
            ),
            NFULA_CFG_TIMEOUT => Timeout::new(
                parse_u32_be(payload)
                    .context("invalid NFULA_CFG_TIMEOUT value")?,
            )
            .into(),
            NFULA_CFG_QTHRESH => ConfigNla::QThresh(
                parse_u32_be(payload)
                    .context("invalid NFULA_CFG_QTHRESH value")?,
            ),
            NFULA_CFG_FLAGS => ConfigFlags::from_bits_retain(
                parse_u16_be(payload)
                    .context("invalid NFULA_CFG_FLAGS value")?,
            )
            .into(),
            _ => ConfigNla::Other(DefaultNla::parse(buf)?),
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
        ConfigNla::Flags(ConfigFlags::from_bits_retain(0x8000))
            .emit(&mut buffer)
            .unwrap();
        let parsed =
            ConfigNla::parse(&NlaBuffer::new(&buffer).unwrap()).unwrap();

        match parsed {
            ConfigNla::Flags(flags) => assert_eq!(flags.bits(), 0x8000),
            parsed => {
                panic!("unexpected attribute: {parsed:?}", parsed = parsed)
            }
        }
    }
}
