// SPDX-License-Identifier: MIT

use netlink_packet_core::EmitWriter;

use std::{convert::TryInto, time::Duration};

use netlink_packet_core::EncodeError;
use netlink_packet_core::{append_u32_be, Nla};

const NFULA_CFG_TIMEOUT: u16 = libc::NFULA_CFG_TIMEOUT as u16;

/// NFLOG timeout value in hundredths of a second (`NFULA_CFG_TIMEOUT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NfTimeout {
    hundredth: u32,
}

impl NfTimeout {
    /// Create a timeout from a number of hundredths of a second.
    pub fn new(hundredth: u32) -> Self {
        Self { hundredth }
    }

    /// Return the timeout in hundredths of a second.
    pub const fn hundredths(&self) -> u32 {
        self.hundredth
    }
}

/// Convert a duration to hundredths of a second.
///
/// Sub-hundredth remainders are truncated. Values that cannot be represented
/// by the 32-bit wire field return an `EncodeError`.
impl TryFrom<Duration> for NfTimeout {
    type Error = EncodeError;

    fn try_from(duration: Duration) -> Result<Self, Self::Error> {
        let hundredth =
            u32::try_from(duration.as_millis() / 10).map_err(|_| {
                EncodeError::too_large(format!(
                    "timeout exceeds the maximum of {} hundredths",
                    u32::MAX
                ))
            })?;
        Ok(Self { hundredth })
    }
}

impl Nla for NfTimeout {
    fn kind(&self) -> u16 {
        NFULA_CFG_TIMEOUT
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32_be(out, self.hundredth);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructor_and_accessor() {
        let timeout = NfTimeout::new(250);

        assert_eq!(timeout.hundredths(), 250);
        assert_eq!(
            timeout,
            NfTimeout::try_from(Duration::from_millis(2500)).unwrap()
        );
    }

    #[test]
    fn duration_conversion_rejects_overflow() {
        let too_large_ms = (u64::from(u32::MAX) + 1) * 10;
        let error = NfTimeout::try_from(Duration::from_millis(too_large_ms))
            .unwrap_err();
        assert_eq!(
            error.kind(),
            netlink_packet_core::EncodeErrorKind::TooLarge
        );
    }
}
