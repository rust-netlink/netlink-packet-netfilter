// SPDX-License-Identifier: MIT

// Defined in Linux kernel:
// include/uapi/linux/netfilter/nf_conntrack_tcp.h
const TCP_CONNTRACK_NONE: u8 = 0;
const TCP_CONNTRACK_SYN_SENT: u8 = 1;
const TCP_CONNTRACK_SYN_RECV: u8 = 2;
const TCP_CONNTRACK_ESTABLISHED: u8 = 3;
const TCP_CONNTRACK_FIN_WAIT: u8 = 4;
const TCP_CONNTRACK_CLOSE_WAIT: u8 = 5;
const TCP_CONNTRACK_LAST_ACK: u8 = 6;
const TCP_CONNTRACK_TIME_WAIT: u8 = 7;
const TCP_CONNTRACK_CLOSE: u8 = 8;
const TCP_CONNTRACK_LISTEN: u8 = 9;

/// TCP connection tracking state (`enum tcp_conntrack`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfTcpState {
    /// No state (`TCP_CONNTRACK_NONE`).
    None,
    /// SYN sent (`TCP_CONNTRACK_SYN_SENT`).
    SynSent,
    /// SYN received (`TCP_CONNTRACK_SYN_RECV`).
    SynRecv,
    /// Connection established (`TCP_CONNTRACK_ESTABLISHED`).
    Established,
    /// FIN wait (`TCP_CONNTRACK_FIN_WAIT`).
    FinWait,
    /// Close wait (`TCP_CONNTRACK_CLOSE_WAIT`).
    CloseWait,
    /// Last ACK (`TCP_CONNTRACK_LAST_ACK`).
    LastAck,
    /// Time wait (`TCP_CONNTRACK_TIME_WAIT`).
    TimeWait,
    /// Closing (`TCP_CONNTRACK_CLOSE`).
    Close,
    /// Listen (`TCP_CONNTRACK_LISTEN`), obsolete and also known as
    /// `TCP_CONNTRACK_SYN_SENT2`.
    Listen,
    /// Unknown or unsupported TCP connection tracking state.
    Other(u8),
}

impl From<u8> for NfTcpState {
    fn from(value: u8) -> Self {
        match value {
            TCP_CONNTRACK_NONE => Self::None,
            TCP_CONNTRACK_SYN_SENT => Self::SynSent,
            TCP_CONNTRACK_SYN_RECV => Self::SynRecv,
            TCP_CONNTRACK_ESTABLISHED => Self::Established,
            TCP_CONNTRACK_FIN_WAIT => Self::FinWait,
            TCP_CONNTRACK_CLOSE_WAIT => Self::CloseWait,
            TCP_CONNTRACK_LAST_ACK => Self::LastAck,
            TCP_CONNTRACK_TIME_WAIT => Self::TimeWait,
            TCP_CONNTRACK_CLOSE => Self::Close,
            TCP_CONNTRACK_LISTEN => Self::Listen,
            _ => Self::Other(value),
        }
    }
}

impl From<NfTcpState> for u8 {
    fn from(value: NfTcpState) -> Self {
        match value {
            NfTcpState::None => TCP_CONNTRACK_NONE,
            NfTcpState::SynSent => TCP_CONNTRACK_SYN_SENT,
            NfTcpState::SynRecv => TCP_CONNTRACK_SYN_RECV,
            NfTcpState::Established => TCP_CONNTRACK_ESTABLISHED,
            NfTcpState::FinWait => TCP_CONNTRACK_FIN_WAIT,
            NfTcpState::CloseWait => TCP_CONNTRACK_CLOSE_WAIT,
            NfTcpState::LastAck => TCP_CONNTRACK_LAST_ACK,
            NfTcpState::TimeWait => TCP_CONNTRACK_TIME_WAIT,
            NfTcpState::Close => TCP_CONNTRACK_CLOSE,
            NfTcpState::Listen => TCP_CONNTRACK_LISTEN,
            NfTcpState::Other(value) => value,
        }
    }
}
