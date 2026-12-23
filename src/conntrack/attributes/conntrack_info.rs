// SPDX-License-Identifier: MIT

// Defined in Linux kernel:
// include/uapi/linux/netfilter/nf_conntrack_common.h
const IP_CT_ESTABLISHED: u32 = 0;
const IP_CT_RELATED: u32 = 1;
const IP_CT_NEW: u32 = 2;
const IP_CT_ESTABLISHED_REPLY: u32 = 3;
const IP_CT_RELATED_REPLY: u32 = 4;
const IP_CT_NEW_REPLY: u32 = 5;
const IP_CT_UNTRACKED: u32 = 7;

/// Connection tracking information for a packet (`enum ip_conntrack_info`).
///
/// NFLOG and NFQUEUE messages carry this value in their `NF*_CT_INFO`
/// attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NfConntrackInfo {
    /// Part of an established connection (`IP_CT_ESTABLISHED`).
    Established,
    /// Related to an existing connection (`IP_CT_RELATED`).
    Related,
    /// New connection in the original direction (`IP_CT_NEW`).
    New,
    /// Established connection in the reply direction
    /// (`IP_CT_ESTABLISHED_REPLY`, also `IP_CT_IS_REPLY`).
    EstablishedReply,
    /// Related connection in the reply direction (`IP_CT_RELATED_REPLY`).
    RelatedReply,
    /// Userspace compatibility value (`IP_CT_NEW_REPLY`).
    ///
    /// This shares its numeric value with the userspace-only `IP_CT_NUMBER`
    /// sentinel. Kernels use [`NfConntrackInfo::Untracked`] for value 7.
    NewReply,
    /// Untracked packet (`IP_CT_UNTRACKED`).
    Untracked,
    /// Unknown or unsupported connection tracking information value.
    Other(u32),
}

impl NfConntrackInfo {
    /// Alias for [`NfConntrackInfo::EstablishedReply`].
    ///
    /// `IP_CT_IS_REPLY` is a threshold constant and has the same numeric
    /// value as `IP_CT_ESTABLISHED_REPLY`.
    #[allow(non_upper_case_globals)]
    pub const IsReply: Self = Self::EstablishedReply;
}

impl From<u32> for NfConntrackInfo {
    fn from(value: u32) -> Self {
        match value {
            IP_CT_ESTABLISHED => Self::Established,
            IP_CT_RELATED => Self::Related,
            IP_CT_NEW => Self::New,
            IP_CT_ESTABLISHED_REPLY => Self::EstablishedReply,
            IP_CT_RELATED_REPLY => Self::RelatedReply,
            IP_CT_NEW_REPLY => Self::NewReply,
            IP_CT_UNTRACKED => Self::Untracked,
            value => Self::Other(value),
        }
    }
}

impl From<NfConntrackInfo> for u32 {
    fn from(value: NfConntrackInfo) -> Self {
        match value {
            NfConntrackInfo::Established => IP_CT_ESTABLISHED,
            NfConntrackInfo::Related => IP_CT_RELATED,
            NfConntrackInfo::New => IP_CT_NEW,
            NfConntrackInfo::EstablishedReply => IP_CT_ESTABLISHED_REPLY,
            NfConntrackInfo::RelatedReply => IP_CT_RELATED_REPLY,
            NfConntrackInfo::NewReply => IP_CT_NEW_REPLY,
            NfConntrackInfo::Untracked => IP_CT_UNTRACKED,
            NfConntrackInfo::Other(value) => value,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NfConntrackInfo;

    #[test]
    fn uapi_values_and_aliases_match() {
        let values = [
            (NfConntrackInfo::Established, 0),
            (NfConntrackInfo::Related, 1),
            (NfConntrackInfo::New, 2),
            (NfConntrackInfo::EstablishedReply, 3),
            (NfConntrackInfo::RelatedReply, 4),
            (NfConntrackInfo::NewReply, 5),
            (NfConntrackInfo::Untracked, 7),
        ];

        for (info, raw) in values {
            assert_eq!(NfConntrackInfo::from(raw), info);
            assert_eq!(u32::from(info), raw);
        }
        assert_eq!(NfConntrackInfo::IsReply, NfConntrackInfo::EstablishedReply);
        assert_eq!(u32::from(NfConntrackInfo::IsReply), 3);
        assert_eq!(NfConntrackInfo::from(6), NfConntrackInfo::Other(6));
    }
}
