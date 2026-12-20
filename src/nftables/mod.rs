// SPDX-License-Identifier: MIT

//! nftables (`nf_tables`) netlink messages, attributes, and expressions.
//!
//! This module covers the `NFNL_SUBSYS_NFTABLES` subsystem: tables, chains,
//! rules, sets, set elements, generations, and selected expression families
//! and verdict types.

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(all(test, feature = "control", not(target_endian = "big")))]
mod tests;

mod attributes;
mod chain;
mod flowtable;
mod gen;
mod message;
mod object;
mod rule;
mod set;
mod set_element;
mod table;
mod trace;

pub use self::{
    attributes::{
        NfBitwise, NfBitwiseOp, NfChecksumFlags, NfChecksumType, NfCmp,
        NfCounterAttribute, NfCtAttribute, NfCtDirection, NfCtKey,
        NfDataAttribute, NfDupAttribute, NfDynsetAttribute, NfDynsetFlags,
        NfDynsetOp, NfExpression, NfExpressionAttribute, NfExpressions,
        NfFibAttribute, NfFibFlags, NfFibResult, NfFlowAttribute,
        NfFwdAttribute, NfHashAttribute, NfHashType, NfImmediate,
        NfLastAttribute, NfListAttribute, NfLogAttribute, NfLogFlags,
        NfLogLevel, NfLookup, NfLookupFlags, NfMasqAttribute, NfMeta,
        NfMetaKey, NfNatAttribute, NfNatFlags, NfNatType, NfNumgenAttribute,
        NfNumgenType, NfObjrefAttribute, NfOperator, NfOsfAttribute,
        NfOsfFlags, NfPayload, NfPayloadBase, NfQueueAttribute, NfQueueFlags,
        NfRedirectAttribute, NfRegister, NfRejectAttribute, NfRejectType,
        NfRtAttribute, NfRtKey, NfSocketAttribute, NfSocketKey,
        NfTproxyAttribute, NfTunnelExpressionAttribute, NfTunnelKey,
        NfTunnelMode, NfVerdict, NfVerdictAttribute, NfXfrmAttribute,
        NfXfrmDirection, NfXfrmKey, NfXtMatchAttribute, NfXtTargetAttribute,
    },
    chain::{
        NfArpHookNumber, NfBridgeHookNumber, NfChainAttribute, NfChainFlags,
        NfChainMessage, NfDevHookNumber, NfDeviceAttribute, NfHook,
        NfHookNumber, NfInetHookNumber,
    },
    flowtable::{
        NfFlowTableAttribute, NfFlowTableFlags, NfFlowTableHook,
        NfFlowTableHookNumber, NfFlowTableMessage,
    },
    gen::{NfGenAttribute, NfGenMessage},
    message::{NftablesMessage, NftablesMessageType},
    object::{
        NfConnLimitAttribute, NfConnLimitFlags, NfCtExpectAttribute,
        NfCtHelperAttribute, NfCtTimeoutAttribute, NfLimitAttribute,
        NfLimitFlags, NfLimitType, NfObjectAttribute, NfObjectData,
        NfObjectMessage, NfQuotaAttribute, NfQuotaFlags, NfSecmarkAttribute,
        NfSynproxyAttribute, NfSynproxyFlags, NfTunnelAttribute,
        NfTunnelErspanAttribute, NfTunnelFlags, NfTunnelGeneveAttribute,
        NfTunnelIp6Attribute, NfTunnelIpAttribute, NfTunnelOptionAttribute,
        NfTunnelVxlanAttribute,
    },
    rule::{
        NfRuleAttribute, NfRuleCompatAttribute, NfRuleCompatFlags,
        NfRuleCompatProtocol, NfRuleMessage,
    },
    set::{
        NfDataType, NfObjectType, NfSetAttribute, NfSetConcat,
        NfSetDescription, NfSetField, NfSetFlags, NfSetMessage, NfSetPolicy,
    },
    set_element::{
        NfSetElementAttribute, NfSetElementFlags, NfSetElementList,
        NfSetElementMessage,
    },
    table::{NfTableAttribute, NfTableFlags, NfTableMessage},
    trace::{NfTraceAttribute, NfTraceMessage, NfTraceType},
};
