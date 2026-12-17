//! Centralized cryptographic domain-separation tags and rescue protocol byte labels.
//!
//! Single source of truth for every `domain_hash`, `fast_summary16`, and rescue authentication
//! tag across Ring 0 and Ring 1 (zero scattered inline byte-string literals).

pub const RING0_DOM_POLICY_V2: &[u8] = b"RING0_POLICY_V2";
pub const RING0_DOM_URI_V2: &[u8] = b"RING0_URI_V2";
pub const RING0_DOM_ACTION_V1: &[u8] = b"R0ACT1";
pub const RING0_DOM_ARGS_V1: &[u8] = b"R0ARGS1";
pub const RING0_DOM_INTENT_V1: &[u8] = b"R0INTENT1";
pub const RING0_DOM_ARG_LN: &[u8; 8] = b"R0ARG-LN";
pub const RING0_DOM_URI_LN: &[u8; 8] = b"R0URI-LN";
pub const RING0_DOM_ARG_T0: &[u8; 8] = b"R0ARG-T0";
pub const RING0_DOM_URI_T0: &[u8; 8] = b"R0URI-T0";
pub const RING0_DOM_FAULT_DETAIL: &[u8; 8] = b"R0FAULT!";
pub const RING0_DOM_AUDIT_KEY1: &[u8] = b"R0AUDIT-KEY1";
pub const RING0_DOM_BOOT_GEN1: &[u8] = b"R0BOOT-GEN1";
pub const RING0_DOM_RESCUE_AUTH1: &[u8] = b"R0RESCUE-AUTH1";
pub const RING0_DOM_IDL_CONTRACT_V2: &[u8] = b"R0IDL-CONTRACT-V2";
pub const RING0_TAG_RESCUE_AUTH_OK: &[u8] = b"AUTH_OK";
pub const RING0_REDACTED_DEBUG_LABEL: &str = "<redacted>";
