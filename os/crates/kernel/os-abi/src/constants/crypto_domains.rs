//! Centralized cryptographic domain-separation tags and rescue protocol byte labels.
//!
//! Single source of truth for every `domain_hash`, `fast_summary16`, and rescue authentication
//! tag across Ring 0 and Ring 1 (zero scattered inline byte-string literals).

pub const ABI_DOM_POLICY_V2: &[u8] = b"RING0_POLICY_V2";
pub const ABI_DOM_URI_V2: &[u8] = b"RING0_URI_V2";
pub const ABI_DOM_ACTION_V1: &[u8] = b"R0ACT1";
pub const ABI_DOM_ARGS_V1: &[u8] = b"R0ARGS1";
pub const ABI_DOM_INTENT_V1: &[u8] = b"R0INTENT1";
pub const ABI_DOM_ARG_LN: &[u8; 8] = b"R0ARG-LN";
pub const ABI_DOM_URI_LN: &[u8; 8] = b"R0URI-LN";
pub const ABI_DOM_ARG_T0: &[u8; 8] = b"R0ARG-T0";
pub const ABI_DOM_URI_T0: &[u8; 8] = b"R0URI-T0";
pub const ABI_DOM_FAULT_DETAIL: &[u8; 8] = b"R0FAULT!";
pub const ABI_DOM_AUDIT_KEY1: &[u8] = b"R0AUDIT-KEY1";
pub const ABI_DOM_BOOT_GEN1: &[u8] = b"R0BOOT-GEN1";
pub const ABI_DOM_RESCUE_AUTH1: &[u8] = b"R0RESCUE-AUTH1";
pub const ABI_DOM_IDL_CONTRACT_V2: &[u8] = b"R0IDL-CONTRACT-V2";
pub const ABI_DOM_RING1_OP_IR_V1: &[u8; 17] = b"OS-RING1-OP-IR-V1";
pub const ABI_DOM_RING1_URI_V2: &[u8; 9] = b"OS-URI-V2";
pub const ABI_DOM_RING1_NONCE_V2: &[u8; 17] = b"OS-RING1-NONCE-V2";
pub const ABI_DOM_RING1_ARGS_V2: &[u8; 10] = b"OS-ARGS-V2";
pub const ABI_DOM_RING1_PROFILE_V2: &[u8; 13] = b"OS-PROFILE-V2";
pub const ABI_DOM_SIDECAR_SEM_V1: &[u8; 17] = b"OS-SIDECAR-SEM-V1";
pub const ABI_DOM_STORAGE_MOUNT_PLAN_V1: &[u8; 24] = b"OS-STORAGE-MOUNT-PLAN-V1";
pub const SVC_TAG_RESCUE_AUTH_OK: &[u8] = b"AUTH_OK";
pub const ABI_REDACTED_DEBUG_LABEL: &str = "<redacted>";
