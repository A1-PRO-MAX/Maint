//! Centralized `#![no_std]` + `alloc` string vocabulary, domain-separation tags,
//! redaction placeholders, and bounded log-line formatting primitives (SSOT).
//!
//! Eliminates scattered magic string literals, duplicated error/tier/outcome labels,
//! and ad-hoc hex formatting loops across `maint-*` and `os-svc-*` crates.

use alloc::string::String;

// ── Cryptographic & Ledger Domain-Separation Tags ────────────────────────────────────────────────

/// Canonical 64-zero genesis hash anchoring the first decision receipt in a fresh ledger.
pub const GENESIS_HASH_64: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain-separation prefix for SHA-256 governance profile fingerprints (v4).
pub const DOM_TAG_GOV_PROFILE_V4: &[u8] = b"MGVP4\0";

/// Domain-separation prefix for SHA-256 governance decision receipts (v4).
pub const DOM_TAG_GOV_RECEIPT_V4: &[u8] = b"MGVR4\0";

/// Domain-separation 8-byte tag for fixed-ring single-block Davies-Meyer numeric receipts (v4).
pub const DOM_TAG_GOV_NUMERIC_V4: &[u8; 8] = b"MGNR4\0\0\0";

/// Domain-separation prefix for tenant-isolated governance idempotency keys (v4).
pub const DOM_TAG_IDEMP_KEY_V4: &[u8] = b"MGIK4\0";

/// ASCII unit-separator byte slice separating canonical hash fields.
pub const DOM_TAG_FIELD_SEP: &[u8] = b"\x1f";

// ── Governance Outcomes, Reasons, Principals & Operation Prefixes ────────────────────────────────

pub const OUTCOME_ALLOW: &str = "ALLOW";
pub const OUTCOME_DENY: &str = "DENY";

pub const REASON_PDP_AUTHORIZED: &str = "pdp_authorized";
pub const REASON_PDP_AUTHORIZED_PLAN_ONLY: &str = "pdp_authorized_plan_only";
pub const REASON_BATCH_AUTHORIZED: &str = "pdp_batch_authorized";
pub const REASON_FAIL_CLOSED_KLEENE_DENY: &str = "fail-closed Kleene deny";
pub const REASON_LEDGER_FAULT_INJECTED: &str = "memory governance ledger fault injected";

pub const GOV_URI_SCHEME_PATH: &str = "maint-path://";
pub const RULE_SEVERITY_ERROR: &str = "ERROR";
pub const RULE_SEVERITY_WARN: &str = "WARN";

pub const PRINCIPAL_KERNEL_DEFAULT: &str = "kernel-default";
pub const PRINCIPAL_MAINT_OPS: &str = "maint-ops";

pub const PRINCIPAL_TAG_HUMAN_CLI: &str = "human_cli";
pub const PRINCIPAL_TAG_AI_AGENT_MCP: &str = "ai_agent_mcp";
pub const PRINCIPAL_TAG_DAEMON_USER: &str = "daemon_user";
pub const PRINCIPAL_TAG_DAEMON_SYS: &str = "daemon_sys";
pub const PRINCIPAL_TAG_KERNEL_SERVICE: &str = "kernel_service";

pub const URI_KERN_VFS_BOOT: &str = "kern.vfs://boot";
pub const URI_KERN_VFS_SYSTEM: &str = "kern.vfs://system";
pub const URI_KERN_VFS_CREDENTIALS: &str = "kern.vfs://credentials";
pub const URI_KERN_VFS_WORKSPACE: &str = "kern.vfs://workspace";
pub const URI_KERN_VFS_CACHE: &str = "kern.vfs://cache";
pub const URI_KERN_VFS_TMP: &str = "kern.vfs://tmp";
pub const URI_KERN_VFS_ETC: &str = "kern.vfs://etc";
pub const URI_KERN_VFS_VAR_TMP: &str = "kern.vfs://var/tmp";
pub const URI_KERN_GOV_ROOT: &str = "kern.gov://";
pub const URI_KERN_GOV_CAP: &str = "kern.gov://cap";
pub const URI_KERN_GOV_POLICY: &str = "kern.gov://policy";
pub const URI_KERN_GOV_POLICY_CTL: &str = "kern.gov://policy/ctl";
pub const URI_KERN_MM: &str = "kern://mm";
pub const URI_KERN_IOMMU: &str = "kern://iommu";
pub const URI_MAINT_HOME_CONFIG: &str = "maint://home/config";
pub const URI_MAINT_QUARANTINE: &str = "maint://quarantine";
pub const URI_MAINT_OBSERVE_ROOT: &str = "maint.observe://";

pub const DOMAIN_KERN_VFS: &str = "kern.vfs";
pub const DOMAIN_KERN_GOV: &str = "kern.gov";
pub const DOMAIN_MAINT_OBSERVE: &str = "maint.observe";

pub const GOV_CODE_EMPTY_PROTECTED_PREFIX: &str = "GOV_EMPTY_PROTECTED_PREFIX";
pub const GOV_CODE_DUPLICATE_PROTECTED_PREFIX: &str = "GOV_DUPLICATE_PROTECTED_PREFIX";
pub const GOV_CODE_THRESHOLD_INVERSION: &str = "GOV_THRESHOLD_INVERSION";
pub const GOV_CODE_WATERMARK_INVERSION: &str = "GOV_WATERMARK_INVERSION";
pub const GOV_CODE_AUTOGC_SHADOWED_BY_PROTECTED: &str = "GOV_AUTOGC_SHADOWED_BY_PROTECTED";
pub const GOV_CODE_EMPTY_RULE_ID: &str = "GOV_EMPTY_RULE_ID";
pub const GOV_CODE_DUPLICATE_RULE_ID: &str = "GOV_DUPLICATE_RULE_ID";
pub const GOV_CODE_NON_FINITE_THRESHOLD: &str = "GOV_NON_FINITE_THRESHOLD";

pub const OP_PREFIX_OPS: &str = "ops";
pub const OP_PREFIX_GOV: &str = "gov";
pub const OP_PREFIX_ERR: &str = "err";
pub const GOV_CANCEL_STAGE_PDP: &str = "governance-pdp";

// ── Action Tier, Rule Tier & Severity Strings ────────────────────────────────────────────────────

pub const TIER_T0_READONLY: &str = "T0_READONLY";
pub const TIER_T1_USER_AUTO_SAFE: &str = "T1_USER_AUTO_SAFE";
pub const TIER_T2_USER_APPROVAL_GATED: &str = "T2_USER_APPROVAL_GATED";
pub const TIER_T3_ELEVATED_BATCH: &str = "T3_ELEVATED_BATCH";

pub const TIER_SHORT_T0: &str = "T0";
pub const TIER_SHORT_T1: &str = "T1";
pub const TIER_SHORT_T2: &str = "T2";

pub const RULE_TIER_T0_REPORT: &str = "T0_REPORT";
pub const RULE_TIER_T1_USER_AUTO_SAFE: &str = "T1_USER_AUTO_SAFE";
pub const RULE_TIER_T2_CONFIRM: &str = "T2_CONFIRM";
pub const RULE_TIER_T3_ELEVATED: &str = "T3_ELEVATED";

pub const SEVERITY_S0_INFO: &str = "S0_INFO";
pub const SEVERITY_S1_LOW: &str = "S1_LOW";
pub const SEVERITY_S2_MEDIUM: &str = "S2_MEDIUM";
pub const SEVERITY_S3_HIGH: &str = "S3_HIGH";
pub const SEVERITY_S4_CRITICAL: &str = "S4_CRITICAL";

// ── Canonical Semantic Exit Codes & Machine Error Codes ──────────────────────────────────────────

pub const EXIT_CODE_OK: i32 = 0;
pub const EXIT_CODE_RUNTIME_ERROR: i32 = 1;
pub const EXIT_CODE_ATTENTION: i32 = 10;
pub const EXIT_CODE_CRITICAL_OR_AUTH: i32 = 20;
pub const EXIT_CODE_INVALID_ARGS: i32 = 30;
pub const EXIT_CODE_CANCELLED: i32 = 130;

pub const ERROR_CODE_IO: &str = "E_IO";
pub const ERROR_CODE_JSON: &str = "E_JSON";
pub const ERROR_CODE_REGEX: &str = "E_REGEX";
pub const ERROR_CODE_WIN32: &str = "E_WIN32";
pub const ERROR_CODE_REQUIRES_ADMIN: &str = "E_REQUIRES_ADMIN";
pub const ERROR_CODE_PROTECTED_PATH: &str = "E_PROTECTED_PATH";
pub const ERROR_CODE_INVALID_CONFIG: &str = "E_INVALID_CONFIG";
pub const ERROR_CODE_EXTERNAL_CMD: &str = "E_EXTERNAL_CMD";
pub const ERROR_CODE_DATABASE: &str = "E_DATABASE";
pub const ERROR_CODE_LOCK_TIMEOUT: &str = "E_LOCK_TIMEOUT";
pub const ERROR_CODE_CANCELLED: &str = "E_CANCELLED";
pub const ERROR_CODE_NOT_EXPOSED: &str = "E_NOT_EXPOSED";
pub const ERROR_CODE_METHOD_NOT_EXPOSED: &str = "E_METHOD_NOT_EXPOSED";
pub const ERROR_CODE_APPROVAL_REQUIRED: &str = "E_APPROVAL_REQUIRED";
pub const ERROR_CODE_GOVERNANCE_DENIED: &str = "E_GOVERNANCE_DENIED";
pub const ERROR_CODE_VERDICT_FAILED: &str = "E_VERDICT_FAILED";

pub const ERROR_CODE_RUNTIME: &str = "E_RUNTIME";
pub const ERROR_CODE_INVALID_ARGS: &str = "E_INVALID_ARGS";
pub const ERROR_CODE_RPC_PARSE: &str = "E_RPC_PARSE";
pub const ERROR_CODE_RPC_INVALID_REQUEST: &str = "E_RPC_INVALID_REQUEST";
pub const ERROR_CODE_RPC_METHOD_NOT_FOUND: &str = "E_RPC_METHOD_NOT_FOUND";
pub const ERROR_CODE_RESOURCE_NOT_FOUND: &str = "E_RESOURCE_NOT_FOUND";
pub const ERROR_CODE_RPC_INTERNAL: &str = "E_RPC_INTERNAL";

// ── Redaction Placeholders & Safe Log Formatting Helpers ─────────────────────────────────────────

pub const REDACTED_LABEL: &str = "<redacted>";
pub const REDACTED_MASK: &str = "***";
pub const REDACTED_PRIVATE_KEY: &str = "[REDACTED_PRIVATE_KEY]";
pub const REDACTED_URL_CREDS: &str = "://***@";
pub const REDACTED_SK_PREFIX: &str = "sk-***";
pub const REDACTED_AIZA_PREFIX: &str = "AIza***";
pub const REDACTED_GH_PREFIX: &str = "gh_***";
pub const REDACTED_JWT_PREFIX: &str = "eyJ***";
pub const EMPTY_JSON_OBJECT: &str = "{}";

/// Static `(key, value)` string registry entry for zero-allocation lookup tables.
pub type StaticStrPair = (&'static str, &'static str);

/// Lookup a static entry from a centralized `(key, value)` table.
#[inline]
#[must_use]
pub fn lookup_static_str(table: &[StaticStrPair], key: &str) -> Option<&'static str> {
    table.iter().find(|&&(k, _)| k == key).map(|&(_, v)| v)
}

/// Encode a 32-byte digest into a 64-character lowercase hexadecimal `String` (single allocation, zero `fmt`).
#[must_use]
pub fn format_hex_lower_32(digest: &[u8; 32]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    for (i, &b) in digest.iter().enumerate() {
        buf[i * 2] = HEX_LOWER[(b >> 4) as usize];
        buf[i * 2 + 1] = HEX_LOWER[(b & 0x0F) as usize];
    }
    let mut out = String::with_capacity(64);
    if let Ok(s) = core::str::from_utf8(&buf) {
        out.push_str(s);
    }
    out
}

/// Append a bounded single-line log string (`\r`/`\n`/`\0` flattened to spaces) onto `out`
/// without splitting multi-byte UTF-8 scalar boundaries.
pub fn push_bounded_single_line(raw: &str, out: &mut String, max_bytes: usize) {
    if max_bytes == 0 || raw.is_empty() {
        return;
    }
    let mut cut = raw.len().min(max_bytes);
    while cut > 0 && !raw.is_char_boundary(cut) {
        cut -= 1;
    }
    for ch in raw[..cut].chars() {
        match ch {
            '\r' | '\n' | '\0' => out.push(' '),
            c => out.push(c),
        }
    }
}
