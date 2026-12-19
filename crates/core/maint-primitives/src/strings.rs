//! Centralized `#![no_std]` + `alloc` string vocabulary, canonical v5 governance enums,
//! domain-separation tags, redaction placeholders, and `HEX_PAIRS` lookup formatting (SSOT).

use alloc::string::String;
use core::str::FromStr;
use serde::{Deserialize, Serialize};

// ── Pure-Safe Lookup Table Hex Encoder (Zero Unsafe, Zero `from_utf8`) ──────────────────────────

#[rustfmt::skip]
pub const HEX_PAIRS: [&str; 256] = [
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "0a", "0b", "0c", "0d", "0e", "0f",
    "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "1a", "1b", "1c", "1d", "1e", "1f",
    "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "2a", "2b", "2c", "2d", "2e", "2f",
    "30", "31", "32", "33", "34", "35", "36", "37", "38", "39", "3a", "3b", "3c", "3d", "3e", "3f",
    "40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "4a", "4b", "4c", "4d", "4e", "4f",
    "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "5a", "5b", "5c", "5d", "5e", "5f",
    "60", "61", "62", "63", "64", "65", "66", "67", "68", "69", "6a", "6b", "6c", "6d", "6e", "6f",
    "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "7a", "7b", "7c", "7d", "7e", "7f",
    "80", "81", "82", "83", "84", "85", "86", "87", "88", "89", "8a", "8b", "8c", "8d", "8e", "8f",
    "90", "91", "92", "93", "94", "95", "96", "97", "98", "99", "9a", "9b", "9c", "9d", "9e", "9f",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "aa", "ab", "ac", "ad", "ae", "af",
    "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "ba", "bb", "bc", "bd", "be", "bf",
    "c0", "c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9", "ca", "cb", "cc", "cd", "ce", "cf",
    "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "da", "db", "dc", "dd", "de", "df",
    "e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8", "e9", "ea", "eb", "ec", "ed", "ee", "ef",
    "f0", "f1", "f2", "f3", "f4", "f5", "f6", "f7", "f8", "f9", "fa", "fb", "fc", "fd", "fe", "ff",
];

/// Append lowercase hexadecimal digits for `bytes` onto `out` via [`HEX_PAIRS`] (zero `from_utf8`).
#[inline]
pub fn push_hex_lower(bytes: &[u8], out: &mut String) {
    out.reserve(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push_str(HEX_PAIRS[b as usize]);
    }
}

/// Append a 32-byte digest as 64 lowercase hexadecimal chars onto `out` (zero `from_utf8`).
#[inline]
pub fn push_hex_lower_32(digest: &[u8; 32], out: &mut String) {
    push_hex_lower(digest, out);
}

/// Encode arbitrary bytes as a lowercase hexadecimal `String` (single allocation, zero `from_utf8`).
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    push_hex_lower(bytes, &mut out);
    out
}

/// Encode a 32-byte digest into a 64-character lowercase hexadecimal `String` (single allocation, zero `from_utf8`).
#[must_use]
pub fn format_hex_lower_32(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    push_hex_lower_32(digest, &mut out);
    out
}

// ── Canonical v5.0.0 Governance Vocabulary Enums ─────────────────────────────────────────────────

/// Unified execution & exposure access tier (replaces legacy 4-tier `ActionTier` and 3-tier `ExposureTier`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum AccessTier {
    #[default]
    ReadOnly,
    ReversibleLocal,
    ElevatedSystem,
    ElevatedBatch,
}

impl AccessTier {
    pub const ALL: [Self; 4] = [
        Self::ReadOnly,
        Self::ReversibleLocal,
        Self::ElevatedSystem,
        Self::ElevatedBatch,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => ACCESS_TIER_READ_ONLY,
            Self::ReversibleLocal => ACCESS_TIER_REVERSIBLE_LOCAL,
            Self::ElevatedSystem => ACCESS_TIER_ELEVATED_SYSTEM,
            Self::ElevatedBatch => ACCESS_TIER_ELEVATED_BATCH,
        }
    }

    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly)
    }

    #[must_use]
    pub const fn is_mutating(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    #[must_use]
    pub const fn is_elevated(self) -> bool {
        matches!(self, Self::ElevatedSystem | Self::ElevatedBatch)
    }
}

impl FromStr for AccessTier {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            ACCESS_TIER_READ_ONLY => Ok(Self::ReadOnly),
            ACCESS_TIER_REVERSIBLE_LOCAL => Ok(Self::ReversibleLocal),
            ACCESS_TIER_ELEVATED_SYSTEM => Ok(Self::ElevatedSystem),
            ACCESS_TIER_ELEVATED_BATCH => Ok(Self::ElevatedBatch),
            _ => Err(()),
        }
    }
}

/// Canonical finding & telemetry severity enum (replaces legacy `S0..S4`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 5] = [
        Self::Info,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Critical,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => SEVERITY_INFO,
            Self::Low => SEVERITY_LOW,
            Self::Medium => SEVERITY_MEDIUM,
            Self::High => SEVERITY_HIGH,
            Self::Critical => SEVERITY_CRITICAL,
        }
    }
}

impl FromStr for Severity {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            SEVERITY_INFO => Ok(Self::Info),
            SEVERITY_LOW => Ok(Self::Low),
            SEVERITY_MEDIUM => Ok(Self::Medium),
            SEVERITY_HIGH => Ok(Self::High),
            SEVERITY_CRITICAL => Ok(Self::Critical),
            _ => Err(()),
        }
    }
}

/// Canonical remediation approval policy mode (replaces legacy `ByR1`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    #[default]
    PolicyRule,
    ExplicitApprove,
}

impl ApprovalMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyRule => "policy_rule",
            Self::ExplicitApprove => "explicit_approve",
        }
    }
}

impl FromStr for ApprovalMode {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "policy_rule" => Ok(Self::PolicyRule),
            "explicit_approve" => Ok(Self::ExplicitApprove),
            _ => Err(()),
        }
    }
}

// ── Cryptographic & Ledger Domain-Separation Tags ────────────────────────────────────────────────

/// Canonical 64-zero genesis hash anchoring the first decision receipt in a fresh ledger.
pub const GENESIS_HASH_64: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Domain-separation prefix for SHA-256 governance profile fingerprints (v5).
pub const DOM_TAG_GOV_PROFILE_V5: &[u8] = b"MGVP5\0";

/// Domain-separation prefix for SHA-256 governance decision receipts (v5).
pub const DOM_TAG_GOV_RECEIPT_V5: &[u8] = b"MGVR5\0";

/// Domain-separation 8-byte tag for fixed-ring single-block Davies-Meyer numeric receipts (v5).
pub const DOM_TAG_GOV_NUMERIC_V5: &[u8; 8] = b"MGNR5\0\0\0";

/// Domain-separation prefix for tenant-isolated governance idempotency keys (v5).
pub const DOM_TAG_IDEMP_KEY_V5: &[u8] = b"MGIK5\0";

/// ASCII unit-separator byte slice separating canonical hash fields.
pub const DOM_TAG_FIELD_SEP: &[u8] = b"\x1f";

// ── Canonical Governance Preset IDs ──────────────────────────────────────────────────────────────

pub const PRESET_ID_STRICT_NONINTERACTIVE: &str = "strict_noninteractive";
pub const PRESET_ID_AGENT_SANDBOX: &str = "agent_sandbox";
pub const PRESET_ID_HEADLESS_SERVER: &str = "headless_server";
pub const PRESET_ID_MICROKERNEL_MINIMAL: &str = "microkernel_minimal";
pub const PROFILE_ID_FAIL_CLOSED_MINIMAL: &str = "fail_closed_minimal";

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

// ── Access Tier & Severity Strings ───────────────────────────────────────────────────────────────

pub const ACCESS_TIER_READ_ONLY: &str = "read_only";
pub const ACCESS_TIER_REVERSIBLE_LOCAL: &str = "reversible_local";
pub const ACCESS_TIER_ELEVATED_SYSTEM: &str = "elevated_system";
pub const ACCESS_TIER_ELEVATED_BATCH: &str = "elevated_batch";

pub const SEVERITY_INFO: &str = "info";
pub const SEVERITY_LOW: &str = "low";
pub const SEVERITY_MEDIUM: &str = "medium";
pub const SEVERITY_HIGH: &str = "high";
pub const SEVERITY_CRITICAL: &str = "critical";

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
