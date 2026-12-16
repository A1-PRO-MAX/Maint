//! Strict JSON <-> `StaticPolicyDescV2` conversion with deny-unknown-key semantics.

use alloc::string::String;
use alloc::vec::Vec;

use maint_ring0_abi::constants::{
    RING0_MAX_BUDGET_DEPTH, RING0_MAX_DELEGATION_DEPTH, RING0_MAX_POLICY_BINDINGS,
    RING0_MAX_POLICY_CEILINGS, RING0_MAX_POLICY_PREFIXES, RING0_POLICY_ID_BYTES,
    RING0_PRINCIPAL_AI_AGENT_MCP, RING0_PRINCIPAL_DAEMON_SYS, RING0_PRINCIPAL_DAEMON_USER,
    RING0_PRINCIPAL_HUMAN_CLI, RING0_PRINCIPAL_KERNEL_SERVICE, RING0_TIER_MAX,
};
use maint_ring0_abi::error::KernelErrorCode;
use maint_ring0_abi::policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
use maint_ring0_abi::policy_desc::StaticPolicyDescV2;
use maint_ring0_abi::uri::CanonicalUriV2;

use crate::error::ProtoError;
use crate::json::JsonValue;
use crate::payload::hex_encode;

/// Map canonical JSON principal kind token to the ABI byte.
pub fn principal_kind_from_token(token: &str) -> Result<u8, ProtoError> {
    match token {
        "human_cli" => Ok(RING0_PRINCIPAL_HUMAN_CLI),
        "ai_agent_mcp" => Ok(RING0_PRINCIPAL_AI_AGENT_MCP),
        "daemon_user" => Ok(RING0_PRINCIPAL_DAEMON_USER),
        "daemon_sys" => Ok(RING0_PRINCIPAL_DAEMON_SYS),
        "kernel_service" => Ok(RING0_PRINCIPAL_KERNEL_SERVICE),
        _ => Err(ProtoError::JsonOutOfRange("principal kind")),
    }
}

/// Map the ABI principal kind byte back to its stable JSON token.
#[must_use]
pub const fn principal_kind_to_token(kind: u8) -> &'static str {
    match kind {
        RING0_PRINCIPAL_HUMAN_CLI => "human_cli",
        RING0_PRINCIPAL_AI_AGENT_MCP => "ai_agent_mcp",
        RING0_PRINCIPAL_DAEMON_USER => "daemon_user",
        RING0_PRINCIPAL_DAEMON_SYS => "daemon_sys",
        RING0_PRINCIPAL_KERNEL_SERVICE => "kernel_service",
        _ => "unknown",
    }
}

fn parse_tier(value: &JsonValue) -> Result<u8, ProtoError> {
    if let Some(n) = value.as_u64() {
        if n > u64::from(RING0_TIER_MAX) {
            return Err(ProtoError::JsonOutOfRange("maxTier"));
        }
        return Ok(n as u8);
    }
    match value.as_str() {
        Some("t0_read_only") => Ok(0),
        Some("t1_reversible") => Ok(1),
        Some("t2_elevated") => Ok(2),
        _ => Err(ProtoError::JsonOutOfRange("maxTier")),
    }
}

fn parse_uri_prefix(
    value: &JsonValue,
    field: &'static str,
) -> Result<StaticUriPrefixV2, ProtoError> {
    let raw = value.as_str().ok_or(ProtoError::JsonTypeMismatch(field))?;
    let canonical = CanonicalUriV2::from_raw(raw).map_err(ProtoError::Kernel)?;
    StaticUriPrefixV2::from_canonical(&canonical).map_err(ProtoError::Kernel)
}

fn parse_bool_flag(value: &JsonValue, field: &'static str) -> Result<u8, ProtoError> {
    match value.as_bool() {
        Some(true) => Ok(1),
        Some(false) => Ok(0),
        None => Err(ProtoError::JsonTypeMismatch(field)),
    }
}

fn parse_ceiling(value: &JsonValue) -> Result<PrincipalCeilingV2, ProtoError> {
    value.reject_unknown_keys(&[
        "kind",
        "maxTier",
        "requireElicitationForT2",
        "allowSubprocesses",
        "maxTargets",
        "maxBytes",
        "maxDeletes",
        "maxSubprocesses",
    ])?;
    let kind = principal_kind_from_token(
        value
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or(ProtoError::JsonMissingField("kind"))?,
    )?;
    let max_tier = parse_tier(
        value
            .get("maxTier")
            .ok_or(ProtoError::JsonMissingField("maxTier"))?,
    )?;
    let require_elicitation_for_t2 = parse_bool_flag(
        value
            .get("requireElicitationForT2")
            .ok_or(ProtoError::JsonMissingField("requireElicitationForT2"))?,
        "requireElicitationForT2",
    )?;
    let allow_subprocesses = parse_bool_flag(
        value
            .get("allowSubprocesses")
            .ok_or(ProtoError::JsonMissingField("allowSubprocesses"))?,
        "allowSubprocesses",
    )?;
    if allow_subprocesses != 0 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::PermissionDenied));
    }
    let max_targets = value
        .get("maxTargets")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxTargets"))?;
    let max_bytes = value
        .get("maxBytes")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxBytes"))?;
    let max_deletes = value
        .get("maxDeletes")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxDeletes"))?;
    let max_subprocesses_u64 = value
        .get("maxSubprocesses")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("maxSubprocesses"))?;
    if max_subprocesses_u64 != 0 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::PermissionDenied));
    }
    if max_targets == 0 || max_bytes == 0 || max_targets > (1 << 20) || max_bytes > (1 << 40) {
        return Err(ProtoError::JsonOutOfRange("ceiling budget"));
    }
    Ok(PrincipalCeilingV2 {
        kind,
        max_tier,
        require_elicitation_for_t2,
        allow_subprocesses: 0,
        max_targets,
        max_bytes,
        max_deletes,
        max_subprocesses: 0,
        reserved: 0,
    })
}

fn parse_binding(value: &JsonValue) -> Result<StaticNamespaceBindingV2, ProtoError> {
    value.reject_unknown_keys(&["mountPrefix", "providerScheme", "targetRoot", "readOnly"])?;
    let mount_prefix = parse_uri_prefix(
        value
            .get("mountPrefix")
            .ok_or(ProtoError::JsonMissingField("mountPrefix"))?,
        "mountPrefix",
    )?;
    let provider_scheme = parse_uri_prefix(
        value
            .get("providerScheme")
            .ok_or(ProtoError::JsonMissingField("providerScheme"))?,
        "providerScheme",
    )?;
    let target_root = parse_uri_prefix(
        value
            .get("targetRoot")
            .ok_or(ProtoError::JsonMissingField("targetRoot"))?,
        "targetRoot",
    )?;
    let read_only = parse_bool_flag(
        value
            .get("readOnly")
            .ok_or(ProtoError::JsonMissingField("readOnly"))?,
        "readOnly",
    )?;
    Ok(StaticNamespaceBindingV2 {
        mount_prefix,
        provider_scheme,
        target_root,
        read_only,
        flags: 0,
        reserved: 0,
    })
}

/// Strictly parse a policy JSON document into a sealed + validated `StaticPolicyDescV2`.
pub fn static_policy_from_json(value: &JsonValue) -> Result<StaticPolicyDescV2, ProtoError> {
    value.reject_unknown_keys(&[
        "schemaVersion",
        "profileId",
        "defaultPermitTtlSecs",
        "maxDelegationDepth",
        "maxBudgetDepth",
        "enforceZeroPty",
        "failClosedLedger",
        "protectedUriPrefixes",
        "allowedMutationUriPrefixes",
        "ceilings",
        "namespaceBindings",
    ])?;
    let schema_version = value
        .get("schemaVersion")
        .and_then(JsonValue::as_u64)
        .ok_or(ProtoError::JsonMissingField("schemaVersion"))?;
    let schema_version =
        u32::try_from(schema_version).map_err(|_| ProtoError::JsonOutOfRange("schemaVersion"))?;
    let profile_id = value
        .get("profileId")
        .and_then(JsonValue::as_str)
        .ok_or(ProtoError::JsonMissingField("profileId"))?;
    if schema_version != maint_ring0_abi::constants::RING0_POLICY_SCHEMA_VERSION {
        return Err(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy));
    }
    if profile_id.is_empty() || profile_id.len() > RING0_POLICY_ID_BYTES {
        return Err(ProtoError::JsonOutOfRange("profileId"));
    }
    let default_permit_ttl_secs = value
        .get("defaultPermitTtlSecs")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or(ProtoError::JsonMissingField("defaultPermitTtlSecs"))?;
    let max_delegation_depth = value
        .get("maxDelegationDepth")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v > 0 && *v <= RING0_MAX_DELEGATION_DEPTH)
        .ok_or(ProtoError::JsonOutOfRange("maxDelegationDepth"))?;
    let max_budget_depth = value
        .get("maxBudgetDepth")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|v| *v <= RING0_MAX_BUDGET_DEPTH)
        .ok_or(ProtoError::JsonOutOfRange("maxBudgetDepth"))?;
    let enforce_zero_pty = parse_bool_flag(
        value
            .get("enforceZeroPty")
            .ok_or(ProtoError::JsonMissingField("enforceZeroPty"))?,
        "enforceZeroPty",
    )?;
    let fail_closed_ledger = parse_bool_flag(
        value
            .get("failClosedLedger")
            .ok_or(ProtoError::JsonMissingField("failClosedLedger"))?,
        "failClosedLedger",
    )?;
    if enforce_zero_pty != 1 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy));
    }
    if fail_closed_ledger != 1 {
        return Err(ProtoError::PolicyReject(KernelErrorCode::InvalidPolicy));
    }

    let protected = value
        .get("protectedUriPrefixes")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("protectedUriPrefixes"))?;
    if protected.is_empty() || protected.len() > RING0_MAX_POLICY_PREFIXES {
        return Err(ProtoError::JsonOutOfRange("protectedUriPrefixes"));
    }
    let allowed = value
        .get("allowedMutationUriPrefixes")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("allowedMutationUriPrefixes"))?;
    if allowed.len() > RING0_MAX_POLICY_PREFIXES {
        return Err(ProtoError::JsonOutOfRange("allowedMutationUriPrefixes"));
    }
    let ceilings = value
        .get("ceilings")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("ceilings"))?;
    if ceilings.is_empty() || ceilings.len() > RING0_MAX_POLICY_CEILINGS {
        return Err(ProtoError::JsonOutOfRange("ceilings"));
    }
    let bindings = value
        .get("namespaceBindings")
        .and_then(JsonValue::as_array)
        .ok_or(ProtoError::JsonMissingField("namespaceBindings"))?;
    if bindings.len() > RING0_MAX_POLICY_BINDINGS {
        return Err(ProtoError::JsonOutOfRange("namespaceBindings"));
    }

    let mut desc = StaticPolicyDescV2::zeroed();
    desc.schema_version = schema_version;
    desc.default_permit_ttl_secs = default_permit_ttl_secs;
    desc.max_delegation_depth = max_delegation_depth;
    desc.max_budget_depth = max_budget_depth;
    desc.enforce_zero_pty = enforce_zero_pty;
    desc.fail_closed_ledger = fail_closed_ledger;
    desc.profile_id[..profile_id.len()].copy_from_slice(profile_id.as_bytes());
    desc.profile_id_len = profile_id.len() as u16;
    desc.protected_count = protected.len() as u16;
    for (idx, item) in protected.iter().enumerate() {
        desc.protected_uri_prefixes[idx] = parse_uri_prefix(item, "protectedUriPrefixes")?;
    }
    desc.allowed_count = allowed.len() as u16;
    for (idx, item) in allowed.iter().enumerate() {
        desc.allowed_mutation_prefixes[idx] = parse_uri_prefix(item, "allowedMutationUriPrefixes")?;
    }
    desc.ceiling_count = ceilings.len() as u16;
    for (idx, item) in ceilings.iter().enumerate() {
        desc.ceilings[idx] = parse_ceiling(item)?;
    }
    desc.binding_count = bindings.len() as u16;
    for (idx, item) in bindings.iter().enumerate() {
        desc.bindings[idx] = parse_binding(item)?;
    }
    desc.seal();
    desc.validate().map_err(ProtoError::PolicyReject)?;
    // Required agent ceiling coverage (missing kinds fail closed in kernel).
    let has_agent = desc
        .ceilings
        .iter()
        .take(usize::from(
            desc.ceiling_count.min(RING0_MAX_POLICY_CEILINGS as u16),
        ))
        .any(|c| c.kind == RING0_PRINCIPAL_AI_AGENT_MCP);
    if !has_agent {
        return Err(ProtoError::PolicyReject(KernelErrorCode::PrincipalDenied));
    }
    Ok(desc)
}

/// Convert a validated `StaticPolicyDescV2` into strict JSON (round-trip canonical form).
pub fn static_policy_to_json(desc: &StaticPolicyDescV2) -> Result<JsonValue, ProtoError> {
    desc.validate().map_err(ProtoError::PolicyReject)?;
    let id_len = usize::from(desc.profile_id_len.min(RING0_POLICY_ID_BYTES as u16));
    let id_slice = desc
        .profile_id
        .get(..id_len)
        .ok_or(ProtoError::JsonOutOfRange("profileId"))?;
    let profile_id =
        core::str::from_utf8(id_slice).map_err(|_| ProtoError::JsonOutOfRange("profileId utf8"))?;

    let mut protected: Vec<JsonValue> = Vec::new();
    for entry in desc.protected_uri_prefixes.iter().take(usize::from(
        desc.protected_count.min(RING0_MAX_POLICY_PREFIXES as u16),
    )) {
        let raw = core::str::from_utf8(entry.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("prefix utf8"))?;
        protected.push(JsonValue::string(raw));
    }
    let mut allowed: Vec<JsonValue> = Vec::new();
    for entry in desc.allowed_mutation_prefixes.iter().take(usize::from(
        desc.allowed_count.min(RING0_MAX_POLICY_PREFIXES as u16),
    )) {
        let raw = core::str::from_utf8(entry.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("prefix utf8"))?;
        allowed.push(JsonValue::string(raw));
    }
    let mut ceilings: Vec<JsonValue> = Vec::new();
    for c in desc.ceilings.iter().take(usize::from(
        desc.ceiling_count.min(RING0_MAX_POLICY_CEILINGS as u16),
    )) {
        ceilings.push(JsonValue::object(alloc::vec![
            ("kind", JsonValue::string(principal_kind_to_token(c.kind))),
            ("maxTier", JsonValue::u64(u64::from(c.max_tier))),
            (
                "requireElicitationForT2",
                JsonValue::Bool(c.require_elicitation_for_t2 != 0),
            ),
            (
                "allowSubprocesses",
                JsonValue::Bool(c.allow_subprocesses != 0),
            ),
            ("maxTargets", JsonValue::u64(c.max_targets)),
            ("maxBytes", JsonValue::u64(c.max_bytes)),
            ("maxDeletes", JsonValue::u64(c.max_deletes)),
            (
                "maxSubprocesses",
                JsonValue::u64(u64::from(c.max_subprocesses))
            ),
        ]));
    }
    let mut bindings: Vec<JsonValue> = Vec::new();
    for b in desc.bindings.iter().take(usize::from(
        desc.binding_count.min(RING0_MAX_POLICY_BINDINGS as u16),
    )) {
        let mount = core::str::from_utf8(b.mount_prefix.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("binding utf8"))?;
        let scheme = core::str::from_utf8(b.provider_scheme.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("binding utf8"))?;
        let root = core::str::from_utf8(b.target_root.as_bytes())
            .map_err(|_| ProtoError::JsonOutOfRange("binding utf8"))?;
        bindings.push(JsonValue::object(alloc::vec![
            ("mountPrefix", JsonValue::string(mount)),
            ("providerScheme", JsonValue::string(scheme)),
            ("targetRoot", JsonValue::string(root)),
            ("readOnly", JsonValue::Bool(b.read_only != 0)),
        ]));
    }
    let mut entries: Vec<(&str, JsonValue)> = alloc::vec![
        (
            "schemaVersion",
            JsonValue::u64(u64::from(desc.schema_version))
        ),
        ("profileId", JsonValue::string(profile_id)),
        (
            "defaultPermitTtlSecs",
            JsonValue::u64(u64::from(desc.default_permit_ttl_secs)),
        ),
        (
            "maxDelegationDepth",
            JsonValue::u64(u64::from(desc.max_delegation_depth)),
        ),
        (
            "maxBudgetDepth",
            JsonValue::u64(u64::from(desc.max_budget_depth))
        ),
        (
            "enforceZeroPty",
            JsonValue::Bool(desc.enforce_zero_pty != 0)
        ),
        (
            "failClosedLedger",
            JsonValue::Bool(desc.fail_closed_ledger != 0)
        ),
        ("protectedUriPrefixes", JsonValue::Array(protected)),
        ("allowedMutationUriPrefixes", JsonValue::Array(allowed)),
        ("ceilings", JsonValue::Array(ceilings)),
        ("namespaceBindings", JsonValue::Array(bindings)),
    ];
    let mut pairs: Vec<(String, JsonValue)> = Vec::new();
    while let Some((k, v)) = entries.pop() {
        pairs.push((String::from(k), v));
    }
    pairs.reverse();
    let _ = hex_encode(&desc.policy_sha256);
    Ok(JsonValue::Object(pairs))
}
