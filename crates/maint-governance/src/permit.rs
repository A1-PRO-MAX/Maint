//! Compile-time sealed capability token (`GovernancePermit`) & SHA-256 hash-chained decision ledger.

use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::{
    ExecutionContext, ExposurePolicy, ExposureTier, OutPaths, new_op_id, now_iso_utc,
};
use maint_data::RollingStore;
use maint_primitives::{GovernancePolicyDenial, GovernancePolicyPort};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Canonical governance decision ledger file name under `<out_dir>/logs/`.
pub const FILE_GOVERNANCE_DECISIONS_JSONL: &str =
    maint_core::config::catalog::FILE_GOVERNANCE_DECISIONS_JSONL;

/// Canonical 64-zero genesis hash anchoring the first decision receipt in a fresh ledger.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_GOVERNANCE_LEDGER_ROWS: usize = maint_core::config::catalog::MAX_GOVERNANCE_LEDGER_ROWS;
const GOVERNANCE_LEDGER_SLACK: usize = maint_core::config::catalog::GOVERNANCE_LEDGER_SLACK;

/// Resolve `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn governance_decisions_path(out_dir: &Path) -> PathBuf {
    OutPaths::new(out_dir).governance_decisions_jsonl()
}

/// Sealed linear (non-`Clone`) capability token proving a mutation passed [`GovernanceKernel::authorize`].
///
/// The private `_sealed` field prevents forging outside `maint-governance`, while omitting `Clone`
/// prevents replaying a single permit across unrelated mutations.
#[derive(Debug)]
#[must_use = "GovernancePermit MUST be consumed via consume_once() before executing side effects"]
pub struct GovernancePermit {
    decision_id: String,
    op_id: String,
    trace_id: String,
    action_name: String,
    tier: ExposureTier,
    policy_sha256: String,
    issued_utc: String,
    expires_at_epoch_sec: i64,
    authorized_targets: Vec<PathBuf>,
    _sealed: (),
}

/// Receipt proving a [`GovernancePermit`] was consumed once for its authorized action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsumedPermitReceipt {
    pub decision_id: String,
    pub op_id: String,
    pub action_name: String,
    pub consumed_utc: String,
}

impl GovernancePermit {
    #[must_use]
    pub fn decision_id(&self) -> &str {
        &self.decision_id
    }

    #[must_use]
    pub fn op_id(&self) -> &str {
        &self.op_id
    }

    #[must_use]
    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    #[must_use]
    pub fn action_name(&self) -> &str {
        &self.action_name
    }

    #[must_use]
    pub const fn tier(&self) -> ExposureTier {
        self.tier
    }

    #[must_use]
    pub fn policy_sha256(&self) -> &str {
        &self.policy_sha256
    }

    #[must_use]
    pub fn issued_utc(&self) -> &str {
        &self.issued_utc
    }

    #[must_use]
    pub const fn expires_at_epoch_sec(&self) -> i64 {
        self.expires_at_epoch_sec
    }

    #[must_use]
    pub fn is_expired_at(&self, now_epoch_sec: i64) -> bool {
        now_epoch_sec > self.expires_at_epoch_sec
    }

    #[must_use]
    pub fn authorized_targets(&self) -> &[PathBuf] {
        &self.authorized_targets
    }

    /// Consume this linear capability token by value for `expected_action`, rejecting action mismatch or expiry.
    pub fn consume_once(self, expected_action: &str) -> Result<ConsumedPermitReceipt> {
        if self.action_name != expected_action {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit action mismatch: issued for `{}`, attempted `{expected_action}`",
                self.action_name
            )));
        }
        let now = maint_core::platform_ports().clock.now_utc().timestamp();
        if self.is_expired_at(now) {
            return Err(MaintError::InvalidConfig(format!(
                "governance permit `{}` expired before execution",
                self.decision_id
            )));
        }
        Ok(ConsumedPermitReceipt {
            decision_id: self.decision_id,
            op_id: self.op_id,
            action_name: self.action_name,
            consumed_utc: now_iso_utc(),
        })
    }
}

/// Input authorization request submitted to [`GovernanceKernel`].
#[derive(Debug, Clone)]
pub struct GovernanceRequest<'a> {
    pub op_id: &'a str,
    pub action_name: &'a str,
    pub required_tier: ExposureTier,
    pub dry_run: bool,
    pub approve: bool,
    pub target_paths: &'a [PathBuf],
    pub requires_safelist: bool,
    pub requires_delete_tree_guard: bool,
}

/// Immutable SHA-256 hash-chained decision receipt persisted to `governance-decisions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceDecisionReceipt {
    pub schema: u32,
    pub decision_id: String,
    pub ts_utc: String,
    pub op_id: String,
    pub trace_id: String,
    pub action: String,
    pub tier: String,
    pub outcome: String,
    pub reason: String,
    pub policy_sha256: String,
    pub target_count: usize,
    pub prev_hash: String,
    pub receipt_hash: String,
}

fn compute_receipt_hash(r: &GovernanceDecisionReceipt) -> String {
    let mut hasher = Sha256::new();
    hasher.update(r.schema.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(r.decision_id.as_bytes());
    hasher.update(b"|");
    hasher.update(r.ts_utc.as_bytes());
    hasher.update(b"|");
    hasher.update(r.op_id.as_bytes());
    hasher.update(b"|");
    hasher.update(r.trace_id.as_bytes());
    hasher.update(b"|");
    hasher.update(r.action.as_bytes());
    hasher.update(b"|");
    hasher.update(r.tier.as_bytes());
    hasher.update(b"|");
    hasher.update(r.outcome.as_bytes());
    hasher.update(b"|");
    hasher.update(r.reason.as_bytes());
    hasher.update(b"|");
    hasher.update(r.policy_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(r.target_count.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(r.prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut hex_out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex_out, "{b:02x}");
    }
    hex_out
}

fn denial_to_error(denial: GovernancePolicyDenial) -> MaintError {
    match denial {
        GovernancePolicyDenial::SafelistMissing(msg)
        | GovernancePolicyDenial::InvalidPolicy(msg) => MaintError::InvalidConfig(msg),
        GovernancePolicyDenial::ProtectedPath { path } => MaintError::ProtectedPath { path },
    }
}

fn tier_str(tier: ExposureTier) -> &'static str {
    match tier {
        ExposureTier::T0ReadOnly => "T0",
        ExposureTier::T1Reversible => "T1",
        ExposureTier::T2Elevated => "T2",
    }
}

fn append_decision_receipt_at(
    ledger_path: Option<&Path>,
    mut receipt: GovernanceDecisionReceipt,
) -> GovernanceDecisionReceipt {
    let Some(path) = ledger_path else {
        receipt.prev_hash = GENESIS_HASH.to_owned();
        receipt.receipt_hash = compute_receipt_hash(&receipt);
        return receipt;
    };
    let store = RollingStore::<GovernanceDecisionReceipt>::new(path, MAX_GOVERNANCE_LEDGER_ROWS)
        .with_compaction_slack(GOVERNANCE_LEDGER_SLACK);
    let lock_key = store.lock_key();
    let _ = maint_core::platform_ports()
        .lock
        .with_lock(&lock_key, 1500, &mut || {
            let prev = store
                .read_tail(1)
                .into_iter()
                .next()
                .map_or_else(|| GENESIS_HASH.to_owned(), |last| last.receipt_hash);
            receipt.prev_hash = prev;
            receipt.receipt_hash = compute_receipt_hash(&receipt);
            let _ = store.append_capped(&receipt)?;
            Ok(())
        });
    if receipt.receipt_hash.is_empty() {
        receipt.prev_hash = GENESIS_HASH.to_owned();
        receipt.receipt_hash = compute_receipt_hash(&receipt);
    }
    receipt
}

/// Compact approval flags pair (`dry_run`, `approve`) for fail-closed PDP gating.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ApprovalFlags {
    pub dry_run: bool,
    pub approve: bool,
}

/// Pure fail-closed approval predicate enforced by [`GovernanceKernel::authorize_port`]
/// (zero-syscall, zero-allocation so Kani symbolically proves all Boolean/tier combinations).
#[inline]
#[must_use]
pub(crate) const fn check_mutation_approval_gate(
    required_tier: ExposureTier,
    req: ApprovalFlags,
    ctx: ApprovalFlags,
) -> bool {
    matches!(required_tier, ExposureTier::T0ReadOnly)
        || (!req.dry_run && req.approve && !ctx.dry_run && ctx.approve)
}

/// Central Policy Decision Point (PDP) exclusively authorized to mint [`GovernancePermit`].
pub struct GovernanceKernel;

impl GovernanceKernel {
    /// Authorize a mutating operation under an active [`ExecutionContext`] against any
    /// domain-agnostic [`GovernancePolicyPort`], appending a SHA-256 hash-chained receipt.
    pub fn authorize_port(
        ctx: &ExecutionContext<'_>,
        policy: &dyn GovernancePolicyPort,
        ledger_path: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<GovernancePermit> {
        let decision_id = new_op_id("gov");
        let ts_utc = now_iso_utc();
        let policy_sha256 = policy.policy_fingerprint();
        let trace_id = if ctx.trace_id.is_empty() {
            maint_core::current_trace_context()
                .trace_id
                .unwrap_or_else(|| decision_id.clone())
        } else {
            ctx.trace_id.clone()
        };
        let op_id = if req.op_id.trim().is_empty() {
            decision_id.clone()
        } else {
            req.op_id.to_owned()
        };

        let make_receipt = |outcome: &str, reason: String| GovernanceDecisionReceipt {
            schema: 1,
            decision_id: decision_id.clone(),
            ts_utc: ts_utc.clone(),
            op_id: op_id.clone(),
            trace_id: trace_id.clone(),
            action: req.action_name.to_owned(),
            tier: tier_str(req.required_tier).to_owned(),
            outcome: outcome.to_owned(),
            reason,
            policy_sha256: policy_sha256.clone(),
            target_count: req.target_paths.len(),
            prev_hash: String::new(),
            receipt_hash: String::new(),
        };

        if let Err(err) = ctx.check_cancelled("governance-pdp") {
            let _ = append_decision_receipt_at(ledger_path, make_receipt("DENY", err.to_string()));
            return Err(err);
        }

        if let Err(err) = ctx
            .exposure
            .require_tier(req.required_tier, req.action_name)
        {
            let _ = append_decision_receipt_at(ledger_path, make_receipt("DENY", err.to_string()));
            return Err(err);
        }

        // Fail-closed mutation invariant: >= T1 mutations MUST have dry_run=false AND approve=true.
        if !check_mutation_approval_gate(
            req.required_tier,
            ApprovalFlags {
                dry_run: req.dry_run,
                approve: req.approve,
            },
            ApprovalFlags {
                dry_run: ctx.exposure.dry_run,
                approve: ctx.exposure.approve,
            },
        ) {
            let err = MaintError::ApprovalRequired {
                op: req.action_name.to_owned(),
            };
            let _ = append_decision_receipt_at(ledger_path, make_receipt("DENY", err.to_string()));
            return Err(err);
        }

        if req.requires_safelist
            && let Err(denial) = policy.require_mutation_safelist()
        {
            let err = denial_to_error(denial);
            let _ = append_decision_receipt_at(ledger_path, make_receipt("DENY", err.to_string()));
            return Err(err);
        }

        for target in req.target_paths {
            let check = if req.requires_delete_tree_guard {
                policy.check_safe_to_delete_tree(target)
            } else {
                policy.check_unprotected(target)
            };
            if let Err(denial) = check {
                let err = denial_to_error(denial);
                let _ =
                    append_decision_receipt_at(ledger_path, make_receipt("DENY", err.to_string()));
                return Err(err);
            }
        }

        let _ = append_decision_receipt_at(
            ledger_path,
            make_receipt("ALLOW", "pdp_authorized".to_owned()),
        );

        let issued_epoch = maint_core::platform_ports().clock.now_utc().timestamp();
        Ok(GovernancePermit {
            decision_id,
            op_id,
            trace_id,
            action_name: req.action_name.to_owned(),
            tier: req.required_tier,
            policy_sha256,
            issued_utc: ts_utc,
            expires_at_epoch_sec: issued_epoch
                .saturating_add(maint_core::config::catalog::DEFAULT_GOVERNANCE_PERMIT_TTL_SEC),
            authorized_targets: req.target_paths.to_vec(),
            _sealed: (),
        })
    }

    /// Authorize a mutating operation under an active [`ExecutionContext`], appending a
    /// tamper-evident SHA-256 hash-chained receipt to `<out_dir>/logs/governance-decisions.jsonl`.
    pub fn authorize(
        ctx: &ExecutionContext<'_>,
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<GovernancePermit> {
        let ledger_path = out_dir.map(governance_decisions_path);
        Self::authorize_port(ctx, policy, ledger_path.as_deref(), req)
    }

    /// Authorize and immediately consume a linear [`GovernancePermit`] under an active [`ExecutionContext`],
    /// returning a [`ConsumedPermitReceipt`] proving PDP authorization and anti-replay consumption.
    pub fn authorize_and_consume(
        ctx: &ExecutionContext<'_>,
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<ConsumedPermitReceipt> {
        let permit = Self::authorize(ctx, policy, out_dir, req)?;
        permit.consume_once(req.action_name)
    }

    /// Convenience entrypoint for direct CLI/service callers without a pre-existing [`ExecutionContext`].
    pub fn authorize_standalone(
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<GovernancePermit> {
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: req.required_tier,
                dry_run: req.dry_run,
                approve: req.approve,
                ..Default::default()
            },
            None,
        );
        Self::authorize(&ctx, policy, out_dir, req)
    }

    /// Authorize and consume a linear [`GovernancePermit`] in a single atomic call for standalone executors.
    pub fn authorize_standalone_and_consume(
        policy: &Policy,
        out_dir: Option<&Path>,
        req: &GovernanceRequest<'_>,
    ) -> Result<ConsumedPermitReceipt> {
        let permit = Self::authorize_standalone(policy, out_dir, req)?;
        permit.consume_once(req.action_name)
    }
}

/// Cryptographic integrity audit result for `<out_dir>/logs/governance-decisions.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceChainAudit {
    pub ok: bool,
    pub total_records: usize,
    pub allow_count: usize,
    pub deny_count: usize,
    pub broken_links: usize,
    pub tampered_hashes: usize,
    pub head_hash: String,
}

/// Verify every `prevHash` link and SHA-256 `receiptHash` in `<out_dir>/logs/governance-decisions.jsonl`.
#[must_use]
pub fn verify_governance_ledger_chain(out_dir: &Path) -> GovernanceChainAudit {
    let path = governance_decisions_path(out_dir);
    if !path.is_file() {
        return GovernanceChainAudit {
            ok: true,
            total_records: 0,
            allow_count: 0,
            deny_count: 0,
            broken_links: 0,
            tampered_hashes: 0,
            head_hash: GENESIS_HASH.to_owned(),
        };
    }
    let Ok(raw_text) = std::fs::read_to_string(&path) else {
        return GovernanceChainAudit {
            ok: false,
            total_records: 0,
            allow_count: 0,
            deny_count: 0,
            broken_links: 0,
            tampered_hashes: 1,
            head_hash: GENESIS_HASH.to_owned(),
        };
    };
    let mut rows: Vec<GovernanceDecisionReceipt> = Vec::new();
    let mut allow_count = 0usize;
    let mut deny_count = 0usize;
    let mut broken_links = 0usize;
    let mut tampered_hashes = 0usize;
    for raw_line in maint_core::strip_utf8_bom(&raw_text).lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match maint_core::from_json_bytes::<GovernanceDecisionReceipt>(trimmed.as_bytes()) {
            Ok(row) => rows.push(row),
            Err(_) => {
                // Fail-closed: any corrupted/unparseable JSONL line breaks tamper-evidence.
                tampered_hashes += 1;
            }
        }
    }
    let mut expected_prev: Option<String> = None;
    let mut head_hash = GENESIS_HASH.to_owned();

    for (idx, row) in rows.iter().enumerate() {
        if row.outcome == "ALLOW" {
            allow_count += 1;
        } else {
            deny_count += 1;
        }
        if let Some(ref prev) = expected_prev {
            if row.prev_hash != *prev {
                broken_links += 1;
            }
        } else if idx == 0
            && rows.len() < MAX_GOVERNANCE_LEDGER_ROWS
            && row.prev_hash != GENESIS_HASH
        {
            broken_links += 1;
        }
        let recomputed = compute_receipt_hash(row);
        if row.receipt_hash != recomputed {
            tampered_hashes += 1;
        }
        expected_prev = Some(row.receipt_hash.clone());
        head_hash = row.receipt_hash.clone();
    }

    GovernanceChainAudit {
        ok: broken_links == 0 && tampered_hashes == 0,
        total_records: rows.len(),
        allow_count,
        deny_count,
        broken_links,
        tampered_hashes,
        head_hash,
    }
}

/// Compute an RFC 6962 [`crate::merkle::MerkleTreeHead`] checkpoint over all receipts in `governance-decisions.jsonl`.
#[must_use]
pub fn compute_governance_merkle_head(out_dir: &Path) -> crate::merkle::MerkleTreeHead {
    let path = governance_decisions_path(out_dir);
    let rows = if path.is_file() {
        RollingStore::<GovernanceDecisionReceipt>::new(&path, MAX_GOVERNANCE_LEDGER_ROWS).read_all()
    } else {
        Vec::new()
    };
    let leaves: Vec<crate::merkle::Hash32> = rows
        .iter()
        .map(|r| crate::merkle::hash_leaf(r.receipt_hash.as_bytes()))
        .collect();
    let root = crate::merkle::merkle_root_from_leaves(&leaves);
    crate::merkle::MerkleTreeHead {
        schema: 1,
        tree_size: leaves.len(),
        root_hex: crate::merkle::hash32_to_hex(&root),
        ts_utc: now_iso_utc(),
    }
}

#[cfg(test)]
mod port_tests {
    use super::*;

    struct CustomMockPolicy {
        protected: String,
    }

    impl GovernancePolicyPort for CustomMockPolicy {
        fn policy_fingerprint(&self) -> String {
            "custom-policy-sha256".to_owned()
        }

        fn require_mutation_safelist(&self) -> std::result::Result<(), GovernancePolicyDenial> {
            Ok(())
        }

        fn check_safe_to_delete_tree(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            self.check_unprotected(path)
        }

        fn check_unprotected(
            &self,
            path: &Path,
        ) -> std::result::Result<(), GovernancePolicyDenial> {
            let s = path.to_string_lossy();
            if s.starts_with(&self.protected) {
                Err(GovernancePolicyDenial::ProtectedPath {
                    path: s.into_owned(),
                })
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn authorize_port_works_without_host_policy_and_enforces_consume_once() {
        let pol = CustomMockPolicy {
            protected: "/protected".to_owned(),
        };
        let ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: ExposureTier::T1Reversible,
                dry_run: false,
                approve: true,
                ..Default::default()
            },
            None,
        );
        let safe_target = vec![PathBuf::from("/tmp/scratch")];
        let req = GovernanceRequest {
            op_id: "op-port-1",
            action_name: "custom.action",
            required_tier: ExposureTier::T1Reversible,
            dry_run: false,
            approve: true,
            target_paths: &safe_target,
            requires_safelist: true,
            requires_delete_tree_guard: true,
        };
        let permit = GovernanceKernel::authorize_port(&ctx, &pol, None, &req);
        assert!(permit.is_ok());
        if let Ok(p) = permit {
            assert_eq!(p.policy_sha256(), "custom-policy-sha256");
            assert!(p.consume_once("custom.action").is_ok());
        }

        let blocked_target = vec![PathBuf::from("/protected/secret")];
        let blocked_req = GovernanceRequest {
            target_paths: &blocked_target,
            ..req
        };
        assert!(GovernanceKernel::authorize_port(&ctx, &pol, None, &blocked_req).is_err());
    }
}
