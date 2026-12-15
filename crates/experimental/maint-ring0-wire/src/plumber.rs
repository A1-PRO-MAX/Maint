//! Plan 9 Plumber typed cross-domain event router (`McpPlumberRouter`) with hard hop-limit
//! storm prevention and automatic `KernelService` OCap permit minting for mutating targets.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use maint_governance_core::{
    ApprovalFlags, BlastRadiusBudget, ExposureTier, GovernanceLedgerPort, KernelGovernancePdp,
    KernelPermit, KernelPolicyPort, KernelRequest, MonotonicClockPort, OcapRequestMeta,
    PrincipalContext, PrincipalKind, canonical_args_sha256,
};
use serde::{Deserialize, Serialize};

use crate::frame::ResourcePayload;

/// Maximum cross-domain routing hops permitted for a single event chain (prevents feedback storms).
pub const MAX_PLUMB_HOPS: u8 = 4;
/// Bounded maximum plumber routing rules preventing unbounded Ring 0/1 memory growth.
pub const MAX_PLUMB_RULES: usize = 128;

/// Typed inter-domain event message routed by [`McpPlumberRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlumbMessage {
    pub msg_id: u64,
    pub hop_count: u8,
    pub src_domain: String,
    pub dst_port: String,
    pub event_type: String,
    pub schema_uri: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
    pub payload: ResourcePayload,
}

impl PlumbMessage {
    /// Derive a forwarded hop message, returning `Err` if `hop_count >= MAX_PLUMB_HOPS`.
    pub fn next_hop(
        &self,
        new_src_domain: &str,
        new_dst_port: &str,
        new_event_type: &str,
    ) -> Result<Self, PlumbError> {
        let next = self.hop_count.saturating_add(1);
        if next > MAX_PLUMB_HOPS {
            return Err(PlumbError::HopLimitExceeded {
                hop_count: next,
                max_hops: MAX_PLUMB_HOPS,
            });
        }
        Ok(Self {
            msg_id: self.msg_id,
            hop_count: next,
            src_domain: new_src_domain.to_owned(),
            dst_port: new_dst_port.to_owned(),
            event_type: new_event_type.to_owned(),
            schema_uri: self.schema_uri.clone(),
            attrs: self.attrs.clone(),
            payload: self.payload.clone(),
        })
    }
}

/// Declarative Plumber routing rule mapping a source domain + event type onto a target domain
/// tool or synthetic `ctl` URI under explicit tier & blast-radius bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlumbRule {
    pub rule_id: String,
    /// Exact domain (`"kern.mem"`), prefix glob (`"kern.*"`), or wildcard (`"*"`).
    pub src_domain_glob: String,
    pub event_type: String,
    pub target_domain: String,
    pub target_tool_or_ctl: String,
    pub required_tier: ExposureTier,
    #[serde(default)]
    pub destructive: bool,
    pub max_budget: BlastRadiusBudget,
}

impl PlumbRule {
    #[must_use]
    pub fn matches(&self, msg: &PlumbMessage) -> bool {
        if self.event_type != "*" && self.event_type != msg.event_type {
            return false;
        }
        if self.src_domain_glob == "*" {
            return true;
        }
        if let Some(prefix) = self.src_domain_glob.strip_suffix(".*") {
            return msg.src_domain == prefix
                || msg
                    .src_domain
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('.'));
        }
        if let Some(prefix) = self.src_domain_glob.strip_suffix('*') {
            return msg.src_domain == prefix
                || msg
                    .src_domain
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('.'));
        }
        self.src_domain_glob == msg.src_domain
    }
}

/// Outcome of routing a [`PlumbMessage`] through a matched [`PlumbRule`].
pub struct PlumbDelivery {
    pub rule_id: String,
    pub target_domain: String,
    pub target_tool_or_ctl: String,
    pub next_hop_count: u8,
    pub args_sha256: String,
    pub permit: Option<KernelPermit>,
}

/// Typed errors returned by [`McpPlumberRouter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlumbError {
    HopLimitExceeded { hop_count: u8, max_hops: u8 },
    GovernanceDenied { rule_id: String, reason: String },
}

impl fmt::Display for PlumbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HopLimitExceeded {
                hop_count,
                max_hops,
            } => write!(
                f,
                "plumber hop limit exceeded: hop_count={hop_count} > max={max_hops}"
            ),
            Self::GovernanceDenied { rule_id, reason } => {
                write!(f, "plumber rule `{rule_id}` denied by governance: {reason}")
            }
        }
    }
}

/// Deterministic Plan 9 Plumber event router enforcing hop limits and mandatory OCap permit
/// minting whenever a routed event triggers a mutating domain target (`required_tier >= T1`).
#[derive(Debug, Default, Clone)]
pub struct McpPlumberRouter {
    rules: Vec<PlumbRule>,
    decision_seq: u64,
}

impl McpPlumberRouter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            rules: Vec::new(),
            decision_seq: 0,
        }
    }

    /// Register a routing rule (bounded by `MAX_PLUMB_RULES`). Returns `false` if full.
    pub fn add_rule(&mut self, rule: PlumbRule) -> bool {
        if self.rules.len() >= MAX_PLUMB_RULES {
            return false;
        }
        self.rules.push(rule);
        true
    }

    #[must_use]
    pub fn rules(&self) -> &[PlumbRule] {
        &self.rules
    }

    /// Deterministically return all rules matching `msg` in registration order.
    #[must_use]
    pub fn match_rules(&self, msg: &PlumbMessage) -> Vec<&PlumbRule> {
        self.rules.iter().filter(|r| r.matches(msg)).collect()
    }

    /// Route `msg` against all matching rules with an explicit outer `max_allowed_tier` ceiling
    /// (preventing plumber rules from self-escalating beyond caller/kernel tier limits) and
    /// two-phase policy pre-validation (preventing leaked permits on partial failure).
    pub fn route_with_ceiling(
        &mut self,
        msg: &PlumbMessage,
        max_allowed_tier: ExposureTier,
        policy: &dyn KernelPolicyPort,
        ledger: &dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
    ) -> Result<Vec<PlumbDelivery>, PlumbError> {
        if msg.hop_count >= MAX_PLUMB_HOPS {
            return Err(PlumbError::HopLimitExceeded {
                hop_count: msg.hop_count.saturating_add(1),
                max_hops: MAX_PLUMB_HOPS,
            });
        }
        let next_hop_count = msg.hop_count.saturating_add(1);
        let matched: Vec<PlumbRule> = self
            .rules
            .iter()
            .filter(|r| r.matches(msg))
            .cloned()
            .collect();

        // Phase 1 pre-check: reject tier/policy violations BEFORE minting any linear permits
        // so partial multi-rule failures never drop an already-minted ALLOW receipt.
        for rule in &matched {
            if rule.required_tier > max_allowed_tier {
                return Err(PlumbError::GovernanceDenied {
                    rule_id: rule.rule_id.clone(),
                    reason: format!(
                        "plumber rule requires tier {} exceeding ceiling {}",
                        rule.required_tier.as_str(),
                        max_allowed_tier.as_str()
                    ),
                });
            }
            if rule.required_tier != ExposureTier::T0ReadOnly {
                if let Err(d) = policy.require_mutation_safelist() {
                    return Err(PlumbError::GovernanceDenied {
                        rule_id: rule.rule_id.clone(),
                        reason: format!("{d}"),
                    });
                }
                if let Err(d) =
                    policy.check_target_allowed(&rule.target_tool_or_ctl, rule.destructive)
                {
                    return Err(PlumbError::GovernanceDenied {
                        rule_id: rule.rule_id.clone(),
                        reason: format!("{d}"),
                    });
                }
            }
        }

        let mut deliveries = Vec::with_capacity(matched.len());
        for rule in matched {
            let canonical = format!(
                "src={}|evt={}|dst={}|hop={}",
                msg.src_domain, msg.event_type, rule.target_tool_or_ctl, next_hop_count
            );
            let args_sha = canonical_args_sha256(&rule.target_tool_or_ctl, &canonical);
            let permit = if rule.required_tier != ExposureTier::T0ReadOnly {
                self.decision_seq = self.decision_seq.saturating_add(1);
                let decision_id = format!("plumb-{:06}", self.decision_seq);
                let op_id = format!("plumb-msg-{}-{}", msg.msg_id, rule.rule_id);
                let target_uris = alloc::vec![rule.target_tool_or_ctl.clone()];
                let gov_req = KernelRequest {
                    decision_id: &decision_id,
                    op_id: &op_id,
                    trace_id: &msg.src_domain,
                    action_name: &rule.target_tool_or_ctl,
                    required_tier: rule.required_tier,
                    session_max_tier: max_allowed_tier,
                    req_flags: ApprovalFlags {
                        dry_run: false,
                        approve: true,
                    },
                    session_flags: ApprovalFlags {
                        dry_run: false,
                        approve: true,
                    },
                    target_uris: &target_uris,
                    destructive: rule.destructive,
                    requires_safelist: true,
                };
                let meta = OcapRequestMeta {
                    principal: PrincipalContext {
                        principal_id: format!("plumber:{}", rule.rule_id),
                        kind: PrincipalKind::KernelService,
                        session_id: Some(format!("plumb-hop-{next_hop_count}")),
                        delegated_from: None,
                        delegation_depth: 0,
                    },
                    budget: rule.max_budget,
                    args_sha256: Some(&args_sha),
                    precondition_etag: None,
                    actual_etag: None,
                    estimated_bytes: 0,
                    estimated_deletes: usize::from(rule.destructive),
                    requested_subprocesses: 0,
                    enforce_zero_pty: true,
                    allow_empty_targets: false,
                    cap_binding: None,
                    permit_ttl_secs: Some(30),
                };
                let p = KernelGovernancePdp::authorize(policy, ledger, clock, &gov_req, &meta)
                    .map_err(|e| PlumbError::GovernanceDenied {
                        rule_id: rule.rule_id.clone(),
                        reason: format!("{e}"),
                    })?;
                Some(p)
            } else {
                None
            };
            deliveries.push(PlumbDelivery {
                rule_id: rule.rule_id,
                target_domain: rule.target_domain,
                target_tool_or_ctl: rule.target_tool_or_ctl,
                next_hop_count,
                args_sha256: args_sha,
                permit,
            });
        }
        Ok(deliveries)
    }

    /// Route `msg` bounded to at most `T1Reversible` (never auto-approves `T2Elevated` rules).
    pub fn route(
        &mut self,
        msg: &PlumbMessage,
        policy: &dyn KernelPolicyPort,
        ledger: &dyn GovernanceLedgerPort,
        clock: &dyn MonotonicClockPort,
    ) -> Result<Vec<PlumbDelivery>, PlumbError> {
        self.route_with_ceiling(msg, ExposureTier::T1Reversible, policy, ledger, clock)
    }
}
