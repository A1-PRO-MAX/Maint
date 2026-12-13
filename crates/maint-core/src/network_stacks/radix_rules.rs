//! Network stack rule shadow analyzer built atop [`maint_primitives::radix_rules`].

pub use maint_primitives::radix_rules::{CidrPrefix, CidrRadixSet, DomainSuffixTrie, PortRangeSet};

use super::{NetworkProcessAliasSpec, NetworkRuleProvenance, NetworkStackConflict, PbProxyRule};
use std::collections::{BTreeMap, BTreeSet};

struct CompiledRuleMatcher {
    procs: BTreeSet<String>,
    proto: String,
    hosts: CidrRadixSet,
    domains: DomainSuffixTrie,
    ports: PortRangeSet,
    action: String,
    proxy_config_id: u32,
}

impl CompiledRuleMatcher {
    fn from_rule(r: &PbProxyRule) -> Self {
        let procs = r
            .process_name
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(s)
                    .to_ascii_lowercase()
            })
            .collect();
        Self {
            procs,
            proto: r.protocol.trim().to_ascii_uppercase(),
            hosts: CidrRadixSet::from_pb_list(&r.target_hosts),
            domains: DomainSuffixTrie::from_pb_list(&r.target_domains),
            ports: PortRangeSet::from_pb_list(&r.target_ports),
            action: r.action.trim().to_ascii_uppercase(),
            proxy_config_id: r.proxy_config_id,
        }
    }

    fn covers(&self, other: &Self) -> bool {
        let proto_ok = self.proto == other.proto || self.proto == "BOTH" || self.proto == "ALL";
        let procs_ok = self.procs.contains("*")
            || (!other.procs.is_empty() && other.procs.iter().all(|p| self.procs.contains(p)));
        proto_ok
            && procs_ok
            && self.hosts.covers(&other.hosts)
            && self.domains.covers(&other.domains)
            && self.ports.covers(&other.ports)
    }

    fn exact_match(&self, other: &Self) -> bool {
        self.procs == other.procs
            && self.proto == other.proto
            && self.hosts == other.hosts
            && self.domains == other.domains
            && self.ports == other.ports
            && self.action == other.action
            && self.proxy_config_id == other.proxy_config_id
    }
}

/// Analyze compiled `.pbprofile` rules for invalid CIDR/domain/port matchers, duplicate rules,
/// priority shadowing, and unreferenced executable aliases.
pub fn analyze_compiled_rule_shadows(
    rules: &[PbProxyRule],
    provenance: &[NetworkRuleProvenance],
    aliases: &[NetworkProcessAliasSpec],
    existing_conflicts: &mut Vec<NetworkStackConflict>,
) {
    let compiled: Vec<CompiledRuleMatcher> =
        rules.iter().map(CompiledRuleMatcher::from_rule).collect();
    let mut active_procs = BTreeSet::new();

    for (idx, m) in compiled.iter().enumerate() {
        let stack_id = provenance
            .get(idx)
            .map_or("unknown", |p| p.source_stack_id.as_str());
        if stack_id == "core-base" {
            for p in &m.procs {
                active_procs.insert(p.clone());
            }
            continue;
        }
        for p in &m.procs {
            active_procs.insert(p.clone());
        }
        if !m.hosts.invalid_tokens.is_empty()
            || !m.domains.invalid_tokens.is_empty()
            || !m.ports.invalid_tokens.is_empty()
        {
            existing_conflicts.push(NetworkStackConflict {
                stack_id: stack_id.to_owned(),
                process_name: rules
                    .get(idx)
                    .map_or_else(String::new, |r| r.process_name.clone()),
                conflict_kind: "invalid_network_matcher".to_owned(),
                severity: "warn".to_owned(),
                message: format!(
                    "rule[{idx}] has invalid matcher tokens hosts={:?} domains={:?} ports={:?}",
                    m.hosts.invalid_tokens, m.domains.invalid_tokens, m.ports.invalid_tokens
                ),
            });
        }
        if !rules.get(idx).is_some_and(|r| r.is_enabled) {
            continue;
        }
        for (prev_idx, prev) in compiled.iter().enumerate().take(idx) {
            if !rules.get(prev_idx).is_some_and(|r| r.is_enabled) {
                continue;
            }
            if prev.exact_match(m) {
                existing_conflicts.push(NetworkStackConflict {
                    stack_id: stack_id.to_owned(),
                    process_name: rules
                        .get(idx)
                        .map_or_else(String::new, |r| r.process_name.clone()),
                    conflict_kind: "duplicate_rule".to_owned(),
                    severity: "info".to_owned(),
                    message: format!(
                        "rule[{idx}] duplicates earlier rule[{prev_idx}] from stack `{}`",
                        provenance
                            .get(prev_idx)
                            .map_or("unknown", |p| p.source_stack_id.as_str())
                    ),
                });
                break;
            } else if prev.covers(m) {
                existing_conflicts.push(NetworkStackConflict {
                    stack_id: stack_id.to_owned(),
                    process_name: rules.get(idx).map_or_else(String::new, |r| r.process_name.clone()),
                    conflict_kind: "shadowed_rule".to_owned(),
                    severity: "warn".to_owned(),
                    message: format!(
                        "rule[{idx}] ({}) is shadowed by higher-precedence rule[{prev_idx}] ({}, stack `{}`)",
                        m.action,
                        prev.action,
                        provenance
                            .get(prev_idx)
                            .map_or("unknown", |p| p.source_stack_id.as_str())
                    ),
                });
                break;
            }
        }
    }

    let mut seen_alias = BTreeMap::<String, String>::new();
    for alias in aliases {
        let leaf = alias
            .alias_exe
            .trim()
            .trim_matches('"')
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if leaf.is_empty() {
            continue;
        }
        if let Some(prev_src) = seen_alias.get(&leaf) {
            if !prev_src.eq_ignore_ascii_case(alias.source_exe.trim()) {
                existing_conflicts.push(NetworkStackConflict {
                    stack_id: "aliases".to_owned(),
                    process_name: leaf.clone(),
                    conflict_kind: "conflicting_alias_target".to_owned(),
                    severity: "warn".to_owned(),
                    message: format!(
                        "alias `{}` maps to multiple differing source executables (`{prev_src}` vs `{}`)",
                        alias.alias_exe, alias.source_exe
                    ),
                });
            }
        } else {
            seen_alias.insert(leaf.clone(), alias.source_exe.trim().to_owned());
        }
        if !active_procs.contains(&leaf) {
            existing_conflicts.push(NetworkStackConflict {
                stack_id: "aliases".to_owned(),
                process_name: leaf,
                conflict_kind: "unused_process_alias".to_owned(),
                severity: "info".to_owned(),
                message: format!(
                    "process alias `{}` is not referenced by any enabled compiled rule",
                    alias.alias_exe
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_domain_and_port_matchers_detect_shadowed_rules() {
        let rules = vec![
            PbProxyRule {
                process_name: "node-bot.exe".to_owned(),
                target_domains: "*.example.com".to_owned(),
                protocol: "TCP".to_owned(),
                action: "DIRECT".to_owned(),
                is_enabled: true,
                ..Default::default()
            },
            PbProxyRule {
                process_name: "node-bot.exe".to_owned(),
                target_domains: "bot.example.com".to_owned(),
                target_ports: "443".to_owned(),
                protocol: "TCP".to_owned(),
                action: "PROXY".to_owned(),
                is_enabled: true,
                proxy_config_id: 1,
                ..Default::default()
            },
        ];
        let prov = vec![
            NetworkRuleProvenance {
                rule_index: 0,
                source_stack_id: "s1".to_owned(),
                source_owner: "o1".to_owned(),
                protocol: "TCP".to_owned(),
                action: "DIRECT".to_owned(),
                process_name: "node-bot.exe".to_owned(),
                target_hosts: String::new(),
                target_domains: "*.example.com".to_owned(),
                target_ports: String::new(),
            },
            NetworkRuleProvenance {
                rule_index: 1,
                source_stack_id: "s2".to_owned(),
                source_owner: "o2".to_owned(),
                protocol: "TCP".to_owned(),
                action: "PROXY".to_owned(),
                process_name: "node-bot.exe".to_owned(),
                target_hosts: String::new(),
                target_domains: "bot.example.com".to_owned(),
                target_ports: "443".to_owned(),
            },
        ];
        let mut conflicts = Vec::new();
        analyze_compiled_rule_shadows(&rules, &prov, &[], &mut conflicts);
        assert!(conflicts.iter().any(|c| c.conflict_kind == "shadowed_rule"));
    }
}
