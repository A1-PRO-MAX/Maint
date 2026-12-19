//! Network stack rule shadow analyzer built atop [`maint_primitives::radix_rules`].

pub use maint_primitives::radix_rules::{CidrPrefix, CidrRadixSet, DomainSuffixTrie, PortRangeSet};

use super::{NetworkProcessAliasSpec, NetworkRuleProvenance, NetworkStackConflict, PbProxyRule};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
struct CiStr<'a>(&'a str);

impl PartialEq for CiStr<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(other.0)
    }
}

impl Eq for CiStr<'_> {}

impl PartialOrd for CiStr<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CiStr<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .bytes()
            .map(|b| b.to_ascii_lowercase())
            .cmp(other.0.bytes().map(|b| b.to_ascii_lowercase()))
    }
}

struct CompiledRuleMatcher<'a> {
    procs: BTreeSet<CiStr<'a>>,
    proto: &'a str,
    hosts: CidrRadixSet,
    domains: DomainSuffixTrie,
    ports: PortRangeSet,
    action: &'a str,
    proxy_config_id: u32,
}

impl<'a> CompiledRuleMatcher<'a> {
    fn from_rule(r: &'a PbProxyRule) -> Self {
        let procs = r
            .process_name
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| CiStr(s.rsplit(['\\', '/']).next().unwrap_or(s)))
            .collect();
        Self {
            procs,
            proto: r.protocol.trim(),
            hosts: CidrRadixSet::from_pb_list(&r.target_hosts),
            domains: DomainSuffixTrie::from_pb_list(&r.target_domains),
            ports: PortRangeSet::from_pb_list(&r.target_ports),
            action: r.action.trim(),
            proxy_config_id: r.proxy_config_id,
        }
    }

    fn covers(&self, other: &Self) -> bool {
        let proto_ok = self.proto.eq_ignore_ascii_case(other.proto)
            || self.proto.eq_ignore_ascii_case("BOTH")
            || self.proto.eq_ignore_ascii_case("ALL");
        let procs_ok = self.procs.contains(&CiStr("*"))
            || (!other.procs.is_empty() && other.procs.iter().all(|p| self.procs.contains(p)));
        proto_ok
            && procs_ok
            && self.hosts.covers(&other.hosts)
            && self.domains.covers(&other.domains)
            && self.ports.covers(&other.ports)
    }

    fn exact_match(&self, other: &Self) -> bool {
        self.procs == other.procs
            && self.proto.eq_ignore_ascii_case(other.proto)
            && self.hosts == other.hosts
            && self.domains == other.domains
            && self.ports == other.ports
            && self.action.eq_ignore_ascii_case(other.action)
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
    let compiled: Vec<CompiledRuleMatcher<'_>> =
        rules.iter().map(CompiledRuleMatcher::from_rule).collect();
    let mut active_procs: BTreeSet<CiStr<'_>> = BTreeSet::new();

    for (idx, m) in compiled.iter().enumerate() {
        let stack_id = provenance
            .get(idx)
            .map_or("unknown", |p| p.source_stack_id.as_str());
        for &p in &m.procs {
            active_procs.insert(p);
        }
        if stack_id == "core-base" {
            continue;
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

    let mut seen_alias = BTreeMap::<CiStr<'_>, &str>::new();
    for alias in aliases {
        let leaf_raw = alias
            .alias_exe
            .trim()
            .trim_matches('"')
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("");
        if leaf_raw.is_empty() {
            continue;
        }
        let leaf = CiStr(leaf_raw);
        let src_trimmed = alias.source_exe.trim();
        if let Some(prev_src) = seen_alias.get(&leaf) {
            if !prev_src.eq_ignore_ascii_case(src_trimmed) {
                existing_conflicts.push(NetworkStackConflict {
                    stack_id: "aliases".to_owned(),
                    process_name: leaf_raw.to_ascii_lowercase(),
                    conflict_kind: "conflicting_alias_target".to_owned(),
                    severity: "warn".to_owned(),
                    message: format!(
                        "alias `{}` maps to multiple differing source executables (`{prev_src}` vs `{}`)",
                        alias.alias_exe, alias.source_exe
                    ),
                });
            }
        } else {
            seen_alias.insert(leaf, src_trimmed);
        }
        if !active_procs.contains(&leaf) {
            existing_conflicts.push(NetworkStackConflict {
                stack_id: "aliases".to_owned(),
                process_name: leaf_raw.to_ascii_lowercase(),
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
