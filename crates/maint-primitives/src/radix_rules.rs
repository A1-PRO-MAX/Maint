//! Pure-Rust zero-dependency L3/L4 rule indexing primitives:
//! - `CidrPrefix` / `CidrRadixSet` (IPv4 `u32` and IPv6 `u128` prefix containment)
//! - `DomainSuffixTrie` (reversed-label suffix trie for exact and `*.domain` / `.domain` rules)
//! - `PortRangeSet` (merged port interval coverage).

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CidrPrefix {
    V4 { net: u32, prefix_len: u8 },
    V6 { net: u128, prefix_len: u8 },
}

impl CidrPrefix {
    /// Parse single IPv4/IPv6 address, CIDR (`10.0.0.0/8`), or simple trailing wildcard (`10.*`, `192.168.*`).
    #[must_use]
    pub fn parse_host_spec(raw: &str) -> Option<Self> {
        let t = raw.trim();
        if t.is_empty() || t == "*" {
            return None;
        }
        if let Some(prefix_star) = t.strip_suffix(".*") {
            let octets: Vec<&str> = prefix_star.split('.').collect();
            if (1..=3).contains(&octets.len()) {
                let mut bytes = [0u8; 4];
                for (i, seg) in octets.iter().enumerate() {
                    bytes[i] = seg.parse::<u8>().ok()?;
                }
                let plen = u8::try_from(octets.len() * 8).ok()?;
                let mask = if plen == 0 {
                    0u32
                } else {
                    !0u32 << (32 - u32::from(plen))
                };
                return Some(Self::V4 {
                    net: u32::from_be_bytes(bytes) & mask,
                    prefix_len: plen,
                });
            }
        }
        if let Some((ip_s, len_s)) = t.split_once('/') {
            let plen = len_s.trim().parse::<u8>().ok()?;
            if let Ok(v4) = ip_s.trim().parse::<std::net::Ipv4Addr>() {
                if plen > 32 {
                    return None;
                }
                let mask = if plen == 0 {
                    0u32
                } else {
                    !0u32 << (32 - u32::from(plen))
                };
                return Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    prefix_len: plen,
                });
            }
            if let Ok(v6) = ip_s.trim().parse::<std::net::Ipv6Addr>() {
                if plen > 128 {
                    return None;
                }
                let mask = if plen == 0 {
                    0u128
                } else {
                    !0u128 << (128 - u32::from(plen))
                };
                return Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    prefix_len: plen,
                });
            }
            return None;
        }
        if let Ok(v4) = t.parse::<std::net::Ipv4Addr>() {
            return Some(Self::V4 {
                net: u32::from(v4),
                prefix_len: 32,
            });
        }
        if let Ok(v6) = t.parse::<std::net::Ipv6Addr>() {
            return Some(Self::V6 {
                net: u128::from(v6),
                prefix_len: 128,
            });
        }
        None
    }

    /// Return `true` if `self` is a bitwise superset (equal or broader prefix) of `other`.
    #[must_use]
    pub fn contains(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    net: a,
                    prefix_len: al,
                },
                Self::V4 {
                    net: b,
                    prefix_len: bl,
                },
            ) => {
                if *al > 32 || *bl > 32 || *al > *bl {
                    return false;
                }
                if *al == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - u32::from(*al));
                (a & mask) == (b & mask)
            }
            (
                Self::V6 {
                    net: a,
                    prefix_len: al,
                },
                Self::V6 {
                    net: b,
                    prefix_len: bl,
                },
            ) => {
                if *al > 128 || *bl > 128 || *al > *bl {
                    return false;
                }
                if *al == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - u32::from(*al));
                (a & mask) == (b & mask)
            }
            _ => false,
        }
    }
}

/// Bitwise radix-indexed CIDR set (`wildcard_all` = empty TargetHosts matching everything).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CidrRadixSet {
    pub wildcard_all: bool,
    pub prefixes: Vec<CidrPrefix>,
    pub invalid_tokens: Vec<String>,
}

impl CidrRadixSet {
    #[must_use]
    pub fn from_pb_list(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self {
                wildcard_all: true,
                prefixes: Vec::new(),
                invalid_tokens: Vec::new(),
            };
        }
        let mut out = Self::default();
        for tok in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if tok == "*" {
                out.wildcard_all = true;
            } else if let Some(pfx) = CidrPrefix::parse_host_spec(tok) {
                out.prefixes.push(pfx);
            } else {
                out.invalid_tokens.push(tok.to_owned());
            }
        }
        out
    }

    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        if self.wildcard_all {
            return true;
        }
        if other.wildcard_all || !other.invalid_tokens.is_empty() {
            return false;
        }
        !other.prefixes.is_empty()
            && other
                .prefixes
                .iter()
                .all(|o| self.prefixes.iter().any(|s| s.contains(o)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DomainPattern {
    rev_labels: Vec<String>,
    wildcard_sub: bool,
}

impl DomainPattern {
    fn parse(raw: &str) -> Option<Self> {
        let mut t = raw.trim().to_ascii_lowercase();
        if t.is_empty() {
            return None;
        }
        let wildcard_sub = if let Some(s) = t.strip_prefix("*.") {
            t = s.to_owned();
            true
        } else if let Some(s) = t.strip_prefix('.') {
            t = s.to_owned();
            true
        } else {
            false
        };
        if t.is_empty()
            || t.starts_with('.')
            || t.ends_with('.')
            || t.contains("..")
            || t.chars()
                .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
        {
            return None;
        }
        let mut rev_labels: Vec<String> = t.split('.').map(ToOwned::to_owned).collect();
        rev_labels.reverse();
        Some(Self {
            rev_labels,
            wildcard_sub,
        })
    }

    fn covers(&self, other: &Self) -> bool {
        if self.rev_labels.len() > other.rev_labels.len() {
            return false;
        }
        if self.rev_labels.len() == other.rev_labels.len() {
            return self.rev_labels == other.rev_labels
                && (self.wildcard_sub || !other.wildcard_sub);
        }
        self.wildcard_sub && other.rev_labels.starts_with(&self.rev_labels)
    }
}

/// Reversed-label domain suffix trie supporting `*.example.com`, `.example.com`, and exact matches.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DomainSuffixTrie {
    pub wildcard_all: bool,
    patterns: Vec<DomainPattern>,
    pub invalid_tokens: Vec<String>,
}

impl DomainSuffixTrie {
    #[must_use]
    pub fn from_pb_list(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self {
                wildcard_all: true,
                patterns: Vec::new(),
                invalid_tokens: Vec::new(),
            };
        }
        let mut out = Self::default();
        for tok in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if tok == "*" {
                out.wildcard_all = true;
            } else if let Some(pat) = DomainPattern::parse(tok) {
                out.patterns.push(pat);
            } else {
                out.invalid_tokens.push(tok.to_owned());
            }
        }
        out
    }

    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        if self.wildcard_all {
            return true;
        }
        if other.wildcard_all || !other.invalid_tokens.is_empty() {
            return false;
        }
        !other.patterns.is_empty()
            && other
                .patterns
                .iter()
                .all(|o| self.patterns.iter().any(|s| s.covers(o)))
    }
}

/// Coalesced `[start, end]` inclusive port interval set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortRangeSet {
    pub wildcard_all: bool,
    pub intervals: Vec<(u16, u16)>,
    pub invalid_tokens: Vec<String>,
}

impl PortRangeSet {
    #[must_use]
    pub fn from_pb_list(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self {
                wildcard_all: true,
                intervals: vec![(1, 65_535)],
                invalid_tokens: Vec::new(),
            };
        }
        let mut raw_iv = Vec::new();
        let mut invalid = Vec::new();
        let mut wildcard_all = false;
        for tok in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if tok == "*" {
                wildcard_all = true;
                raw_iv.push((1, 65_535));
                continue;
            }
            if let Some((a_s, b_s)) = tok.split_once('-') {
                match (a_s.trim().parse::<u16>(), b_s.trim().parse::<u16>()) {
                    (Ok(a), Ok(b)) if a > 0 && a <= b => raw_iv.push((a, b)),
                    _ => invalid.push(tok.to_owned()),
                }
            } else if let Ok(p) = tok.parse::<u16>() {
                if p > 0 {
                    raw_iv.push((p, p));
                } else {
                    invalid.push(tok.to_owned());
                }
            } else {
                invalid.push(tok.to_owned());
            }
        }
        raw_iv.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(raw_iv.len());
        for (lo, hi) in raw_iv {
            if let Some(last) = merged.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(hi);
                continue;
            }
            merged.push((lo, hi));
        }
        if merged.as_slice() == [(1, 65_535)] {
            wildcard_all = true;
        }
        Self {
            wildcard_all,
            intervals: merged,
            invalid_tokens: invalid,
        }
    }

    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        if self.wildcard_all {
            return true;
        }
        if other.wildcard_all || !other.invalid_tokens.is_empty() {
            return false;
        }
        !other.intervals.is_empty()
            && other.intervals.iter().all(|&(olo, ohi)| {
                self.intervals
                    .iter()
                    .any(|&(slo, shi)| slo <= olo && shi >= ohi)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_domain_and_port_matchers_cover_subranges() {
        let cidr_broad = CidrPrefix::parse_host_spec("10.0.0.0/8");
        let cidr_narrow = CidrPrefix::parse_host_spec("10.10.1.5");
        assert!(
            cidr_broad
                .zip(cidr_narrow)
                .is_some_and(|(b, n)| b.contains(&n) && !n.contains(&b))
        );

        let dom_broad = DomainSuffixTrie::from_pb_list("*.example.com");
        let dom_narrow = DomainSuffixTrie::from_pb_list("api.example.com");
        assert!(dom_broad.covers(&dom_narrow));
        assert!(!dom_narrow.covers(&dom_broad));

        let port_broad = PortRangeSet::from_pb_list("8000-8500");
        let port_narrow = PortRangeSet::from_pb_list("8329");
        assert!(port_broad.covers(&port_narrow));
    }
}
