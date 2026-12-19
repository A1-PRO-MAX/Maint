use super::{CompactUriRadixBuilder, CompactUriRadixTrie};
use crate::arena::PathStyle;

/// Kleene 3-valued verdict returned by [`KleenePrefixPolicy::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KleeneVerdict {
    Allow,
    Deny,
    Unmatched,
}

const FLAG_ALLOW: u8 = 1 << 0;
const FLAG_DENY: u8 = 1 << 1;

/// Compiled O(L) Kleene prefix policy where any `Deny` (protected) prefix strictly dominates
/// any `Allow` prefix along the entire ancestor chain (Forbid-Overrides-Permit).
#[derive(Debug, Clone)]
pub struct KleenePrefixPolicy {
    trie: CompactUriRadixTrie<u8>,
    style: PathStyle,
    protected_count: usize,
    allowed_count: usize,
}

impl KleenePrefixPolicy {
    /// Compile protected (`Deny`) and allowed (`Allow`) URI/path prefixes into a flat radix trie.
    #[must_use]
    pub fn compile<S: AsRef<str>>(
        protected_prefixes: &[S],
        allowed_prefixes: &[S],
        style: PathStyle,
    ) -> Self {
        let mut builder = CompactUriRadixBuilder::<u8>::new(style);
        let mut protected_count = 0usize;
        for p in protected_prefixes {
            let trimmed = p.as_ref().trim();
            if !trimmed.is_empty() {
                builder.insert_with(trimmed, FLAG_DENY, |dst, src| *dst |= src);
                protected_count += 1;
            }
        }
        let mut allowed_count = 0usize;
        for a in allowed_prefixes {
            let trimmed = a.as_ref().trim();
            if !trimmed.is_empty() {
                builder.insert_with(trimmed, FLAG_ALLOW, |dst, src| *dst |= src);
                allowed_count += 1;
            }
        }
        Self {
            trie: builder.build(),
            style,
            protected_count,
            allowed_count,
        }
    }

    #[must_use]
    pub const fn protected_count(&self) -> usize {
        self.protected_count
    }

    #[must_use]
    pub const fn allowed_count(&self) -> usize {
        self.allowed_count
    }

    /// Evaluate `target` in O(L) time under Forbid-Overrides-Permit semantics.
    #[must_use]
    pub fn evaluate(&self, target: &str) -> KleeneVerdict {
        let mut combined = 0u8;
        self.trie
            .visit_matching_prefixes(target, self.style, |&flags| {
                combined |= flags;
            });
        if (combined & FLAG_DENY) != 0 {
            KleeneVerdict::Deny
        } else if (combined & FLAG_ALLOW) != 0 {
            KleeneVerdict::Allow
        } else {
            KleeneVerdict::Unmatched
        }
    }

    /// Return `true` iff any ancestor prefix of `target` is marked protected (`Deny`).
    #[must_use]
    pub fn is_protected(&self, target: &str) -> bool {
        self.evaluate(target) == KleeneVerdict::Deny
    }
}
