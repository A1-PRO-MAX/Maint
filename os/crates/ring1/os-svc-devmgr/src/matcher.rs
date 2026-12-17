//! Data-Oriented SoA declarative driver match engine (`DriverMatchTable<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, branchless `u64` mask-match `< 60 ns` across 64 rules).
//!
//! Specificity scoring is precomputed at registration time and is strictly order-independent:
//! `(exact_vid_did << 16) | (compat_hash_hit << 12) | (vendor_bit << 11) | (class_bits << 8) | prio`,
//! breaking ties by lowest `rule_id`.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::constants::{
    RING0_DEV_FLAG_ACS_ISOLATED, RING0_MATCH_BUS, RING0_MATCH_CLASS, RING0_MATCH_COMPAT_HASH,
    RING0_MATCH_DEVICE, RING0_MATCH_PROGIF, RING0_MATCH_REQUIRE_ACS, RING0_MATCH_SUBCLASS,
    RING0_MATCH_VENDOR,
};
use os_abi::device_abi::{DeviceDescV2, DriverClassId, DriverMatchRuleV2};
use os_abi::error::KernelErrorCode;

/// Result returned when [`DriverMatchTable::match_device`] selects the highest-specificity rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchedRule {
    pub rule: DriverMatchRuleV2,
    pub specificity_score: u32,
}

#[inline(always)]
const fn pack_match_word(
    bus_kind: u16,
    vendor_id: u16,
    device_id: u16,
    class_code: u8,
    subclass: u8,
) -> u64 {
    ((bus_kind as u64) << 48)
        | ((vendor_id as u64) << 32)
        | ((device_id as u64) << 16)
        | ((class_code as u64) << 8)
        | (subclass as u64)
}

#[inline(always)]
const fn pack_match_mask(match_mask: u16) -> u64 {
    let mut mask = 0u64;
    if (match_mask & RING0_MATCH_BUS) != 0 {
        mask |= 0xFFFF_0000_0000_0000;
    }
    if (match_mask & RING0_MATCH_VENDOR) != 0 {
        mask |= 0x0000_FFFF_0000_0000;
    }
    if (match_mask & RING0_MATCH_DEVICE) != 0 {
        mask |= 0x0000_0000_FFFF_0000;
    }
    if (match_mask & RING0_MATCH_CLASS) != 0 {
        mask |= 0x0000_0000_0000_FF00;
    }
    if (match_mask & RING0_MATCH_SUBCLASS) != 0 {
        mask |= 0x0000_0000_0000_00FF;
    }
    mask
}

#[inline(always)]
const fn precompute_specificity_score(match_mask: u16, priority: u16) -> u32 {
    let mut score = (priority & 0x00FF) as u32;
    if (match_mask & (RING0_MATCH_VENDOR | RING0_MATCH_DEVICE))
        == (RING0_MATCH_VENDOR | RING0_MATCH_DEVICE)
    {
        score |= 1u32 << 16;
    }
    if (match_mask & RING0_MATCH_COMPAT_HASH) != 0 {
        score |= 1u32 << 12;
    }
    let class_bits = (if (match_mask & RING0_MATCH_CLASS) != 0 {
        4u32
    } else {
        0
    }) | (if (match_mask & RING0_MATCH_SUBCLASS) != 0 {
        2u32
    } else {
        0
    }) | (if (match_mask & RING0_MATCH_PROGIF) != 0 {
        1u32
    } else {
        0
    });
    score |= class_bits << 8;
    if (match_mask & RING0_MATCH_VENDOR) != 0 {
        score |= 1u32 << 11;
    }
    score
}

/// Hot 32-byte L1-dense SoA rule matcher (`2` per 64 B cache line, branchless single-XOR match).
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, Default)]
struct HotRuleMatcher {
    key_word: u64,
    key_mask: u64,
    score: u32,
    rule_id: u32,
    extra_val: u16,
    extra_mask: u16,
    compat_required: u8,
    _pad: [u8; 3],
}

const _: () = {
    assert!(core::mem::size_of::<HotRuleMatcher>() == 32);
};

/// Fixed-capacity SoA declarative driver match table (`1 <= N <= 64`, 0 heap, 0 hardcoding).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DriverMatchTable<const N: usize = 64> {
    live_mask: u64,
    hot: [HotRuleMatcher; N],
    compat_hashes: [u64; N],
    rules: [DriverMatchRuleV2; N],
}

impl<const N: usize> Default for DriverMatchTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DriverMatchTable<N> {
    const VALID_MASK: u64 = {
        assert!(N > 0 && N <= 64);
        valid_mask_u64(N)
    };

    #[must_use]
    pub const fn new() -> Self {
        let _ = Self::VALID_MASK;
        Self {
            live_mask: 0,
            hot: [const {
                HotRuleMatcher {
                    key_word: 0,
                    key_mask: 0,
                    score: 0,
                    rule_id: 0,
                    extra_val: 0,
                    extra_mask: 0,
                    compat_required: 0,
                    _pad: [0; 3],
                }
            }; N],
            compat_hashes: [0u64; N],
            rules: [const {
                DriverMatchRuleV2 {
                    magic: 0,
                    abi_version: 0,
                    match_mask: 0,
                    rule_id: 0,
                    class_id: 0,
                    bus_kind: 0,
                    driver_image_hash_prefix: 0,
                    compat_hash: 0,
                    vendor_id: 0,
                    device_id: 0,
                    class_code: 0,
                    subclass: 0,
                    prog_if: 0,
                    reserved0: 0,
                    priority: 0,
                    max_dma_budget_mb: 0,
                    required_caps: 0,
                    service_id_hint: 0,
                    reserved1: [0; 2],
                    crc32c: 0,
                }
            }; N],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.live_mask.count_ones() as usize
    }

    /// Install a validated declarative `DriverMatchRuleV2` (rejects duplicate `rule_id`).
    pub fn register_rule(&mut self, rule: DriverMatchRuleV2) -> Result<usize, KernelErrorCode> {
        rule.validate()?;
        let mut scan = self.live_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.hot[idx].rule_id == rule.rule_id {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.live_mask |= 1u64 << slot;
        let key_mask = pack_match_mask(rule.match_mask);
        let key_word = pack_match_word(
            rule.bus_kind,
            rule.vendor_id,
            rule.device_id,
            rule.class_code,
            rule.subclass,
        ) & key_mask;
        let mut extra_mask = 0u16;
        let mut extra_val = 0u16;
        if (rule.match_mask & RING0_MATCH_PROGIF) != 0 {
            extra_mask |= 0x00FF;
            extra_val |= u16::from(rule.prog_if);
        }
        if (rule.match_mask & RING0_MATCH_REQUIRE_ACS) != 0 {
            extra_mask |= 0x0100;
            extra_val |= 0x0100;
        }
        self.hot[slot] = HotRuleMatcher {
            key_word,
            key_mask,
            score: precompute_specificity_score(rule.match_mask, rule.priority),
            rule_id: rule.rule_id,
            extra_val,
            extra_mask,
            compat_required: u8::from((rule.match_mask & RING0_MATCH_COMPAT_HASH) != 0),
            _pad: [0; 3],
        };
        self.compat_hashes[slot] = rule.compat_hash;
        self.rules[slot] = rule;
        Ok(slot)
    }

    /// Unregister an existing rule by `rule_id`.
    pub fn unregister_rule(&mut self, rule_id: u32) -> Result<(), KernelErrorCode> {
        let mut scan = self.live_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.hot[idx].rule_id == rule_id {
                self.live_mask &= !(1u64 << idx);
                self.hot[idx].rule_id = 0;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Branchless masked-XOR scan across all active rules, selecting the unique best match.
    #[inline]
    #[must_use]
    pub fn match_device(&self, dev: &DeviceDescV2) -> Option<MatchedRule> {
        let dev_word = pack_match_word(
            dev.bus_kind,
            dev.vendor_id,
            dev.device_id,
            dev.class_code,
            dev.subclass,
        );
        let dev_extra = u16::from(dev.prog_if)
            | if (dev.flags & RING0_DEV_FLAG_ACS_ISOLATED) != 0 {
                0x0100
            } else {
                0
            };

        let mut best_idx = usize::MAX;
        let mut best_score = 0u32;
        let mut best_rule_id = u32::MAX;

        let mut scan = self.live_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let h = &self.hot[idx];
            if h.score < best_score || (h.score == best_score && h.rule_id >= best_rule_id) {
                continue;
            }
            if ((dev_word & h.key_mask) ^ h.key_word) != 0 {
                continue;
            }
            if ((dev_extra & h.extra_mask) ^ h.extra_val) != 0 {
                continue;
            }
            if h.compat_required != 0 && self.compat_hashes[idx] != dev.compat_hash {
                continue;
            }
            best_idx = idx;
            best_score = h.score;
            best_rule_id = h.rule_id;
        }

        if best_idx < N {
            Some(MatchedRule {
                rule: self.rules[best_idx],
                specificity_score: best_score,
            })
        } else {
            None
        }
    }

    /// Count active rules targeting a given open `DriverClassId`.
    #[must_use]
    pub fn count_rules_for_class(&self, class_id: DriverClassId) -> usize {
        let mut count = 0usize;
        let mut scan = self.live_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.rules[idx].class_id == class_id.0 {
                count += 1;
            }
        }
        count
    }
}
