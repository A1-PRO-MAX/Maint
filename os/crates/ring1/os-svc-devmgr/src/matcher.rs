//! Data-Oriented SoA declarative driver match engine (`DriverMatchTable<N>`, `#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap, `< 100 ns` L1-cache streaming across 64 rules).
//!
//! Specificity scoring is order-independent and deterministic:
//! `(exact_vid_did << 16) | (compat_hash_hit << 12) | (class_sub_progif_bits << 8) | priority`,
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

/// Hot L1-dense SoA key packed to 16 B per rule (`4` rules per 64 B cache line).
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default)]
struct HotRuleKey {
    rule_id: u32,
    match_mask: u16,
    bus_kind: u16,
    vendor_id: u16,
    device_id: u16,
    class_code: u8,
    subclass: u8,
    prog_if: u8,
    priority_hi: u8,
}

const _: () = {
    assert!(core::mem::size_of::<HotRuleKey>() == 16);
};

/// Fixed-capacity SoA declarative driver match table (`1 <= N <= 64`, 0 heap, 0 hardcoding).
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct DriverMatchTable<const N: usize = 64> {
    live_mask: u64,
    hot_keys: [HotRuleKey; N],
    compat_hashes: [u64; N],
    priorities: [u16; N],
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
            hot_keys: [const {
                HotRuleKey {
                    rule_id: 0,
                    match_mask: 0,
                    bus_kind: 0,
                    vendor_id: 0,
                    device_id: 0,
                    class_code: 0,
                    subclass: 0,
                    prog_if: 0,
                    priority_hi: 0,
                }
            }; N],
            compat_hashes: [0u64; N],
            priorities: [0u16; N],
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
            if self.hot_keys[idx].rule_id == rule.rule_id {
                return Err(KernelErrorCode::ProviderConflict);
            }
        }
        let free = (!self.live_mask) & Self::VALID_MASK;
        if free == 0 {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let slot = free.trailing_zeros() as usize;
        self.live_mask |= 1u64 << slot;
        self.hot_keys[slot] = HotRuleKey {
            rule_id: rule.rule_id,
            match_mask: rule.match_mask,
            bus_kind: rule.bus_kind,
            vendor_id: rule.vendor_id,
            device_id: rule.device_id,
            class_code: rule.class_code,
            subclass: rule.subclass,
            prog_if: rule.prog_if,
            priority_hi: (rule.priority >> 8) as u8,
        };
        self.compat_hashes[slot] = rule.compat_hash;
        self.priorities[slot] = rule.priority;
        self.rules[slot] = rule;
        Ok(slot)
    }

    /// Unregister an existing rule by `rule_id`.
    pub fn unregister_rule(&mut self, rule_id: u32) -> Result<(), KernelErrorCode> {
        let mut scan = self.live_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            if self.hot_keys[idx].rule_id == rule_id {
                self.live_mask &= !(1u64 << idx);
                self.hot_keys[idx].rule_id = 0;
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Evaluate all active declarative rules against `dev`, returning the unique best match.
    #[inline]
    #[must_use]
    pub fn match_device(&self, dev: &DeviceDescV2) -> Option<MatchedRule> {
        let mut best_idx: Option<usize> = None;
        let mut best_score = 0u32;
        let mut best_rule_id = u32::MAX;

        let mut scan = self.live_mask;
        while scan != 0 {
            let idx = scan.trailing_zeros() as usize;
            scan &= scan - 1;
            let k = &self.hot_keys[idx];
            let m = k.match_mask;

            if (m & RING0_MATCH_BUS) != 0 && k.bus_kind != dev.bus_kind {
                continue;
            }
            if (m & RING0_MATCH_VENDOR) != 0 && k.vendor_id != dev.vendor_id {
                continue;
            }
            if (m & RING0_MATCH_DEVICE) != 0 && k.device_id != dev.device_id {
                continue;
            }
            if (m & RING0_MATCH_CLASS) != 0 && k.class_code != dev.class_code {
                continue;
            }
            if (m & RING0_MATCH_SUBCLASS) != 0 && k.subclass != dev.subclass {
                continue;
            }
            if (m & RING0_MATCH_PROGIF) != 0 && k.prog_if != dev.prog_if {
                continue;
            }
            if (m & RING0_MATCH_COMPAT_HASH) != 0 && self.compat_hashes[idx] != dev.compat_hash {
                continue;
            }
            if (m & RING0_MATCH_REQUIRE_ACS) != 0 && (dev.flags & RING0_DEV_FLAG_ACS_ISOLATED) == 0
            {
                continue;
            }

            let mut score = u32::from(self.priorities[idx] & 0x00FF);
            if (m & (RING0_MATCH_VENDOR | RING0_MATCH_DEVICE))
                == (RING0_MATCH_VENDOR | RING0_MATCH_DEVICE)
            {
                score |= 1u32 << 16;
            }
            if (m & RING0_MATCH_COMPAT_HASH) != 0 {
                score |= 1u32 << 12;
            }
            let class_bits = (u32::from((m & RING0_MATCH_CLASS) != 0) << 2)
                | (u32::from((m & RING0_MATCH_SUBCLASS) != 0) << 1)
                | u32::from((m & RING0_MATCH_PROGIF) != 0);
            score |= class_bits << 8;
            score |= u32::from((m & RING0_MATCH_VENDOR) != 0) << 11;

            let better = match best_idx {
                None => true,
                Some(_) => score > best_score || (score == best_score && k.rule_id < best_rule_id),
            };
            if better {
                best_idx = Some(idx);
                best_score = score;
                best_rule_id = k.rule_id;
            }
        }

        best_idx.map(|idx| MatchedRule {
            rule: self.rules[idx],
            specificity_score: best_score,
        })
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
