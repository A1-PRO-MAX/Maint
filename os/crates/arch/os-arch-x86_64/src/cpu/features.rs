//! One-shot cached x86_64 `CPUID` feature discovery (`#![no_std]`, ZERO `unsafe`).
//!
//! Queries `CPUID` leaves `0`, `1`, `7.0`, `0xD.1`, and `0x8000_0007` at most once and caches
//! the packed bitmask in an `AtomicU32` so hot paths (`crc32c_gpr`, `rdrand64`, `invpcid`,
//! `sha256_accel`) never serialize the CPU pipeline with repeated `cpuid` instructions.

use core::sync::atomic::{AtomicU32, Ordering};

const FLAG_INITIALIZED: u32 = 1 << 31;

/// Hardware capability bitmask detected via `CPUID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuFeatures(u32);

impl CpuFeatures {
    pub const SSE42_CRC32C: u32 = 1 << 0;
    pub const PCID: u32 = 1 << 1;
    pub const INVPCID: u32 = 1 << 2;
    pub const RDRAND: u32 = 1 << 3;
    pub const RDSEED: u32 = 1 << 4;
    pub const SHANI: u32 = 1 << 5;
    pub const XSAVE: u32 = 1 << 6;
    pub const XSAVEOPT: u32 = 1 << 7;
    pub const FSGSBASE: u32 = 1 << 8;
    pub const SMEP: u32 = 1 << 9;
    pub const SMAP: u32 = 1 << 10;
    pub const INVARIANT_TSC: u32 = 1 << 11;
    pub const PCLMULQDQ: u32 = 1 << 12;
    pub const AVX2: u32 = 1 << 13;
    pub const WAITPKG: u32 = 1 << 14;
    pub const SSE41: u32 = 1 << 15;

    /// Construct from raw capability bits (deterministic helper for tests / bare-metal handoff).
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & !FLAG_INITIALIZED)
    }

    /// Raw capability bitmask (excluding internal init sentinel).
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0 & !FLAG_INITIALIZED
    }

    /// Detect and cache CPU hardware features once per process/boot (lock-free, 0 `unsafe`).
    #[inline]
    #[must_use]
    pub fn detect() -> Self {
        static CACHED: AtomicU32 = AtomicU32::new(0);
        let raw = CACHED.load(Ordering::Relaxed);
        if (raw & FLAG_INITIALIZED) != 0 {
            return Self(raw & !FLAG_INITIALIZED);
        }
        let detected = Self::detect_uncached();
        CACHED.store(detected.0 | FLAG_INITIALIZED, Ordering::Relaxed);
        detected
    }

    #[cold]
    fn detect_uncached() -> Self {
        #[cfg(all(target_arch = "x86_64", not(miri)))]
        {
            let mut bits = 0u32;
            let leaf0 = core::arch::x86_64::__cpuid(0);
            let max_leaf = leaf0.eax;
            let mut osxsave = false;
            if max_leaf >= 1 {
                let leaf1 = core::arch::x86_64::__cpuid(1);
                if (leaf1.ecx & (1 << 1)) != 0 {
                    bits |= Self::PCLMULQDQ;
                }
                if (leaf1.ecx & (1 << 19)) != 0 {
                    bits |= Self::SSE41;
                }
                if (leaf1.ecx & (1 << 20)) != 0 {
                    bits |= Self::SSE42_CRC32C;
                }
                if (leaf1.ecx & (1 << 17)) != 0 {
                    bits |= Self::PCID;
                }
                if (leaf1.ecx & (1 << 26)) != 0 {
                    bits |= Self::XSAVE;
                }
                osxsave = (leaf1.ecx & (1 << 27)) != 0;
                if (leaf1.ecx & (1 << 30)) != 0 {
                    bits |= Self::RDRAND;
                }
            }
            if max_leaf >= 7 {
                let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
                if (leaf7.ebx & (1 << 0)) != 0 {
                    bits |= Self::FSGSBASE;
                }
                if osxsave && (leaf7.ebx & (1 << 5)) != 0 {
                    bits |= Self::AVX2;
                }
                if (leaf7.ebx & (1 << 7)) != 0 {
                    bits |= Self::SMEP;
                }
                if (leaf7.ebx & (1 << 10)) != 0 {
                    bits |= Self::INVPCID;
                }
                if (leaf7.ebx & (1 << 18)) != 0 {
                    bits |= Self::RDSEED;
                }
                if (leaf7.ebx & (1 << 20)) != 0 {
                    bits |= Self::SMAP;
                }
                if (leaf7.ebx & (1 << 29)) != 0 {
                    bits |= Self::SHANI;
                }
                if (leaf7.ecx & (1 << 5)) != 0 {
                    bits |= Self::WAITPKG;
                }
            }
            if max_leaf >= 0x0D && (bits & Self::XSAVE) != 0 {
                let leaf_d1 = core::arch::x86_64::__cpuid_count(0x0D, 1);
                if (leaf_d1.eax & (1 << 0)) != 0 {
                    bits |= Self::XSAVEOPT;
                }
            }
            let max_ext = core::arch::x86_64::__cpuid(0x8000_0000).eax;
            if max_ext >= 0x8000_0007 {
                let ext7 = core::arch::x86_64::__cpuid(0x8000_0007);
                if (ext7.edx & (1 << 8)) != 0 {
                    bits |= Self::INVARIANT_TSC;
                }
            }
            Self(bits)
        }
        #[cfg(not(all(target_arch = "x86_64", not(miri))))]
        {
            Self(0)
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_sse42_crc32c(self) -> bool {
        (self.0 & Self::SSE42_CRC32C) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_pcid(self) -> bool {
        (self.0 & Self::PCID) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_invpcid(self) -> bool {
        (self.0 & Self::INVPCID) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_rdrand(self) -> bool {
        (self.0 & Self::RDRAND) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_rdseed(self) -> bool {
        (self.0 & Self::RDSEED) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_shani(self) -> bool {
        (self.0 & Self::SHANI) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_xsaveopt(self) -> bool {
        (self.0 & Self::XSAVEOPT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_fsgsbase(self) -> bool {
        (self.0 & Self::FSGSBASE) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_smep(self) -> bool {
        (self.0 & Self::SMEP) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_smap(self) -> bool {
        (self.0 & Self::SMAP) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_invariant_tsc(self) -> bool {
        (self.0 & Self::INVARIANT_TSC) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_pclmulqdq(self) -> bool {
        (self.0 & Self::PCLMULQDQ) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_avx2(self) -> bool {
        (self.0 & Self::AVX2) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_waitpkg(self) -> bool {
        (self.0 & Self::WAITPKG) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_sse41(self) -> bool {
        (self.0 & Self::SSE41) != 0
    }
}
