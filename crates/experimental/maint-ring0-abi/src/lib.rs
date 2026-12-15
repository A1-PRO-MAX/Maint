//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` `#[repr(C)]` kernel docking ABI
//! for future native Rust OS kernels (Ring 0/1/2).
//!
//! All structures carry explicit padding fields (zero uninitialized stack leakage across protection
//! rings), fixed little-endian byte encoders/decoders (zero `unsafe` transmute), Castagnoli CRC32C
//! integrity tags, and compile-time `size_of` / `align_of` assertions.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

/// Magic header identifying Maint Rust-OS ABI v1 (`"MROS"`).
pub const RUSTOS_ABI_MAGIC: u32 = 0x4D52_4F53;
/// Current ABI wire version.
pub const RUSTOS_ABI_VERSION_V1: u16 = 1;

/// CPU architecture identifiers (`KernelBootInfoV1::arch_id`).
pub const ARCH_X86_64: u16 = 1;
pub const ARCH_AARCH64: u16 = 2;
pub const ARCH_RISCV64: u16 = 3;

/// Hardware capability bitmask flags (`KernelBootInfoV1::hw_caps_flags`).
pub const HW_CAP_IOMMU: u8 = 1 << 0;
pub const HW_CAP_MPK_PKU: u8 = 1 << 1;
pub const HW_CAP_MTE: u8 = 1 << 2;
pub const HW_CAP_CHERI: u8 = 1 << 3;
pub const HW_CAP_UMWAIT: u8 = 1 << 4;
pub const HW_CAP_ZNS_FDP: u8 = 1 << 5;
pub const HW_CAP_CXL: u8 = 1 << 6;

/// Wait strategy hints for cross-ring shared-memory MCP ring buffers (`ShmRingProducerLineV1::notify_wait_hint`).
pub const WAIT_HINT_BUSY_SPIN: u32 = 0;
pub const WAIT_HINT_UMWAIT_TPAUSE: u32 = 1;
pub const WAIT_HINT_DOORBELL_IRQ: u32 = 2;

/// QoS scheduling classes (`ShmRingProducerLineV1::qos_class`).
pub const QOS_LATENCY_CRITICAL: u8 = 0;
pub const QOS_INTERACTIVE: u8 = 1;
pub const QOS_BACKGROUND: u8 = 2;

/// Capability object kinds (`CapSlotDescV1::cap_kind`).
pub const CAP_KIND_SHM_BUFFER: u16 = 1;
pub const CAP_KIND_PAGE_GRANT: u16 = 2;
pub const CAP_KIND_FID_9P: u16 = 3;
pub const CAP_KIND_DEVICE_MMIO: u16 = 4;
pub const CAP_KIND_DMA_BUF_SCANOUT: u16 = 5;
pub const CAP_KIND_KV_PREFIX_POOL: u16 = 6;

/// Capability slot lifecycle flags (`CapSlotDescV1::flags`).
pub const CAP_FLAG_LIVE: u16 = 1 << 0;
pub const CAP_FLAG_RETIRED_EXHAUSTED: u16 = 1 << 1;
pub const CAP_FLAG_REVOKED: u16 = 1 << 2;

/// Zero-copy page grant permissions (`PageGrantDescV1::perm_flags`).
pub const PAGE_PERM_READ: u32 = 1 << 0;
pub const PAGE_PERM_WRITE: u32 = 1 << 1;
pub const PAGE_PERM_NOEXEC: u32 = 1 << 2;
pub const PAGE_PERM_IOMMU_BOUND: u32 = 1 << 3;
pub const PAGE_PERM_CXL_COHERENT: u32 = 1 << 4;
pub const PAGE_PERM_DMA_BUF_SCANOUT: u32 = 1 << 5;

/// Memory tier identifiers (`PageGrantDescV1::mem_tier`).
pub const MEM_TIER_LOCAL_DRAM: u8 = 0;
pub const MEM_TIER_CXL_POOL: u8 = 1;
pub const MEM_TIER_DEVICE_VRAM: u8 = 2;
pub const MEM_TIER_PMEM: u8 = 3;

/// Asymmetric replication tiers (`ZnsObjectZoneHintV1::replica_tier`).
pub const REPLICA_TIER_R1_SINGLE: u8 = 1;
pub const REPLICA_TIER_R2_DUAL: u8 = 2;

/// Object mutability hints (`ZnsObjectZoneHintV1::mutability`).
pub const MUTABILITY_IMMUTABLE_CAS: u8 = 0;
pub const MUTABILITY_APPEND_ONLY_LOG: u8 = 1;
pub const MUTABILITY_EPHEMERAL_SCRATCH: u8 = 2;

/// Pure `#![no_std]` Castagnoli CRC32C (`0x82F6_3B78`) for zero-dependency ABI integrity checks.
#[must_use]
pub const fn crc32c_abi(bytes: &[u8]) -> u32 {
    let mut crc: u32 = !0u32;
    let mut i = 0usize;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0u8;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78u32 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

#[inline]
const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
const fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) {
    dst[off..off + src.len()].copy_from_slice(src);
}

/// 1. Bootloader / Hypervisor -> Ring 0/1 kernel startup handoff descriptor (exact 128 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelBootInfoV1 {
    pub magic: u32,
    pub abi_version: u16,
    pub arch_id: u16,
    pub page_shift: u8,
    pub hw_caps_flags: u8,
    pub reserved_0: u16,
    pub mem_map_entries: u32,
    pub mem_map_phys_addr: u64,
    pub hhdm_offset: u64,
    pub acpi_or_dtb_phys: u64,
    pub root_cap_table_phys: u64,
    pub root_cap_slot_count: u32,
    pub boot_ring_count: u32,
    pub boot_epoch_secs: u64,
    pub entropy_seed: [u8; 32],
    pub kernel_cmd_ring_phys: u64,
    pub kernel_cmd_ring_len: u32,
    pub reserved_1: u32,
    pub boot_flags: u64,
    pub header_crc32c: u32,
    pub reserved_2: u32,
}

const _: () = assert!(core::mem::size_of::<KernelBootInfoV1>() == 128);
const _: () = assert!(core::mem::align_of::<KernelBootInfoV1>() == 8);

impl KernelBootInfoV1 {
    /// Encode all 128 bytes in canonical little-endian ABI order.
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let mut out = [0u8; 128];
        write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        write_bytes(&mut out, 6, &self.arch_id.to_le_bytes());
        out[8] = self.page_shift;
        out[9] = self.hw_caps_flags;
        write_bytes(&mut out, 10, &self.reserved_0.to_le_bytes());
        write_bytes(&mut out, 12, &self.mem_map_entries.to_le_bytes());
        write_bytes(&mut out, 16, &self.mem_map_phys_addr.to_le_bytes());
        write_bytes(&mut out, 24, &self.hhdm_offset.to_le_bytes());
        write_bytes(&mut out, 32, &self.acpi_or_dtb_phys.to_le_bytes());
        write_bytes(&mut out, 40, &self.root_cap_table_phys.to_le_bytes());
        write_bytes(&mut out, 48, &self.root_cap_slot_count.to_le_bytes());
        write_bytes(&mut out, 52, &self.boot_ring_count.to_le_bytes());
        write_bytes(&mut out, 56, &self.boot_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 64, &self.entropy_seed);
        write_bytes(&mut out, 96, &self.kernel_cmd_ring_phys.to_le_bytes());
        write_bytes(&mut out, 104, &self.kernel_cmd_ring_len.to_le_bytes());
        write_bytes(&mut out, 108, &self.reserved_1.to_le_bytes());
        write_bytes(&mut out, 112, &self.boot_flags.to_le_bytes());
        write_bytes(&mut out, 120, &self.header_crc32c.to_le_bytes());
        write_bytes(&mut out, 124, &self.reserved_2.to_le_bytes());
        out
    }

    /// Decode from a 128-byte little-endian ABI frame.
    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut entropy_seed = [0u8; 32];
        entropy_seed.copy_from_slice(&buf[64..96]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            arch_id: read_u16_le(buf, 6),
            page_shift: buf[8],
            hw_caps_flags: buf[9],
            reserved_0: read_u16_le(buf, 10),
            mem_map_entries: read_u32_le(buf, 12),
            mem_map_phys_addr: read_u64_le(buf, 16),
            hhdm_offset: read_u64_le(buf, 24),
            acpi_or_dtb_phys: read_u64_le(buf, 32),
            root_cap_table_phys: read_u64_le(buf, 40),
            root_cap_slot_count: read_u32_le(buf, 48),
            boot_ring_count: read_u32_le(buf, 52),
            boot_epoch_secs: read_u64_le(buf, 56),
            entropy_seed,
            kernel_cmd_ring_phys: read_u64_le(buf, 96),
            kernel_cmd_ring_len: read_u32_le(buf, 104),
            reserved_1: read_u32_le(buf, 108),
            boot_flags: read_u64_le(buf, 112),
            header_crc32c: read_u32_le(buf, 120),
            reserved_2: read_u32_le(buf, 124),
        }
    }

    /// Compute Castagnoli CRC32C over bytes `0..120`.
    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..120])
    }

    /// Populate `header_crc32c` in place.
    pub fn seal(&mut self) {
        self.header_crc32c = self.compute_crc32c();
    }

    /// Verify magic, ABI version, valid page shift (`12 | 14 | 21`), and CRC32C integrity.
    #[must_use]
    pub fn validate(&self) -> bool {
        self.magic == RUSTOS_ABI_MAGIC
            && self.abi_version == RUSTOS_ABI_VERSION_V1
            && matches!(self.arch_id, ARCH_X86_64 | ARCH_AARCH64 | ARCH_RISCV64)
            && matches!(self.page_shift, 12 | 14 | 21)
            && self.header_crc32c == self.compute_crc32c()
    }
}

/// 2A. Cross-ring shared-memory MCP ring producer cache line (exact 64 bytes, 64-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingProducerLineV1 {
    pub prod_seq: u64,
    pub capacity_pow2: u32,
    pub slot_stride_bytes: u32,
    pub notify_wait_hint: u32,
    pub qos_class: u8,
    pub reserved: [u8; 43],
}

const _: () = assert!(core::mem::size_of::<ShmRingProducerLineV1>() == 64);
const _: () = assert!(core::mem::align_of::<ShmRingProducerLineV1>() == 64);

impl ShmRingProducerLineV1 {
    /// Validate power-of-two capacity (`>= 2`), slot stride (`>= 16`), and QoS/wait enums.
    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.capacity_pow2 >= 2
            && self.capacity_pow2.is_power_of_two()
            && self.slot_stride_bytes >= 16
            && self.notify_wait_hint <= WAIT_HINT_DOORBELL_IRQ
            && self.qos_class <= QOS_BACKGROUND
    }
}

/// 2B. Cross-ring shared-memory MCP ring consumer cache line (exact 64 bytes, 64-byte aligned).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingConsumerLineV1 {
    pub cons_seq: u64,
    pub overrun_count: u64,
    pub crc_error_count: u64,
    pub last_heartbeat_tick: u64,
    pub reserved: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<ShmRingConsumerLineV1>() == 64);
const _: () = assert!(core::mem::align_of::<ShmRingConsumerLineV1>() == 64);

/// Dual-cache-line shared-memory ring header eliminating producer/consumer false sharing (exact 128 bytes).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingHeaderV1 {
    pub producer: ShmRingProducerLineV1,
    pub consumer: ShmRingConsumerLineV1,
}

const _: () = assert!(core::mem::size_of::<ShmRingHeaderV1>() == 128);
const _: () = assert!(core::mem::align_of::<ShmRingHeaderV1>() == 64);

impl ShmRingHeaderV1 {
    /// Compute occupied slots using wrapping subtraction clamped to capacity (never underflows).
    #[inline]
    #[must_use]
    pub const fn occupied_slots(&self) -> u64 {
        let diff = self.producer.prod_seq.wrapping_sub(self.consumer.cons_seq);
        let cap = self.producer.capacity_pow2 as u64;
        if diff > cap { cap } else { diff }
    }
}

/// Per-slot header preceding each `MFR1` wire frame inside a shared-memory ring (exact 16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmFrameSlotHeaderV1 {
    pub seq: u64,
    pub payload_len: u32,
    pub flags: u16,
    pub frame_kind: u16,
}

const _: () = assert!(core::mem::size_of::<ShmFrameSlotHeaderV1>() == 16);
const _: () = assert!(core::mem::align_of::<ShmFrameSlotHeaderV1>() == 8);

/// 3. Kernel OCap capability table slot descriptor (exact 64 bytes, 1:1 with `maint-ring0-wire::CapHandle`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapSlotDescV1 {
    pub cap_id: u64,
    pub parent_cap_id: u64,
    pub object_ref: u64,
    pub len_bytes: u64,
    pub generation: u32,
    pub rights_mask: u32,
    pub owner_domain_id: u32,
    pub revocation_epoch: u32,
    pub cap_kind: u16,
    pub flags: u16,
    pub reserved: u32,
    pub slot_crc32c: u32,
    pub pad: u32,
}

const _: () = assert!(core::mem::size_of::<CapSlotDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<CapSlotDescV1>() == 8);

impl CapSlotDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.cap_id.to_le_bytes());
        write_bytes(&mut out, 8, &self.parent_cap_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.object_ref.to_le_bytes());
        write_bytes(&mut out, 24, &self.len_bytes.to_le_bytes());
        write_bytes(&mut out, 32, &self.generation.to_le_bytes());
        write_bytes(&mut out, 36, &self.rights_mask.to_le_bytes());
        write_bytes(&mut out, 40, &self.owner_domain_id.to_le_bytes());
        write_bytes(&mut out, 44, &self.revocation_epoch.to_le_bytes());
        write_bytes(&mut out, 48, &self.cap_kind.to_le_bytes());
        write_bytes(&mut out, 50, &self.flags.to_le_bytes());
        write_bytes(&mut out, 52, &self.reserved.to_le_bytes());
        write_bytes(&mut out, 56, &self.slot_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.pad.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            cap_id: read_u64_le(buf, 0),
            parent_cap_id: read_u64_le(buf, 8),
            object_ref: read_u64_le(buf, 16),
            len_bytes: read_u64_le(buf, 24),
            generation: read_u32_le(buf, 32),
            rights_mask: read_u32_le(buf, 36),
            owner_domain_id: read_u32_le(buf, 40),
            revocation_epoch: read_u32_le(buf, 44),
            cap_kind: read_u16_le(buf, 48),
            flags: read_u16_le(buf, 50),
            reserved: read_u32_le(buf, 52),
            slot_crc32c: read_u32_le(buf, 56),
            pad: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.slot_crc32c = self.compute_crc32c();
    }

    #[must_use]
    pub fn verify_crc(&self) -> bool {
        self.slot_crc32c == self.compute_crc32c()
    }

    #[inline]
    #[must_use]
    pub const fn is_live(&self) -> bool {
        (self.flags & CAP_FLAG_LIVE) != 0
            && (self.flags & (CAP_FLAG_REVOKED | CAP_FLAG_RETIRED_EXHAUSTED)) == 0
    }
}

/// 4. Zero-copy shared page / DMA-BUF / CXL coherent weight-page grant descriptor (exact 64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageGrantDescV1 {
    pub grant_id: u64,
    pub cap_id: u64,
    pub phys_or_iova_base: u64,
    pub byte_len: u64,
    pub generation: u32,
    pub perm_flags: u32,
    pub mpk_or_mte_tag: u16,
    pub page_shift: u8,
    pub mem_tier: u8,
    pub owner_domain_id: u32,
    pub expires_epoch_secs: u64,
    pub grant_crc32c: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<PageGrantDescV1>() == 64);
const _: () = assert!(core::mem::align_of::<PageGrantDescV1>() == 8);

impl PageGrantDescV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        write_bytes(&mut out, 0, &self.grant_id.to_le_bytes());
        write_bytes(&mut out, 8, &self.cap_id.to_le_bytes());
        write_bytes(&mut out, 16, &self.phys_or_iova_base.to_le_bytes());
        write_bytes(&mut out, 24, &self.byte_len.to_le_bytes());
        write_bytes(&mut out, 32, &self.generation.to_le_bytes());
        write_bytes(&mut out, 36, &self.perm_flags.to_le_bytes());
        write_bytes(&mut out, 40, &self.mpk_or_mte_tag.to_le_bytes());
        out[42] = self.page_shift;
        out[43] = self.mem_tier;
        write_bytes(&mut out, 44, &self.owner_domain_id.to_le_bytes());
        write_bytes(&mut out, 48, &self.expires_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 56, &self.grant_crc32c.to_le_bytes());
        write_bytes(&mut out, 60, &self.reserved.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 64]) -> Self {
        Self {
            grant_id: read_u64_le(buf, 0),
            cap_id: read_u64_le(buf, 8),
            phys_or_iova_base: read_u64_le(buf, 16),
            byte_len: read_u64_le(buf, 24),
            generation: read_u32_le(buf, 32),
            perm_flags: read_u32_le(buf, 36),
            mpk_or_mte_tag: read_u16_le(buf, 40),
            page_shift: buf[42],
            mem_tier: buf[43],
            owner_domain_id: read_u32_le(buf, 44),
            expires_epoch_secs: read_u64_le(buf, 48),
            grant_crc32c: read_u32_le(buf, 56),
            reserved: read_u32_le(buf, 60),
        }
    }

    #[must_use]
    pub fn compute_crc32c(&self) -> u32 {
        let bytes = self.to_le_bytes();
        crc32c_abi(&bytes[..56])
    }

    pub fn seal(&mut self) {
        self.grant_crc32c = self.compute_crc32c();
    }

    /// Verify page alignment of base/length, valid page shift & memory tier, and CRC32C integrity.
    #[must_use]
    pub fn validate(&self) -> bool {
        if !matches!(self.page_shift, 12 | 14 | 21) || self.mem_tier > MEM_TIER_PMEM {
            return false;
        }
        let page_mask = (1u64 << self.page_shift) - 1;
        (self.phys_or_iova_base & page_mask) == 0
            && self.byte_len > 0
            && (self.byte_len & page_mask) == 0
            && self.grant_crc32c == self.compute_crc32c()
    }
}

/// 5. Write-time asymmetric `R1`/`R2` storage & NVMe `ZNS`/`FDP` stream placement hint (exact 32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZnsObjectZoneHintV1 {
    pub owner_principal_hash: u64,
    pub ttl_epoch_secs: u64,
    pub gen_epoch: u64,
    pub placement_handle: u16,
    pub replica_tier: u8,
    pub mutability: u8,
    pub schema_id: u32,
}

const _: () = assert!(core::mem::size_of::<ZnsObjectZoneHintV1>() == 32);
const _: () = assert!(core::mem::align_of::<ZnsObjectZoneHintV1>() == 8);

impl ZnsObjectZoneHintV1 {
    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        write_bytes(&mut out, 0, &self.owner_principal_hash.to_le_bytes());
        write_bytes(&mut out, 8, &self.ttl_epoch_secs.to_le_bytes());
        write_bytes(&mut out, 16, &self.gen_epoch.to_le_bytes());
        write_bytes(&mut out, 24, &self.placement_handle.to_le_bytes());
        out[26] = self.replica_tier;
        out[27] = self.mutability;
        write_bytes(&mut out, 28, &self.schema_id.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            owner_principal_hash: read_u64_le(buf, 0),
            ttl_epoch_secs: read_u64_le(buf, 8),
            gen_epoch: read_u64_le(buf, 16),
            placement_handle: read_u16_le(buf, 24),
            replica_tier: buf[26],
            mutability: buf[27],
            schema_id: read_u32_le(buf, 28),
        }
    }

    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.owner_principal_hash != 0
            && self.schema_id != 0
            && matches!(
                self.replica_tier,
                REPLICA_TIER_R1_SINGLE | REPLICA_TIER_R2_DUAL
            )
            && self.mutability <= MUTABILITY_EPHEMERAL_SCRATCH
    }
}
