//! Canonical magic headers, architecture/ISA/firmware flags, Plan 9 object kinds,
//! and Zero-PTY boot contract constants for the bare-metal ABI (`maint-ring0-abi`).

/// Magic header identifying Maint Rust-OS ABI v1 (`"MROS"`).
pub const RUSTOS_ABI_MAGIC: u32 = 0x4D52_4F53;
/// Magic header identifying shared-memory ring producer header (`"MSHR"`).
pub const SHM_RING_MAGIC: u32 = 0x4D53_4852;
/// Magic header identifying Ring 0 -> Ring 1 governance request descriptor (`"MGVR"`).
pub const GOV_REQ_MAGIC: u32 = 0x4D47_5652;
/// Magic header identifying Ring 1 -> Ring 0 governance verdict descriptor (`"MGVV"`).
pub const GOV_VERDICT_MAGIC: u32 = 0x4D47_5656;
/// Magic header identifying Ring 1 governance policy commit descriptor (`"MGVP"`).
pub const GOV_POLICY_MAGIC: u32 = 0x4D47_5650;
/// Magic header identifying global uniform object reference (`"MGOR"`).
pub const GLOBAL_OBJ_REF_MAGIC: u32 = 0x4D47_4F52;
/// Magic header identifying Zero-PTY structured kernel diagnostics frame (`"MSDF"`).
pub const STRUCT_DIAG_MAGIC: u32 = 0x4D53_4446;
/// Magic header identifying hardware topology descriptor (`"MHWT"`).
pub const HW_TOPO_MAGIC: u32 = 0x4D48_5754;
/// Magic header identifying firmware attestation descriptor (`"MFWA"`).
pub const FW_ATTEST_MAGIC: u32 = 0x4D46_5741;
/// Magic header identifying NVMe 2.0 FDP / ZNS zone descriptor (`"MFDP"`).
pub const NVME_FDP_MAGIC: u32 = 0x4D46_4450;

/// Current ABI wire version.
pub const RUSTOS_ABI_VERSION_V1: u16 = 1;
/// Maximum allowed SHM ring slot stride (1 MiB) preventing corrupted stride allocations.
pub const MAX_SHM_SLOT_STRIDE_BYTES: u32 = 1024 * 1024;

/// CPU architecture identifiers (`KernelBootInfoV1::arch_id`, `HwTopologyDescV1::arch_id`).
pub const ARCH_X86_64: u16 = 1;
pub const ARCH_AARCH64: u16 = 2;
pub const ARCH_RISCV64: u16 = 3;

/// Boot contract flags (`KernelBootInfoV1::boot_flags`).
pub const BOOT_CONTRACT_ZERO_PTY_ENFORCED: u64 = 1 << 0;
pub const BOOT_CONTRACT_GLOBAL_UNIFORM_ADDR: u64 = 1 << 1;
pub const BOOT_CONTRACT_STRICT_MCP_BUS: u64 = 1 << 2;
pub const BOOT_CONTRACT_PLAN9_SYNTH_NS: u64 = 1 << 3;

/// Hardware capability bitmask flags (`KernelBootInfoV1::hw_caps_flags`).
pub const HW_CAP_IOMMU: u8 = 1 << 0;
pub const HW_CAP_MPK_PKU: u8 = 1 << 1;
pub const HW_CAP_MTE: u8 = 1 << 2;
pub const HW_CAP_CHERI: u8 = 1 << 3;
pub const HW_CAP_UMWAIT: u8 = 1 << 4;
pub const HW_CAP_ZNS_FDP: u8 = 1 << 5;
pub const HW_CAP_CXL: u8 = 1 << 6;
pub const HW_CAP_ALL: u8 = HW_CAP_IOMMU
    | HW_CAP_MPK_PKU
    | HW_CAP_MTE
    | HW_CAP_CHERI
    | HW_CAP_UMWAIT
    | HW_CAP_ZNS_FDP
    | HW_CAP_CXL;

/// Hardware ISA feature bitmask (`HwTopologyDescV1::isa_feature_mask`).
pub const ISA_X86_SSE42: u64 = 1 << 0;
pub const ISA_X86_AVX2: u64 = 1 << 1;
pub const ISA_X86_PCLMULQDQ: u64 = 1 << 2;
pub const ISA_X86_AESNI: u64 = 1 << 3;
pub const ISA_X86_SHA_NI: u64 = 1 << 4;
pub const ISA_X86_WAITPKG_UMWAIT: u64 = 1 << 5;
pub const ISA_ARM_CRC32: u64 = 1 << 8;
pub const ISA_ARM_NEON: u64 = 1 << 9;
pub const ISA_ARM_SVE: u64 = 1 << 10;
pub const ISA_ARM_MTE: u64 = 1 << 11;
pub const ISA_RISCV_V: u64 = 1 << 16;
pub const ISA_RISCV_ZBC: u64 = 1 << 17;
pub const ISA_FEATURE_ALL: u64 = ISA_X86_SSE42
    | ISA_X86_AVX2
    | ISA_X86_PCLMULQDQ
    | ISA_X86_AESNI
    | ISA_X86_SHA_NI
    | ISA_X86_WAITPKG_UMWAIT
    | ISA_ARM_CRC32
    | ISA_ARM_NEON
    | ISA_ARM_SVE
    | ISA_ARM_MTE
    | ISA_RISCV_V
    | ISA_RISCV_ZBC;

/// Monotonic hardware timer flags (`HwTopologyDescV1::clock_flags`).
pub const CLOCK_FLAG_INVARIANT_TSC: u32 = 1 << 0;
pub const CLOCK_FLAG_ART_RATIO_VALID: u32 = 1 << 1;
pub const CLOCK_FLAG_CNTVCT_USER_EL0: u32 = 1 << 2;
pub const CLOCK_FLAG_ALL: u32 =
    CLOCK_FLAG_INVARIANT_TSC | CLOCK_FLAG_ART_RATIO_VALID | CLOCK_FLAG_CNTVCT_USER_EL0;

/// IOMMU / DMA remapping hardware modes (`HwTopologyDescV1::iommu_mode`).
pub const IOMMU_MODE_NONE: u8 = 0;
pub const IOMMU_MODE_INTEL_VTD: u8 = 1;
pub const IOMMU_MODE_AMD_VI: u8 = 2;
pub const IOMMU_MODE_ARM_SMMU_V3: u8 = 3;
pub const IOMMU_MODE_RISCV_IOMMU: u8 = 4;

/// Confidential computing memory encryption modes (`HwTopologyDescV1::mem_enc_mode`).
pub const MEM_ENC_NONE: u8 = 0;
pub const MEM_ENC_AMD_SEV_SNP: u8 = 1;
pub const MEM_ENC_INTEL_TDX: u8 = 2;
pub const MEM_ENC_ARM_CCA: u8 = 3;

/// Firmware boot environment kinds (`FirmwareAttestDescV1::firmware_kind`).
pub const FW_KIND_UEFI_2_10: u16 = 1;
pub const FW_KIND_ACPI_6_5: u16 = 2;
pub const FW_KIND_FDT_DTB: u16 = 3;
pub const FW_KIND_COREBOOT: u16 = 4;
pub const FW_KIND_DIRECT_PVH: u16 = 5;

/// Firmware boot security attestation flags (`FirmwareAttestDescV1::boot_security_flags`).
pub const BOOT_SEC_SECURE_BOOT: u32 = 1 << 0;
pub const BOOT_SEC_MEASURED_TPM2: u32 = 1 << 1;
pub const BOOT_SEC_PREBOOT_DMA_PROT: u32 = 1 << 2;
pub const BOOT_SEC_KERNEL_LOCKDOWN: u32 = 1 << 3;
pub const BOOT_SEC_ZERO_PTY_LOCKED: u32 = 1 << 4;
pub const BOOT_SEC_ALL: u32 = BOOT_SEC_SECURE_BOOT
    | BOOT_SEC_MEASURED_TPM2
    | BOOT_SEC_PREBOOT_DMA_PROT
    | BOOT_SEC_KERNEL_LOCKDOWN
    | BOOT_SEC_ZERO_PTY_LOCKED;

/// Non-POSIX Plan 9 / SASOS global object kinds (`GlobalObjectRefV1::object_kind`).
pub const OBJ_KIND_9P_CTL: u16 = 1;
pub const OBJ_KIND_9P_STATUS: u16 = 2;
pub const OBJ_KIND_9P_EVENT: u16 = 3;
pub const OBJ_KIND_9P_CLONE: u16 = 4;
pub const OBJ_KIND_SHM_PAGE: u16 = 5;
pub const OBJ_KIND_NVME_ZONE: u16 = 6;

/// Access rights for global uniform object references (`GlobalObjectRefV1::access_rights`).
pub const OBJ_RIGHT_READ: u16 = 1 << 0;
pub const OBJ_RIGHT_WRITE_CTL: u16 = 1 << 1;
pub const OBJ_RIGHT_SUBSCRIBE: u16 = 1 << 2;
pub const OBJ_RIGHT_CLONE: u16 = 1 << 3;
pub const OBJ_RIGHT_ALL: u16 =
    OBJ_RIGHT_READ | OBJ_RIGHT_WRITE_CTL | OBJ_RIGHT_SUBSCRIBE | OBJ_RIGHT_CLONE;

/// Zero-PTY structured diagnostics severity (`StructuredDiagFrameV1::severity`).
pub const DIAG_SEV_TRACE: u8 = 0;
pub const DIAG_SEV_INFO: u8 = 1;
pub const DIAG_SEV_WARN: u8 = 2;
pub const DIAG_SEV_ERROR: u8 = 3;
pub const DIAG_SEV_PANIC_TRAP: u8 = 4;

/// DMA scatter-gather direction flags (`DmaSgEntryV1::dma_dir_flags`).
pub const DMA_DIR_TO_DEVICE: u8 = 1 << 0;
pub const DMA_DIR_FROM_DEVICE: u8 = 1 << 1;
pub const DMA_DIR_COHERENT_SYNC: u8 = 1 << 2;
pub const DMA_DIR_ALL: u8 = DMA_DIR_TO_DEVICE | DMA_DIR_FROM_DEVICE | DMA_DIR_COHERENT_SYNC;

/// SHM ring frame kinds (`ShmFrameSlotHeaderV1::frame_kind`).
pub const FRAME_KIND_MFR1_MCP: u16 = 1;
pub const FRAME_KIND_GOV_REQ_V1: u16 = 2;
pub const FRAME_KIND_GOV_VERDICT_V1: u16 = 3;
pub const FRAME_KIND_GOV_POLICY_COMMIT_V1: u16 = 4;
pub const FRAME_KIND_STRUCTURED_DIAG_V1: u16 = 5;
pub const FRAME_KIND_TYPED_SQE_V1: u16 = 6;
pub const FRAME_KIND_TYPED_CQE_V1: u16 = 7;

/// Governance request flags (`GovRequestDescV1::req_flags`).
pub const GOV_FLAG_DRY_RUN: u8 = 1 << 0;
pub const GOV_FLAG_APPROVE: u8 = 1 << 1;
pub const GOV_FLAG_DESTRUCTIVE: u8 = 1 << 2;
pub const GOV_FLAG_ALLOW_EMPTY_TARGETS: u8 = 1 << 3;
pub const GOV_FLAG_ENFORCE_ZERO_PTY: u8 = 1 << 4;
pub const GOV_FLAG_SESSION_APPROVED: u8 = 1 << 5;
pub const GOV_FLAG_ALL: u8 = GOV_FLAG_DRY_RUN
    | GOV_FLAG_APPROVE
    | GOV_FLAG_DESTRUCTIVE
    | GOV_FLAG_ALLOW_EMPTY_TARGETS
    | GOV_FLAG_ENFORCE_ZERO_PTY
    | GOV_FLAG_SESSION_APPROVED;

/// Governance policy commit flags (`GovPolicyCommitDescV1::flags`).
pub const POLICY_COMMIT_ZERO_PTY: u16 = 1 << 0;
pub const POLICY_COMMIT_FAIL_CLOSED_LEDGER: u16 = 1 << 1;
pub const POLICY_COMMIT_ROLLBACK: u16 = 1 << 2;
pub const POLICY_COMMIT_ALL: u16 =
    POLICY_COMMIT_ZERO_PTY | POLICY_COMMIT_FAIL_CLOSED_LEDGER | POLICY_COMMIT_ROLLBACK;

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
pub const PAGE_PERM_ALL: u32 = PAGE_PERM_READ
    | PAGE_PERM_WRITE
    | PAGE_PERM_NOEXEC
    | PAGE_PERM_IOMMU_BOUND
    | PAGE_PERM_CXL_COHERENT
    | PAGE_PERM_DMA_BUF_SCANOUT;

/// Memory tier identifiers (`PageGrantDescV1::mem_tier`).
pub const MEM_TIER_LOCAL_DRAM: u8 = 0;
pub const MEM_TIER_CXL_POOL: u8 = 1;
pub const MEM_TIER_DEVICE_VRAM: u8 = 2;
pub const MEM_TIER_PMEM: u8 = 3;

/// Asymmetric replication tiers (`ZnsObjectZoneHintV1::replica_tier`, `NvmeFdpZoneDescV1::replica_tier`).
pub const REPLICA_TIER_R1_SINGLE: u8 = 1;
pub const REPLICA_TIER_R2_DUAL: u8 = 2;

/// Object mutability hints (`ZnsObjectZoneHintV1::mutability`, `NvmeFdpZoneDescV1::mutability`).
pub const MUTABILITY_IMMUTABLE_CAS: u8 = 0;
pub const MUTABILITY_APPEND_ONLY_LOG: u8 = 1;
pub const MUTABILITY_EPHEMERAL_SCRATCH: u8 = 2;
