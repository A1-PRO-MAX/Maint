//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` strict ABI v2
//! for non-POSIX, Zero-PTY, capability-governed native Rust kernels (`os-abi`).
//!
//! All wire descriptors use canonical `*V2` naming and `RING0_*` constants. There are no
//! legacy `*_V1` or compatibility aliases.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod accel_grant;
pub mod addressing;
pub mod arch_port;
pub mod async_abi;
pub mod audit;
pub mod batch_ipc;
pub mod bitset_pool;
pub mod boot;
pub mod boot_handoff;
pub mod boot_info;
pub mod bus_frame;
pub mod bus_payload;
pub mod bus_reply;
pub mod cap_obj;
pub mod codec;
pub mod compositor_abi;
pub mod console_shm;
pub mod constants;
pub mod crypto;
pub mod device_abi;
pub mod display_abi;
pub mod display_geom;
pub mod dma_nvme;
pub mod driver_grant;
pub mod driver_loop;
pub mod driver_ports;
pub mod error;
pub mod fast_ipc;
pub mod firmware_abi;
pub mod idl;
pub mod input_abi;
pub mod ipc;
pub mod lease;
pub mod lockfree;
pub mod mpsc_ring;
pub mod native_bus;
pub mod nvme;
pub mod page_grant;
pub mod passthrough_abi;
pub mod pipeline_abi;
pub mod policy;
pub mod policy_desc;
pub mod procmgr_abi;
pub mod rescue_port;
pub mod service_channel;
pub mod shared_epoch;
pub mod shm_ring;
pub mod shm_slot;
pub mod shm_spsc;
pub mod state_machine;
pub mod syscall_abi;
pub mod theme_abi;
pub mod thread_abi;
pub mod tlv;
pub mod topology;
pub mod upcall_abi;
pub mod uri;

pub use accel_grant::{AccelQueueGrantV2, TimelineFenceV2};
pub use addressing::{DiagFrameV2, GlobalObjectRefV2};
pub use arch_port::{
    ArchPort, ArchStub, AsidPoolId, BusRootScanPort, FrameId, InterruptCtrlPort, IommuDomainId,
    MonotonicClockKind, MonotonicTimerPort, PagePerms, VSpaceId,
};
pub use async_abi::{
    ASYNC_SQE_FLAG_ALL, ASYNC_SQE_FLAG_CANCEL_ON_EPOCH, ASYNC_SQE_FLAG_DOORBELL_COALESCE,
    AsyncCqeV2, AsyncEventKind, AsyncPriorityClass, AsyncSqeV2, RING0_TIMER_WHEEL_LEVELS,
    RING0_TIMER_WHEEL_MAX_SPAN_TICKS, RING0_TIMER_WHEEL_SHIFT_PER_LEVEL,
    RING0_TIMER_WHEEL_SLOTS_PER_LEVEL,
};
pub use audit::{MacAuditEntry, fast_summary16, siphash24_128};
pub use batch_ipc::{
    BatchCqeV2, BatchSqeV2, FIXED_BUF_FLAG_ALL, FIXED_BUF_FLAG_PINNED, FIXED_BUF_FLAG_READ,
    FIXED_BUF_FLAG_WRITE, FixedBufDescV2, RING0_BATCH_SQE_FLAG_ALL, RING0_BATCH_SQE_FLAG_FIXED_BUF,
    RING0_BATCH_SQE_FLAG_MUTATING, RING0_BATCH_SQE_FLAG_WRITE_BUF, RING0_MAX_BATCH_OPS,
};
pub use bitset_pool::{BitSet4096, GenHandle, GenSlotPool64, valid_mask_u64};
pub use boot::{BootCNodeDescV2, BootRingTableV2, MemoryMapEntryV2};
pub use boot_handoff::{
    BOOT_NULL_PAGE_BYTES, ELF_PF_R, ELF_PF_W, ELF_PF_X, ElfSegmentDesc,
    UefiExitBootServicesMachine, UefiExitState, normalize_memory_map, validate_acpi_rsdp_v2,
    validate_acpi_sdt_table, validate_boot_info_with_memmap, validate_elf_wx_segments,
};
pub use boot_info::{FirmwareAttestV2, HwTopologyDescV2, KernelBootInfoV2};
pub use bus_frame::{BusFrameHeaderV2, OperationManifestV2, Ring0ClientPort};
pub use bus_payload::{
    ActionPayloadViewV2, ElicitationRespondPayloadV2, PayloadCursorV2, encode_args_tlv_v2,
    find_tlv_value, read_tlv_u8, read_tlv_u32, read_tlv_u64, validate_args_tlv_v2,
};
pub use bus_reply::{BusReplyHeaderV2, CapTransferDescV2};
pub use cap_obj::{CapSlotDescV2, rights_mask_allowed_for_kind};
pub use codec::{
    crc32c_abi, crc32c_const, crc32c_update, crc32c_update_const, is_all_zero, pack_u64_pair,
    ranges_overlap_u64, wrap_ring_index,
};
pub use compositor_abi::{
    CONSOLE_PORTAL_FLAG_ALL, CONSOLE_PORTAL_FLAG_HAS_GOP, CONSOLE_PORTAL_FLAG_INTERACTIVE,
    CONSOLE_PORTAL_FLAG_SELFCHECK, CompositorLayerKind, ConsoleShmPortalHeaderV2,
    INIT_USER_FLAG_ALL, INIT_USER_FLAG_INTERACTIVE, INIT_USER_FLAG_SELFCHECK,
    InitUserProcessDescV2, SURFACE_LAYER_FLAG_ALL, SURFACE_LAYER_FLAG_DIRECT_BLIT_ELIGIBLE,
    SURFACE_LAYER_FLAG_TRUSTED_OVERLAY, SurfaceLayerDescV2,
};
pub use console_shm::{
    ConsoleLiveTelemetryV2, RING0_USER_EXIT_PORTAL_ERR, RING0_USER_EXIT_POWER_HALT,
    RING0_USER_EXIT_SELFCHECK_OK, RING0_USER_EXIT_SYSCALL_OP, SHM_INPUT_RING_CONS_TAIL_OFF,
    SHM_INPUT_RING_PROD_HEAD_OFF, SHM_INPUT_RING_SLOTS_OFF,
};
pub use constants::*;
pub use crypto::{Sha256, ct_eq, domain_hash, hex_nibble, is_entropy_healthy, sha256};
pub use device_abi::{
    BusEnumeratorPort, BusKind, DeviceAdmissionPort, DeviceDescV2, DeviceLifecycleState,
    DriverBindPlanV2, DriverClassId, DriverClassManagerPort, DriverMatchRuleV2,
};
pub use display_abi::{
    BootFramebufferDescV2, DirtyRectV2, DisplaySurfaceGrantV2, SurfaceCommitReqV2, encode_pixel_v2,
};
pub use dma_nvme::{DmaSgEntryV2, IommuMapDescV2};
pub use driver_grant::DriverGrantBundleV2;
pub use driver_loop::{
    DriverControlCmd, DriverDomainLoop, DriverLoopHostPort, DriverLoopState, DriverTickBudget,
    DriverTickReport,
};
pub use driver_ports::{BoundDeviceTable, FixedDriverRing};
pub use error::KernelErrorCode;
pub use fast_ipc::{FastIpcCapCallV2, FastIpcReplyV2};
pub use firmware_abi::{FirmwareNodeDescV2, FirmwareNodeKind, FirmwareTablePort};
pub use idl::{
    IdlCellV2, IdlColumnDescV2, IdlDecodedField, IdlEffectMask, IdlFieldValue, IdlMessageHeaderV2,
    IdlOpContractV2, IdlParamSpecV2, IdlPrimitiveType, IdlResultTableV2, IdlWireReader,
    IdlWireWriter, copy_fixed_ascii,
};
pub use input_abi::{
    InputQueueGrantV2, KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2, ps2_set1_to_ascii,
};
pub use ipc::{
    EndpointDescV2, FaultFrameV2, IpcBufferDescV2, MsgTagV2, NotificationDescV2, ReplyDescV2,
};
pub use lease::{CallScopedLeaseV2, LEASE_FLAG_ALL, LEASE_FLAG_READ, LEASE_FLAG_WRITE};
pub use lockfree::{AtomicBitPool64, SeqLockWords};
pub use mpsc_ring::{MPSC_MAX_CAPACITY, MpscBatchRingV2, MpscEnqueueOutcome};
pub use native_bus::{
    ApprovalAuthority, FrontendKind, LocalHandle, NativeCapRef, NativeOpKind, NativeOperationSpec,
    NativePrincipalRole, NativeReplyV2, NativeRequestV2, ObjectId, ObjectVersion, OperationPhase,
    approval_action_sha256,
};
pub use nvme::{NvmeFdpZoneDescV2, NvmeQueueCapDescV2, ZnsObjectZoneHintV2};
pub use page_grant::{PageGrantDescV2, UntypedDescV2};
pub use passthrough_abi::{DmaWindowTable, DriverPassthroughGrantV2, PassthroughMode};
pub use pipeline_abi::{PipeCmpOp, PipeStageOpKind, UserJobStateV2, UserSessionScopeV2};
pub use policy::{
    BudgetContextDescV2, PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2,
};
pub use policy_desc::{RING0_POLICY_DESC_BYTES, StaticPolicyDescV2};
pub use procmgr_abi::{
    DeviceAdmissionReqV2, DeviceAdmissionVerdictV2, HeartbeatFrameV2, KernelLoopTelemetryV2,
    ManagedUnitKind, ProcControlPort, ProcExitNotifyV2, ProcSpawnRequestV2,
};
pub use rescue_port::{
    RESCUE_FRAME_HEADER_BYTES, RESCUE_FRAME_TRAILER_BYTES, RESCUE_MAX_FRAME_BYTES,
    RESCUE_MAX_PAYLOAD_BYTES, RescueFrameV2, RescueOpcode, RescueTransportPort,
};
pub use service_channel::{
    CachePersistPort, DigestAccelPort, NoopCachePersist, SERVICE_CHAN_FLAG_ALL,
    SERVICE_CHAN_FLAG_FIXED_BUF, SERVICE_CHAN_FLAG_ISOLATED_DMA, SERVICE_CHAN_FLAG_MUTATING,
    ServiceChannelDescV2, ServiceStateV2, SoftDigestAccel,
};
pub use shared_epoch::SharedEpochTracker;
pub use shm_ring::{
    LocalSpscConsumer, LocalSpscProducer, ShmFrameSlotHeaderV2, ShmRingHeaderV2, shm_payload_crc32c,
};
pub use state_machine::{
    APPROVAL_FSM, CIRCUIT_FSM, ConstFsm, DEVICE_FSM, DRIVER_LOOP_FSM, PROCESS_FSM, SERVICE_FSM,
    THREAD_FSM,
};
pub use syscall_abi::{
    ClosedSyscallOp, RING0_SYS_AUDIT_ACK, RING0_SYS_AUDIT_DRAIN, RING0_SYS_BUDGET_DERIVE,
    RING0_SYS_CAP_ATTENUATE, RING0_SYS_CAP_INVOKE_BATCH, RING0_SYS_CAP_INVOKE_FAST,
    RING0_SYS_CAP_REVOKE, RING0_SYS_CLOCK_READ, RING0_SYS_DEVICE_INVENTORY_QUERY,
    RING0_SYS_DRIVER_DMA_CONTROL, RING0_SYS_DRIVER_GRANT_BIND, RING0_SYS_FIRMWARE_QUERY,
    RING0_SYS_IDL_CHANNEL_CALL, RING0_SYS_INPUT_QUEUE_OP, RING0_SYS_IRQ_ACK_WAIT, RING0_SYS_MAX_OP,
    RING0_SYS_MEM_COMMIT_OP, RING0_SYS_PREAUTH_BATCH_SUBMIT, RING0_SYS_PROC_LIFECYCLE_OP,
    RING0_SYS_RESCUE_PROBE, RING0_SYS_SERVICE_BIND_CHANNEL, RING0_SYS_SURFACE_COMMIT_OP,
    RING0_SYS_THREAD_SCHED_OP, RING0_SYS_TOPOLOGY_QUERY, RING0_SYS_USER_WAIT_NOTIFY,
    RingInteractionClass, SyscallFastFrameV2, pack_dirty_rect_u64, unpack_dirty_rect_u64,
};
pub use theme_abi::{
    ConsoleThemeConfigV2, ConsoleThemePreset, PAL_APPROVAL_BG, PAL_APPROVAL_BORDER,
    PAL_APPROVAL_TITLE, PAL_BG, PAL_COLOR_COUNT, PAL_CONTEXT_FG, PAL_CURSOR, PAL_ELAPSED_FG,
    PAL_FG, PAL_GHOST_PREDICT, PAL_LIST_FG, PAL_LIST_SEL_BG, PAL_OS_BADGE, PAL_PATH_FG,
    PAL_PROMPT_ERR, PAL_PROMPT_OK, PAL_SELECTION_BG, PAL_TOK_COMMAND, PAL_TOK_DURATION,
    PAL_TOK_ERROR, PAL_TOK_MUTED, PAL_TOK_NUMBER, PAL_TOK_PARAM, PAL_TOK_STRING, PAL_TOK_TYPE,
};
pub use thread_abi::{SchedBandV2, TaskPlacementClass, ThreadSpawnDescV2, ThreadStateV2};
pub use topology::{
    CPU_CORE_FLAG_ALL, CPU_CORE_FLAG_HAS_HFI, CPU_CORE_FLAG_HAS_WAITPKG, CPU_CORE_FLAG_ONLINE,
    CoreTopologyTable, CpuCoreClass, CpuCoreDescV2, FULL_CORE_CAPACITY_1024, MAX_LLC_CLUSTERS,
    MAX_NUMA_NODES, MAX_TOPOLOGY_CPUS,
};
pub use upcall_abi::{KernelUpcallEventV2, KernelUpcallKind, UpcallRingV2};
pub use uri::{
    CanonicalUriV2, MAX_CANONICAL_URI_BYTES, bytes_eq, prefix_bytes_match, prefix_covers,
    rewrite_uri_for_binding, uri_matches_prefix,
};
