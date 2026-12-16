//! Zero-dependency bare-metal `#![no_std]`, `#![forbid(unsafe_code)]` strict ABI v2
//! for non-POSIX, Zero-PTY, capability-governed Rust kernels (`maint-ring0-*`).
//!
//! All wire descriptors use canonical `*V2` naming and `RING0_*` constants. There are no
//! legacy `*_V1` or compatibility aliases.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub mod addressing;
pub mod arch_port;
pub mod boot;
pub mod boot_handoff;
pub mod boot_info;
pub mod cap_obj;
pub mod codec;
pub mod constants;
pub mod crypto;
pub mod dma_nvme;
pub mod error;
pub mod gov_abi;
pub mod gov_policy;
pub mod ipc;
pub mod mcp_bus;
pub mod mcp_payload;
pub mod mcp_reply;
pub mod native_bus;
pub mod nvme;
pub mod page_grant;
pub mod policy;
pub mod policy_desc;
pub mod port;
pub mod shm_ring;
pub mod shm_slot;
pub mod tlv;
pub mod uri;

pub use addressing::{DiagFrameV2, GlobalObjectRefV2};
pub use arch_port::{ArchPort, ArchStub, AsidPoolId, FrameId, IommuDomainId, PagePerms, VSpaceId};
pub use boot::{BootCNodeDescV2, BootRingTableV2, MemoryMapEntryV2};
pub use boot_handoff::{
    BOOT_NULL_PAGE_BYTES, ELF_PF_R, ELF_PF_W, ELF_PF_X, ElfSegmentDesc,
    UefiExitBootServicesMachine, UefiExitState, normalize_memory_map, validate_acpi_rsdp_v2,
    validate_acpi_sdt_table, validate_boot_info_with_memmap, validate_elf_wx_segments,
};
pub use boot_info::{FirmwareAttestV2, HwTopologyDescV2, KernelBootInfoV2};
pub use cap_obj::{CapSlotDescV2, rights_mask_allowed_for_kind};
pub use codec::{crc32c_abi, crc32c_update};
pub use constants::*;
pub use crypto::{Sha256, ct_eq, domain_hash, sha256};
pub use dma_nvme::{DmaSgEntryV2, IommuMapDescV2};
pub use error::{KernelErrorCode, Ring0Result};
pub use gov_abi::{BlastRadiusBudgetV2, GovRequestDescV2, GovVerdictDescV2};
pub use gov_policy::{BudgetContextDescV2, GovPolicyCommitDescV2};
pub use ipc::{
    EndpointDescV2, FaultFrameV2, IpcBufferDescV2, MsgTagV2, NotificationDescV2, ReplyDescV2,
};
pub use mcp_bus::{McpBusHeaderV2, McpToolManifestV2};
pub use mcp_payload::{
    ActionPayloadViewV2, ElicitationRespondPayloadV2, PayloadCursorV2, ResourceReadPayloadViewV2,
    encode_args_tlv_v2, find_tlv_value, read_tlv_u8, read_tlv_u32, read_tlv_u64,
    validate_args_tlv_v2,
};
pub use mcp_reply::{CapTransferDescV2, McpReplyHeaderV2};
pub use native_bus::{
    ApprovalAuthority, FrontendKind, LocalHandle, NativeCapRef, NativeOpKind, NativeOperationSpec,
    NativePrincipalRole, NativeReplyV2, NativeRequestV2, ObjectId, ObjectVersion, OperationPhase,
    approval_action_sha256,
};
pub use nvme::{NvmeFdpZoneDescV2, NvmeQueueCapDescV2, ZnsObjectZoneHintV2};
pub use page_grant::{PageGrantDescV2, UntypedDescV2};
pub use policy::{PrincipalCeilingV2, StaticNamespaceBindingV2, StaticUriPrefixV2};
pub use policy_desc::{RING0_POLICY_DESC_BYTES, StaticPolicyDescV2};
pub use port::Ring0ClientPort;
pub use shm_ring::{ShmFrameSlotHeaderV2, ShmRingHeaderV2, shm_payload_crc32c};
pub use uri::{
    CanonicalUriV2, MAX_CANONICAL_URI_BYTES, prefix_covers, rewrite_uri_for_binding,
    uri_matches_prefix,
};
