#![allow(clippy::panic_in_result_fn)]
//! Contract tests for `os-abi::idl`, `display_abi`, `input_abi`, and `CAP_RIGHTS_LUT` v2 extensions.

use os_abi::cap_obj::rights_mask_allowed_for_kind;
use os_abi::constants::{
    RING0_CAP_RIGHT_INVOKE, RING0_CAP_RIGHT_READ, RING0_DOMAIN_STORAGE, RING0_FB_BASE_VA,
    RING0_FB_FLAG_PAT_WC_MAPPED, RING0_IDL_CONTRACT_IDEMPOTENT,
    RING0_IDL_CONTRACT_SUPPORTS_PREVIEW, RING0_IDL_EFFECT_READ_ONLY, RING0_IDL_MSG_FLAG_REQUEST,
    RING0_IDL_PARAM_REQUIRED, RING0_INPUT_FLAG_PS2_LEGACY, RING0_KEY_ENTER, RING0_OBJ_DEVICE,
    RING0_OBJ_DISPLAY_SURFACE, RING0_OBJ_INPUT_QUEUE, RING0_OBJ_KIND_MAX,
    RING0_OP_STORAGE_POOL_INSPECT, RING0_PIXEL_FMT_BGRX8888, RING0_TIER_T0_READ_ONLY,
};
use os_abi::display_abi::{BootFramebufferDescV2, DirtyRectV2, DisplaySurfaceGrantV2};
use os_abi::error::KernelErrorCode;
use os_abi::idl::{
    IdlCellV2, IdlColumnDescV2, IdlEffectMask, IdlFieldValue, IdlMessageHeaderV2, IdlOpContractV2,
    IdlParamSpecV2, IdlPrimitiveType, IdlResultTableV2, IdlWireReader, IdlWireWriter,
    copy_fixed_ascii,
};
use os_abi::input_abi::{InputQueueGrantV2, KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};
use os_abi::native_bus::{NativeCapRef, NativeOpKind};

#[test]
fn idl_contract_seals_and_rejects_unknown_critical_effects() {
    let (name, name_len) = copy_fixed_ascii::<48>("storage.pool.inspect");
    let (summary, summary_len) = copy_fixed_ascii::<64>("Inspect versioned storage pool status");
    let (p_name, p_len) = copy_fixed_ascii::<24>("pool_id");
    let mut params = [IdlParamSpecV2::empty(); 8];
    params[0] = IdlParamSpecV2 {
        field_id: 1,
        prim_type: IdlPrimitiveType::U64,
        param_flags: RING0_IDL_PARAM_REQUIRED,
        cap_object_kind: 0,
        max_inline_len: 8,
        required_cap_rights: 0,
        min_val: 1,
        max_val: 64,
        default_val: 1,
        name: p_name,
        name_len: p_len,
    };
    let contract = IdlOpContractV2 {
        domain_id: RING0_DOMAIN_STORAGE,
        operation_id: RING0_OP_STORAGE_POOL_INSPECT,
        contract_version: 1,
        op_kind: NativeOpKind::Read,
        required_tier: RING0_TIER_T0_READ_ONLY,
        contract_flags: RING0_IDL_CONTRACT_SUPPORTS_PREVIEW | RING0_IDL_CONTRACT_IDEMPOTENT,
        effect_mask: IdlEffectMask(RING0_IDL_EFFECT_READ_ONLY),
        required_cap_rights: RING0_CAP_RIGHT_READ,
        required_cap_kind: RING0_OBJ_DEVICE,
        max_args_bytes: 256,
        max_reply_bytes: 512,
        return_schema_id: 1,
        param_count: 1,
        params,
        name,
        name_len,
        summary,
        summary_len,
        schema_sha256: [0; 32],
    }
    .sealed();
    assert!(contract.validate().is_ok());
    assert_ne!(contract.schema_fingerprint(), 0);

    // Unknown critical effect bit MUST fail closed.
    let mut bad_effect = contract;
    bad_effect.effect_mask = IdlEffectMask(1 << 31);
    bad_effect = bad_effect.sealed();
    assert_eq!(bad_effect.validate(), Err(KernelErrorCode::UnknownFlag));

    // Tampered contract without re-sealing fails digest check.
    let mut tampered = contract;
    tampered.max_args_bytes = 512;
    assert_eq!(tampered.validate(), Err(KernelErrorCode::InvalidCrc));
}

#[test]
fn idl_wire_roundtrip_separates_cap_handles_and_rejects_forgery() -> Result<(), KernelErrorCode> {
    let mut buf = [0u8; 256];
    let mut w = IdlWireWriter::new(&mut buf);
    let cap = NativeCapRef {
        slot: 7,
        generation: 3,
        rights_mask: RING0_CAP_RIGHT_READ | RING0_CAP_RIGHT_INVOKE,
        object_kind: RING0_OBJ_DISPLAY_SURFACE,
    };
    w.write_scalar(1, IdlPrimitiveType::DurationSecs, 3600)?;
    w.write_bytes_field(2, IdlPrimitiveType::BoundedUtf8, b"pool0")?;
    w.write_cap_handle(3, cap)?;
    let payload_len = w.bytes_written();
    assert_eq!(payload_len % 8, 0);
    let handles: [NativeCapRef; 1] = [w.handles()[0]];

    let hdr = IdlMessageHeaderV2 {
        magic: 0,
        abi_version: 0,
        flags: RING0_IDL_MSG_FLAG_REQUEST,
        domain_id: RING0_DOMAIN_STORAGE,
        payload_len: payload_len as u16,
        operation_id: RING0_OP_STORAGE_POOL_INSPECT,
        schema_fingerprint: 0xDEAD_BEEF_CAFE_0001,
        handle_count: 1,
        depth: 1,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let mut r = IdlWireReader::new(&hdr, &buf[..payload_len], &handles)?;
    assert_eq!(
        r.next_field()?.map(|f| f.value),
        Some(IdlFieldValue::DurationSecs(3600))
    );
    assert_eq!(
        r.next_field()?.map(|f| f.value),
        Some(IdlFieldValue::Utf8("pool0"))
    );
    assert_eq!(
        r.next_field()?.map(|f| f.value),
        Some(IdlFieldValue::CapHandle(cap))
    );
    assert_eq!(r.next_field()?, None);

    // Forged handle vector omission must fail closed.
    assert_eq!(
        IdlWireReader::new(&hdr, &buf[..payload_len], &[]).err(),
        Some(KernelErrorCode::InvalidTransfer)
    );
    Ok(())
}

#[test]
fn display_input_abi_and_result_table_contracts_hold() {
    assert!(rights_mask_allowed_for_kind(RING0_OBJ_DISPLAY_SURFACE).is_some());
    assert!(rights_mask_allowed_for_kind(RING0_OBJ_INPUT_QUEUE).is_some());
    assert!(rights_mask_allowed_for_kind(RING0_OBJ_KIND_MAX + 1).is_none());

    let fb = BootFramebufferDescV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: RING0_PIXEL_FMT_BGRX8888,
        flags: RING0_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        phys_base: 0xE000_0000,
        virt_base: RING0_FB_BASE_VA,
        size_bytes: 1024 * 768 * 4,
        reserved1: 0,
        reserved2: 0,
        crc32c: 0,
    }
    .seal();
    assert!(fb.validate().is_ok());

    let clipped = DirtyRectV2 {
        x: 1000,
        y: 750,
        width: 100,
        height: 50,
    }
    .clip(1024, 768);
    assert_eq!(
        clipped,
        DirtyRectV2 {
            x: 1000,
            y: 750,
            width: 24,
            height: 18
        }
    );

    let grant = DisplaySurfaceGrantV2 {
        magic: 0,
        abi_version: 0,
        pixel_format: RING0_PIXEL_FMT_BGRX8888,
        owner_domain_id: 11,
        surface_cap_slot: 4,
        surface_cap_gen: 1,
        revocation_epoch: 1,
        width: 1024,
        height: 768,
        stride_pixels: 1024,
        flags: RING0_FB_FLAG_PAT_WC_MAPPED,
        reserved0: 0,
        fb_virt_base: RING0_FB_BASE_VA,
        fb_size_bytes: 1024 * 768 * 4,
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    assert!(grant.validate().is_ok());

    let kev = KeyEventV2::new(
        KeyCodeV2(RING0_KEY_ENTER),
        KeyActionV2::Press,
        KeyModifiersV2(0),
        b'\n' as u32,
        42,
        1000,
    );
    assert!(kev.validate().is_ok());

    let ig = InputQueueGrantV2 {
        magic: 0,
        abi_version: 0,
        flags: RING0_INPUT_FLAG_PS2_LEGACY,
        owner_domain_id: 12,
        queue_cap_slot: 5,
        queue_cap_gen: 1,
        revocation_epoch: 1,
        device_uid: 99,
        irq_line: 1,
        ring_capacity: 64,
        focus_generation: 42,
        reserved0: [0; 2],
        reserved1: 0,
        crc32c: 0,
    }
    .seal();
    assert!(ig.validate().is_ok());

    let mut tbl = IdlResultTableV2::new("SYSTEM STATUS");
    assert!(tbl.add_column(IdlColumnDescV2::new("KEY", 12)).is_ok());
    assert!(tbl.add_column(IdlColumnDescV2::new("VALUE", 12)).is_ok());
    assert!(
        tbl.push_row(&[IdlCellV2::text("PROCS"), IdlCellV2::U64(3)])
            .is_ok()
    );
    assert_eq!(tbl.row_count, 1);
    assert_eq!(
        tbl.row_slice(0).and_then(|row| row[0].as_text()),
        Some("PROCS")
    );
}
