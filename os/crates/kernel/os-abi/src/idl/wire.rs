//! Zero-copy 8-byte aligned Native OS IDL binary wire framing (FIDL/Idol-inspired)
//! with out-of-band capability handle vectors and fail-closed validation (`0` unsafe, `0` alloc).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_IDL_HANDLE_PRESENT_SENTINEL, RING0_IDL_MAX_DEPTH,
    RING0_IDL_MAX_HANDLES, RING0_IDL_MAX_PAYLOAD_BYTES, RING0_IDL_MSG_FLAG_ALL,
    RING0_IDL_MSG_MAGIC,
};
use crate::error::KernelErrorCode;
use crate::idl::types::IdlPrimitiveType;
use crate::native_bus::NativeCapRef;

/// Strict 32-byte 8-byte aligned binary IDL envelope header (`R0ID` + CRC32C).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlMessageHeaderV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub domain_id: u16,
    pub payload_len: u16,
    pub operation_id: u32,
    pub schema_fingerprint: u64,
    pub handle_count: u8,
    pub depth: u8,
    pub reserved0: u16,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<IdlMessageHeaderV2>() == 32);
    assert!(core::mem::align_of::<IdlMessageHeaderV2>() == 8);
    assert!(core::mem::offset_of!(IdlMessageHeaderV2, crc32c) == 28);
};

impl IdlMessageHeaderV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 28] {
        let mut out = [0u8; 28];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 10, &self.payload_len.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.operation_id.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.schema_fingerprint.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &[self.handle_count, self.depth]);
        let _ = write_bytes(&mut out, 26, &self.reserved0.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_IDL_MSG_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let body = self.encode_body();
        let _ = write_bytes(&mut out, 0, &body);
        let crc = crc32c_abi(&body);
        let _ = write_bytes(&mut out, 28, &crc.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 32]) -> Self {
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            domain_id: read_u16_le(buf, 8),
            payload_len: read_u16_le(buf, 10),
            operation_id: read_u32_le(buf, 12),
            schema_fingerprint: read_u64_le(buf, 16),
            handle_count: buf[24],
            depth: buf[25],
            reserved0: read_u16_le(buf, 26),
            crc32c: read_u32_le(buf, 28),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_IDL_MSG_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !RING0_IDL_MSG_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.domain_id == 0 || self.operation_id == 0 || self.schema_fingerprint == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if usize::from(self.payload_len) > RING0_IDL_MAX_PAYLOAD_BYTES
            || !usize::from(self.payload_len).is_multiple_of(8)
        {
            return Err(KernelErrorCode::InvalidLength);
        }
        if usize::from(self.handle_count) > RING0_IDL_MAX_HANDLES {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        if self.depth > RING0_IDL_MAX_DEPTH {
            return Err(KernelErrorCode::Overrun);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Decoded zero-copy typed field item yielded by [`IdlWireReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdlFieldValue<'a> {
    Bool(bool),
    U64(u64),
    I64(i64),
    DurationSecs(u64),
    ByteSize(u64),
    Utf8(&'a str),
    Bytes(&'a [u8]),
    CapHandle(NativeCapRef),
}

/// Decoded field entry (`field_id`, `prim_type`, zero-copy value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdlDecodedField<'a> {
    pub field_id: u16,
    pub prim_type: IdlPrimitiveType,
    pub value: IdlFieldValue<'a>,
}

/// Zero-alloc 8-byte aligned IDL payload writer with out-of-band handle table.
///
/// Record layout per field (strict 8-byte multiples, zero uninitialized padding):
/// - `u16 field_id` | `u8 prim_type` | `u8 reserved0 (0)` | `u32 inline_len_or_sentinel`
/// - `u64 scalar_word` (for scalar/handle index) OR `ceil8(len)` out-of-line bytes (padding MUST be 0).
pub struct IdlWireWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    handles: [NativeCapRef; RING0_IDL_MAX_HANDLES],
    handle_count: usize,
}

impl<'a> IdlWireWriter<'a> {
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            handles: [NativeCapRef::default(); RING0_IDL_MAX_HANDLES],
            handle_count: 0,
        }
    }

    #[inline]
    #[must_use]
    pub const fn bytes_written(&self) -> usize {
        self.pos
    }

    #[inline]
    #[must_use]
    pub fn handles(&self) -> &[NativeCapRef] {
        &self.handles[..self.handle_count]
    }

    fn write_record_hdr(
        &mut self,
        field_id: u16,
        prim_type: IdlPrimitiveType,
        aux: u32,
    ) -> Result<(), KernelErrorCode> {
        if field_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let end = self.pos.checked_add(8).ok_or(KernelErrorCode::Overrun)?;
        if end > self.buf.len() || end > RING0_IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + 2].copy_from_slice(&field_id.to_le_bytes());
        self.buf[self.pos + 2] = prim_type as u8;
        self.buf[self.pos + 3] = 0;
        self.buf[self.pos + 4..self.pos + 8].copy_from_slice(&aux.to_le_bytes());
        self.pos = end;
        Ok(())
    }

    pub fn write_scalar(
        &mut self,
        field_id: u16,
        prim_type: IdlPrimitiveType,
        val: u64,
    ) -> Result<(), KernelErrorCode> {
        let end = self.pos.checked_add(16).ok_or(KernelErrorCode::Overrun)?;
        if end > self.buf.len() || end > RING0_IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.write_record_hdr(field_id, prim_type, 8)?;
        self.buf[self.pos..self.pos + 8].copy_from_slice(&val.to_le_bytes());
        self.pos += 8;
        Ok(())
    }

    pub fn write_bytes_field(
        &mut self,
        field_id: u16,
        prim_type: IdlPrimitiveType,
        data: &[u8],
    ) -> Result<(), KernelErrorCode> {
        let padded = (data.len() + 7) & !7;
        let total = 8usize
            .checked_add(padded)
            .ok_or(KernelErrorCode::InvalidLength)?;
        let end = self
            .pos
            .checked_add(total)
            .ok_or(KernelErrorCode::Overrun)?;
        if end > self.buf.len() || end > RING0_IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        self.write_record_hdr(field_id, prim_type, data.len() as u32)?;
        self.buf[self.pos..self.pos + data.len()].copy_from_slice(data);
        for b in &mut self.buf[self.pos + data.len()..self.pos + padded] {
            *b = 0;
        }
        self.pos += padded;
        Ok(())
    }

    /// Encode a capability handle via FIDL-style presence sentinel + side-band handle vector.
    pub fn write_cap_handle(
        &mut self,
        field_id: u16,
        cap: NativeCapRef,
    ) -> Result<(), KernelErrorCode> {
        cap.validate()?;
        if self.handle_count >= RING0_IDL_MAX_HANDLES {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        let end = self.pos.checked_add(16).ok_or(KernelErrorCode::Overrun)?;
        if end > self.buf.len() || end > RING0_IDL_MAX_PAYLOAD_BYTES {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        let idx = self.handle_count as u64;
        self.handles[self.handle_count] = cap;
        self.handle_count += 1;
        self.write_record_hdr(
            field_id,
            IdlPrimitiveType::CapHandle,
            RING0_IDL_HANDLE_PRESENT_SENTINEL,
        )?;
        self.buf[self.pos..self.pos + 8].copy_from_slice(&idx.to_le_bytes());
        self.pos += 8;
        Ok(())
    }
}

/// Zero-copy fail-closed 8-byte aligned IDL payload reader.
pub struct IdlWireReader<'a> {
    buf: &'a [u8],
    handles: &'a [NativeCapRef],
    pos: usize,
}

impl<'a> IdlWireReader<'a> {
    pub fn new(
        hdr: &IdlMessageHeaderV2,
        buf: &'a [u8],
        handles: &'a [NativeCapRef],
    ) -> Result<Self, KernelErrorCode> {
        hdr.validate()?;
        if usize::from(hdr.payload_len) != buf.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        if usize::from(hdr.handle_count) != handles.len() {
            return Err(KernelErrorCode::InvalidTransfer);
        }
        for cap in handles {
            cap.validate()?;
        }
        Ok(Self {
            buf,
            handles,
            pos: 0,
        })
    }

    pub fn next_field(&mut self) -> Result<Option<IdlDecodedField<'a>>, KernelErrorCode> {
        if self.pos == self.buf.len() {
            return Ok(None);
        }
        if self.pos + 8 > self.buf.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let field_id = read_u16_le(self.buf, self.pos);
        let prim_raw = self.buf[self.pos + 2];
        let reserved = self.buf[self.pos + 3];
        let aux = read_u32_le(self.buf, self.pos + 4);
        self.pos += 8;
        if field_id == 0 || reserved != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let prim_type = IdlPrimitiveType::from_u8(prim_raw).ok_or(KernelErrorCode::InvalidField)?;
        let value = match prim_type {
            IdlPrimitiveType::Bool
            | IdlPrimitiveType::U8
            | IdlPrimitiveType::U16
            | IdlPrimitiveType::U32
            | IdlPrimitiveType::U64
            | IdlPrimitiveType::I64
            | IdlPrimitiveType::DurationSecs
            | IdlPrimitiveType::ByteSize
            | IdlPrimitiveType::EnumU16
            | IdlPrimitiveType::FlagsU32 => {
                if aux != 8 || self.pos + 8 > self.buf.len() {
                    return Err(KernelErrorCode::InvalidLength);
                }
                let word = read_u64_le(self.buf, self.pos);
                self.pos += 8;
                match prim_type {
                    IdlPrimitiveType::Bool => {
                        if word > 1 {
                            return Err(KernelErrorCode::InvalidField);
                        }
                        IdlFieldValue::Bool(word == 1)
                    }
                    IdlPrimitiveType::I64 => IdlFieldValue::I64(word as i64),
                    IdlPrimitiveType::DurationSecs => IdlFieldValue::DurationSecs(word),
                    IdlPrimitiveType::ByteSize => IdlFieldValue::ByteSize(word),
                    _ => IdlFieldValue::U64(word),
                }
            }
            IdlPrimitiveType::BoundedUtf8
            | IdlPrimitiveType::CanonicalUri
            | IdlPrimitiveType::BoundedBytes
            | IdlPrimitiveType::ObjectId128 => {
                let len = aux as usize;
                let padded = len.checked_add(7).ok_or(KernelErrorCode::InvalidLength)? & !7;
                if self.pos + padded > self.buf.len() {
                    return Err(KernelErrorCode::InvalidLength);
                }
                let raw = &self.buf[self.pos..self.pos + len];
                if self.buf[self.pos + len..self.pos + padded]
                    .iter()
                    .any(|&b| b != 0)
                {
                    return Err(KernelErrorCode::ReservedNonZero);
                }
                self.pos += padded;
                if matches!(
                    prim_type,
                    IdlPrimitiveType::BoundedUtf8 | IdlPrimitiveType::CanonicalUri
                ) {
                    let s = core::str::from_utf8(raw).map_err(|_| KernelErrorCode::InvalidField)?;
                    IdlFieldValue::Utf8(s)
                } else {
                    IdlFieldValue::Bytes(raw)
                }
            }
            IdlPrimitiveType::CapHandle | IdlPrimitiveType::PageLease => {
                if aux != RING0_IDL_HANDLE_PRESENT_SENTINEL || self.pos + 8 > self.buf.len() {
                    return Err(KernelErrorCode::InvalidTransfer);
                }
                let idx = read_u64_le(self.buf, self.pos) as usize;
                self.pos += 8;
                let cap = *self
                    .handles
                    .get(idx)
                    .ok_or(KernelErrorCode::InvalidTransfer)?;
                IdlFieldValue::CapHandle(cap)
            }
            IdlPrimitiveType::Unit => return Err(KernelErrorCode::InvalidField),
        };
        Ok(Some(IdlDecodedField {
            field_id,
            prim_type,
            value,
        }))
    }
}
