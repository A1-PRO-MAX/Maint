//! Hardware-neutral strongly-typed input events and focus-generation-bound queue grants
//! (`#![no_std]`, `#![forbid(unsafe_code)]`, zero POSIX tty/pty/evdev leakage).

use crate::codec::{crc32c_abi, write_bytes};
use crate::constants::{
    RING0_ABI_VERSION, RING0_INPUT_FLAG_ALL, RING0_INPUT_GRANT_MAGIC, RING0_KEY_ACTION_PRESS,
    RING0_KEY_ACTION_RELEASE, RING0_KEY_ACTION_REPEAT, RING0_KEY_EVENT_MAGIC, RING0_KEY_MOD_ALL,
    RING0_KEY_MOD_CTRL, RING0_KEY_MOD_SHIFT,
};
use crate::error::KernelErrorCode;

/// Hardware-neutral logical keycode wrapper.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyCodeV2(pub u16);

/// Key modifier bitmask wrapper (`SHIFT | CTRL | ALT | SUPER | CAPS`).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyModifiersV2(pub u8);

impl KeyModifiersV2 {
    #[inline(always)]
    #[must_use]
    pub const fn has_shift(self) -> bool {
        (self.0 & RING0_KEY_MOD_SHIFT) != 0
    }

    #[inline(always)]
    #[must_use]
    pub const fn has_ctrl(self) -> bool {
        (self.0 & RING0_KEY_MOD_CTRL) != 0
    }
}

/// Key event transition action.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum KeyActionV2 {
    #[default]
    Release = RING0_KEY_ACTION_RELEASE,
    Press = RING0_KEY_ACTION_PRESS,
    Repeat = RING0_KEY_ACTION_REPEAT,
}

impl KeyActionV2 {
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            RING0_KEY_ACTION_RELEASE => Some(Self::Release),
            RING0_KEY_ACTION_PRESS => Some(Self::Press),
            RING0_KEY_ACTION_REPEAT => Some(Self::Repeat),
            _ => None,
        }
    }
}

/// 32-byte strongly-typed keyboard event stamped with compositor `focus_generation`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyEventV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub keycode: u16,
    pub action: u8,
    pub modifiers: u8,
    pub reserved0: u16,
    pub utf8_scalar: u32,
    pub focus_generation: u64,
    pub timestamp_ticks: u64,
}

const _: () = {
    assert!(core::mem::size_of::<KeyEventV2>() == 32);
    assert!(core::mem::align_of::<KeyEventV2>() == 8);
};

impl Default for KeyEventV2 {
    fn default() -> Self {
        Self::empty()
    }
}

impl KeyEventV2 {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            abi_version: 0,
            keycode: 0,
            action: 0,
            modifiers: 0,
            reserved0: 0,
            utf8_scalar: 0,
            focus_generation: 0,
            timestamp_ticks: 0,
        }
    }

    #[must_use]
    pub const fn new(
        keycode: KeyCodeV2,
        action: KeyActionV2,
        modifiers: KeyModifiersV2,
        utf8_scalar: u32,
        focus_generation: u64,
        timestamp_ticks: u64,
    ) -> Self {
        Self {
            magic: RING0_KEY_EVENT_MAGIC,
            abi_version: RING0_ABI_VERSION,
            keycode: keycode.0,
            action: action as u8,
            modifiers: modifiers.0,
            reserved0: 0,
            utf8_scalar,
            focus_generation,
            timestamp_ticks,
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_KEY_EVENT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if KeyActionV2::from_u8(self.action).is_none() {
            return Err(KernelErrorCode::InvalidField);
        }
        if (self.modifiers & !RING0_KEY_MOD_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.utf8_scalar != 0 && char::from_u32(self.utf8_scalar).is_none() {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(())
    }
}

/// 64-byte exclusive input queue grant issued by Ring 0 to `os-drv-input`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputQueueGrantV2 {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub owner_domain_id: u32,
    pub queue_cap_slot: u32,
    pub queue_cap_gen: u32,
    pub revocation_epoch: u32,
    pub device_uid: u32,
    pub irq_line: u16,
    pub ring_capacity: u16,
    pub focus_generation: u64,
    pub reserved0: [u64; 2],
    pub reserved1: u32,
    pub crc32c: u32,
}

const _: () = {
    assert!(core::mem::size_of::<InputQueueGrantV2>() == 64);
    assert!(core::mem::align_of::<InputQueueGrantV2>() == 64);
    assert!(core::mem::offset_of!(InputQueueGrantV2, crc32c) == 60);
};

impl InputQueueGrantV2 {
    #[inline]
    fn encode_body(&self) -> [u8; 60] {
        let mut out = [0u8; 60];
        let _ = write_bytes(&mut out, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut out, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut out, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut out, 8, &self.owner_domain_id.to_le_bytes());
        let _ = write_bytes(&mut out, 12, &self.queue_cap_slot.to_le_bytes());
        let _ = write_bytes(&mut out, 16, &self.queue_cap_gen.to_le_bytes());
        let _ = write_bytes(&mut out, 20, &self.revocation_epoch.to_le_bytes());
        let _ = write_bytes(&mut out, 24, &self.device_uid.to_le_bytes());
        let _ = write_bytes(&mut out, 28, &self.irq_line.to_le_bytes());
        let _ = write_bytes(&mut out, 30, &self.ring_capacity.to_le_bytes());
        let _ = write_bytes(&mut out, 32, &self.focus_generation.to_le_bytes());
        let _ = write_bytes(&mut out, 40, &self.reserved0[0].to_le_bytes());
        let _ = write_bytes(&mut out, 48, &self.reserved0[1].to_le_bytes());
        let _ = write_bytes(&mut out, 56, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.magic = RING0_INPUT_GRANT_MAGIC;
        self.abi_version = RING0_ABI_VERSION;
        self.crc32c = crc32c_abi(&self.encode_body());
        self
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != RING0_INPUT_GRANT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != RING0_ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (self.flags & !RING0_INPUT_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if self.reserved0 != [0, 0] || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if self.owner_domain_id == 0
            || self.queue_cap_slot == 0
            || self.device_uid == 0
            || self.ring_capacity == 0
            || !self.ring_capacity.is_power_of_two()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if crc32c_abi(&self.encode_body()) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// Canonical PS/2 Set-1 scancode (`0x00..=0x39`) to printable ASCII lookup (SSOT across Ring 0 & input driver).
#[inline]
#[must_use]
pub const fn ps2_set1_to_ascii(code: u8, shift: bool) -> Option<u8> {
    const LOWER: &[u8; 58] =
        b"\x00\x1b1234567890-=\x08\tqwertyuiop[]\n\x00asdfghjkl;'`\x00\\zxcvbnm,./\x00*\x00 ";
    const UPPER: &[u8; 58] =
        b"\x00\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\x00ASDFGHJKL:\"~\x00|ZXCVBNM<>?\x00*\x00 ";
    let idx = code as usize;
    if idx >= 58 {
        return None;
    }
    let b = if shift { UPPER[idx] } else { LOWER[idx] };
    if b >= 0x20 && b < 0x7F { Some(b) } else { None }
}
