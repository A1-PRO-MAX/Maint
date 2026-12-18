//! Bounded zero-alloc PS/2 Set 1 & `virtio-input` scancode state machine (`0` unsafe, `0` alloc).
//!
//! Decodes multi-byte `0xE0` / `0xE1` extended sequences, maintains modifier bitmasks
//! (`Shift/Ctrl/Alt/CapsLock`), and emits focus-generation-stamped [`KeyEventV2`] frames.

use os_abi::constants::{
    KEY_BACKSPACE, KEY_CAPSLOCK, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_HOME,
    KEY_LALT, KEY_LCTRL, KEY_LEFT, KEY_LSHIFT, KEY_MOD_ALT, KEY_MOD_CAPS, KEY_MOD_CTRL,
    KEY_MOD_SHIFT, KEY_PGDN, KEY_PGUP, KEY_RIGHT, KEY_RSHIFT, KEY_SPACE, KEY_TAB, KEY_UP,
};
use os_abi::input_abi::{KeyActionV2, KeyCodeV2, KeyEventV2, KeyModifiersV2};

/// Raw VirtIO 1.2 `virtio_input_event` wire record (8 B, `EV_KEY = 1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioInputEventRaw {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

const VIRTIO_EV_KEY: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ExtState {
    #[default]
    Base,
    E0,
    E1Skip(u8),
}

/// Pure safe PS/2 Set 1 scancode decoder (default x86/QEMU translated scancode stream).
#[derive(Debug, Clone, Copy, Default)]
pub struct ScancodeSet1Fsm {
    state: ExtState,
    modifiers: u8,
    malformed_bytes: u64,
}

impl ScancodeSet1Fsm {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: ExtState::Base,
            modifiers: 0,
            malformed_bytes: 0,
        }
    }

    #[must_use]
    pub const fn modifiers(&self) -> KeyModifiersV2 {
        KeyModifiersV2(self.modifiers)
    }

    #[must_use]
    pub const fn malformed_bytes(&self) -> u64 {
        self.malformed_bytes
    }

    /// Feed one raw PS/2 Set 1 byte; self-heals cleanly on truncated/malformed sequences.
    pub fn feed_byte(
        &mut self,
        byte: u8,
        focus_generation: u64,
        now_tick: u64,
    ) -> Option<KeyEventV2> {
        match self.state {
            ExtState::E1Skip(rem) => {
                self.state = if rem <= 1 {
                    ExtState::Base
                } else {
                    ExtState::E1Skip(rem - 1)
                };
                return None;
            }
            ExtState::Base if byte == 0xE0 => {
                self.state = ExtState::E0;
                return None;
            }
            ExtState::Base if byte == 0xE1 => {
                self.state = ExtState::E1Skip(2);
                return None;
            }
            ExtState::Base if byte == 0x00 || byte == 0xFF => {
                self.malformed_bytes = self.malformed_bytes.saturating_add(1);
                return None;
            }
            _ => {}
        }

        let is_ext = self.state == ExtState::E0;
        self.state = ExtState::Base;
        let released = (byte & 0x80) != 0;
        let make = byte & 0x7F;
        let action = if released {
            KeyActionV2::Release
        } else {
            KeyActionV2::Press
        };

        let keycode = if is_ext {
            match make {
                0x47 => KEY_HOME,
                0x48 => KEY_UP,
                0x49 => KEY_PGUP,
                0x4B => KEY_LEFT,
                0x4D => KEY_RIGHT,
                0x4F => KEY_END,
                0x50 => KEY_DOWN,
                0x51 => KEY_PGDN,
                0x53 => KEY_DELETE,
                0x1C => KEY_ENTER,
                0x1D => KEY_LCTRL,
                0x38 => KEY_LALT,
                _ => {
                    self.malformed_bytes = self.malformed_bytes.saturating_add(1);
                    return None;
                }
            }
        } else {
            u16::from(make)
        };

        self.update_modifiers(keycode, released);
        let ascii = if released {
            0
        } else {
            keycode_to_ascii(keycode, self.modifiers)
        };
        Some(KeyEventV2::new(
            KeyCodeV2(keycode),
            action,
            KeyModifiersV2(self.modifiers),
            u32::from(ascii),
            focus_generation,
            now_tick,
        ))
    }

    /// Translate a raw `virtio-input` `EV_KEY` record into the exact same [`KeyEventV2`].
    pub fn feed_virtio_event(
        &mut self,
        raw: VirtioInputEventRaw,
        focus_generation: u64,
        now_tick: u64,
    ) -> Option<KeyEventV2> {
        if raw.ev_type != VIRTIO_EV_KEY {
            return None;
        }
        let action = match raw.value {
            0 => KeyActionV2::Release,
            1 => KeyActionV2::Press,
            2 => KeyActionV2::Repeat,
            _ => return None,
        };
        self.update_modifiers(raw.code, action == KeyActionV2::Release);
        let ascii = if action == KeyActionV2::Release {
            0
        } else {
            keycode_to_ascii(raw.code, self.modifiers)
        };
        Some(KeyEventV2::new(
            KeyCodeV2(raw.code),
            action,
            KeyModifiersV2(self.modifiers),
            u32::from(ascii),
            focus_generation,
            now_tick,
        ))
    }

    fn update_modifiers(&mut self, keycode: u16, released: bool) {
        let bit = match keycode {
            KEY_LSHIFT | KEY_RSHIFT => KEY_MOD_SHIFT,
            KEY_LCTRL => KEY_MOD_CTRL,
            KEY_LALT => KEY_MOD_ALT,
            KEY_CAPSLOCK => {
                if !released {
                    self.modifiers ^= KEY_MOD_CAPS;
                }
                return;
            }
            _ => return,
        };
        if released {
            self.modifiers &= !bit;
        } else {
            self.modifiers |= bit;
        }
    }
}

/// Map standard US QWERTY logical keycode + modifier mask to printable ASCII (or `\n`/`\t`/0).
#[must_use]
pub const fn keycode_to_ascii(keycode: u16, modifiers: u8) -> u8 {
    let shift = (modifiers & KEY_MOD_SHIFT) != 0;
    let caps = (modifiers & KEY_MOD_CAPS) != 0;
    let upper = shift ^ caps;
    match keycode {
        KEY_ESC | KEY_BACKSPACE => 0,
        KEY_TAB => b'\t',
        KEY_ENTER => b'\n',
        KEY_SPACE => b' ',
        2..=11 => {
            let unshifted = b"1234567890"[(keycode - 2) as usize];
            let shifted = b"!@#$%^&*()"[(keycode - 2) as usize];
            if shift { shifted } else { unshifted }
        }
        12 => {
            if shift {
                b'_'
            } else {
                b'-'
            }
        }
        13 => {
            if shift {
                b'+'
            } else {
                b'='
            }
        }
        16..=25 => {
            let c = b"qwertyuiop"[(keycode - 16) as usize];
            if upper { c - 32 } else { c }
        }
        30..=38 => {
            let c = b"asdfghjkl"[(keycode - 30) as usize];
            if upper { c - 32 } else { c }
        }
        44..=50 => {
            let c = b"zxcvbnm"[(keycode - 44) as usize];
            if upper { c - 32 } else { c }
        }
        39 => {
            if shift {
                b':'
            } else {
                b';'
            }
        }
        51 => {
            if shift {
                b'<'
            } else {
                b','
            }
        }
        52 => {
            if shift {
                b'>'
            } else {
                b'.'
            }
        }
        53 => {
            if shift {
                b'?'
            } else {
                b'/'
            }
        }
        _ => 0,
    }
}
