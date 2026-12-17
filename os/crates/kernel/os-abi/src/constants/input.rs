//! Centralized hardware-neutral input event keycodes, modifier masks, and queue limits.

/// Maximum events buffered in one isolated `os-drv-input` SPSC driver ring (power of two).
pub const RING0_INPUT_RING_CAPACITY: usize = 64;
/// Maximum raw scancode bytes drained per bounded `DriverDomainLoop` tick.
pub const RING0_INPUT_MAX_DRAIN_PER_TICK: usize = 32;

/// Key event action variants (`KeyEventV2::action`).
pub const RING0_KEY_ACTION_RELEASE: u8 = 0;
pub const RING0_KEY_ACTION_PRESS: u8 = 1;
pub const RING0_KEY_ACTION_REPEAT: u8 = 2;

/// Modifier bitmask (`KeyEventV2::modifiers`).
pub const RING0_KEY_MOD_SHIFT: u8 = 1 << 0;
pub const RING0_KEY_MOD_CTRL: u8 = 1 << 1;
pub const RING0_KEY_MOD_ALT: u8 = 1 << 2;
pub const RING0_KEY_MOD_SUPER: u8 = 1 << 3;
pub const RING0_KEY_MOD_CAPS: u8 = 1 << 4;
pub const RING0_KEY_MOD_ALL: u8 = 0x1F;

/// Canonical hardware-neutral logical keycodes (`KeyCodeV2`).
pub const RING0_KEY_NONE: u16 = 0;
pub const RING0_KEY_ESC: u16 = 1;
pub const RING0_KEY_BACKSPACE: u16 = 14;
pub const RING0_KEY_TAB: u16 = 15;
pub const RING0_KEY_ENTER: u16 = 28;
pub const RING0_KEY_LCTRL: u16 = 29;
pub const RING0_KEY_LSHIFT: u16 = 42;
pub const RING0_KEY_RSHIFT: u16 = 54;
pub const RING0_KEY_LALT: u16 = 56;
pub const RING0_KEY_SPACE: u16 = 57;
pub const RING0_KEY_CAPSLOCK: u16 = 58;
pub const RING0_KEY_F1: u16 = 59;
pub const RING0_KEY_F2: u16 = 60;
pub const RING0_KEY_F3: u16 = 61;
pub const RING0_KEY_F4: u16 = 62;
pub const RING0_KEY_HOME: u16 = 102;
pub const RING0_KEY_UP: u16 = 103;
pub const RING0_KEY_PGUP: u16 = 104;
pub const RING0_KEY_LEFT: u16 = 105;
pub const RING0_KEY_RIGHT: u16 = 106;
pub const RING0_KEY_END: u16 = 107;
pub const RING0_KEY_DOWN: u16 = 108;
pub const RING0_KEY_PGDN: u16 = 109;
pub const RING0_KEY_DELETE: u16 = 111;

/// Input queue grant flags (`InputQueueGrantV2::flags`).
pub const RING0_INPUT_FLAG_PS2_LEGACY: u16 = 1 << 0;
pub const RING0_INPUT_FLAG_VIRTIO_INPUT: u16 = 1 << 1;
pub const RING0_INPUT_FLAG_ALL: u16 = 0x0003;
