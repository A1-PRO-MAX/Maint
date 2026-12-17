//! Structured zero-alloc console theme configuration ABI (`ConsoleThemeConfigV2`).
//!
//! Default preset is `CatppuccinMocha` matching modern fullscreen PowerShell 7 / Windows Terminal
//! aesthetics (no top tab bar, transient prompt folding, live semantic token syntax highlighting,
//! inline ghost predictions, and trusted Layer 2 approval card contrast).

/// Named built-in runtime-switchable console theme presets.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleThemePreset {
    CatppuccinMocha = 0,
    TokyoNight = 1,
    HighContrast = 2,
}

impl ConsoleThemePreset {
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            0 => Some(Self::CatppuccinMocha),
            1 => Some(Self::TokyoNight),
            2 => Some(Self::HighContrast),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CatppuccinMocha => "catppuccin-mocha",
            Self::TokyoNight => "tokyo-night",
            Self::HighContrast => "high-contrast",
        }
    }

    #[must_use]
    pub fn from_name_bytes(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"catppuccin-mocha") || name.eq_ignore_ascii_case(b"mocha") {
            Some(Self::CatppuccinMocha)
        } else if name.eq_ignore_ascii_case(b"tokyo-night") || name.eq_ignore_ascii_case(b"tokyo") {
            Some(Self::TokyoNight)
        } else if name.eq_ignore_ascii_case(b"high-contrast") || name.eq_ignore_ascii_case(b"hc") {
            Some(Self::HighContrast)
        } else {
            None
        }
    }
}

/// Compact 1-byte semantic palette indices stored inside DOD `TerminalGridSoA` cells.
pub const PAL_BG: u8 = 0;
pub const PAL_FG: u8 = 1;
pub const PAL_CURSOR: u8 = 2;
pub const PAL_SELECTION_BG: u8 = 3;
pub const PAL_OS_BADGE: u8 = 4;
pub const PAL_PATH_FG: u8 = 5;
pub const PAL_CONTEXT_FG: u8 = 6;
pub const PAL_ELAPSED_FG: u8 = 7;
pub const PAL_PROMPT_OK: u8 = 8;
pub const PAL_PROMPT_ERR: u8 = 9;
pub const PAL_TOK_COMMAND: u8 = 10;
pub const PAL_TOK_PARAM: u8 = 11;
pub const PAL_TOK_STRING: u8 = 12;
pub const PAL_TOK_NUMBER: u8 = 13;
pub const PAL_TOK_DURATION: u8 = 14;
pub const PAL_TOK_TYPE: u8 = 15;
pub const PAL_TOK_ERROR: u8 = 16;
pub const PAL_TOK_MUTED: u8 = 17;
pub const PAL_GHOST_PREDICT: u8 = 18;
pub const PAL_LIST_FG: u8 = 19;
pub const PAL_LIST_SEL_BG: u8 = 20;
pub const PAL_APPROVAL_BG: u8 = 21;
pub const PAL_APPROVAL_BORDER: u8 = 22;
pub const PAL_APPROVAL_TITLE: u8 = 23;
pub const PAL_COLOR_COUNT: usize = 24;

/// Copy-only structured console theme (`0x00RRGGBB` semantic colors + layout padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleThemeConfigV2 {
    pub preset_id: u16,
    pub pad_x_px: u16,
    pub pad_y_px: u16,
    pub cursor_bar_width_px: u8,
    pub transient_prompt_enabled: u8,
    pub colors: [u32; PAL_COLOR_COUNT],
}

impl ConsoleThemeConfigV2 {
    /// Default modern fullscreen theme matching Catppuccin Mocha + Oh-My-Posh + PSReadLine.
    #[must_use]
    pub const fn catppuccin_mocha() -> Self {
        Self {
            preset_id: ConsoleThemePreset::CatppuccinMocha as u16,
            pad_x_px: 16,
            pad_y_px: 12,
            cursor_bar_width_px: 2,
            transient_prompt_enabled: 1,
            colors: [
                0x001E_1E2E, // 0: PAL_BG (Base)
                0x00CD_D6F4, // 1: PAL_FG (Text)
                0x00F5_E0DC, // 2: PAL_CURSOR (Rosewater bar)
                0x0058_5B70, // 3: PAL_SELECTION_BG (Surface2)
                0x00AC_B0BE, // 4: PAL_OS_BADGE (Subtext0/OS icon)
                0x00F5_C2E7, // 5: PAL_PATH_FG (Pink bold path)
                0x00B4_BEFE, // 6: PAL_CONTEXT_FG (Lavender git/epoch)
                0x00F9_E2AF, // 7: PAL_ELAPSED_FG (Yellow elapsed)
                0x0089_B4FA, // 8: PAL_PROMPT_OK (Blue chevron)
                0x00F3_8BA8, // 9: PAL_PROMPT_ERR (Red chevron)
                0x0089_B4FA, // 10: PAL_TOK_COMMAND (Blue)
                0x00A6_E3A1, // 11: PAL_TOK_PARAM (Green)
                0x00FA_B387, // 12: PAL_TOK_STRING (Peach)
                0x00CB_A6F7, // 13: PAL_TOK_NUMBER (Mauve)
                0x00F9_E2AF, // 14: PAL_TOK_DURATION (Yellow)
                0x0094_E2D5, // 15: PAL_TOK_TYPE (Teal)
                0x00F3_8BA8, // 16: PAL_TOK_ERROR (Red)
                0x006C_7086, // 17: PAL_TOK_MUTED (Overlay0)
                0x0058_5B70, // 18: PAL_GHOST_PREDICT (Surface2)
                0x00A6_ADC8, // 19: PAL_LIST_FG (Subtext0)
                0x0045_475A, // 20: PAL_LIST_SEL_BG (Surface1)
                0x002B_1420, // 21: PAL_APPROVAL_BG (Trusted T2 card)
                0x00F3_8BA8, // 22: PAL_APPROVAL_BORDER (Red alert)
                0x00FA_B387, // 23: PAL_APPROVAL_TITLE (Peach alert title)
            ],
        }
    }

    #[must_use]
    pub const fn tokyo_night() -> Self {
        Self {
            preset_id: ConsoleThemePreset::TokyoNight as u16,
            pad_x_px: 16,
            pad_y_px: 12,
            cursor_bar_width_px: 2,
            transient_prompt_enabled: 1,
            colors: [
                0x001A_1B26, // bg
                0x00C0_CAF5, // fg
                0x00C0_CAF5, // cursor
                0x0033_467C, // selection
                0x00A9_B1D6, // os_badge
                0x00BB_9AF7, // path
                0x007A_A2F7, // context
                0x00E0_AF68, // elapsed
                0x007A_A2F7, // prompt_ok
                0x00F7_768E, // prompt_err
                0x007A_A2F7, // tok_command
                0x009E_CE6A, // tok_param
                0x00FF_9E64, // tok_string
                0x00BB_9AF7, // tok_number
                0x00E0_AF68, // tok_duration
                0x0073_DACA, // tok_type
                0x00F7_768E, // tok_error
                0x0056_5F89, // tok_muted
                0x0041_4868, // ghost
                0x00A9_B1D6, // list_fg
                0x0029_2E42, // list_sel_bg
                0x002D_1622, // approval_bg
                0x00F7_768E, // approval_border
                0x00FF_9E64, // approval_title
            ],
        }
    }

    #[must_use]
    pub const fn high_contrast() -> Self {
        Self {
            preset_id: ConsoleThemePreset::HighContrast as u16,
            pad_x_px: 16,
            pad_y_px: 12,
            cursor_bar_width_px: 2,
            transient_prompt_enabled: 1,
            colors: [
                0x0000_0000, // bg
                0x00FF_FFFF, // fg
                0x00FF_FF00, // cursor
                0x0026_4F78, // selection
                0x00D4_D4D4, // os_badge
                0x00FF_79C6, // path
                0x008B_E9FD, // context
                0x00FF_FF00, // elapsed
                0x0000_FF88, // prompt_ok
                0x00FF_3355, // prompt_err
                0x0055_CCFF, // tok_command
                0x0055_FF55, // tok_param
                0x00FF_AA33, // tok_string
                0x00DD_88FF, // tok_number
                0x00FF_FF55, // tok_duration
                0x0033_FFFF, // tok_type
                0x00FF_4455, // tok_error
                0x0088_8888, // tok_muted
                0x0077_7777, // ghost
                0x00EE_EEEE, // list_fg
                0x0033_3333, // list_sel_bg
                0x0033_0000, // approval_bg
                0x00FF_3355, // approval_border
                0x00FF_FF00, // approval_title
            ],
        }
    }

    #[must_use]
    pub const fn by_preset(preset: ConsoleThemePreset) -> Self {
        match preset {
            ConsoleThemePreset::CatppuccinMocha => Self::catppuccin_mocha(),
            ConsoleThemePreset::TokyoNight => Self::tokyo_night(),
            ConsoleThemePreset::HighContrast => Self::high_contrast(),
        }
    }

    #[inline]
    #[must_use]
    pub const fn color(self, palette_idx: u8) -> u32 {
        let idx = palette_idx as usize;
        if idx < PAL_COLOR_COUNT {
            self.colors[idx]
        } else {
            self.colors[PAL_FG as usize]
        }
    }
}
