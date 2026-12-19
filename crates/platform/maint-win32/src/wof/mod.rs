mod compress;
mod prefilter;
mod volume_ioctl;

pub use compress::{compress_file_wof, compress_tree_wof, compress_tree_wof_with_skip_extensions};
pub use prefilter::{
    sample_shannon_entropy_windows, should_skip_lzx_file, should_skip_lzx_file_with_extra,
    should_skip_wof_file_with_entropy, sqlite_has_active_sidecar,
};
pub(crate) use volume_ioctl::query_handle_wof_algo;
pub use volume_ioctl::{
    compressed_file_size, query_compact_os_status, query_is_persistent_dev_volume,
    query_volume_fs_flags_by_handle, query_wof_backing_state,
};

pub(crate) const WOF_PROVIDER_FILE: u32 = 2;
pub(crate) const FILE_PROVIDER_COMPRESSION_XPRESS4K: u32 = 0;
pub(crate) const FILE_PROVIDER_COMPRESSION_LZX: u32 = crate::constants::WOF_COMPRESSION_LZX_U32;
pub(crate) const FILE_PROVIDER_COMPRESSION_XPRESS8K: u32 = 2;
pub(crate) const FILE_PROVIDER_COMPRESSION_XPRESS16K: u32 = 3;

/// CompactGUI-aligned default cluster-worthwhile minimum (32 KiB) for WOF compression.
pub const DEFAULT_LZX_MIN_BYTES: u64 = 32_768;
/// Default Shannon entropy upper bound (`bits/byte`, max `8.0`): files at or above are skipped before WOF IOCTL.
pub const DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD: f64 =
    maint_core::config::catalog::DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD;

/// Supported Windows Overlay Filter (`wof.sys`) file compression algorithms (`FSCTL_SET_EXTERNAL_BACKING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WofAlgorithm {
    /// Fast random-read decompression (`XPRESS4K`), lowest CPU overhead for frequently read files.
    Xpress4k,
    /// Balanced speed & ratio (`XPRESS8K`), optimal default for active dev/tool caches.
    Xpress8k,
    /// Higher ratio with modest chunk size (`XPRESS16K`).
    Xpress16k,
    /// Highest density compression (`LZX`), optimal for cold logs & archived session data.
    #[default]
    Lzx,
}

impl WofAlgorithm {
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Xpress4k => FILE_PROVIDER_COMPRESSION_XPRESS4K,
            Self::Xpress8k => FILE_PROVIDER_COMPRESSION_XPRESS8K,
            Self::Xpress16k => FILE_PROVIDER_COMPRESSION_XPRESS16K,
            Self::Lzx => FILE_PROVIDER_COMPRESSION_LZX,
        }
    }

    #[must_use]
    pub fn from_name(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "xpress4k" => Self::Xpress4k,
            "xpress8k" => Self::Xpress8k,
            "xpress16k" => Self::Xpress16k,
            _ => Self::Lzx,
        }
    }

    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            FILE_PROVIDER_COMPRESSION_XPRESS4K => Some(Self::Xpress4k),
            FILE_PROVIDER_COMPRESSION_LZX => Some(Self::Lzx),
            FILE_PROVIDER_COMPRESSION_XPRESS8K => Some(Self::Xpress8k),
            FILE_PROVIDER_COMPRESSION_XPRESS16K => Some(Self::Xpress16k),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xpress4k => "Xpress4k",
            Self::Xpress8k => "Xpress8k",
            Self::Xpress16k => "Xpress16k",
            Self::Lzx => "Lzx",
        }
    }
}

/// Real WOF / NTFS backing status returned by `FSCTL_GET_EXTERNAL_BACKING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WofBackingState {
    Uncompressed,
    WofBacked(WofAlgorithm),
    OtherCompressedOrSparse,
}

/// Summary metrics for an in-process WOF LZX tree compression pass.
#[derive(Debug, Clone, Copy, Default)]
pub struct LzxCompressSummary {
    pub files_scanned: u64,
    pub files_compressed: u64,
    pub files_skipped: u64,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

impl LzxCompressSummary {
    /// Bytes reclaimed on disk across compressed files.
    #[must_use]
    pub fn bytes_saved(self) -> u64 {
        self.bytes_before.saturating_sub(self.bytes_after)
    }
}

/// Measured result of WOF file compression with optional low-gain automatic reversion (`FSCTL_DELETE_EXTERNAL_BACKING`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WofCompressOutcome {
    pub compressed: bool,
    pub reverted_low_gain: bool,
    pub before_phys: u64,
    pub after_phys: u64,
    pub saved_bytes: u64,
    pub savings_pct: f64,
}

/// Options controlling [`compress_tree_wof`] traversal, prefiltering, and low-gain auto-reversion.
#[derive(Debug, Clone, Copy)]
pub struct WofCompressOpts {
    pub algo: WofAlgorithm,
    pub min_bytes: u64,
    pub min_age_days: f64,
    pub prefilter_incompressible: bool,
    pub entropy_threshold: Option<f64>,
    pub min_savings_pct: Option<f64>,
}

impl Default for WofCompressOpts {
    fn default() -> Self {
        Self {
            algo: WofAlgorithm::Lzx,
            min_bytes: DEFAULT_LZX_MIN_BYTES,
            min_age_days: 0.0,
            prefilter_incompressible: true,
            entropy_threshold: Some(DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD),
            min_savings_pct: None,
        }
    }
}
