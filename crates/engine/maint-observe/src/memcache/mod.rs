#[cfg(feature = "memcache-report")]
pub mod analytics;
#[cfg(feature = "memcache-report")]
pub mod insights;
#[cfg(feature = "memcache-report")]
pub mod report;
#[cfg(feature = "memcache-report")]
pub mod series;
pub mod trend_io;
pub mod types;

#[cfg(feature = "memcache-report")]
pub use analytics::get_maint_mem_cache_analytics;
#[cfg(feature = "memcache-report")]
pub use report::{build_maint_mem_cache_report, format_mem_cache_agent_summary};
pub use trend_io::{sample_live_memcache_value, save_maint_runtime_trend_entry};
pub use types::{
    BuiltMemCacheReport, DailyMcPoint, HourlyMcPoint, McBootBaseline, McDriver, McInsight,
    McNextAction, McSlopes, McSpikeRecord, McSummary, MemCacheAnalytics, TrendSaveResult,
};

#[doc(hidden)]
pub const TREND_PT_SIZE_BYTES: usize = std::mem::size_of::<types::TrendPt>();
#[doc(hidden)]
pub const TREND_PT_ALIGN_BYTES: usize = std::mem::align_of::<types::TrendPt>();
