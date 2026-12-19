//! Bounded kernel object, regex, buffer, and hot-reload configuration snapshot pools.

mod config_cache;
mod json_pointer;
mod object;
mod regex;

use serde::Serialize;

pub use config_cache::{
    CachedSnapshot, ConfigSnapshotCache, ConfigSnapshotPool, PolicySnapshot, aux_configs_sig,
    cached_agent_catalog, cached_logging_policy, files_stat_sig, global_agent_catalog_cache,
    global_logging_policy_cache, global_policy_pool, invalidate_aux_config_caches,
};
pub use json_pointer::{
    BoundedLruCache, active_guard_pool_hints, apply_json_pointer_value, read_json_pointer_value,
    remove_json_pointer_value, reset_config_local_overlay, scope_map_bounded, set_guard_pool_hints,
    update_config_local_overlay, update_policy_local_overlay,
};
pub use object::{
    AlignedU64Pool, ByteBufferPool, ObjectPool, PathVecPool, PooledByteBuf, PooledGuard,
    U16ScratchPool, global_aligned_u64_pool, global_io_buffer_pool, global_path_vec_pool,
    global_u16_scratch_pool, shrink_idle_caches, shrink_idle_caches_aggressive,
};
pub use regex::{CompiledRegex, RegexPool, global_regex_pool};

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: usize,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CorePoolsSummary {
    pub regex: PoolStats,
    pub path_vec: PoolStats,
    pub io_buffer: PoolStats,
    pub aligned_u64: PoolStats,
    pub u16_scratch: PoolStats,
    pub policy: PoolStats,
    pub logging_policy: PoolStats,
    pub agent_catalog: PoolStats,
}

#[must_use]
pub fn all_core_pool_stats() -> CorePoolsSummary {
    CorePoolsSummary {
        regex: global_regex_pool().stats(),
        path_vec: global_path_vec_pool().stats(),
        io_buffer: global_io_buffer_pool().stats(),
        aligned_u64: global_aligned_u64_pool().stats(),
        u16_scratch: global_u16_scratch_pool().stats(),
        policy: global_policy_pool().stats(),
        logging_policy: global_logging_policy_cache().stats(),
        agent_catalog: global_agent_catalog_cache().stats(),
    }
}
