//! Compile-time & runtime bidirectional layout budget contract synced 1:1 with `benches/baseline.json` (`layoutBudgets`).
//!
//! Fails immediately if any hot DOD struct grows beyond its `maxBytes`/`maxAlign` ceiling or drifts out of sync with `baseline.json`.

use std::collections::BTreeMap;
use std::mem::{align_of, size_of};
use std::path::PathBuf;

#[test]
fn hot_dod_struct_layouts_match_baseline_v3_budgets_strictly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let baseline_path = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("benches")
        .join("baseline.json");
    let raw = std::fs::read_to_string(&baseline_path).unwrap_or_default();
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::Null);
    let budgets = doc
        .get("layoutBudgets")
        .and_then(serde_json::Value::as_object);
    assert!(
        budgets.is_some(),
        "benches/baseline.json must contain `layoutBudgets` (Schema v3)"
    );
    let Some(budgets) = budgets else {
        return;
    };

    let mut actual: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    actual.insert(
        "TrendPt",
        (
            maint_observe::memory_file_cache::TREND_PT_SIZE_BYTES,
            maint_observe::memory_file_cache::TREND_PT_ALIGN_BYTES,
        ),
    );
    actual.insert(
        "EdgeCacheRecord",
        (
            size_of::<maint_remediate::dedup::EdgeCacheRecord>(),
            align_of::<maint_remediate::dedup::EdgeCacheRecord>(),
        ),
    );
    actual.insert(
        "EdgeCacheVal",
        (
            size_of::<maint_remediate::dedup::EdgeCacheVal>(),
            align_of::<maint_remediate::dedup::EdgeCacheVal>(),
        ),
    );
    actual.insert(
        "FileCandidate",
        (
            maint_remediate::dedup::FILE_CANDIDATE_SIZE_BYTES,
            maint_remediate::dedup::FILE_CANDIDATE_ALIGN_BYTES,
        ),
    );
    actual.insert(
        "AuditFindingSpan",
        (
            size_of::<maint_observe::json_extract::AuditFindingSpan>(),
            align_of::<maint_observe::json_extract::AuditFindingSpan>(),
        ),
    );
    actual.insert(
        "PathNodeId",
        (
            size_of::<maint_primitives::PathNodeId>(),
            align_of::<maint_primitives::PathNodeId>(),
        ),
    );
    actual.insert(
        "SymId",
        (
            size_of::<maint_primitives::SymId>(),
            align_of::<maint_primitives::SymId>(),
        ),
    );
    actual.insert(
        "SelfProcessResourceSnapshot",
        (
            size_of::<maint_core::platform_dto::SelfProcessResourceSnapshot>(),
            align_of::<maint_core::platform_dto::SelfProcessResourceSnapshot>(),
        ),
    );
    actual.insert(
        "GermanString16",
        (
            size_of::<maint_primitives::GermanString16>(),
            align_of::<maint_primitives::GermanString16>(),
        ),
    );
    actual.insert(
        "CachePaddedU64",
        (
            size_of::<maint_primitives::CachePadded<u64>>(),
            align_of::<maint_primitives::CachePadded<u64>>(),
        ),
    );
    actual.insert(
        "TypedIoSqe",
        (
            size_of::<maint_core::TypedIoSqe>(),
            align_of::<maint_core::TypedIoSqe>(),
        ),
    );
    actual.insert(
        "TypedIoCqe",
        (
            size_of::<maint_core::TypedIoCqe>(),
            align_of::<maint_core::TypedIoCqe>(),
        ),
    );

    // Bidirectional 1:1 SSOT check: every baseline entry is verified and every tracked struct is registered.
    assert_eq!(
        budgets.len(),
        actual.len(),
        "layoutBudgets count drift between baseline.json ({}) and layout_budget_contracts.rs ({})",
        budgets.len(),
        actual.len()
    );

    for (name, &(actual_size, actual_align)) in &actual {
        let Some(spec) = budgets.get(*name).and_then(serde_json::Value::as_object) else {
            assert!(budgets.contains_key(*name), "missing layoutBudgets.{name}");
            continue;
        };
        let max_bytes = spec
            .get("maxBytes")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize;
        let max_align = spec
            .get("maxAlign")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as usize;
        assert!(
            actual_size <= max_bytes,
            "layout budget exceeded for {name}: size_of={actual_size} > maxBytes={max_bytes}"
        );
        assert!(
            actual_align <= max_align,
            "alignment budget exceeded for {name}: align_of={actual_align} > maxAlign={max_align}"
        );
    }
}
