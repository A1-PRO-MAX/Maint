use super::StaticCleanRule;

/// Optional extended ecosystem rule pack placeholder (empty in v5 core; populated via policy `registeredRules` or host `catalog-overrides.local.json`).
pub const OPTIONAL_EXT_RULES: &[StaticCleanRule] = &[];
