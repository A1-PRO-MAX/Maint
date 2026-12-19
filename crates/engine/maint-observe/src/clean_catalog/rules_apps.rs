use super::StaticCleanRule;

/// Optional third-party application rule pack placeholder (empty in v5 core; populated via policy `registeredRules` or host `catalog-overrides.local.json`).
pub const OPTIONAL_APP_RULES: &[StaticCleanRule] = &[];
