//! Zero-dependency compile-time bounded numeric types and SSOT range descriptors.
//!
//! Eliminates scattered ad-hoc `.clamp(min, max)` calls and duplicated default/validation magic
//! numbers across configuration schemas, query APIs, and daemon schedulers.

use serde::{Deserialize, Deserializer, Serialize};

/// Compile-time bounded `u32` guaranteed to lie within `[MIN, MAX]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BoundedU32<const MIN: u32, const MAX: u32>(u32);

impl<const MIN: u32, const MAX: u32> BoundedU32<MIN, MAX> {
    pub const MIN_VAL: u32 = MIN;
    pub const MAX_VAL: u32 = MAX;

    #[inline]
    #[must_use]
    pub const fn new_clamped(v: u32) -> Self {
        if v < MIN {
            Self(MIN)
        } else if v > MAX {
            Self(MAX)
        } else {
            Self(v)
        }
    }

    #[inline]
    #[must_use]
    pub const fn try_new(v: u32) -> Option<Self> {
        if v >= MIN && v <= MAX {
            Some(Self(v))
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl<'de, const MIN: u32, const MAX: u32> Deserialize<'de> for BoundedU32<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = u32::deserialize(deserializer)?;
        Ok(Self::new_clamped(raw))
    }
}

/// Compile-time bounded `u64` guaranteed to lie within `[MIN, MAX]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BoundedU64<const MIN: u64, const MAX: u64>(u64);

impl<const MIN: u64, const MAX: u64> BoundedU64<MIN, MAX> {
    pub const MIN_VAL: u64 = MIN;
    pub const MAX_VAL: u64 = MAX;

    #[inline]
    #[must_use]
    pub const fn new_clamped(v: u64) -> Self {
        if v < MIN {
            Self(MIN)
        } else if v > MAX {
            Self(MAX)
        } else {
            Self(v)
        }
    }

    #[inline]
    #[must_use]
    pub const fn try_new(v: u64) -> Option<Self> {
        if v >= MIN && v <= MAX {
            Some(Self(v))
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for BoundedU64<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        Ok(Self::new_clamped(raw))
    }
}

/// Compile-time bounded `usize` guaranteed to lie within `[MIN, MAX]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BoundedUsize<const MIN: usize, const MAX: usize>(usize);

impl<const MIN: usize, const MAX: usize> BoundedUsize<MIN, MAX> {
    pub const MIN_VAL: usize = MIN;
    pub const MAX_VAL: usize = MAX;

    #[inline]
    #[must_use]
    pub const fn new_clamped(v: usize) -> Self {
        if v < MIN {
            Self(MIN)
        } else if v > MAX {
            Self(MAX)
        } else {
            Self(v)
        }
    }

    #[inline]
    #[must_use]
    pub const fn try_new(v: usize) -> Option<Self> {
        if v >= MIN && v <= MAX {
            Some(Self(v))
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for BoundedUsize<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = usize::deserialize(deserializer)?;
        Ok(Self::new_clamped(raw))
    }
}

/// Compile-time bounded `i64` guaranteed to lie within `[MIN, MAX]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BoundedI64<const MIN: i64, const MAX: i64>(i64);

impl<const MIN: i64, const MAX: i64> BoundedI64<MIN, MAX> {
    pub const MIN_VAL: i64 = MIN;
    pub const MAX_VAL: i64 = MAX;

    #[inline]
    #[must_use]
    pub const fn new_clamped(v: i64) -> Self {
        if v < MIN {
            Self(MIN)
        } else if v > MAX {
            Self(MAX)
        } else {
            Self(v)
        }
    }

    #[inline]
    #[must_use]
    pub const fn try_new(v: i64) -> Option<Self> {
        if v >= MIN && v <= MAX {
            Some(Self(v))
        } else {
            None
        }
    }

    #[inline]
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl<'de, const MIN: i64, const MAX: i64> Deserialize<'de> for BoundedI64<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = i64::deserialize(deserializer)?;
        Ok(Self::new_clamped(raw))
    }
}

/// SSOT descriptor for bounded `u32` settings (`Default` + `resolved_*` + `validate` share one constant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundRangeU32 {
    pub min: u32,
    pub max: u32,
    pub default: u32,
}

impl BoundRangeU32 {
    #[inline]
    #[must_use]
    pub const fn new(min: u32, max: u32, default: u32) -> Self {
        Self { min, max, default }
    }

    #[inline]
    #[must_use]
    pub const fn clamp(self, raw: u32) -> u32 {
        if raw < self.min {
            self.min
        } else if raw > self.max {
            self.max
        } else {
            raw
        }
    }

    #[inline]
    #[must_use]
    pub const fn resolve(self, raw: u32) -> u32 {
        let base = if raw == 0 { self.default } else { raw };
        self.clamp(base)
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, v: u32) -> bool {
        v >= self.min && v <= self.max
    }
}

/// SSOT descriptor for bounded `u64` settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundRangeU64 {
    pub min: u64,
    pub max: u64,
    pub default: u64,
}

impl BoundRangeU64 {
    #[inline]
    #[must_use]
    pub const fn new(min: u64, max: u64, default: u64) -> Self {
        Self { min, max, default }
    }

    #[inline]
    #[must_use]
    pub const fn clamp(self, raw: u64) -> u64 {
        if raw < self.min {
            self.min
        } else if raw > self.max {
            self.max
        } else {
            raw
        }
    }

    #[inline]
    #[must_use]
    pub const fn resolve(self, raw: u64) -> u64 {
        let base = if raw == 0 { self.default } else { raw };
        self.clamp(base)
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, v: u64) -> bool {
        v >= self.min && v <= self.max
    }
}

/// SSOT descriptor for bounded `usize` settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundRangeUsize {
    pub min: usize,
    pub max: usize,
    pub default: usize,
}

impl BoundRangeUsize {
    #[inline]
    #[must_use]
    pub const fn new(min: usize, max: usize, default: usize) -> Self {
        Self { min, max, default }
    }

    #[inline]
    #[must_use]
    pub const fn clamp(self, raw: usize) -> usize {
        if raw < self.min {
            self.min
        } else if raw > self.max {
            self.max
        } else {
            raw
        }
    }

    #[inline]
    #[must_use]
    pub const fn resolve(self, raw: usize) -> usize {
        let base = if raw == 0 { self.default } else { raw };
        self.clamp(base)
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, v: usize) -> bool {
        v >= self.min && v <= self.max
    }
}

/// SSOT descriptor for bounded `i64` settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundRangeI64 {
    pub min: i64,
    pub max: i64,
    pub default: i64,
}

impl BoundRangeI64 {
    #[inline]
    #[must_use]
    pub const fn new(min: i64, max: i64, default: i64) -> Self {
        Self { min, max, default }
    }

    #[inline]
    #[must_use]
    pub const fn clamp(self, raw: i64) -> i64 {
        if raw < self.min {
            self.min
        } else if raw > self.max {
            self.max
        } else {
            raw
        }
    }

    #[inline]
    #[must_use]
    pub const fn resolve_pos(self, raw: i64) -> i64 {
        let base = if raw <= 0 { self.default } else { raw };
        self.clamp(base)
    }

    #[inline]
    #[must_use]
    pub const fn contains(self, v: i64) -> bool {
        v >= self.min && v <= self.max
    }
}

/// SSOT descriptor for bounded `f64` settings (safely guards against `NaN`/`Inf` and non-positive sentinel defaults).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoundRangeF64 {
    pub min: f64,
    pub max: f64,
    pub default: f64,
}

impl BoundRangeF64 {
    #[inline]
    #[must_use]
    pub const fn new(min: f64, max: f64, default: f64) -> Self {
        Self { min, max, default }
    }

    #[inline]
    #[must_use]
    pub fn clamp(self, raw: f64) -> f64 {
        if !raw.is_finite() {
            return self.default.clamp(self.min, self.max);
        }
        raw.clamp(self.min, self.max)
    }

    #[inline]
    #[must_use]
    pub fn resolve(self, raw: f64) -> f64 {
        let base = if !raw.is_finite() || raw <= 0.0 {
            self.default
        } else {
            raw
        };
        base.clamp(self.min, self.max)
    }

    #[inline]
    #[must_use]
    pub fn contains(self, v: f64) -> bool {
        v.is_finite() && v >= self.min && v <= self.max
    }
}

/// 4-byte optional floating-point value using `f32::NAN` as the `None` sentinel.
///
/// Shrinks `Option<f64>` (16 bytes with 8-byte discriminant padding) down to 4 bytes while
/// serializing identically as JSON `number | null` (compatible with `skip_serializing_if = "OptF32::is_none"`).
#[derive(Debug, Clone, Copy)]
pub struct OptF32(f32);

impl OptF32 {
    pub const NONE: Self = Self(f32::NAN);

    #[inline]
    #[must_use]
    pub const fn from_f32(v: f32) -> Self {
        if v.is_nan() { Self::NONE } else { Self(v) }
    }

    #[inline]
    #[must_use]
    pub fn from_opt(v: Option<f64>) -> Self {
        match v {
            Some(x) if !x.is_nan() => Self(x as f32),
            _ => Self::NONE,
        }
    }

    #[inline]
    #[must_use]
    pub fn from_opt_f32(v: Option<f32>) -> Self {
        match v {
            Some(x) if !x.is_nan() => Self(x),
            _ => Self::NONE,
        }
    }

    #[inline]
    #[must_use]
    pub fn get(self) -> Option<f64> {
        (!self.0.is_nan()).then_some(f64::from(self.0))
    }

    #[inline]
    #[must_use]
    pub fn get_f32(self) -> Option<f32> {
        (!self.0.is_nan()).then_some(self.0)
    }

    #[inline]
    #[must_use]
    pub fn is_some(self) -> bool {
        !self.0.is_nan()
    }

    #[inline]
    #[must_use]
    pub fn is_none(self) -> bool {
        self.0.is_nan()
    }
}

impl Default for OptF32 {
    #[inline]
    fn default() -> Self {
        Self::NONE
    }
}

impl PartialEq for OptF32 {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.get() == other.get()
    }
}

impl Serialize for OptF32 {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self.get() {
            Some(v) => serializer.serialize_some(&v),
            None => serializer.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for OptF32 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = Option::<f64>::deserialize(deserializer)?;
        Ok(Self::from_opt(raw))
    }
}

/// Validated non-empty trimmed string wrapper.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct NonEmptyTrimmed(String);

impl NonEmptyTrimmed {
    #[must_use]
    pub fn try_new(raw: &str) -> Option<Self> {
        let t = raw.trim();
        (!t.is_empty()).then(|| Self(t.to_owned()))
    }

    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_primitives_clamp_and_validate_deterministically() {
        type Workers = BoundedUsize<1, 8>;
        assert_eq!(Workers::new_clamped(0).get(), 1);
        assert_eq!(Workers::new_clamped(64).get(), 8);
        assert_eq!(Workers::try_new(4).map(Workers::get), Some(4));
        assert!(Workers::try_new(9).is_none());

        let parsed: Workers = serde_json::from_str("999").unwrap_or(Workers::new_clamped(1));
        assert_eq!(parsed.get(), 8);

        let r_u64 = BoundRangeU64::new(15, 3600, 120);
        assert_eq!(r_u64.resolve(0), 120);
        assert_eq!(r_u64.resolve(3), 15);
        assert_eq!(r_u64.resolve(9999), 3600);

        let r_f64 = BoundRangeF64::new(0.05, 3650.0, 7.0);
        assert_eq!(r_f64.resolve(f64::NAN), 7.0);
        assert_eq!(r_f64.resolve(0.0), 7.0);
        assert_eq!(r_f64.resolve(0.01), 0.05);
        assert_eq!(r_f64.resolve(99_999.0), 3650.0);

        assert!(NonEmptyTrimmed::try_new("   ").is_none());
        assert_eq!(
            NonEmptyTrimmed::try_new("  abc ")
                .as_ref()
                .map(NonEmptyTrimmed::as_str),
            Some("abc")
        );

        assert_eq!(std::mem::size_of::<OptF32>(), 4);
        assert!(OptF32::NONE.is_none());
        assert_eq!(OptF32::from_opt(Some(f64::NAN)), OptF32::NONE);
        assert_eq!(OptF32::from_opt(Some(12.5)).get(), Some(12.5));
        let ser_none = serde_json::to_string(&OptF32::NONE).unwrap_or_default();
        assert_eq!(ser_none, "null");
        let ser_val = serde_json::to_string(&OptF32::from_opt(Some(3.5))).unwrap_or_default();
        let back: OptF32 = serde_json::from_str(&ser_val).unwrap_or_default();
        assert_eq!(back.get(), Some(3.5));
    }
}
