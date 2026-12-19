//! Zero-dependency OS-agnostic UTC & Civil Calendar time engine replacing `chrono`.
//! Uses Howard Hinnant's proleptic Gregorian calendar algorithms (`civil_from_days` / `days_from_civil`).

mod civil;
mod timestamp;

pub use civil::{
    CivilDate, CivilDateTime, OffsetDateTime, Weekday, civil_from_days, days_from_civil,
    days_in_month, is_leap_year,
};
pub use timestamp::{UtcTimestamp, format_local_rfc3339_from_civil, parse_rfc3339};

pub(super) const SECS_PER_MIN: i64 = 60;
pub(super) const SECS_PER_HOUR: i64 = 3_600;
pub(super) const SECS_PER_DAY: i64 = 86_400;
pub(super) const NANOS_PER_SEC: u32 = 1_000_000_000;
pub(super) const NANOS_PER_SEC_I128: i128 = 1_000_000_000;

/// Signed nanosecond-granularity duration replacing `chrono::Duration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TimeDelta {
    pub(super) nanos: i128,
}

impl TimeDelta {
    pub const ZERO: Self = Self { nanos: 0 };

    #[inline]
    #[must_use]
    pub const fn milliseconds(ms: i64) -> Self {
        Self {
            nanos: (ms as i128) * 1_000_000,
        }
    }

    #[inline]
    #[must_use]
    pub const fn seconds(secs: i64) -> Self {
        Self {
            nanos: (secs as i128) * NANOS_PER_SEC_I128,
        }
    }

    #[inline]
    #[must_use]
    pub const fn minutes(mins: i64) -> Self {
        Self::seconds(mins.saturating_mul(SECS_PER_MIN))
    }

    #[inline]
    #[must_use]
    pub const fn hours(hrs: i64) -> Self {
        Self::seconds(hrs.saturating_mul(SECS_PER_HOUR))
    }

    #[inline]
    #[must_use]
    pub const fn days(days: i64) -> Self {
        Self::seconds(days.saturating_mul(SECS_PER_DAY))
    }

    #[inline]
    #[must_use]
    pub const fn num_milliseconds(self) -> i64 {
        (self.nanos / 1_000_000) as i64
    }

    #[inline]
    #[must_use]
    pub const fn num_seconds(self) -> i64 {
        (self.nanos / NANOS_PER_SEC_I128) as i64
    }

    #[inline]
    #[must_use]
    pub const fn num_minutes(self) -> i64 {
        self.num_seconds() / SECS_PER_MIN
    }

    #[inline]
    #[must_use]
    pub const fn num_hours(self) -> i64 {
        self.num_seconds() / SECS_PER_HOUR
    }

    #[inline]
    #[must_use]
    pub const fn num_days(self) -> i64 {
        self.num_seconds() / SECS_PER_DAY
    }
}
