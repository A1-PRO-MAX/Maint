use super::{NANOS_PER_SEC, SECS_PER_DAY, SECS_PER_HOUR, SECS_PER_MIN, UtcTimestamp};
use std::fmt;

/// ISO weekday (`Mon = 0 .. Sun = 6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    #[inline]
    #[must_use]
    pub const fn num_days_from_monday(self) -> u32 {
        match self {
            Self::Mon => 0,
            Self::Tue => 1,
            Self::Wed => 2,
            Self::Thu => 3,
            Self::Fri => 4,
            Self::Sat => 5,
            Self::Sun => 6,
        }
    }
}

/// Proleptic Gregorian calendar date (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

#[inline]
#[must_use]
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[inline]
#[must_use]
pub const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant `days_from_civil`: signed days since `1970-01-01`.
#[inline]
#[must_use]
pub const fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let mut yr = y as i64;
    if m <= 2 {
        yr -= 1;
    }
    let era = if yr >= 0 { yr } else { yr - 399 } / 400;
    let yoe = yr - era * 400;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * m_adj + 2) / 5 + (d as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant `civil_from_days`: converts signed days since `1970-01-01` to `(year, month, day)`.
#[inline]
#[must_use]
pub const fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z_shift = z + 719_468;
    let era = if z_shift >= 0 {
        z_shift
    } else {
        z_shift - 146_096
    } / 146_097;
    let doe = z_shift - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (y as i32, m as u8, d as u8)
}

impl CivilDate {
    #[must_use]
    pub const fn from_ymd_opt(year: i32, month: u32, day: u32) -> Option<Self> {
        let dim = days_in_month(year, month);
        if dim == 0 || day == 0 || day > dim {
            return None;
        }
        Some(Self {
            year,
            month: month as u8,
            day: day as u8,
        })
    }

    #[must_use]
    pub fn parse_ymd(raw: &str) -> Option<Self> {
        let b = raw.trim_ascii().as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let y = parse_u32_ascii(&b[0..4])? as i32;
        let m = parse_u32_ascii(&b[5..7])?;
        let d = parse_u32_ascii(&b[8..10])?;
        Self::from_ymd_opt(y, m, d)
    }

    #[inline]
    #[must_use]
    pub const fn days_since_epoch(self) -> i64 {
        days_from_civil(self.year, self.month as u32, self.day as u32)
    }

    #[inline]
    #[must_use]
    pub const fn from_days_since_epoch(days: i64) -> Self {
        let (year, month, day) = civil_from_days(days);
        Self { year, month, day }
    }

    #[inline]
    #[must_use]
    pub const fn add_days(self, delta: i64) -> Self {
        Self::from_days_since_epoch(self.days_since_epoch().saturating_add(delta))
    }

    #[inline]
    #[must_use]
    pub const fn sub_days(self, delta: i64) -> Self {
        Self::from_days_since_epoch(self.days_since_epoch().saturating_sub(delta))
    }

    #[inline]
    #[must_use]
    pub const fn weekday(self) -> Weekday {
        match (self.days_since_epoch() + 3).rem_euclid(7) {
            0 => Weekday::Mon,
            1 => Weekday::Tue,
            2 => Weekday::Wed,
            3 => Weekday::Thu,
            4 => Weekday::Fri,
            5 => Weekday::Sat,
            _ => Weekday::Sun,
        }
    }

    #[inline]
    #[must_use]
    pub const fn ordinal0(self) -> u32 {
        let jan1 = days_from_civil(self.year, 1, 1);
        let cur = self.days_since_epoch();
        (cur - jan1) as u32
    }

    #[must_use]
    pub const fn and_hms_opt(self, hour: u32, minute: u32, second: u32) -> Option<CivilDateTime> {
        self.and_hms_nano_opt(hour, minute, second, 0)
    }

    #[must_use]
    pub const fn and_hms_nano_opt(
        self,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
    ) -> Option<CivilDateTime> {
        if hour > 23 || minute > 59 || second > 59 || nanos >= NANOS_PER_SEC {
            return None;
        }
        Some(CivilDateTime {
            date: self,
            hour: hour as u8,
            minute: minute as u8,
            second: second as u8,
            nanos,
        })
    }

    #[must_use]
    pub const fn and_hms_utc(
        self,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
    ) -> Option<UtcTimestamp> {
        let Some(cdt) = self.and_hms_nano_opt(hour, minute, second, nanos) else {
            return None;
        };
        Some(cdt.to_utc())
    }

    #[must_use]
    pub const fn to_utc_midnight(self) -> UtcTimestamp {
        UtcTimestamp {
            secs: self.days_since_epoch().saturating_mul(SECS_PER_DAY),
            nanos: 0,
        }
    }

    #[must_use]
    pub fn to_ymd_string(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Proleptic Gregorian wall-clock date + time (`YYYY-MM-DD HH:MM:SS(.nnnnnnnnn)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDateTime {
    pub date: CivilDate,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanos: u32,
}

impl CivilDateTime {
    #[inline]
    #[must_use]
    pub const fn to_utc(self) -> UtcTimestamp {
        let secs = self.date.days_since_epoch().saturating_mul(SECS_PER_DAY)
            + (self.hour as i64) * SECS_PER_HOUR
            + (self.minute as i64) * SECS_PER_MIN
            + (self.second as i64);
        UtcTimestamp {
            secs,
            nanos: self.nanos,
        }
    }

    #[must_use]
    pub fn to_ymd(self) -> String {
        self.date.to_ymd_string()
    }

    #[must_use]
    pub fn to_space_hm(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            self.date.year, self.date.month, self.date.day, self.hour, self.minute
        )
    }

    #[must_use]
    pub fn to_hour_zero_key(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:00",
            self.date.year, self.date.month, self.date.day, self.hour
        )
    }

    #[must_use]
    pub fn parse_space_hms(raw: &str) -> Option<Self> {
        let trimmed = raw.trim_ascii();
        let s = trimmed.strip_suffix('Z').unwrap_or(trimmed);
        let b = s.as_bytes();
        if b.len() < 19 {
            return None;
        }
        if b[4] != b'-'
            || b[7] != b'-'
            || (b[10] != b' ' && b[10] != b'T')
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let y = parse_u32_ascii(&b[0..4])? as i32;
        let m = parse_u32_ascii(&b[5..7])?;
        let d = parse_u32_ascii(&b[8..10])?;
        let hh = parse_u32_ascii(&b[11..13])?;
        let mm = parse_u32_ascii(&b[14..16])?;
        let ss = parse_u32_ascii(&b[17..19])?;
        let nanos = if b.len() > 19 {
            if b[19] != b'.' || b.len() == 20 {
                return None;
            }
            parse_frac_nanos(&b[20..])?
        } else {
            0
        };
        CivilDate::from_ymd_opt(y, m, d)?.and_hms_nano_opt(hh, mm, ss, nanos)
    }
}

/// Fixed-offset civil timestamp (`UTC+offset_minutes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffsetDateTime {
    pub civil: CivilDateTime,
    pub offset_minutes: i32,
}

impl OffsetDateTime {
    #[inline]
    #[must_use]
    pub const fn date(self) -> CivilDate {
        self.civil.date
    }

    #[inline]
    #[must_use]
    pub const fn weekday(self) -> Weekday {
        self.civil.date.weekday()
    }

    #[must_use]
    pub fn to_ymd(self) -> String {
        self.civil.to_ymd()
    }

    #[must_use]
    pub fn to_space_hm(self) -> String {
        self.civil.to_space_hm()
    }

    #[must_use]
    pub fn to_hour_zero_key(self) -> String {
        self.civil.to_hour_zero_key()
    }

    #[must_use]
    pub fn to_rfc3339(self) -> String {
        if self.offset_minutes == 0 {
            return format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                self.civil.date.year,
                self.civil.date.month,
                self.civil.date.day,
                self.civil.hour,
                self.civil.minute,
                self.civil.second
            );
        }
        let sign = if self.offset_minutes >= 0 { '+' } else { '-' };
        let abs_m = self.offset_minutes.unsigned_abs();
        let oh = abs_m / 60;
        let om = abs_m % 60;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{oh:02}:{om:02}",
            self.civil.date.year,
            self.civil.date.month,
            self.civil.date.day,
            self.civil.hour,
            self.civil.minute,
            self.civil.second
        )
    }
}

#[inline]
pub(super) fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

#[inline]
pub(super) fn parse_frac_nanos(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut nanos = 0u32;
    let mut pow = 100_000_000u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        if pow > 0 {
            nanos += u32::from(b - b'0') * pow;
            pow /= 10;
        }
    }
    Some(nanos)
}
