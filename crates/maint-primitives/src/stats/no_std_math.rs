//! Pure `#![no_std]` `#![forbid(unsafe_code)]` IEEE-754 scalar math routines (`floor`, `ceil`, `sqrt`, `ln`).
//!
//! Deterministic across bare-metal `x86_64-unknown-none`, Linux, Windows, and Miri without C `libm`.

const TWO_POW_52: f64 = 4_503_599_627_370_496.0;
const TWO_POW_54: f64 = 18_014_398_509_481_984.0;
const TWO_POW_27: f64 = 134_217_728.0;
const MIN_NORMAL_F64: f64 = f64::MIN_POSITIVE;

#[inline]
#[must_use]
pub fn floor_f64(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= TWO_POW_52 {
        return x;
    }
    let trunc = (x as i64) as f64;
    if x < trunc { trunc - 1.0 } else { trunc }
}

#[inline]
#[must_use]
pub fn ceil_f64(x: f64) -> f64 {
    if !x.is_finite() || x.abs() >= TWO_POW_52 {
        return x;
    }
    let trunc = (x as i64) as f64;
    if x > trunc { trunc + 1.0 } else { trunc }
}

/// Pure IEEE-754 square root via exponent-halving seed + 6 Newton-Raphson iterations (< 1 ULP).
#[inline]
#[must_use]
pub fn sqrt_f64(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 || x.is_infinite() {
        return x;
    }
    let (scaled, inv_scale) = if x < MIN_NORMAL_F64 {
        (x * TWO_POW_54, 1.0 / TWO_POW_27)
    } else {
        (x, 1.0)
    };
    let bits = scaled.to_bits();
    let approx_bits = (bits >> 1) + (0x3ff0_0000_0000_0000_u64 >> 1);
    let mut y = f64::from_bits(approx_bits);
    for _ in 0..6 {
        y = 0.5 * (y + scaled / y);
    }
    y * inv_scale
}

/// Pure IEEE-754 natural logarithm via range reduction to `[1/sqrt(2), sqrt(2)]` + atanh series (< 1e-15).
#[inline]
#[must_use]
pub fn ln_f64(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }
    let (norm_x, sub_bias) = if x < MIN_NORMAL_F64 {
        (x * TWO_POW_54, -54_i32)
    } else {
        (x, 0_i32)
    };
    let bits = norm_x.to_bits();
    let mut exp = (((bits >> 52) & 0x7ff) as i32) - 1023 + sub_bias;
    let mut m = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | 0x3ff0_0000_0000_0000);
    if m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        exp += 1;
    }
    // |t| <= (sqrt(2)-1)/(sqrt(2)+1) ~= 0.17157; t^18/19 < 1e-15.
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let poly = 1.0
        + t2 * (1.0 / 3.0
            + t2 * (1.0 / 5.0
                + t2 * (1.0 / 7.0
                    + t2 * (1.0 / 9.0
                        + t2 * (1.0 / 11.0
                            + t2 * (1.0 / 13.0 + t2 * (1.0 / 15.0 + t2 * (1.0 / 17.0))))))));
    let ln_m = 2.0 * t * poly;
    f64::from(exp) * core::f64::consts::LN_2 + ln_m
}
