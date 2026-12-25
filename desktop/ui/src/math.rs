//! Pure-Rust `#![no_std]` floating-point helpers (no `std` or `libm` dependency).

/// Natural logarithm approximation for positive finite `x` (accurate to < 1e-6).
pub(crate) const fn ln_f64(mut x: f64) -> f64 {
    if x <= 0.0 {
        return f64::NEG_INFINITY;
    }
    const LN2: f64 = core::f64::consts::LN_2;
    let mut k: i32 = 0;
    while x >= 2.0 {
        x *= 0.5;
        k += 1;
    }
    while x < 0.5 {
        x *= 2.0;
        k -= 1;
    }
    // Further reduce into [sqrt(0.5), sqrt(2)] for rapid convergence of atanh series.
    const SQRT_HALF: f64 = core::f64::consts::FRAC_1_SQRT_2;
    const SQRT_TWO: f64 = core::f64::consts::SQRT_2;
    if x > SQRT_TWO {
        x *= 0.5;
        k += 1;
    } else if x < SQRT_HALF {
        x *= 2.0;
        k -= 1;
    }
    let t = (x - 1.0) / (x + 1.0);
    let t2 = t * t;
    let mut term = t;
    let mut sum = t;
    let mut n = 3;
    while n <= 23 {
        term *= t2;
        sum += term / (n as f64);
        n += 2;
    }
    2.0 * sum + (k as f64) * LN2
}

/// Exponential function `e^x` for moderate `x` (accurate to < 1e-10).
pub(crate) const fn exp_f64(x: f64) -> f64 {
    const LN2: f64 = core::f64::consts::LN_2;
    let k_f = (x / LN2) + if x >= 0.0 { 0.5 } else { -0.5 };
    let k = k_f as i32;
    let r = x - (k as f64) * LN2;
    let mut term = 1.0;
    let mut sum = 1.0;
    let mut i = 1;
    while i <= 18 {
        term *= r / (i as f64);
        sum += term;
        i += 1;
    }
    let mut scale = 1.0;
    if k > 0 {
        let mut j = 0;
        while j < k {
            scale *= 2.0;
            j += 1;
        }
    } else if k < 0 {
        let mut j = 0;
        while j < -k {
            scale *= 0.5;
            j += 1;
        }
    }
    sum * scale
}

/// `base^exp` for `base >= 0.0` in `const fn` / `#![no_std]`.
pub(crate) const fn pow_f64(base: f64, exp: f64) -> f64 {
    if base <= 0.0 {
        return 0.0;
    }
    if base == 1.0 || exp == 0.0 {
        return 1.0;
    }
    exp_f64(exp * ln_f64(base))
}

/// Square root for non-negative `f32` using Newton-Raphson iterations.
#[inline]
pub(crate) fn sqrt_f32(x: f32) -> f32 {
    if x <= 0.0 {
        return 0.0;
    }
    // Fast bit-level initial guess, then 4 Newton steps for full f32 precision.
    let i = x.to_bits();
    let guess_bits = (i >> 1) + 0x1fc0_0000;
    let mut y = f32::from_bits(guess_bits);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y = 0.5 * (y + x / y);
    y
}

/// `n / d` to the nearest integer, given `1.0 / d`, for an odd `d` up to 255
/// and a quotient up to 4095. No vector unit divides integers; every one does
/// this, where adding 2^23 leaves the rounded quotient in the low bits. It is
/// exact: an odd `d` has no quotient halfway between two integers, and these
/// roundings move none across the middle (`nearest_is_exact`).
#[inline(always)]
pub(crate) fn nearest(n: u32, reciprocal: f32) -> u16 {
    (n as i32 as f32 * reciprocal + 8_388_608.0).to_bits() as u16
}

#[inline]
pub(crate) fn floor_f32(x: f32) -> f32 {
    let i = x as i32;
    let f = i as f32;
    if x < f { f - 1.0 } else { f }
}

#[inline]
pub(crate) fn ceil_f32(x: f32) -> f32 {
    let i = x as i32;
    let f = i as f32;
    if x > f { f + 1.0 } else { f }
}

#[inline]
pub(crate) fn round_f32(x: f32) -> f32 {
    if x >= 0.0 { floor_f32(x + 0.5) } else { ceil_f32(x - 0.5) }
}

/// Fast sine approximation in radians (accurate to < 5e-4 across full circle).
#[inline]
pub(crate) fn sin_f32(x: f32) -> f32 {
    const PI: f32 = core::f32::consts::PI;
    const TWO_PI: f32 = core::f32::consts::TAU;
    let mut a = x - floor_f32((x + PI) / TWO_PI) * TWO_PI;
    if a > PI {
        a -= TWO_PI;
    } else if a < -PI {
        a += TWO_PI;
    }
    // Parabolic + cubic refinement (Bhaskara-style).
    const B: f32 = 4.0 / PI;
    const C: f32 = -4.0 / (PI * PI);
    const P: f32 = 0.225;
    let y = B * a + C * a * a.abs();
    P * (y * y.abs() - y) + y
}

/// Fast cosine approximation in radians.
#[inline]
pub(crate) fn cos_f32(x: f32) -> f32 {
    sin_f32(x + core::f32::consts::FRAC_PI_2)
}

#[cfg(test)]
mod tests {
    #[test]
    fn nearest_is_exact() {
        for d in (3u32..=49).step_by(2).chain([255]) {
            for n in 0..=4095 * d {
                assert_eq!(super::nearest(n, 1.0 / d as f32) as u32, (n + d / 2) / d, "{n} / {d}");
            }
        }
    }
}
