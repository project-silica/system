//! The numeric instructions' semantics.

use crate::Trap;
use alloc::vec::Vec;
use silica_accel::float::{double, single};

#[inline(always)]
fn f32_of(x: u64) -> f32 {
    f32::from_bits(x as u32)
}
#[inline(always)]
fn f64_of(x: u64) -> f64 {
    f64::from_bits(x)
}
#[inline(always)]
fn of_f32(x: f32) -> u64 {
    x.to_bits() as u64
}
#[inline(always)]
fn of_f64(x: f64) -> u64 {
    x.to_bits()
}
#[inline(always)]
fn b(x: bool) -> u64 {
    x as u64
}

fn min32(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == b {
        // -0 and +0: the negative one.
        f32::from_bits(a.to_bits() | b.to_bits())
    } else if a < b {
        a
    } else {
        b
    }
}
fn max32(a: f32, b: f32) -> f32 {
    if a.is_nan() || b.is_nan() {
        f32::NAN
    } else if a == b {
        f32::from_bits(a.to_bits() & b.to_bits())
    } else if a > b {
        a
    } else {
        b
    }
}
fn min64(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        f64::from_bits(a.to_bits() | b.to_bits())
    } else if a < b {
        a
    } else {
        b
    }
}
fn max64(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else if a == b {
        f64::from_bits(a.to_bits() & b.to_bits())
    } else if a > b {
        a
    } else {
        b
    }
}

/// A float truncated toward zero, if it is a number in `[lo, hi)`.
fn trunc_in(x: f64, lo: f64, hi: f64) -> Result<f64, Trap> {
    if x.is_nan() {
        return Err(Trap::InvalidConversion);
    }
    let t = double::trunc(x);
    if t < lo || t >= hi {
        return Err(Trap::IntegerOverflow);
    }
    Ok(t)
}

const P31: f64 = 2147483648.0;
const P32: f64 = 4294967296.0;
const P63: f64 = 9223372036854775808.0;
const P64: f64 = 18446744073709551616.0;

/// Run numeric instruction `op` ([`crate::code::Op::Num`]) on the stack.
#[inline(always)]
pub fn run(op: u8, s: &mut Vec<u64>) -> Result<(), Trap> {
    // Unary and binary: the operands, the second on top.
    let unary = !matches!(op, 0x46..=0x4f | 0x51..=0x66 | 0x6a..=0x78 | 0x7c..=0x8a | 0x92..=0x98 | 0xa0..=0xa6);
    let y = s.pop().unwrap_or(0);
    let x = if unary { y } else { s.pop().unwrap_or(0) };
    let (a32, b32) = (x as u32, y as u32);
    let (ai32, bi32) = (x as u32 as i32, y as u32 as i32);
    let (ai64, bi64) = (x as i64, y as i64);
    let r: u64 = match op {
        0x45 => b(a32 == 0),
        0x46 => b(a32 == b32),
        0x47 => b(a32 != b32),
        0x48 => b(ai32 < bi32),
        0x49 => b(a32 < b32),
        0x4a => b(ai32 > bi32),
        0x4b => b(a32 > b32),
        0x4c => b(ai32 <= bi32),
        0x4d => b(a32 <= b32),
        0x4e => b(ai32 >= bi32),
        0x4f => b(a32 >= b32),
        0x50 => b(x == 0),
        0x51 => b(x == y),
        0x52 => b(x != y),
        0x53 => b(ai64 < bi64),
        0x54 => b(x < y),
        0x55 => b(ai64 > bi64),
        0x56 => b(x > y),
        0x57 => b(ai64 <= bi64),
        0x58 => b(x <= y),
        0x59 => b(ai64 >= bi64),
        0x5a => b(x >= y),
        0x5b => b(f32_of(x) == f32_of(y)),
        0x5c => b(f32_of(x) != f32_of(y)),
        0x5d => b(f32_of(x) < f32_of(y)),
        0x5e => b(f32_of(x) > f32_of(y)),
        0x5f => b(f32_of(x) <= f32_of(y)),
        0x60 => b(f32_of(x) >= f32_of(y)),
        0x61 => b(f64_of(x) == f64_of(y)),
        0x62 => b(f64_of(x) != f64_of(y)),
        0x63 => b(f64_of(x) < f64_of(y)),
        0x64 => b(f64_of(x) > f64_of(y)),
        0x65 => b(f64_of(x) <= f64_of(y)),
        0x66 => b(f64_of(x) >= f64_of(y)),
        0x67 => a32.leading_zeros() as u64,
        0x68 => a32.trailing_zeros() as u64,
        0x69 => a32.count_ones() as u64,
        0x6a => a32.wrapping_add(b32) as u64,
        0x6b => a32.wrapping_sub(b32) as u64,
        0x6c => a32.wrapping_mul(b32) as u64,
        0x6d => {
            if bi32 == 0 {
                return Err(Trap::DivideByZero);
            }
            if ai32 == i32::MIN && bi32 == -1 {
                return Err(Trap::IntegerOverflow);
            }
            (ai32 / bi32) as u32 as u64
        }
        0x6e => a32.checked_div(b32).ok_or(Trap::DivideByZero)? as u64,
        0x6f => {
            if bi32 == 0 {
                return Err(Trap::DivideByZero);
            }
            ai32.wrapping_rem(bi32) as u32 as u64
        }
        0x70 => a32.checked_rem(b32).ok_or(Trap::DivideByZero)? as u64,
        0x71 => (a32 & b32) as u64,
        0x72 => (a32 | b32) as u64,
        0x73 => (a32 ^ b32) as u64,
        0x74 => a32.wrapping_shl(b32) as u64,
        0x75 => ai32.wrapping_shr(b32) as u32 as u64,
        0x76 => a32.wrapping_shr(b32) as u64,
        0x77 => a32.rotate_left(b32 % 32) as u64,
        0x78 => a32.rotate_right(b32 % 32) as u64,
        0x79 => x.leading_zeros() as u64,
        0x7a => x.trailing_zeros() as u64,
        0x7b => x.count_ones() as u64,
        0x7c => x.wrapping_add(y),
        0x7d => x.wrapping_sub(y),
        0x7e => x.wrapping_mul(y),
        0x7f => {
            if bi64 == 0 {
                return Err(Trap::DivideByZero);
            }
            if ai64 == i64::MIN && bi64 == -1 {
                return Err(Trap::IntegerOverflow);
            }
            (ai64 / bi64) as u64
        }
        0x80 => x.checked_div(y).ok_or(Trap::DivideByZero)?,
        0x81 => {
            if bi64 == 0 {
                return Err(Trap::DivideByZero);
            }
            ai64.wrapping_rem(bi64) as u64
        }
        0x82 => x.checked_rem(y).ok_or(Trap::DivideByZero)?,
        0x83 => x & y,
        0x84 => x | y,
        0x85 => x ^ y,
        0x86 => x.wrapping_shl(y as u32),
        0x87 => ai64.wrapping_shr(y as u32) as u64,
        0x88 => x.wrapping_shr(y as u32),
        0x89 => x.rotate_left((y % 64) as u32),
        0x8a => x.rotate_right((y % 64) as u32),
        0x8b => of_f32(f32::from_bits(a32 & 0x7fff_ffff)),
        0x8c => of_f32(f32::from_bits(a32 ^ 0x8000_0000)),
        0x8d => of_f32(single::ceil(f32_of(x))),
        0x8e => of_f32(single::floor(f32_of(x))),
        0x8f => of_f32(single::trunc(f32_of(x))),
        0x90 => of_f32(single::round_ties_even(f32_of(x))),
        0x91 => of_f32(single::sqrt(f32_of(x))),
        0x92 => of_f32(f32_of(x) + f32_of(y)),
        0x93 => of_f32(f32_of(x) - f32_of(y)),
        0x94 => of_f32(f32_of(x) * f32_of(y)),
        0x95 => of_f32(f32_of(x) / f32_of(y)),
        0x96 => of_f32(min32(f32_of(x), f32_of(y))),
        0x97 => of_f32(max32(f32_of(x), f32_of(y))),
        0x98 => ((a32 & 0x7fff_ffff) | (b32 & 0x8000_0000)) as u64,
        0x99 => x & 0x7fff_ffff_ffff_ffff,
        0x9a => x ^ 0x8000_0000_0000_0000,
        0x9b => of_f64(double::ceil(f64_of(x))),
        0x9c => of_f64(double::floor(f64_of(x))),
        0x9d => of_f64(double::trunc(f64_of(x))),
        0x9e => of_f64(double::round_ties_even(f64_of(x))),
        0x9f => of_f64(double::sqrt(f64_of(x))),
        0xa0 => of_f64(f64_of(x) + f64_of(y)),
        0xa1 => of_f64(f64_of(x) - f64_of(y)),
        0xa2 => of_f64(f64_of(x) * f64_of(y)),
        0xa3 => of_f64(f64_of(x) / f64_of(y)),
        0xa4 => of_f64(min64(f64_of(x), f64_of(y))),
        0xa5 => of_f64(max64(f64_of(x), f64_of(y))),
        0xa6 => (x & 0x7fff_ffff_ffff_ffff) | (y & 0x8000_0000_0000_0000),
        0xa7 => x as u32 as u64,
        0xa8 => trunc_in(f32_of(x) as f64, -P31, P31)? as i32 as u32 as u64,
        0xa9 => trunc_in(f32_of(x) as f64, 0.0, P32)? as u32 as u64,
        0xaa => trunc_in(f64_of(x), -P31, P31)? as i32 as u32 as u64,
        0xab => trunc_in(f64_of(x), 0.0, P32)? as u32 as u64,
        0xac => ai32 as i64 as u64,
        0xad => a32 as u64,
        0xae => trunc_in(f32_of(x) as f64, -P63, P63)? as i64 as u64,
        0xaf => trunc_in(f32_of(x) as f64, 0.0, P64)? as u64,
        0xb0 => trunc_in(f64_of(x), -P63, P63)? as i64 as u64,
        0xb1 => trunc_in(f64_of(x), 0.0, P64)? as u64,
        0xb2 => of_f32(ai32 as f32),
        0xb3 => of_f32(a32 as f32),
        0xb4 => of_f32(ai64 as f32),
        0xb5 => of_f32(x as f32),
        0xb6 => of_f32(f64_of(x) as f32),
        0xb7 => of_f64(ai32 as f64),
        0xb8 => of_f64(a32 as f64),
        0xb9 => of_f64(ai64 as f64),
        0xba => of_f64(x as f64),
        0xbb => of_f64(f32_of(x) as f64),
        // Reinterpretations: the bits as they are.
        0xbc..=0xbf => x,
        0xc0 => a32 as i8 as i32 as u32 as u64,
        0xc1 => a32 as i16 as i32 as u32 as u64,
        0xc2 => x as i8 as i64 as u64,
        0xc3 => x as i16 as i64 as u64,
        0xc4 => x as i32 as i64 as u64,
        // Saturating: Rust's casts are (NaN to 0).
        0xc5 => f32_of(x) as i32 as u32 as u64,
        0xc6 => f32_of(x) as u32 as u64,
        0xc7 => f64_of(x) as i32 as u32 as u64,
        0xc8 => f64_of(x) as u32 as u64,
        0xc9 => f32_of(x) as i64 as u64,
        0xca => f32_of(x) as u64,
        0xcb => f64_of(x) as i64 as u64,
        0xcc => f64_of(x) as u64,
        _ => return Err(Trap::Unreachable),
    };
    s.push(r);
    Ok(())
}
