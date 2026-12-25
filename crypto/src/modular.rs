use core::cmp::Ordering;

pub(crate) struct Modulus<const N: usize> {
    pub n: [u64; N],
    inverse: u64,
    pub one: [u64; N],
    square: [u64; N],
}

pub(crate) const fn limbs<const N: usize>(hex: &str) -> [u64; N] {
    let hex = hex.as_bytes();
    assert!(hex.len() == N * 16);
    let mut out = [0; N];
    let mut i = 0;
    while i < hex.len() {
        let digit = match hex[i] {
            c @ b'0'..=b'9' => c - b'0',
            c @ b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a hexadecimal digit"),
        };
        let at = N - 1 - i / 16;
        out[at] = out[at] << 4 | digit as u64;
        i += 1;
    }
    out
}

pub(crate) fn number<const N: usize>(bytes: &[u8]) -> Option<[u64; N]> {
    if bytes.len() > N * 8 {
        return None;
    }
    let mut out = [0; N];
    for (limb, chunk) in out.iter_mut().zip(bytes.rchunks(8)) {
        *limb = chunk.iter().fold(0, |all, b| all << 8 | u64::from(*b));
    }
    Some(out)
}

pub(crate) fn is_zero(a: &[u64]) -> bool {
    a.iter().all(|x| *x == 0)
}

pub(crate) fn less(a: &[u64], b: &[u64]) -> bool {
    a.iter().rev().cmp(b.iter().rev()) == Ordering::Less
}

pub(crate) fn bit(a: &[u64], i: usize) -> bool {
    a[i / 64] >> (i % 64) & 1 == 1
}

pub(crate) fn plus<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    let mut carry = false;
    let sum = core::array::from_fn(|i| {
        let (s, c) = a[i].carrying_add(b[i], carry);
        carry = c;
        s
    });
    (sum, carry)
}

pub(crate) fn minus<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], bool) {
    let mut borrow = false;
    let difference = core::array::from_fn(|i| {
        let (d, b) = a[i].borrowing_sub(b[i], borrow);
        borrow = b;
        d
    });
    (difference, borrow)
}

fn multiply_add(a: u64, b: u64, c: u64, d: u64) -> (u64, u64) {
    let all = u128::from(a) * u128::from(b) + u128::from(c) + u128::from(d);
    (all as u64, (all >> 64) as u64)
}

impl<const N: usize> Modulus<N> {
    pub fn new(n: [u64; N]) -> Option<Modulus<N>> {
        if n[0] & 1 == 0 || (n[0] == 1 && is_zero(&n[1..])) {
            return None;
        }
        let mut inverse = 1u64;
        for _ in 0..6 {
            inverse = inverse.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(inverse)));
        }
        let mut m = Modulus { n, inverse: inverse.wrapping_neg(), one: [0; N], square: [0; N] };
        let mut power = [0; N];
        power[0] = 1;
        for i in 0..N * 128 {
            if i == N * 64 {
                m.one = power;
            }
            power = m.add(&power, &power);
        }
        m.square = power;
        Some(m)
    }

    fn reduced(&self, a: [u64; N], carry: bool) -> [u64; N] {
        if carry || !less(&a, &self.n) { minus(&a, &self.n).0 } else { a }
    }

    pub fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (sum, carry) = plus(a, b);
        self.reduced(sum, carry)
    }

    pub fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (difference, borrow) = minus(a, b);
        if borrow { plus(&difference, &self.n).0 } else { difference }
    }

    pub fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (mut t, mut top) = ([0u64; N], 0u64);
        for b in b {
            let mut carry = 0;
            for (t, a) in t.iter_mut().zip(a) {
                (*t, carry) = multiply_add(*a, *b, *t, carry);
            }
            let (high, over) = top.overflowing_add(carry);
            let m = t[0].wrapping_mul(self.inverse);
            let (_, mut carry) = multiply_add(m, self.n[0], t[0], 0);
            for j in 1..N {
                (t[j - 1], carry) = multiply_add(m, self.n[j], t[j], carry);
            }
            let (last, more) = high.overflowing_add(carry);
            t[N - 1] = last;
            top = u64::from(over) + u64::from(more);
        }
        self.reduced(t, top != 0)
    }

    pub fn enter(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, &self.square)
    }

    pub fn leave(&self, a: &[u64; N]) -> [u64; N] {
        let mut one = [0; N];
        one[0] = 1;
        self.mul(a, &one)
    }

    pub fn power(&self, a: &[u64; N], exponent: &[u64]) -> [u64; N] {
        let mut out = self.one;
        for i in (0..exponent.len() * 64).rev() {
            out = self.mul(&out, &out);
            if bit(exponent, i) {
                out = self.mul(&out, a);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_moduli_agree_with_plain_arithmetic() {
        for n in [3u64, 5, 97, 65_537, u64::MAX, u64::MAX - 58] {
            let m = Modulus::<1>::new([n]).unwrap();
            for a in [0, 1, 2, n / 2, n - 1].map(|a| a % n) {
                for b in [0, 1, n / 3, n - 1] {
                    let wide = |x: u128| [(x % u128::from(n)) as u64];
                    let (x, y) = (m.enter(&[a]), m.enter(&[b]));
                    assert_eq!(m.leave(&m.mul(&x, &y)), wide(u128::from(a) * u128::from(b)), "{a} * {b} mod {n}");
                    assert_eq!(m.add(&[a], &[b]), wide(u128::from(a) + u128::from(b)));
                    assert_eq!(m.sub(&[a], &[b]), wide(u128::from(a) + u128::from(n) - u128::from(b)));
                }
            }
        }
        for n in [0, 1, 2, 96] {
            assert!(Modulus::<1>::new([n]).is_none());
        }
    }

    #[test]
    fn a_number_is_read_from_its_end() {
        assert_eq!(number::<2>(&[1, 2, 3, 4, 5, 6, 7, 8, 9]), Some([0x0203_0405_0607_0809, 1]));
        assert_eq!(number::<1>(&[]), Some([0]));
        assert_eq!(number::<1>(&[0; 9]), None);
        assert_eq!(limbs::<2>("00000000000000010000000000000002"), [2, 1]);
    }
}
