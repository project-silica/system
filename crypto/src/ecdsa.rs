use crate::modular::{Modulus, bit, is_zero, less, limbs, minus, number, plus};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

struct Parameters<const N: usize> {
    p: [u64; N],
    n: [u64; N],
    b: [u64; N],
    x: [u64; N],
    y: [u64; N],
}

const P256: Parameters<4> = Parameters {
    p: limbs("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
    n: limbs("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    b: limbs("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    x: limbs("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
    y: limbs("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
};

const P384: Parameters<6> = Parameters {
    p: limbs("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff"),
    n: limbs("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
    b: limbs("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
    x: limbs("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
    y: limbs("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
};

#[derive(Clone, Copy)]
struct Point<const N: usize> {
    x: [u64; N],
    y: [u64; N],
    z: [u64; N],
}

struct Field<const N: usize>(Modulus<N>);

impl<const N: usize> Field<N> {
    const NOWHERE: Point<N> = Point { x: [0; N], y: [0; N], z: [0; N] };

    fn point(&self, x: &[u64; N], y: &[u64; N], b: &[u64; N]) -> Option<Point<N>> {
        let f = &self.0;
        if !less(x, &f.n) || !less(y, &f.n) {
            return None;
        }
        let (x, y, b) = (f.enter(x), f.enter(y), f.enter(b));
        let cube = f.mul(&f.mul(&x, &x), &x);
        let three = f.add(&f.add(&x, &x), &x);
        let right = f.add(&f.sub(&cube, &three), &b);
        (f.mul(&y, &y) == right).then_some(Point { x, y, z: f.one })
    }

    fn double(&self, a: &Point<N>) -> Point<N> {
        let f = &self.0;
        let twice = |v: &[u64; N]| f.add(v, v);
        let (delta, gamma) = (f.mul(&a.z, &a.z), f.mul(&a.y, &a.y));
        let beta = f.mul(&a.x, &gamma);
        let alpha = f.mul(&f.sub(&a.x, &delta), &f.add(&a.x, &delta));
        let alpha = f.add(&twice(&alpha), &alpha);
        let beta4 = twice(&twice(&beta));
        let x = f.sub(&f.mul(&alpha, &alpha), &twice(&beta4));
        let yz = f.add(&a.y, &a.z);
        let z = f.sub(&f.sub(&f.mul(&yz, &yz), &gamma), &delta);
        let gamma8 = twice(&twice(&twice(&f.mul(&gamma, &gamma))));
        let y = f.sub(&f.mul(&alpha, &f.sub(&beta4, &x)), &gamma8);
        Point { x, y, z }
    }

    fn add(&self, a: &Point<N>, b: &Point<N>) -> Point<N> {
        if is_zero(&a.z) {
            return *b;
        }
        if is_zero(&b.z) {
            return *a;
        }
        let f = &self.0;
        let (az, bz) = (f.mul(&a.z, &a.z), f.mul(&b.z, &b.z));
        let (u, s) = (f.mul(&a.x, &bz), f.mul(&a.y, &f.mul(&b.z, &bz)));
        let h = f.sub(&f.mul(&b.x, &az), &u);
        let r = f.sub(&f.mul(&b.y, &f.mul(&a.z, &az)), &s);
        if is_zero(&h) {
            return if is_zero(&r) { self.double(a) } else { Self::NOWHERE };
        }
        let h2 = f.mul(&h, &h);
        let (h3, v) = (f.mul(&h, &h2), f.mul(&u, &h2));
        let x = f.sub(&f.sub(&f.mul(&r, &r), &h3), &f.add(&v, &v));
        let y = f.sub(&f.mul(&r, &f.sub(&v, &x)), &f.mul(&s, &h3));
        Point { x, y, z: f.mul(&f.mul(&a.z, &b.z), &h) }
    }

    fn sum_of_multiples(&self, a: (&Point<N>, &[u64; N]), b: (&Point<N>, &[u64; N])) -> Point<N> {
        let both = self.add(a.0, b.0);
        let mut at = Self::NOWHERE;
        for i in (0..N * 64).rev() {
            at = self.double(&at);
            match (bit(a.1, i), bit(b.1, i)) {
                (true, true) => at = self.add(&at, &both),
                (true, false) => at = self.add(&at, a.0),
                (false, true) => at = self.add(&at, b.0),
                (false, false) => {}
            }
        }
        at
    }

    fn has_x(&self, at: &Point<N>, x: &[u64; N]) -> bool {
        let f = &self.0;
        less(x, &f.n) && f.mul(&f.enter(x), &f.mul(&at.z, &at.z)) == at.x
    }
}

fn verified<const N: usize>(of: &Parameters<N>, public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> Option<bool> {
    let [4, coordinates @ ..] = public else { return None };
    if coordinates.len() != N * 16 {
        return None;
    }
    let (x, y) = coordinates.split_at(N * 8);
    let field = Field(Modulus::new(of.p)?);
    let public = field.point(&number(x)?, &number(y)?, &of.b)?;
    let base = field.point(&of.x, &of.y, &of.b)?;

    let (r, s) = (number::<N>(r)?, number::<N>(s)?);
    if is_zero(&r) || is_zero(&s) || !less(&r, &of.n) || !less(&s, &of.n) {
        return None;
    }
    let order = Modulus::new(of.n)?;
    let digest = number::<N>(&digest[..digest.len().min(N * 8)])?;
    let digest = order.add(&digest, &[0; N]);
    let mut two = [0; N];
    two[0] = 2;
    let inverse = order.power(&order.enter(&s), &minus(&of.n, &two).0);
    let (u, v) = (order.mul(&digest, &inverse), order.mul(&r, &inverse));

    let at = field.sum_of_multiples((&base, &u), (&public, &v));
    if is_zero(&at.z) {
        return None;
    }
    let (wrapped, over) = plus(&r, &of.n);
    Some(field.has_x(&at, &r) || (!over && field.has_x(&at, &wrapped)))
}

pub fn verify(curve: Curve, public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> bool {
    let verified = match curve {
        Curve::P256 => verified(&P256, public, digest, r, s),
        Curve::P384 => verified(&P384, public, digest, r, s),
    };
    verified == Some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn the_base_has_the_order<const N: usize>(of: &Parameters<N>) {
        let field = Field(Modulus::new(of.p).unwrap());
        let base = field.point(&of.x, &of.y, &of.b).unwrap();
        let zero = [0; N];
        let mut one = zero;
        one[0] = 1;
        assert!(is_zero(&field.sum_of_multiples((&base, &of.n), (&base, &zero)).z));
        let last = field.sum_of_multiples((&base, &minus(&of.n, &one).0), (&base, &zero));
        assert!(field.has_x(&last, &of.x));
        assert!(is_zero(&field.add(&last, &base).z));
        assert!(!is_zero(&field.add(&base, &base).z));
        assert!(field.point(&of.x, &of.x, &of.b).is_none());
    }

    #[test]
    fn the_curves_are_the_published_ones() {
        the_base_has_the_order(&P256);
        the_base_has_the_order(&P384);
    }
}
