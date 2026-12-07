//! Bandersnatch (twisted Edwards, a = -5) restricted to its prime-order subgroup.
//!
//! The Edwards addition law on Bandersnatch is incomplete: a and d are both non-squares, and E ≅ Z2×Z2×Zr. Doubling
//! never fails. Adding two points fails only when P ± Q is a point at infinity, which cannot happen inside the
//! subgroup. That is why every untrusted point is checked to be in the subgroup, here and in the circuits, where the
//! check is witnessing Q with `P == 4·Q` (4·E is exactly the subgroup).
use crate::field::{fq_from_be32, fq_from_str, fq_to_be32, fq_to_dec, fs_modulus, Fq, Fs};
use crate::{Error, Result};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381_bandersnatch::{EdwardsAffine, EdwardsProjective};
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};

pub type Affine = EdwardsAffine;
pub type Projective = EdwardsProjective;

pub fn coeff_a() -> Fq {
    -Fq::from(5u64)
}

pub fn coeff_d() -> Fq {
    fq_from_str(crate::params::CURVE_D).expect("generated d")
}

pub fn generator() -> Affine {
    Affine::generator()
}

pub fn identity() -> Affine {
    Affine::zero()
}

pub fn mul_base(s: &Fs) -> Affine {
    (generator() * s).into_affine()
}

pub fn mul(p: &Affine, s: &Fs) -> Affine {
    (*p * s).into_affine()
}

pub fn add(p: &Affine, q: &Affine) -> Affine {
    (*p + *q).into_affine()
}

pub fn sub(p: &Affine, q: &Affine) -> Affine {
    (*p - *q).into_affine()
}

pub fn neg(p: &Affine) -> Affine {
    -*p
}

/// `a·x² + y² == 1 + d·x²·y²`.
pub fn is_on_curve(x: &Fq, y: &Fq) -> bool {
    let x2 = x.square();
    let y2 = y.square();
    coeff_a() * x2 + y2 == Fq::one() + coeff_d() * x2 * y2
}

/// `r·P == O` for a point already known to be on the curve.
pub fn in_subgroup(p: &Affine) -> bool {
    p.is_in_correct_subgroup_assuming_on_curve()
}

/// The only way to turn untrusted coordinates into a point: on the curve and in the prime-order subgroup. The
/// identity (0, 1) is allowed; use `point_from_xy_nonidentity` for keys.
pub fn point_from_xy(x: Fq, y: Fq) -> Result<Affine> {
    if !is_on_curve(&x, &y) {
        return Err(Error::InvalidPoint("not on Bandersnatch".into()));
    }
    let p = Affine::new_unchecked(x, y);
    if !in_subgroup(&p) {
        return Err(Error::InvalidPoint("not in the prime-order subgroup".into()));
    }
    Ok(p)
}

pub fn point_from_xy_nonidentity(x: Fq, y: Fq) -> Result<Affine> {
    let p = point_from_xy(x, y)?;
    if p.is_zero() {
        return Err(Error::InvalidPoint("identity not allowed".into()));
    }
    Ok(p)
}

pub fn point_from_strs(x: &str, y: &str) -> Result<Affine> {
    point_from_xy(fq_from_str(x)?, fq_from_str(y)?)
}

pub fn point_from_strs_nonidentity(x: &str, y: &str) -> Result<Affine> {
    point_from_xy_nonidentity(fq_from_str(x)?, fq_from_str(y)?)
}

/// Affine coordinates; the identity is (0, 1).
pub fn xy(p: &Affine) -> (Fq, Fq) {
    if p.is_zero() {
        (Fq::zero(), Fq::one())
    } else {
        (p.x, p.y)
    }
}

pub fn to_dec(p: &Affine) -> [String; 2] {
    let (x, y) = xy(p);
    [fq_to_dec(&x), fq_to_dec(&y)]
}

/// 64-byte encoding x‖y, each a 32-byte big-endian word, the same as the Solidity calldata layout.
pub fn to_bytes(p: &Affine) -> [u8; 64] {
    let (x, y) = xy(p);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&fq_to_be32(&x));
    out[32..].copy_from_slice(&fq_to_be32(&y));
    out
}

pub fn from_bytes(b: &[u8]) -> Result<Affine> {
    if b.len() != 64 {
        return Err(Error::Invalid(format!("point encoding must be 64 bytes, got {}", b.len())));
    }
    point_from_xy(fq_from_be32(&b[..32])?, fq_from_be32(&b[32..])?)
}

pub fn to_hex(p: &Affine) -> String {
    hex::encode(to_bytes(p))
}

pub fn from_hex(h: &str) -> Result<Affine> {
    let bytes = hex::decode(h.trim_start_matches("0x")).map_err(|e| Error::Parse(format!("point hex: {e}")))?;
    from_bytes(&bytes)
}

/// The witness Q for the subgroup check: Q = (4⁻¹ mod r)·P, so 4·Q == P and Q is in the subgroup.
pub fn quarter(p: &Affine) -> Result<Affine> {
    if !in_subgroup(p) {
        return Err(Error::InvalidPoint("quarter() of a point outside the subgroup".into()));
    }
    let inv4 = Fs::from(4u64).inverse().expect("4 is invertible mod r");
    Ok(mul(p, &inv4))
}

/// Twisted Edwards affine addition, written exactly as the circuit computes it. Returns None when a denominator
/// is zero, which happens only when the inputs are not both in the subgroup.
pub fn affine_add_circuit(p: (Fq, Fq), q: (Fq, Fq)) -> Option<(Fq, Fq)> {
    let (x1, y1) = p;
    let (x2, y2) = q;
    let t = coeff_d() * x1 * x2 * y1 * y2;
    let den_x = Fq::one() + t;
    let den_y = Fq::one() - t;
    let x3 = (x1 * y2 + y1 * x2) * den_x.inverse()?;
    let y3 = (y1 * y2 - coeff_a() * x1 * x2) * den_y.inverse()?;
    Some((x3, y3))
}

/// Edwards affine doubling as the circuit computes it. It never fails on Bandersnatch.
pub fn affine_double_circuit(p: (Fq, Fq)) -> Option<(Fq, Fq)> {
    affine_add_circuit(p, p)
}

/// Bit length of the subgroup order (253).
pub fn subgroup_order_bits() -> u64 {
    fs_modulus().bits()
}

/// Helper for tests and vectors: the integer value of a scalar field element as a circuit field element.
pub fn fs_into_fq(s: &Fs) -> Fq {
    Fq::from_le_bytes_mod_order(&s.into_bigint().to_bytes_le())
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{fq_to_biguint, random_fs, Fq};
    use crate::params;
    use ark_ec::twisted_edwards::{MontCurveConfig, TECurveConfig};
    use ark_ed_on_bls12_381_bandersnatch::BandersnatchConfig;
    use ark_ff::{AdditiveGroup, UniformRand};
    use num_bigint::BigUint;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(0xBA4D)
    }

    #[test]
    fn params_match_arkworks() {
        assert_eq!(<BandersnatchConfig as TECurveConfig>::COEFF_A, fq_from_str(params::CURVE_A).unwrap());
        assert_eq!(<BandersnatchConfig as TECurveConfig>::COEFF_D, fq_from_str(params::CURVE_D).unwrap());
        assert_eq!(generator().x, fq_from_str(params::GENERATOR_X).unwrap());
        assert_eq!(generator().y, fq_from_str(params::GENERATOR_Y).unwrap());
        assert_eq!(<BandersnatchConfig as MontCurveConfig>::COEFF_A, fq_from_str(params::MONTGOMERY_A).unwrap());
        assert_eq!(<BandersnatchConfig as MontCurveConfig>::COEFF_B, fq_from_str(params::MONTGOMERY_B).unwrap());
        assert_eq!(coeff_a(), fq_from_str(params::CURVE_A).unwrap());
        assert_eq!(fs_modulus().to_str_radix(10), params::SUBGROUP_ORDER);
        assert_eq!(params::COFACTOR, 4);
        // Montgomery form: A = 2(a+d)/(a-d), B = 4/(a-d)
        let (a, d) = (coeff_a(), coeff_d());
        let amd_inv = (a - d).inverse().unwrap();
        assert_eq!(fq_from_str(params::MONTGOMERY_A).unwrap(), (a + d).double() * amd_inv);
        assert_eq!(fq_from_str(params::MONTGOMERY_B).unwrap(), Fq::from(4u64) * amd_inv);
        // a and d are non-squares: the reason the addition law is incomplete.
        assert!(a.sqrt().is_none());
        assert!(d.sqrt().is_none());
    }

    #[test]
    fn generator_has_order_r() {
        let g = generator();
        assert!(is_on_curve(&g.x, &g.y));
        assert!(in_subgroup(&g));
        let r: BigUint = fs_modulus();
        assert!(g.mul_bigint(r.to_u64_digits()).is_zero());
        assert!(!g.is_zero());
    }

    #[test]
    fn group_structure_z2_z2_zr() {
        // T = (0, -1) is the affine point of order 2 (the other two 2-torsion points lie at infinity because a and
        // d are non-squares). Doubling T gives the identity, and adding T maps (x, y) to (-x, -y).
        let t = (Fq::zero(), -Fq::one());
        assert!(is_on_curve(&t.0, &t.1));
        let tp = Affine::new_unchecked(t.0, t.1);
        assert!(!in_subgroup(&tp));
        let two_t = affine_double_circuit(t).unwrap();
        assert_eq!(two_t, (Fq::zero(), Fq::one()));
        // P + T is on the curve but outside the subgroup, and point_from_xy rejects it.
        let p = mul_base(&Fs::from(12345u64));
        let pt = affine_add_circuit((p.x, p.y), t).unwrap();
        assert_eq!(pt, (-p.x, -p.y));
        assert!(is_on_curve(&pt.0, &pt.1));
        assert!(point_from_xy(pt.0, pt.1).is_err());
        assert!(point_from_xy(p.x, p.y).is_ok());
    }

    #[test]
    fn doubling_never_fails_and_matches_arkworks() {
        let mut r = rng();
        for _ in 0..64 {
            let p = mul_base(&random_fs(&mut r));
            let d = affine_double_circuit((p.x, p.y)).expect("doubling is complete");
            assert_eq!(d, xy(&add(&p, &p)));
            // also for non-subgroup points
            let q = (-p.x, -p.y);
            assert!(affine_double_circuit(q).is_some());
        }
    }

    #[test]
    fn circuit_add_matches_arkworks_in_subgroup() {
        let mut r = rng();
        for _ in 0..64 {
            let p = mul_base(&random_fs(&mut r));
            let q = mul_base(&random_fs(&mut r));
            assert_eq!(affine_add_circuit(xy(&p), xy(&q)).unwrap(), xy(&add(&p, &q)));
        }
        let p = mul_base(&Fs::from(9u64));
        assert_eq!(affine_add_circuit(xy(&p), xy(&identity())).unwrap(), xy(&p));
        assert_eq!(affine_add_circuit(xy(&p), xy(&neg(&p))).unwrap(), xy(&identity()));
    }

    /// Build a point Q on the curve (necessarily outside the subgroup) with d·x1·x2·y1·y2 = ±1 for a subgroup point
    /// P, so affine addition P + Q divides by zero. The subgroup check has to reject Q.
    #[test]
    fn exceptional_addition_pair_is_rejected() {
        let (a, d) = (coeff_a(), coeff_d());
        let mut found = 0;
        for k in 1u64..200 {
            let p = mul_base(&Fs::from(k));
            for sign in [Fq::one(), -Fq::one()] {
                // want x2·y2 = t with d·x1·y1·t = sign
                let t = sign * (d * p.x * p.y).inverse().unwrap();
                // a·X - (1 + d t²) + t²/X = 0  with X = x2²  →  a X² - (1 + d t²) X + t² = 0
                let b = -(Fq::one() + d * t.square());
                let disc = b.square() - Fq::from(4u64) * a * t.square();
                let Some(sd) = disc.sqrt() else { continue };
                for root in [sd, -sd] {
                    let xx = (-b + root) * (a.double()).inverse().unwrap();
                    let Some(x2) = xx.sqrt() else { continue };
                    if x2.is_zero() {
                        continue;
                    }
                    let y2 = t * x2.inverse().unwrap();
                    assert!(is_on_curve(&x2, &y2));
                    assert!(affine_add_circuit((p.x, p.y), (x2, y2)).is_none(), "denominator must vanish");
                    assert!(point_from_xy(x2, y2).is_err(), "exceptional point must be outside the subgroup");
                    found += 1;
                }
            }
            if found >= 2 {
                break;
            }
        }
        assert!(found > 0, "no exceptional pair constructed");
    }

    #[test]
    fn quarter_witness() {
        let mut r = rng();
        let p = mul_base(&random_fs(&mut r));
        let q = quarter(&p).unwrap();
        let qq = affine_double_circuit(affine_double_circuit(xy(&q)).unwrap()).unwrap();
        assert_eq!(qq, xy(&p));
        // a point outside the subgroup has no quarter in the subgroup
        let bad = Affine::new_unchecked(-p.x, -p.y);
        assert!(quarter(&bad).is_err());
    }

    #[test]
    fn encoding_roundtrip_and_rejections() {
        let mut r = rng();
        let p = mul_base(&random_fs(&mut r));
        assert_eq!(from_bytes(&to_bytes(&p)).unwrap(), p);
        assert_eq!(from_hex(&to_hex(&p)).unwrap(), p);
        let id = identity();
        assert_eq!(xy(&id), (Fq::zero(), Fq::one()));
        assert_eq!(from_bytes(&to_bytes(&id)).unwrap(), id);
        assert!(point_from_xy_nonidentity(Fq::zero(), Fq::one()).is_err());
        // off curve
        assert!(point_from_xy(p.x, p.y + Fq::one()).is_err());
        // random coordinates
        let x = Fq::rand(&mut r);
        assert!(point_from_xy(x, x).is_err());
        // non-canonical coordinate
        let p_mod = crate::field::fq_modulus();
        let mut bytes = to_bytes(&p);
        let big = &p_mod + fq_to_biguint(&p.x);
        if big.bits() <= 256 {
            let be = big.to_bytes_be();
            bytes[..32].fill(0);
            bytes[32 - be.len()..32].copy_from_slice(&be);
            assert!(from_bytes(&bytes).is_err());
        }
    }
}
