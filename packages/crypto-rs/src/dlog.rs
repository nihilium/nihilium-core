//! Baby-step giant-step discrete logs in [0, 2^max_bits), used to decode exponential ElGamal chunks.
//!
//! The table maps the low 64 bits of x(j·G) to j for j in [0, 2^baby_bits). In the prime-order subgroup x determines
//! the point: (x, -y) = (x, y) + T is outside the subgroup. A 64-bit key can still collide, so every hit is checked
//! by recomputing the point. The table is built in memory at startup (2^20 entries take about 1 s natively), which
//! replaces the 91 MB of lookup-table JSON that used to be committed.
use crate::curve::{self, Affine, Projective};
use crate::field::{Fq, Fs};
use crate::{Error, Result};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{PrimeField, Zero};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// The keys are already uniformly distributed, so hashing them again is wasted work.
#[derive(Default)]
struct IdentityHasher(u64);
impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys")
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}
type FastMap<V> = HashMap<u64, V, BuildHasherDefault<IdentityHasher>>;

fn key_of(x: &Fq) -> u64 {
    x.into_bigint().as_ref()[0]
}

pub struct DlogTable {
    baby_bits: u32,
    max_bits: u32,
    table: FastMap<u32>,
    /// Further baby steps whose key collides with one already in `table`.
    collisions: FastMap<Vec<u32>>,
    /// -(2^baby_bits)·G
    giant_neg: Projective,
}

impl DlogTable {
    /// `baby_bits` sets memory and speed (2^baby_bits entries); `max_bits` is the decoding range.
    pub fn new(baby_bits: u32, max_bits: u32) -> Self {
        assert!(baby_bits >= 1 && baby_bits <= 28, "baby_bits out of range");
        assert!(max_bits >= baby_bits && max_bits <= 48, "max_bits out of range");
        let n = 1usize << baby_bits;
        let g: Projective = curve::generator().into_group();
        let mut proj = Vec::with_capacity(n);
        let mut acc = Projective::zero();
        for _ in 0..n {
            proj.push(acc);
            acc += g;
        }
        let giant_neg = -acc; // acc = n·G
        let affine = Projective::normalize_batch(&proj);
        let mut table: FastMap<u32> = FastMap::with_capacity_and_hasher(n, Default::default());
        let mut collisions: FastMap<Vec<u32>> = FastMap::default();
        for (j, p) in affine.iter().enumerate() {
            let (x, _) = curve::xy(p);
            let k = key_of(&x);
            if table.contains_key(&k) {
                collisions.entry(k).or_default().push(j as u32);
            } else {
                table.insert(k, j as u32);
            }
        }
        DlogTable { baby_bits, max_bits, table, collisions, giant_neg }
    }

    pub fn baby_bits(&self) -> u32 {
        self.baby_bits
    }

    pub fn max_bits(&self) -> u32 {
        self.max_bits
    }

    fn candidates(&self, x: &Fq) -> impl Iterator<Item = u32> + '_ {
        let k = key_of(x);
        self.table
            .get(&k)
            .into_iter()
            .copied()
            .chain(self.collisions.get(&k).into_iter().flatten().copied())
    }

    /// Find m in [0, 2^max_bits) with m·G == p, or None.
    pub fn solve(&self, p: &Affine) -> Option<u64> {
        let giants = 1u64 << (self.max_bits - self.baby_bits);
        let step = 1u64 << self.baby_bits;
        // Giant steps go in batches so one batch inversion covers the whole batch.
        const BATCH: u64 = 256;
        let mut cur: Projective = p.into_group();
        let mut i = 0u64;
        while i < giants {
            let len = BATCH.min(giants - i) as usize;
            let mut batch = Vec::with_capacity(len);
            for _ in 0..len {
                batch.push(cur);
                cur += self.giant_neg;
            }
            let aff = Projective::normalize_batch(&batch);
            for (off, q) in aff.iter().enumerate() {
                let (x, _) = curve::xy(q);
                for j in self.candidates(&x) {
                    let m = (i + off as u64) * step + j as u64;
                    if curve::mul_base(&Fs::from(m)) == *p {
                        return Some(m);
                    }
                }
            }
            i += len as u64;
        }
        None
    }

    pub fn solve_all(&self, pts: &[Affine]) -> Result<Vec<u64>> {
        pts.iter()
            .enumerate()
            .map(|(i, p)| {
                if p.is_zero() {
                    return Ok(0);
                }
                self.solve(p).ok_or_else(|| {
                    Error::OutOfRange(format!("chunk {i} is not a discrete log below 2^{}", self.max_bits))
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solves_boundaries() {
        let t = DlogTable::new(10, 20);
        for m in [0u64, 1, 2, 1023, 1024, 1025, (1 << 20) - 1, 123_456] {
            assert_eq!(t.solve(&curve::mul_base(&Fs::from(m))), Some(m), "m = {m}");
        }
        assert_eq!(t.solve(&curve::mul_base(&Fs::from(1u64 << 20))), None);
        assert_eq!(t.solve(&curve::mul_base(&-Fs::from(1u64))), None);
    }

    #[test]
    fn colliding_keys_are_disambiguated() {
        // Force a collision: put a wrong index under the key of a real point and make sure solve verifies it.
        let mut t = DlogTable::new(8, 12);
        let p = curve::mul_base(&Fs::from(77u64));
        let k = key_of(&p.x);
        let real = t.table.insert(k, 5).unwrap();
        t.collisions.entry(k).or_default().push(real);
        assert_eq!(t.solve(&p), Some(77));
    }

    #[test]
    fn decode_range_32_bits() {
        let t = crate::elgamal::tests::table();
        let m = (1u64 << 32) - 1;
        assert_eq!(t.solve(&curve::mul_base(&Fs::from(m))), Some(m));
    }
}
