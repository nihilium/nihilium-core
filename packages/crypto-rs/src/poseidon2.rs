//! Poseidon2 over BLS12-381 Fr: the HorizenLabs reference instances, plus the Nihilium `p2-sponge-v1` sponge.
//!
//! The permutation follows `plain_implementations/src/poseidon2/poseidon2.rs` at HorizenLabs commit 055bde3f:
//! - first an external linear layer;
//! - R_F/2 full rounds: add the round-constant vector, x^5 on every lane, external matrix;
//! - R_P partial rounds: add `rc[r][0]` to lane 0, x^5 on lane 0, internal matrix;
//! - R_F/2 full rounds.
//!
//! The internal matrix is J + diag(d), applied as `x_i <- sum + d_i·x_i` with the diagonal-minus-one constants. For
//! t = 2 and t = 3 those constants are [1, 2] and [1, 1, 2], which reproduces the fixed matrices [[2,1],[1,3]] and
//! [[2,1,1],[1,2,1],[1,1,3]].
use crate::field::{fq_from_str, Fq};
use crate::params::{self, P2_DIAG2_M_1, P2_DIAG3_M_1, P2_DIAG4_M_1, P2_RC2, P2_RC3, P2_RC4};
use crate::{Error, Result};
use ark_ff::{AdditiveGroup, Field, Zero};

fn sbox(x: Fq) -> Fq {
    let x2 = x.square();
    x2.square() * x
}

fn matmul_m4(s: &mut [Fq; 4]) {
    // HorizenLabs `matmul_m4` (the 4x4 matrix [[5,7,1,3],[4,6,1,1],[1,3,5,7],[1,1,4,6]]).
    let t0 = s[0] + s[1];
    let t1 = s[2] + s[3];
    let t2 = s[1].double() + t1;
    let t3 = s[3].double() + t0;
    let t4 = t1.double().double() + t3;
    let t5 = t0.double().double() + t2;
    let t6 = t3 + t5;
    let t7 = t2 + t4;
    *s = [t6, t5, t7, t4];
}

fn external<const T: usize>(s: &mut [Fq; T]) {
    match T {
        2 | 3 => {
            let sum = s.iter().fold(Fq::zero(), |acc, x| acc + x);
            for x in s.iter_mut() {
                *x += sum;
            }
        }
        4 => {
            let mut m = [s[0], s[1], s[2], s[3]];
            matmul_m4(&mut m);
            s.copy_from_slice(&m);
        }
        _ => unreachable!("unsupported Poseidon2 width"),
    }
}

fn internal<const T: usize>(s: &mut [Fq; T], diag_m_1: &[Fq; T]) {
    let sum = s.iter().fold(Fq::zero(), |acc, x| acc + x);
    for (x, d) in s.iter_mut().zip(diag_m_1.iter()) {
        *x = *x * d + sum;
    }
}

fn permute_generic<const T: usize>(s: &mut [Fq; T], rc: &[[Fq; T]], diag_m_1: &[Fq; T], rounds_p: usize) {
    let rf_half = params::P2_ROUNDS_F / 2;
    debug_assert_eq!(rc.len(), params::P2_ROUNDS_F + rounds_p);
    external(s);
    for row in &rc[..rf_half] {
        for (x, c) in s.iter_mut().zip(row.iter()) {
            *x = sbox(*x + c);
        }
        external(s);
    }
    for row in &rc[rf_half..rf_half + rounds_p] {
        s[0] = sbox(s[0] + row[0]);
        internal(s, diag_m_1);
    }
    for row in &rc[rf_half + rounds_p..] {
        for (x, c) in s.iter_mut().zip(row.iter()) {
            *x = sbox(*x + c);
        }
        external(s);
    }
}

pub fn permute2(s: &mut [Fq; 2]) {
    permute_generic(s, &P2_RC2, &P2_DIAG2_M_1, params::P2_ROUNDS_P2);
}

/// The permutation of the active suite (t = 3).
pub fn permute3(s: &mut [Fq; 3]) {
    permute_generic(s, &P2_RC3, &P2_DIAG3_M_1, params::P2_ROUNDS_P3);
}

pub fn permute4(s: &mut [Fq; 4]) {
    permute_generic(s, &P2_RC4, &P2_DIAG4_M_1, params::P2_ROUNDS_P4);
}

/// Capacity initialisation of `p2-sponge-v1`: suite_id·2^128 + domain·2^64 + n.
pub fn sponge_iv(domain: u64, n: usize) -> Fq {
    let two64 = Fq::from(u64::MAX) + Fq::from(1u64);
    let suite = Fq::from(params::SUITE_ID);
    suite * two64 * two64 + Fq::from(domain) * two64 + Fq::from(n as u64)
}

/// `p2-sponge-v1`: domain-separated, length-prefixed (via the IV) Poseidon2 sponge, rate 2, output s0.
pub fn hash(domain: u64, inputs: &[Fq]) -> Result<Fq> {
    if inputs.is_empty() {
        return Err(Error::Invalid("Poseidon2 sponge needs at least one input".into()));
    }
    let mut s = [Fq::zero(), Fq::zero(), sponge_iv(domain, inputs.len())];
    for block in inputs.chunks(2) {
        s[0] += block[0];
        if let Some(x1) = block.get(1) {
            s[1] += x1;
        }
        permute3(&mut s);
    }
    Ok(s[0])
}

/// `hash` for a domain known to be valid and inputs known to be non-empty.
pub fn hash_unchecked(domain: u64, inputs: &[Fq]) -> Fq {
    hash(domain, inputs).expect("non-empty sponge input")
}

/// Sponge over decimal / hex strings. Each must be canonical (< p), otherwise this is an error.
pub fn hash_strs(domain: u64, inputs: &[String]) -> Result<Fq> {
    let v = inputs.iter().map(|s| fq_from_str(s)).collect::<Result<Vec<_>>>()?;
    hash(domain, &v)
}

/// Look up a domain id by its name in `params/domains.toml`.
pub fn domain_id(name: &str) -> Result<u64> {
    params::domain::ALL
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, id)| *id)
        .ok_or_else(|| Error::Invalid(format!("unknown sponge domain {name:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::{fq_to_biguint, fq_to_dec};
    use num_bigint::BigUint;
    use serde_json::Value;

    fn kat() -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../params/hash/poseidon2/horizenlabs-055bde3f/kat.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn expected(kat: &Value, key: &str) -> Vec<BigUint> {
        kat[key]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| BigUint::parse_bytes(h.as_str().unwrap().trim_start_matches("0x").as_bytes(), 16).unwrap())
            .collect()
    }

    #[test]
    fn horizenlabs_kat_t2() {
        let mut s = [Fq::from(0u64), Fq::from(1u64)];
        permute2(&mut s);
        let got: Vec<_> = s.iter().map(fq_to_biguint).collect();
        assert_eq!(got, expected(&kat(), "t2"));
    }

    #[test]
    fn horizenlabs_kat_t3() {
        let mut s = [Fq::from(0u64), Fq::from(1u64), Fq::from(2u64)];
        permute3(&mut s);
        let got: Vec<_> = s.iter().map(fq_to_biguint).collect();
        assert_eq!(got, expected(&kat(), "t3"));
    }

    #[test]
    fn horizenlabs_kat_t4() {
        let mut s = [Fq::from(0u64), Fq::from(1u64), Fq::from(2u64), Fq::from(3u64)];
        permute4(&mut s);
        let got: Vec<_> = s.iter().map(fq_to_biguint).collect();
        assert_eq!(got, expected(&kat(), "t4"));
    }

    #[test]
    fn sponge_is_domain_and_length_separated() {
        let a = Fq::from(7u64);
        let z = Fq::from(0u64);
        let h1 = hash(1, &[a]).unwrap();
        assert_ne!(h1, hash(2, &[a]).unwrap(), "domain separation");
        // [a] vs [a, 0] absorb the same state; only the length in the IV separates them.
        assert_ne!(h1, hash(1, &[a, z]).unwrap(), "length separation");
        assert_ne!(hash(1, &[a, z]).unwrap(), hash(1, &[a, z, z]).unwrap());
        assert!(hash(1, &[]).is_err());
    }

    #[test]
    fn sponge_matches_manual_absorption() {
        let x: Vec<Fq> = (1..=5u64).map(Fq::from).collect();
        let mut s = [Fq::zero(), Fq::zero(), sponge_iv(9, 5)];
        for blk in [[x[0], x[1]], [x[2], x[3]], [x[4], Fq::zero()]] {
            s[0] += blk[0];
            s[1] += blk[1];
            permute3(&mut s);
        }
        assert_eq!(hash(9, &x).unwrap(), s[0]);
    }

    #[test]
    fn iv_layout() {
        let iv = fq_to_biguint(&sponge_iv(5, 3));
        let expect = (BigUint::from(params::SUITE_ID) << 128) + (BigUint::from(5u32) << 64) + 3u32;
        assert_eq!(iv, expect);
    }

    #[test]
    fn strict_string_inputs() {
        let p = crate::field::fq_modulus();
        assert!(hash_strs(1, &[p.to_str_radix(10)]).is_err());
        let ok = hash_strs(1, &["5".to_string()]).unwrap();
        assert_eq!(fq_to_dec(&ok), fq_to_dec(&hash(1, &[Fq::from(5u64)]).unwrap()));
        assert_eq!(domain_id("SEAL_MESSAGE").unwrap(), params::domain::SEAL_MESSAGE);
        assert!(domain_id("NOPE").is_err());
    }
}
