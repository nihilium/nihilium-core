//! Reference implementation of the `hash_tie` circuit: the circom witness input it takes, and the public signals
//! it must produce. The circuit tests check the circuit against this module, and the clients use the same
//! function, so the TypeScript side never re-implements the hash layout.
//!
//! ## hash_tie (`HashTie`)
//!
//! `tied_hash` = the low 248 bits of Sponge(HASH_TIE; pre_image). The truncation keeps it inside the BN254 scalar
//! field, which the (out-of-scope) ZKEmail circuits use for the email subject.
use crate::field::{fq_from_biguint, fq_to_biguint, fq_to_dec, Fq};
use crate::params::domain;
use crate::poseidon2::hash_unchecked as h;
use num_bigint::BigUint;
use serde_json::{json, Value};

/// Bit length of `tied_hash`.
pub const HASH_TIE_BITS: u32 = 248;

/// Low 248 bits of Sponge(HASH_TIE; pre_image).
pub fn hash_tie_digest(pre_image: &Fq) -> Fq {
    let full = fq_to_biguint(&h(domain::HASH_TIE, &[*pre_image]));
    let mask = (BigUint::from(1u8) << HASH_TIE_BITS) - 1u8;
    fq_from_biguint(&(full & mask)).expect("248-bit value is canonical")
}

/// The hash_tie witness input and its public signals [tied_hash, tied_value].
pub fn hash_tie(pre_image: &Fq, tied_value: &Fq) -> (Value, Vec<Fq>) {
    let input = json!({ "pre_image": fq_to_dec(pre_image), "tied_value_input": fq_to_dec(tied_value) });
    (input, vec![hash_tie_digest(pre_image), *tied_value])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::random_fq;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn hash_tie_digest_is_248_bits_of_the_sponge() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        for _ in 0..32 {
            let x = random_fq(&mut rng);
            let d = fq_to_biguint(&hash_tie_digest(&x));
            assert!(d.bits() <= HASH_TIE_BITS as u64);
            let full = fq_to_biguint(&h(domain::HASH_TIE, &[x]));
            assert_eq!(&full - &d, (&full >> HASH_TIE_BITS) << HASH_TIE_BITS);
        }
    }

    #[test]
    fn hash_tie_signals_are_the_digest_and_the_tied_value() {
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let (pre, tied) = (random_fq(&mut rng), random_fq(&mut rng));
        let (input, signals) = hash_tie(&pre, &tied);
        assert_eq!(input["pre_image"], fq_to_dec(&pre));
        assert_eq!(input["tied_value_input"], fq_to_dec(&tied));
        assert_eq!(signals, vec![hash_tie_digest(&pre), tied]);
    }
}
