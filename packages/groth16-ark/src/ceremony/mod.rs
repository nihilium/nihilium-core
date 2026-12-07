//! Trusted-setup ceremony for the Groth16 keys: a Groth16-oriented powers of tau (phase 1) and the
//! circuit-specific phase 2 of Bowe–Gabizon–Miers (BGM17), both on BLS12-381.
//!
//! The setup is secure if at least one contributor in each phase was honest and destroyed their secret.
//!
//! Each ceremony file holds the current parameters and one record per contribution. A record has the contributor's
//! "key points" (the few group elements that change in a way the next step can check) and a proof of knowledge of
//! the secret, made against a G2 point hashed from the transcript so far (so a proof cannot be copied from an
//! earlier contribution). One file is enough to verify the whole ceremony up to that point: the records form a chain
//! from the starting parameters, and the final parameters are checked for structure against the last record.
//!
//! Group points in files are uncompressed arkworks encodings and are fully validated (on curve, in the prime-order
//! subgroup) when a file is read: every file is untrusted input.
pub mod phase1;
pub mod phase2;

use crate::{Curve, Fr, G1Affine, G2Affine};
use ark_bls12_381::{g2, G1Projective, G2Projective};
use ark_ec::hashing::curve_maps::wb::WBMap;
use ark_ec::hashing::map_to_curve_hasher::MapToCurveBasedHasher;
use ark_ec::hashing::HashToCurve;
use ark_ec::pairing::Pairing;
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::field_hashers::DefaultFieldHasher;
use ark_ff::{One, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use ark_std::cfg_into_iter;
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256, Sha512};

/// Domain separation tag for hashing the transcript to G2 (RFC 9380 suite BLS12381G2_XMD:SHA-256_SSWU_RO_).
const H2C_DST: &[u8] = b"NIHILIUM-CEREMONY-V1_BLS12381G2_XMD:SHA-256_SSWU_RO_";

pub type Digest64 = [u8; 64];

pub fn sha512(parts: &[&[u8]]) -> Digest64 {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// The point the proof of knowledge of a contribution is made against: a hash of the transcript and of the
/// contributor's (s, s·x) pair. Nobody knows its discrete log, so (r, r·x) can only be produced by knowing x.
pub fn hash_to_g2(transcript: &Digest64, tag: u8, s: &G1Affine, s_x: &G1Affine) -> G2Affine {
    let mut msg = Vec::with_capacity(64 + 1 + 2 * 96);
    msg.extend_from_slice(transcript);
    msg.push(tag);
    s.serialize_uncompressed(&mut msg).unwrap();
    s_x.serialize_uncompressed(&mut msg).unwrap();
    MapToCurveBasedHasher::<G2Projective, DefaultFieldHasher<Sha256, 128>, WBMap<g2::Config>>::new(H2C_DST)
        .expect("valid DST")
        .hash(&msg)
        .expect("hash to G2")
}

/// e(a1, b2) == e(a2, b1): the ratio a2/a1 in G1 equals b2/b1 in G2.
pub fn same_ratio(g1: (G1Affine, G1Affine), g2: (G2Affine, G2Affine)) -> bool {
    if g1.0.is_zero() || g1.1.is_zero() || g2.0.is_zero() || g2.1.is_zero() {
        return false;
    }
    let lhs = Curve::multi_pairing([g1.0, (-g1.1.into_group()).into_affine()], [g2.1, g2.0]);
    lhs.0.is_one()
}

fn random_scalars(n: usize) -> Vec<Fr> {
    let mut rng = rand::rngs::OsRng;
    (0..n).map(|_| Fr::rand(&mut rng)).collect()
}

fn msm<P: AffineRepr<ScalarField = Fr>>(bases: &[P], scalars: &[Fr]) -> P {
    P::Group::msm_unchecked(bases, scalars).into_affine()
}

/// (Σ ρ_i·v_i, Σ ρ_i·w_i) for random ρ: same_ratio on the result checks that every w_i / v_i is the same ratio,
/// except with negligible probability.
pub fn merge_pairs<P: AffineRepr<ScalarField = Fr>>(v: &[P], w: &[P]) -> (P, P) {
    assert_eq!(v.len(), w.len());
    let rho = random_scalars(v.len());
    (msm(v, &rho), msm(w, &rho))
}

/// merge_pairs(v[..n-1], v[1..]): checks that consecutive elements share one ratio (a sequence of powers).
pub fn power_pairs<P: AffineRepr<ScalarField = Fr>>(v: &[P]) -> (P, P) {
    merge_pairs(&v[..v.len() - 1], &v[1..])
}

/// Proof of knowledge of x: s random in G1, s·x, and r·x for r = hash_to_g2(transcript, tag, s, s·x).
#[derive(Clone, Debug, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Pok {
    pub s: G1Affine,
    pub s_x: G1Affine,
    pub r_x: G2Affine,
}

impl Pok {
    pub fn prove<R: Rng>(x: Fr, transcript: &Digest64, tag: u8, rng: &mut R) -> Pok {
        let s = (G1Affine::generator() * Fr::rand(rng)).into_affine();
        let s_x = (s * x).into_affine();
        let r = hash_to_g2(transcript, tag, &s, &s_x);
        Pok { s, s_x, r_x: (r * x).into_affine() }
    }

    /// Checks the proof and returns r, so the caller can check that a key point moved by the same x.
    pub fn verify(&self, transcript: &Digest64, tag: u8) -> Option<G2Affine> {
        let r = hash_to_g2(transcript, tag, &self.s, &self.s_x);
        same_ratio((self.s, self.s_x), (r, self.r_x)).then_some(r)
    }
}

/// x^0, x^1, …, x^(n-1)
pub fn powers(x: Fr, n: usize) -> Vec<Fr> {
    let mut out = Vec::with_capacity(n);
    let mut acc = Fr::one();
    for _ in 0..n {
        out.push(acc);
        acc *= x;
    }
    out
}

/// v[i] · scalars[i], in parallel when available.
pub fn scale<P: AffineRepr<ScalarField = Fr>>(v: &mut [P], scalars: &[Fr]) {
    let projective: Vec<P::Group> = cfg_into_iter!(0..v.len()).map(|i| v[i] * scalars[i]).collect();
    let affine = P::Group::normalize_batch(&projective);
    v.copy_from_slice(&affine);
}

/// The contribution's random source: OS randomness mixed with optional contributor entropy.
pub fn contribution_rng(extra_entropy: &[u8]) -> ChaCha20Rng {
    let mut os = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut os);
    let seed: [u8; 32] = Sha256::new().chain_update(os).chain_update(extra_entropy).finalize().into();
    ChaCha20Rng::from_seed(seed)
}

/// A random beacon contribution's source: SHA-256 applied 2^iterations_exp times to the beacon value (as in the
/// Zcash ceremonies), so the contribution is reproducible by anyone and could not be computed before the beacon was
/// known.
pub fn beacon_rng(beacon: &[u8], iterations_exp: u32) -> ChaCha20Rng {
    let mut cur: [u8; 32] = Sha256::digest(beacon).into();
    for _ in 0..(1u64 << iterations_exp) {
        cur = Sha256::digest(cur).into();
    }
    ChaCha20Rng::from_seed(cur)
}

pub(crate) fn ser<T: CanonicalSerialize>(t: &T) -> Vec<u8> {
    let mut v = Vec::new();
    t.serialize_with_mode(&mut v, Compress::No).unwrap();
    v
}

pub(crate) fn de<T: CanonicalDeserialize>(r: &mut &[u8]) -> Result<T, String> {
    T::deserialize_with_mode(r, Compress::No, Validate::Yes).map_err(|e| format!("invalid ceremony file: {e}"))
}

pub(crate) fn g1_gen() -> G1Affine {
    G1Affine::generator()
}

pub(crate) fn g2_gen() -> G2Affine {
    G2Affine::generator()
}

pub(crate) type G1 = G1Projective;
pub(crate) type G2 = G2Projective;

pub fn hex64(d: &Digest64) -> String {
    hex::encode(d)
}
