//! Proof of possession for registry keys (HE and signing keys alike). No secret material goes on-chain.
//!
//! Calldata: addKey(keyX, keyY, keyType, Rx, Ry, s, Qx, Qy)
//!   c = (keccak(abi.encode(TAG, SUITE_ID, chainid, registry, sender, keyType, keyX, keyY, Rx, Ry, 0)) · 2^256
//!        + keccak(… , 1)) mod r                                       (a wide reduction)
//!   on-chain checks: key and Q on the curve; dbl(dbl(Q)) == key (so key is in the subgroup); key != O; s < r;
//!                    s·G − c·key == R
//!
//! Binding chain id, registry, sender and suite into the challenge stops replay across chains, deployments, accounts
//! and parameter suites. R is in the challenge, so the proof cannot be forged for an arbitrary key.
use crate::curve::{self, Affine};
use crate::field::{fq_to_be32, fs_from_wide_be, fs_to_be32, random_fs, Fs};
use crate::params::{tag, SUITE_ID};
use crate::{Error, Result};
use ark_ff::Zero;
use rand::{CryptoRng, RngCore};
use sha3::{Digest, Keccak256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PokContext {
    pub chain_id: u64,
    pub registry: [u8; 20],
    pub sender: [u8; 20],
    /// ProcessorRegistry.KeyType: 0 = HE, 1 = Signing.
    pub key_type: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pok {
    pub key: Affine,
    pub r: Affine,
    pub s: Fs,
    pub q: Affine,
}

fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

pub fn tag_hash() -> [u8; 32] {
    Keccak256::digest(tag::REGISTRY_POK.as_bytes()).into()
}

/// The 11-word abi.encode preimage for half i (0 or 1) of the challenge.
pub fn challenge_preimage(ctx: &PokContext, key: &Affine, r: &Affine, i: u64) -> Vec<u8> {
    let (kx, ky) = curve::xy(key);
    let (rx, ry) = curve::xy(r);
    let mut out = Vec::with_capacity(11 * 32);
    out.extend_from_slice(&tag_hash());
    out.extend_from_slice(&word_u64(SUITE_ID));
    out.extend_from_slice(&word_u64(ctx.chain_id));
    out.extend_from_slice(&word_addr(&ctx.registry));
    out.extend_from_slice(&word_addr(&ctx.sender));
    out.extend_from_slice(&word_u64(ctx.key_type as u64));
    for v in [kx, ky, rx, ry] {
        out.extend_from_slice(&fq_to_be32(&v));
    }
    out.extend_from_slice(&word_u64(i));
    out
}

pub fn challenge(ctx: &PokContext, key: &Affine, r: &Affine) -> Fs {
    let h0 = Keccak256::digest(challenge_preimage(ctx, key, r, 0));
    let h1 = Keccak256::digest(challenge_preimage(ctx, key, r, 1));
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&h0);
    wide[32..].copy_from_slice(&h1);
    fs_from_wide_be(&wide)
}

pub fn prove_with_nonce(sk: &Fs, ctx: &PokContext, k: &Fs) -> Result<Pok> {
    if sk.is_zero() || k.is_zero() {
        return Err(Error::Invalid("zero key or nonce".into()));
    }
    let key = curve::mul_base(sk);
    let r = curve::mul_base(k);
    let c = challenge(ctx, &key, &r);
    Ok(Pok { key, r, s: *k + c * sk, q: curve::quarter(&key)? })
}

pub fn prove<R: RngCore + CryptoRng>(sk: &Fs, ctx: &PokContext, rng: &mut R) -> Result<Pok> {
    prove_with_nonce(sk, ctx, &random_fs(rng))
}

/// Mirror of the Solidity verifier (`Bandersnatch.verifyPoK`): the same checks, in the same order.
pub fn verify(ctx: &PokContext, pok: &Pok) -> bool {
    let on = |p: &Affine| {
        let (x, y) = curve::xy(p);
        curve::is_on_curve(&x, &y)
    };
    if !on(&pok.key) || !on(&pok.q) || !on(&pok.r) {
        return false;
    }
    let Some(d1) = curve::affine_double_circuit(curve::xy(&pok.q)) else { return false };
    let Some(d2) = curve::affine_double_circuit(d1) else { return false };
    if d2 != curve::xy(&pok.key) || pok.key.is_zero() {
        return false;
    }
    let c = challenge(ctx, &pok.key, &pok.r);
    curve::sub(&curve::mul_base(&pok.s), &curve::mul(&pok.key, &c)) == pok.r
}

/// abi.encode(keyX, keyY, keyType, Rx, Ry, s, Qx, Qy): the addKey arguments, for forge ffi and the TS client.
pub fn abi_encode_args(ctx: &PokContext, pok: &Pok) -> Vec<u8> {
    let (kx, ky) = curve::xy(&pok.key);
    let (rx, ry) = curve::xy(&pok.r);
    let (qx, qy) = curve::xy(&pok.q);
    let mut out = Vec::with_capacity(8 * 32);
    out.extend_from_slice(&fq_to_be32(&kx));
    out.extend_from_slice(&fq_to_be32(&ky));
    out.extend_from_slice(&word_u64(ctx.key_type as u64));
    out.extend_from_slice(&fq_to_be32(&rx));
    out.extend_from_slice(&fq_to_be32(&ry));
    out.extend_from_slice(&fs_to_be32(&pok.s));
    out.extend_from_slice(&fq_to_be32(&qx));
    out.extend_from_slice(&fq_to_be32(&qy));
    out
}

pub fn parse_address(s: &str) -> Result<[u8; 20]> {
    let b = hex::decode(s.trim_start_matches("0x")).map_err(|e| Error::Parse(format!("address: {e}")))?;
    b.try_into().map_err(|_| Error::Invalid("address must be 20 bytes".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn ctx() -> PokContext {
        PokContext { chain_id: 31337, registry: [0x11; 20], sender: [0x22; 20], key_type: 1 }
    }

    #[test]
    fn prove_verify_and_replay() {
        let mut rng = ChaCha20Rng::seed_from_u64(51);
        let kp = Keypair::generate(&mut rng);
        let pok = prove(&kp.sk, &ctx(), &mut rng).unwrap();
        assert!(verify(&ctx(), &pok));
        for other in [
            PokContext { sender: [0x33; 20], ..ctx() },
            PokContext { registry: [0x44; 20], ..ctx() },
            PokContext { chain_id: 1, ..ctx() },
            PokContext { key_type: 0, ..ctx() },
        ] {
            assert!(!verify(&other, &pok), "replay under {other:?}");
        }
    }

    #[test]
    fn forgeries_rejected() {
        let mut rng = ChaCha20Rng::seed_from_u64(52);
        let kp = Keypair::generate(&mut rng);
        let pok = prove(&kp.sk, &ctx(), &mut rng).unwrap();
        // changed R
        assert!(!verify(&ctx(), &Pok { r: curve::add(&pok.r, &curve::generator()), ..pok.clone() }));
        // s + 1
        assert!(!verify(&ctx(), &Pok { s: pok.s + Fs::from(1u64), ..pok.clone() }));
        // wrong Q
        assert!(!verify(&ctx(), &Pok { q: curve::add(&pok.q, &curve::generator()), ..pok.clone() }));
        // P + T key: on the curve, outside the subgroup. No Q has 4Q = P + T.
        let pt = curve::Affine::new_unchecked(-kp.pk.x, -kp.pk.y);
        assert!(!verify(&ctx(), &Pok { key: pt, ..pok.clone() }));
        // Q + T still quadruples to the key, and that is fine: the key is in the subgroup either way.
        let qt = curve::Affine::new_unchecked(-pok.q.x, -pok.q.y);
        assert!(verify(&ctx(), &Pok { q: qt, ..pok.clone() }));
        // identity key with Q = identity
        let id = curve::identity();
        assert!(!verify(&ctx(), &Pok { key: id, q: id, ..pok.clone() }));
        // classic forgery attempt without R in the challenge no longer applies: pick s, c then R = sG - cK
        let s = random_fs(&mut rng);
        let c_guess = challenge(&ctx(), &kp.pk, &curve::generator());
        let r_forged = curve::sub(&curve::mul_base(&s), &curve::mul(&kp.pk, &c_guess));
        assert!(!verify(&ctx(), &Pok { key: kp.pk, r: r_forged, s, q: pok.q }));
    }

    #[test]
    fn abi_layout() {
        let mut rng = ChaCha20Rng::seed_from_u64(53);
        let kp = Keypair::generate(&mut rng);
        let pok = prove(&kp.sk, &ctx(), &mut rng).unwrap();
        let enc = abi_encode_args(&ctx(), &pok);
        assert_eq!(enc.len(), 256);
        assert_eq!(enc[64 + 31], 1);
        assert_eq!(challenge_preimage(&ctx(), &pok.key, &pok.r, 1).len(), 352);
        assert_eq!(parse_address("0x1111111111111111111111111111111111111111").unwrap(), [0x11; 20]);
    }
}
