//! Reference implementation of the two production circuits: the circom witness input they take, and the public
//! signals they must produce. The circuit tests check the circuits against this module, and the clients and the
//! processor use the same functions, so the TypeScript side never re-implements a hash layout.
//!
//! ## opening_proof (`NihiliumCore(31, 8)`)
//!
//! The processor answers a seal request with an ElGamal ciphertext of its key share (`original`), a combined public
//! key `cpk`, a random value, and a Schnorr signature over
//!
//! ```text
//! M = Sponge(SEAL_MESSAGE; Sponge(CT_POINTS; points), Sponge(CT_EPHEMERAL; ephemeral), cpk.x, cpk.y,
//!            severed, metadata_commit, unseal_root_commit, random)
//! severed            = Sponge(SEVERED_COMMIT; preimage)
//! metadata_commit    = Sponge(METADATA_COMMIT; metadata_root, preimage)
//! unseal_root_commit = Sponge(UNSEAL_ROOT_COMMIT; unseal_root, severed)
//! ```
//!
//! The client proves it re-encrypted `input_add + metadata_root` under the processor's HE key and added it to
//! that signed ciphertext. The public signals, in circuit order:
//!
//! | # | signal |
//! |---|---|
//! | 0 | reveal_value = Sponge(REVEAL_VALUE; preimage, random) |
//! | 1 | unseal_condition_root (passed through) |
//! | 2 | metadata_root_hash = Sponge(METADATA_ROOT; metadata_root) |
//! | 3 | Sponge(CT_EPHEMERAL; ephemeral keys of the sum) |
//! | 4 | Sponge(CT_POINTS; points of the sum) |
//! | 5, 6 | processor signing key A |
//! | 7, 8 | processor HE key |
//! | 9, 10 | cpk + input_add·G |
//!
//! `input_add` and `metadata_root` are each below 2^247, so their sum fits the 248-bit HE message.
//!
//! ## hash_tie (`HashTie`)
//!
//! `tied_hash` = the low 248 bits of Sponge(HASH_TIE; pre_image). The truncation keeps it inside the BN254 scalar
//! field, which the (out-of-scope) ZKEmail circuits use for the email subject.
use crate::curve::{self, Affine};
use crate::elgamal::{self, Ciphertext};
use crate::field::{fq_from_biguint, fq_to_biguint, fq_to_dec, fs_from_biguint, fs_to_dec, Fq, Fs};
use crate::params::domain;
use crate::poseidon2::hash_unchecked as h;
use crate::schnorr::{self, Signature};
use crate::{Error, Result};
use num_bigint::BigUint;
use serde_json::{json, Value};

/// Bit bound on `input_add` and on `metadata_root`: one less than the HE message size, so their sum fits.
pub const VALUE_BITS: u32 = elgamal::MESSAGE_BITS - 1;
/// Bit length of `tied_hash`.
pub const HASH_TIE_BITS: u32 = 248;
pub const OPENING_PROOF_PUBLIC_SIGNALS: usize = 11;

pub fn severed_commit(preimage: &Fq) -> Fq {
    h(domain::SEVERED_COMMIT, &[*preimage])
}

pub fn metadata_commit(metadata_root: &Fq, preimage: &Fq) -> Fq {
    h(domain::METADATA_COMMIT, &[*metadata_root, *preimage])
}

pub fn unseal_root_commit(unseal_root: &Fq, severed: &Fq) -> Fq {
    h(domain::UNSEAL_ROOT_COMMIT, &[*unseal_root, *severed])
}

pub fn reveal_value(preimage: &Fq, random: &Fq) -> Fq {
    h(domain::REVEAL_VALUE, &[*preimage, *random])
}

pub fn metadata_root_hash(metadata_root: &Fq) -> Fq {
    h(domain::METADATA_ROOT, &[*metadata_root])
}

fn flatten(points: &[Affine]) -> Vec<Fq> {
    points.iter().flat_map(|p| {
        let (x, y) = curve::xy(p);
        [x, y]
    }).collect()
}

/// Sponge(CT_POINTS; x0, y0, x1, y1, ...).
pub fn hash_ct_points(points: &[Affine]) -> Fq {
    h(domain::CT_POINTS, &flatten(points))
}

/// Sponge(CT_EPHEMERAL; x0, y0, x1, y1, ...).
pub fn hash_ct_ephemeral(ephemeral: &[Affine]) -> Fq {
    h(domain::CT_EPHEMERAL, &flatten(ephemeral))
}

/// The commitments the client sends with a seal request (the processor never sees the preimage or the roots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealCommitments {
    pub severed: Fq,
    pub metadata_commit: Fq,
    pub unseal_root_commit: Fq,
}

impl SealCommitments {
    pub fn new(preimage: &Fq, metadata_root: &Fq, unseal_root: &Fq) -> Self {
        let severed = severed_commit(preimage);
        SealCommitments {
            severed,
            metadata_commit: metadata_commit(metadata_root, preimage),
            unseal_root_commit: unseal_root_commit(unseal_root, &severed),
        }
    }
}

/// The message the processor signs over its seal response.
pub fn seal_message(original: &Ciphertext, cpk: &Affine, c: &SealCommitments, random: &Fq) -> Fq {
    let (kx, ky) = curve::xy(cpk);
    h(
        domain::SEAL_MESSAGE,
        &[
            hash_ct_points(&original.points),
            hash_ct_ephemeral(&original.ephemeral),
            kx,
            ky,
            c.severed,
            c.metadata_commit,
            c.unseal_root_commit,
            *random,
        ],
    )
}

/// Low 248 bits of Sponge(HASH_TIE; pre_image).
pub fn hash_tie_digest(pre_image: &Fq) -> Fq {
    let full = fq_to_biguint(&h(domain::HASH_TIE, &[*pre_image]));
    let mask = (BigUint::from(1u8) << HASH_TIE_BITS) - 1u8;
    fq_from_biguint(&(full & mask)).expect("248-bit value is canonical")
}

/// Everything the client holds when it builds the opening proof.
#[derive(Clone, Debug)]
pub struct OpeningProofRequest {
    /// Processor signing key A and its signature over `seal_message`.
    pub signing_key: Affine,
    pub signature: Signature,
    /// Processor HE key and the processor's ciphertext of its key share.
    pub he_key: Affine,
    pub original: Ciphertext,
    /// The combined public key the processor returned.
    pub cpk: Affine,
    pub random: Fq,
    pub preimage: Fq,
    pub unseal_root: Fq,
    pub metadata_root: BigUint,
    pub input_add: BigUint,
    /// One ElGamal nonce per chunk.
    pub nonces: Vec<Fs>,
}

#[derive(Clone, Debug)]
pub struct OpeningProof {
    /// The circom input object (decimal strings).
    pub input: Value,
    /// The 11 public signals the circuit must produce.
    pub public_signals: Vec<Fq>,
    /// original + Enc(input_add + metadata_root): what the processor will decrypt.
    pub ciphertext: Ciphertext,
    /// cpk + input_add·G.
    pub combined_key: Affine,
}

fn check_bits(name: &str, v: &BigUint, bits: u32) -> Result<()> {
    if v.bits() > bits as u64 {
        return Err(Error::OutOfRange(format!("{name} has {} bits, max {bits}", v.bits())));
    }
    Ok(())
}

/// Build the opening-proof witness input and its expected public signals. Fails exactly where the circuit would:
/// a bad signature, an identity key, wrong chunk counts or out-of-range values. (Points are already subgroup
/// points: `Affine` values only come from `curve::point_from_xy`.)
pub fn opening_proof(req: &OpeningProofRequest) -> Result<OpeningProof> {
    let n = elgamal::NUM_CHUNKS;
    if req.original.points.len() != n || req.original.ephemeral.len() != n || req.nonces.len() != n {
        return Err(Error::Invalid(format!("opening proof needs {n} ciphertext chunks and {n} nonces")));
    }
    if req.signing_key == curve::identity() || req.he_key == curve::identity() {
        return Err(Error::InvalidPoint("signing and HE keys must not be the identity".into()));
    }
    for p in [&req.signing_key, &req.he_key, &req.cpk, &req.signature.r].into_iter().chain(&req.original.points).chain(&req.original.ephemeral) {
        if !curve::in_subgroup(p) {
            return Err(Error::InvalidPoint("point outside the prime-order subgroup".into()));
        }
    }
    check_bits("input_add", &req.input_add, VALUE_BITS)?;
    check_bits("metadata_root", &req.metadata_root, VALUE_BITS)?;

    let metadata_root = fq_from_biguint(&req.metadata_root)?;
    let commitments = SealCommitments::new(&req.preimage, &metadata_root, &req.unseal_root);
    let m = seal_message(&req.original, &req.cpk, &commitments, &req.random);
    if !schnorr::verify(&req.signing_key, &m, &req.signature) {
        return Err(Error::Invalid("processor signature does not verify over the seal message".into()));
    }

    let added = elgamal::encrypt_with_nonces(&(&req.input_add + &req.metadata_root), &req.he_key, &req.nonces)?;
    let ciphertext = elgamal::add(&added, &req.original)?;
    let combined_key = curve::add(&req.cpk, &curve::mul_base(&fs_from_biguint(&req.input_add)?));

    let dec = |x: &Fq| fq_to_dec(x);
    let pair = |p: &Affine| curve::to_dec(p).to_vec();
    let flat = |pts: &[Affine]| pts.iter().flat_map(|p| curve::to_dec(p)).collect::<Vec<_>>();
    let (ax, ay) = curve::xy(&req.signing_key);
    let (rx, ry) = curve::xy(&req.signature.r);
    let input = json!({
        "Ax": dec(&ax),
        "Ay": dec(&ay),
        "S": fs_to_dec(&req.signature.s),
        "R8x": dec(&rx),
        "R8y": dec(&ry),
        "publicKey": pair(&req.he_key),
        "nonceKey_add": req.nonces.iter().map(fs_to_dec).collect::<Vec<_>>(),
        "point_org": flat(&req.original.points),
        "ephemeralKey_org": flat(&req.original.ephemeral),
        "severed_commit_preimage": dec(&req.preimage),
        "severed_random_value": dec(&req.random),
        "unseal_condition_root": dec(&req.unseal_root),
        "input_add": req.input_add.to_str_radix(10),
        "metadata_root": req.metadata_root.to_str_radix(10),
        "corresponding_public_key": pair(&req.cpk),
    });

    let (hx, hy) = curve::xy(&req.he_key);
    let (kx, ky) = curve::xy(&combined_key);
    let public_signals = vec![
        reveal_value(&req.preimage, &req.random),
        req.unseal_root,
        metadata_root_hash(&metadata_root),
        hash_ct_ephemeral(&ciphertext.ephemeral),
        hash_ct_points(&ciphertext.points),
        ax,
        ay,
        hx,
        hy,
        kx,
        ky,
    ];
    Ok(OpeningProof { input, public_signals, ciphertext, combined_key })
}

/// The hash_tie witness input and its public signals [tied_hash, tied_value].
pub fn hash_tie(pre_image: &Fq, tied_value: &Fq) -> (Value, Vec<Fq>) {
    let input = json!({ "pre_image": fq_to_dec(pre_image), "tied_value_input": fq_to_dec(tied_value) });
    (input, vec![hash_tie_digest(pre_image), *tied_value])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::field::{random_bits, random_fq, random_fs};
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    /// A complete, honest request: a processor key pair, its ciphertext of a random share, and its signature.
    pub(crate) fn honest_request(seed: u64) -> (OpeningProofRequest, Keypair, Keypair) {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let signing = Keypair::generate(&mut rng);
        let he = Keypair::generate(&mut rng);
        let share = random_bits(&mut rng, elgamal::MESSAGE_BITS);
        let (original, _) = elgamal::encrypt(&share, &he.pk, &mut rng).unwrap();
        let cpk = curve::mul_base(&random_fs(&mut rng));
        let (random, preimage, unseal_root) = (random_fq(&mut rng), random_fq(&mut rng), random_fq(&mut rng));
        let metadata_root = random_bits(&mut rng, VALUE_BITS);
        let input_add = random_bits(&mut rng, VALUE_BITS);
        let c = SealCommitments::new(&preimage, &fq_from_biguint(&metadata_root).unwrap(), &unseal_root);
        let m = seal_message(&original, &cpk, &c, &random);
        let signature = schnorr::sign(&signing.sk, &m, &mut rng).unwrap();
        let nonces = (0..elgamal::NUM_CHUNKS).map(|_| random_fs(&mut rng)).collect();
        let req = OpeningProofRequest {
            signing_key: signing.pk,
            signature,
            he_key: he.pk,
            original,
            cpk,
            random,
            preimage,
            unseal_root,
            metadata_root,
            input_add,
            nonces,
        };
        (req, signing, he)
    }

    #[test]
    fn honest_request_builds_and_decrypts_to_the_sum() {
        let (req, _, he) = honest_request(1);
        let out = opening_proof(&req).unwrap();
        assert_eq!(out.public_signals.len(), OPENING_PROOF_PUBLIC_SIGNALS);
        assert_eq!(out.public_signals[1], req.unseal_root);
        // decrypting the sum chunk-wise and subtracting the processor's own ciphertext gives input_add + metadata_root
        let table = crate::elgamal::tests::table();
        let total = elgamal::decrypt(&he.sk, &out.ciphertext, &table).unwrap();
        let share = elgamal::decrypt(&he.sk, &req.original, &table).unwrap();
        assert_eq!(total - share, &req.input_add + &req.metadata_root);
        assert_eq!(out.combined_key, curve::add(&req.cpk, &curve::mul_base(&fs_from_biguint(&req.input_add).unwrap())));
    }

    #[test]
    fn rejects_what_the_circuit_rejects() {
        let (req, signing, _) = honest_request(2);
        let mut r = req.clone();
        r.random += Fq::from(1u64);
        assert!(opening_proof(&r).is_err(), "signature over another message");
        let mut r = req.clone();
        r.input_add = BigUint::from(1u8) << VALUE_BITS;
        assert!(opening_proof(&r).is_err(), "input_add too large");
        let mut r = req.clone();
        r.metadata_root = BigUint::from(1u8) << VALUE_BITS;
        assert!(opening_proof(&r).is_err(), "metadata_root too large");
        let mut r = req.clone();
        r.he_key = curve::identity();
        assert!(opening_proof(&r).is_err(), "identity HE key");
        let mut r = req.clone();
        r.nonces.pop();
        assert!(opening_proof(&r).is_err(), "nonce count");
        let mut r = req;
        r.signing_key = curve::mul_base(&(signing.sk + Fs::from(1u64)));
        assert!(opening_proof(&r).is_err(), "other signing key");
    }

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
}
