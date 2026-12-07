//! ECIES over Bandersnatch: ephemeral Diffie-Hellman, HKDF-SHA256, then AES-256-GCM.
//!
//!   R = e·G,  S = e·pk
//!   key = HKDF-SHA256(salt = ecies tag, ikm = S.x‖S.y, info = R.x‖R.y‖pk.x‖pk.y)
//!   ct  = AES-256-GCM(key, iv, plaintext, aad = R.x‖R.y)
//!
//! This replaces both the old point-encryption helper (a SHA-256 keystream XOR without authentication) and the old
//! vault ECIES.
use crate::curve::{self, Affine};
use crate::field::{random_fs, Fs};
use crate::params::tag;
use crate::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ark_ff::Zero;
use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// Algorithm tag carried by serialized blobs, so a later scheme can be told apart.
pub const ALG: &str = "ECIES-BANDERSNATCH-HKDF256-AES256GCM";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EciesCiphertext {
    pub r: Affine,
    pub iv: [u8; 12],
    pub ct: Vec<u8>,
}

fn kdf(shared: &Affine, r: &Affine, pk: &Affine) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(tag::ECIES.as_bytes()), &curve::to_bytes(shared));
    let mut info = Vec::with_capacity(128);
    info.extend_from_slice(&curve::to_bytes(r));
    info.extend_from_slice(&curve::to_bytes(pk));
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key).expect("valid length");
    key
}

fn check_point(p: &Affine, what: &str) -> Result<()> {
    if p.is_zero() || !p.is_on_curve() || !curve::in_subgroup(p) {
        return Err(Error::InvalidPoint(format!("{what} must be a non-identity subgroup point")));
    }
    Ok(())
}

/// Deterministic encryption from a given ephemeral scalar and IV; used for test vectors. Never reuse (e, iv).
pub fn encrypt_with(pk: &Affine, plaintext: &[u8], e: &Fs, iv: [u8; 12]) -> Result<EciesCiphertext> {
    check_point(pk, "ECIES recipient key")?;
    if e.is_zero() {
        return Err(Error::Invalid("zero ephemeral scalar".into()));
    }
    let r = curve::mul_base(e);
    let shared = curve::mul(pk, e);
    let cipher = Aes256Gcm::new_from_slice(&kdf(&shared, &r, pk)).expect("32-byte key");
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), Payload { msg: plaintext, aad: &curve::to_bytes(&r) })
        .map_err(|_| Error::Invalid("AES-GCM encryption failed".into()))?;
    Ok(EciesCiphertext { r, iv, ct })
}

pub fn encrypt<R: RngCore + CryptoRng>(pk: &Affine, plaintext: &[u8], rng: &mut R) -> Result<EciesCiphertext> {
    let e = random_fs(rng);
    let mut iv = [0u8; 12];
    rng.fill_bytes(&mut iv);
    encrypt_with(pk, plaintext, &e, iv)
}

pub fn decrypt(sk: &Fs, c: &EciesCiphertext) -> Result<Vec<u8>> {
    check_point(&c.r, "ECIES ephemeral key")?;
    let pk = curve::mul_base(sk);
    let shared = curve::mul(&c.r, sk);
    let cipher = Aes256Gcm::new_from_slice(&kdf(&shared, &c.r, &pk)).expect("32-byte key");
    cipher
        .decrypt(Nonce::from_slice(&c.iv), Payload { msg: &c.ct, aad: &curve::to_bytes(&c.r) })
        .map_err(|_| Error::Decryption("wrong key or modified ciphertext".into()))
}

/// JSON shape shared with TypeScript: `{ alg, R: { x, y }, iv, ct }`. Coordinates are 0x-hex 32-byte words; iv and
/// ct are 0x-hex.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EciesBlob {
    pub alg: String,
    #[serde(rename = "R")]
    pub r: PointHex,
    pub iv: String,
    pub ct: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PointHex {
    pub x: String,
    pub y: String,
}

impl PointHex {
    pub fn from_point(p: &Affine) -> Self {
        let b = curve::to_bytes(p);
        PointHex { x: format!("0x{}", hex::encode(&b[..32])), y: format!("0x{}", hex::encode(&b[32..])) }
    }

    pub fn to_point(&self) -> Result<Affine> {
        curve::point_from_strs(&self.x, &self.y)
    }
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s.trim_start_matches("0x")).map_err(|e| Error::Parse(format!("hex: {e}")))
}

impl EciesBlob {
    pub fn from_ciphertext(c: &EciesCiphertext) -> Self {
        EciesBlob {
            alg: ALG.to_string(),
            r: PointHex::from_point(&c.r),
            iv: format!("0x{}", hex::encode(c.iv)),
            ct: format!("0x{}", hex::encode(&c.ct)),
        }
    }

    pub fn to_ciphertext(&self) -> Result<EciesCiphertext> {
        if self.alg != ALG {
            return Err(Error::Invalid(format!("unsupported ECIES algorithm {:?}", self.alg)));
        }
        let iv: [u8; 12] =
            unhex(&self.iv)?.try_into().map_err(|_| Error::Invalid("ECIES iv must be 12 bytes".into()))?;
        Ok(EciesCiphertext { r: self.r.to_point()?, iv, ct: unhex(&self.ct)? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn roundtrip_and_tamper() {
        let mut rng = ChaCha20Rng::seed_from_u64(21);
        let kp = Keypair::generate(&mut rng);
        for msg in [&b""[..], b"x", &[7u8; 1000]] {
            let c = encrypt(&kp.pk, msg, &mut rng).unwrap();
            assert_eq!(decrypt(&kp.sk, &c).unwrap(), msg);
            let blob = EciesBlob::from_ciphertext(&c);
            let json = serde_json::to_string(&blob).unwrap();
            let back: EciesBlob = serde_json::from_str(&json).unwrap();
            assert_eq!(decrypt(&kp.sk, &back.to_ciphertext().unwrap()).unwrap(), msg);
        }
        let c = encrypt(&kp.pk, b"secret payload", &mut rng).unwrap();
        // wrong key
        assert!(decrypt(&Keypair::generate(&mut rng).sk, &c).is_err());
        // flipped ciphertext bit / tag bit
        let mut t = c.clone();
        t.ct[0] ^= 1;
        assert!(decrypt(&kp.sk, &t).is_err());
        let mut t = c.clone();
        *t.ct.last_mut().unwrap() ^= 1;
        assert!(decrypt(&kp.sk, &t).is_err());
        // changed IV
        let mut t = c.clone();
        t.iv[0] ^= 1;
        assert!(decrypt(&kp.sk, &t).is_err());
        // swapped R (valid point, different value): the KDF and AAD both change
        let mut t = c.clone();
        t.r = curve::add(&c.r, &curve::generator());
        assert!(decrypt(&kp.sk, &t).is_err());
        // R outside the subgroup
        let mut t = c.clone();
        t.r = curve::Affine::new_unchecked(-c.r.x, -c.r.y);
        assert!(matches!(decrypt(&kp.sk, &t), Err(Error::InvalidPoint(_))));
        // bad recipient keys
        assert!(encrypt(&curve::identity(), b"m", &mut rng).is_err());
        // wrong alg tag
        let mut blob = EciesBlob::from_ciphertext(&c);
        blob.alg = "ECIES-LEGACY-AES256GCM".into();
        assert!(blob.to_ciphertext().is_err());
    }
}
