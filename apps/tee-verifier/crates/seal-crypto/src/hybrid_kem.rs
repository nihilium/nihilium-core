//! The hybrid key exchange: P-521 ECDH and ML-KEM-1024, combined by HKDF-SHA-512.
//!
//! `k = HKDF(salt = label, ikm = Z || ss, info = P || E || ek || ct)`: recovering `k` from
//! public data needs a break of both P-521 and ML-KEM-1024, and the transcript is bound.

use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024};
use p521::elliptic_curve::Generate;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::error::{exact, Error, Result};
use crate::primitives::{hkdf, open_once, seal_once};
use crate::{EK_LEN, KEM_CT_LEN, KEM_SEED_LEN, POINT_LEN, SCALAR_LEN};

pub const HYBRID_PUBLIC_LEN: usize = POINT_LEN + EK_LEN;
pub const HYBRID_SECRET_LEN: usize = SCALAR_LEN + KEM_SEED_LEN;
/// Ephemeral point, ML-KEM ciphertext, and the 16-byte AEAD tag.
pub const HYBRID_OVERHEAD: usize = POINT_LEN + KEM_CT_LEN + 16;

fn parse_point(point: &[u8; POINT_LEN]) -> Result<p521::PublicKey> {
    // `from_sec1_bytes` also accepts compressed points; only the uncompressed form is valid here.
    if point[0] != 0x04 {
        return Err(Error::Point);
    }
    p521::PublicKey::from_sec1_bytes(point).map_err(|_| Error::Point)
}

fn parse_ek(ek: &[u8; EK_LEN]) -> Result<EncapsulationKey1024> {
    EncapsulationKey1024::new_from_slice(ek).map_err(|_| Error::EncapsulationKey)
}

fn parse_scalar(x: &[u8; SCALAR_LEN]) -> Result<p521::SecretKey> {
    p521::SecretKey::from_slice(x).map_err(|_| Error::Scalar)
}

fn point_bytes(key: &p521::PublicKey) -> [u8; POINT_LEN] {
    exact("point", &key.to_sec1_bytes()).expect("uncompressed P-521 point")
}

/// A public key pair: a P-521 point and an ML-KEM-1024 encapsulation key. Always validated.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublic {
    pub point: [u8; POINT_LEN],
    pub ek: [u8; EK_LEN],
}

impl HybridPublic {
    pub fn from_parts(point: [u8; POINT_LEN], ek: [u8; EK_LEN]) -> Result<Self> {
        parse_point(&point)?;
        parse_ek(&ek)?;
        Ok(Self { point, ek })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: [u8; HYBRID_PUBLIC_LEN] = exact("hybrid public key", bytes)?;
        Self::from_parts(exact("point", &b[..POINT_LEN])?, exact("encapsulation key", &b[POINT_LEN..])?)
    }

    pub fn to_bytes(&self) -> [u8; HYBRID_PUBLIC_LEN] {
        let mut out = [0u8; HYBRID_PUBLIC_LEN];
        out[..POINT_LEN].copy_from_slice(&self.point);
        out[POINT_LEN..].copy_from_slice(&self.ek);
        out
    }
}

/// A private key pair: a P-521 scalar `x` and the ML-KEM-1024 seed `(d, z)` of FIPS 203.
///
/// `d` alone determines the encapsulation key; `z` only affects implicit rejection. Both are
/// kept and released together so the holder gets a complete decapsulation key.
pub struct HybridSecret {
    x: Zeroizing<[u8; SCALAR_LEN]>,
    dz: Zeroizing<[u8; KEM_SEED_LEN]>,
}

impl HybridSecret {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let x = Zeroizing::new(scalar_bytes(&p521::SecretKey::generate_from_rng(rng)));
        let mut dz = Zeroizing::new([0u8; KEM_SEED_LEN]);
        rng.fill_bytes(dz.as_mut());
        Self { x, dz }
    }

    /// Derives a key pair from secret input, the same pair every time.
    pub fn derive(ikm: &[u8], p521_label: &[u8], mlkem_label: &[u8]) -> Self {
        Self { x: derive_scalar(ikm, p521_label), dz: hkdf(mlkem_label, ikm, &[]) }
    }

    /// Parses `x || d || z` and checks that `x` is a valid scalar.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: Zeroizing<[u8; HYBRID_SECRET_LEN]> = Zeroizing::new(exact("hybrid private key", bytes)?);
        let x = Zeroizing::new(exact::<SCALAR_LEN>("scalar", &b[..SCALAR_LEN])?);
        parse_scalar(&x)?;
        Ok(Self { x, dz: Zeroizing::new(exact("ML-KEM seed", &b[SCALAR_LEN..])?) })
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; HYBRID_SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; HYBRID_SECRET_LEN]);
        out[..SCALAR_LEN].copy_from_slice(self.x.as_ref());
        out[SCALAR_LEN..].copy_from_slice(self.dz.as_ref());
        out
    }

    pub fn public(&self) -> HybridPublic {
        let sk = parse_scalar(&self.x).expect("validated at construction");
        HybridPublic { point: point_bytes(&sk.public_key()), ek: ek_from_seed(&self.dz) }
    }

    /// The receiving side of one exchange.
    pub(crate) fn shared_key(
        &self,
        label: &[u8],
        ephemeral: &[u8; POINT_LEN],
        kem_ct: &[u8; KEM_CT_LEN],
    ) -> Result<Zeroizing<[u8; 32]>> {
        let sk = parse_scalar(&self.x).expect("validated at construction");
        let z = sk.diffie_hellman(&parse_point(ephemeral)?);
        let dk = DecapsulationKey1024::from_seed((*self.dz).into());
        let ss = Zeroizing::new(dk.decapsulate_slice(kem_ct).expect("ciphertext length is fixed"));
        let public = self.public();
        Ok(combine(label, z.raw_secret_bytes(), ss.as_slice(), &public, ephemeral, kem_ct))
    }
}

pub(crate) fn scalar_bytes(key: &p521::SecretKey) -> [u8; SCALAR_LEN] {
    exact("scalar", &key.to_bytes()).expect("P-521 scalars are 66 bytes")
}

/// The encapsulation key that ML-KEM-1024 key generation yields for a seed.
pub(crate) fn ek_from_seed(dz: &[u8; KEM_SEED_LEN]) -> [u8; EK_LEN] {
    let dk = DecapsulationKey1024::from_seed((*dz).into());
    exact("encapsulation key", &dk.encapsulation_key().to_bytes()).expect("ML-KEM-1024 key length")
}

/// A scalar in [1, n-1] from secret input. The candidate is 521 uniform bits; it is rejected
/// with probability about 2^-262, in which case the next counter value is used.
pub(crate) fn derive_scalar(ikm: &[u8], label: &[u8]) -> Zeroizing<[u8; SCALAR_LEN]> {
    for counter in 0u8..=255 {
        let mut candidate: Zeroizing<[u8; SCALAR_LEN]> = hkdf(label, ikm, &[&[counter]]);
        candidate[0] &= 0x01;
        if parse_scalar(&candidate).is_ok() {
            return candidate;
        }
    }
    unreachable!("256 consecutive rejections have probability 2^-67000")
}

fn combine(
    label: &[u8],
    z: &[u8],
    ss: &[u8],
    recipient: &HybridPublic,
    ephemeral: &[u8; POINT_LEN],
    kem_ct: &[u8; KEM_CT_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(z.len() + ss.len()));
    ikm.extend_from_slice(z);
    ikm.extend_from_slice(ss);
    hkdf(label, &ikm, &[&recipient.point, ephemeral, &recipient.ek, kem_ct])
}

/// The sending side: one ephemeral P-521 key, usable against several recipients.
pub(crate) struct Ephemeral {
    sk: p521::SecretKey,
    pub point: [u8; POINT_LEN],
}

impl Ephemeral {
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let sk = p521::SecretKey::generate_from_rng(rng);
        let point = point_bytes(&sk.public_key());
        Self { sk, point }
    }

    /// One exchange with `recipient`: the ML-KEM ciphertext and the combined key.
    pub fn shared_key<R: CryptoRng + ?Sized>(
        &self,
        label: &[u8],
        recipient: &HybridPublic,
        rng: &mut R,
    ) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; 32]>)> {
        let z = self.sk.diffie_hellman(&parse_point(&recipient.point)?);
        let (ct, ss) = parse_ek(&recipient.ek)?.encapsulate_with_rng(rng);
        let ss = Zeroizing::new(ss);
        let ct: [u8; KEM_CT_LEN] = exact("ML-KEM ciphertext", ct.as_slice())?;
        let key = combine(label, z.raw_secret_bytes(), ss.as_slice(), recipient, &self.point, &ct);
        Ok((ct, key))
    }
}

/// Encrypts one message to one recipient: `E || ct || AES-256-GCM(k, plaintext)`.
/// `label` separates uses; `aad` binds the message to its context.
pub fn encrypt_to<R: CryptoRng + ?Sized>(
    recipient: &HybridPublic,
    label: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    let ephemeral = Ephemeral::generate(rng);
    let (ct, key) = ephemeral.shared_key(label, recipient, rng)?;
    let mut out = Vec::with_capacity(HYBRID_OVERHEAD + plaintext.len());
    out.extend_from_slice(&ephemeral.point);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&seal_once(&key, &[label, aad].concat(), plaintext));
    Ok(out)
}

pub fn decrypt_with(secret: &HybridSecret, label: &[u8], aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < HYBRID_OVERHEAD {
        return Err(Error::Decrypt);
    }
    let ephemeral: [u8; POINT_LEN] = exact("ephemeral point", &blob[..POINT_LEN])?;
    let ct: [u8; KEM_CT_LEN] = exact("ML-KEM ciphertext", &blob[POINT_LEN..POINT_LEN + KEM_CT_LEN])?;
    let key = secret.shared_key(label, &ephemeral, &ct).map_err(|_| Error::Decrypt)?;
    open_once(&key, &[label, aad].concat(), &blob[POINT_LEN + KEM_CT_LEN..])
}
