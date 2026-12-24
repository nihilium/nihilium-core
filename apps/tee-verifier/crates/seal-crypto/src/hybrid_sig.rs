//! The hybrid package signature: ECDSA on P-521 with SHA-512, and ML-DSA-87. Both must verify,
//! so forging one needs a break of both schemes. Checked off-chain only; the chain checks the
//! separate Ethereum commitment signature (see `eip712`).

use ml_dsa::signature::Keypair;
use ml_dsa::{KeyExport, MlDsa87};
use p521::ecdsa::signature::{Signer, Verifier};

use crate::error::{exact, Error, Result};
use crate::hybrid_kem::derive_scalar;
use crate::labels;
use crate::primitives::{hkdf, keccak};
use crate::POINT_LEN;

pub const EC_SIGNATURE_LEN: usize = 132;
pub const PQ_SIGNATURE_LEN: usize = 4627;
pub const PQ_VERIFYING_KEY_LEN: usize = 2592;
pub const HYBRID_SIGNATURE_LEN: usize = EC_SIGNATURE_LEN + PQ_SIGNATURE_LEN;
pub const HYBRID_VERIFYING_KEY_LEN: usize = POINT_LEN + PQ_VERIFYING_KEY_LEN;

pub struct HybridSigningKey {
    ec: p521::ecdsa::SigningKey,
    pq: ml_dsa::SigningKey<MlDsa87>,
}

impl HybridSigningKey {
    /// Both keys are derived from one 32-byte seed, so a processor stores a single secret.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let scalar = derive_scalar(seed, labels::SIG_P521);
        let xi = hkdf::<32>(labels::SIG_MLDSA, seed, &[]);
        Self {
            ec: p521::ecdsa::SigningKey::from_slice(scalar.as_ref()).expect("derive_scalar returns a valid scalar"),
            pq: ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*xi).into()),
        }
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        let mut bytes = [0u8; HYBRID_VERIFYING_KEY_LEN];
        bytes[..POINT_LEN].copy_from_slice(self.ec.verifying_key().to_sec1_point(false).as_bytes());
        bytes[POINT_LEN..].copy_from_slice(&self.pq.verifying_key().to_bytes());
        HybridVerifyingKey::from_bytes(&bytes).expect("own verifying key is valid")
    }

    /// Signs `label || message` with both keys. Both signatures are deterministic.
    pub fn sign(&self, label: &[u8], message: &[u8]) -> [u8; HYBRID_SIGNATURE_LEN] {
        let msg = [label, message].concat();
        let ec: p521::ecdsa::Signature = self.ec.sign(&msg);
        let pq: ml_dsa::Signature<MlDsa87> = self.pq.sign(&msg);
        let mut out = [0u8; HYBRID_SIGNATURE_LEN];
        out[..EC_SIGNATURE_LEN].copy_from_slice(&ec.to_bytes());
        out[EC_SIGNATURE_LEN..].copy_from_slice(&pq.encode());
        out
    }
}

#[derive(Clone)]
pub struct HybridVerifyingKey {
    bytes: [u8; HYBRID_VERIFYING_KEY_LEN],
    ec: p521::ecdsa::VerifyingKey,
    pq: ml_dsa::VerifyingKey<MlDsa87>,
}

impl PartialEq for HybridVerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for HybridVerifyingKey {}

impl HybridVerifyingKey {
    /// Parses `P-521 point (133, uncompressed) || ML-DSA-87 verifying key (2592)`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: [u8; HYBRID_VERIFYING_KEY_LEN] = exact("hybrid verifying key", bytes)?;
        if bytes[0] != 0x04 {
            return Err(Error::Point);
        }
        let ec = p521::ecdsa::VerifyingKey::from_sec1_bytes(&bytes[..POINT_LEN]).map_err(|_| Error::Point)?;
        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(&bytes[POINT_LEN..])
            .map_err(|_| Error::SignatureEncoding)?;
        Ok(Self { bytes, ec, pq: ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc) })
    }

    pub fn to_bytes(&self) -> [u8; HYBRID_VERIFYING_KEY_LEN] {
        self.bytes
    }

    /// Keccak-256 of the encoded key: what the on-chain registry stores.
    pub fn key_id(&self) -> [u8; 32] {
        keccak(&[&self.bytes])
    }

    pub fn verify(&self, label: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        let sig: [u8; HYBRID_SIGNATURE_LEN] = exact("hybrid signature", signature)?;
        let ec = p521::ecdsa::Signature::from_slice(&sig[..EC_SIGNATURE_LEN]).map_err(|_| Error::SignatureEncoding)?;
        let pq = ml_dsa::Signature::<MlDsa87>::try_from(&sig[EC_SIGNATURE_LEN..])
            .map_err(|_| Error::SignatureEncoding)?;
        let msg = [label, message].concat();
        // Evaluate both before deciding, so the result does not say which half failed.
        let ec_ok = self.ec.verify(&msg, &ec).is_ok();
        let pq_ok = self.pq.verify(&msg, &pq).is_ok();
        if ec_ok & pq_ok {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }
}
