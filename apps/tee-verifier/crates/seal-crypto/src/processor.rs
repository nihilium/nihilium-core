//! The processor's side: create a package at sealing, open and release at unsealing.
//!
//! This module never decides whether the unseal conditions hold. `open_request` checks that a
//! request belongs to a package this processor made and returns what the caller needs to
//! verify the chained proof. `OpenedRequest::release` must be called only after that
//! verification has succeeded.

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::commit::{opening_inputs, Commitments, Openings, Requester, OPENING_INPUTS};
use crate::encoding::PackageBody;
use crate::error::{exact, Error, Result};
use crate::hybrid_kem::{encrypt_to, HybridPublic, HybridSecret, HYBRID_OVERHEAD, HYBRID_SECRET_LEN};
use crate::hybrid_sig::{HybridSigningKey, HybridVerifyingKey, HYBRID_SIGNATURE_LEN};
use crate::labels;
use crate::primitives::{hkdf, keccak, open_once, seal_once};

/// The wrapped private keys `W`: `x || d || z` under AES-256-GCM, with its 16-byte tag.
pub const WRAPPED_LEN: usize = HYBRID_SECRET_LEN + 16;
/// The encrypted reply that carries released keys.
pub const REPLY_LEN: usize = HYBRID_OVERHEAD + HYBRID_SECRET_LEN;

/// A processor's long-lived secrets: the hybrid signing key and the storage key.
pub struct ProcessorKeys {
    signing: HybridSigningKey,
    storage_key: Zeroizing<[u8; 32]>,
}

/// What a processor returns for a sealing request, before the commitment signature is added.
#[derive(Clone)]
pub struct SignedPackage {
    pub body: PackageBody,
    pub wrapped: [u8; WRAPPED_LEN],
    pub signature: [u8; HYBRID_SIGNATURE_LEN],
}

impl ProcessorKeys {
    pub fn from_seeds(signing_seed: &[u8; 32], storage_key: &[u8; 32]) -> Self {
        Self { signing: HybridSigningKey::from_seed(signing_seed), storage_key: Zeroizing::new(*storage_key) }
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        self.signing.verifying_key()
    }

    /// Every package is wrapped under its own key, derived from the storage key and the
    /// package nonce, so the storage key itself never encrypts anything.
    fn wrap_key(&self, nonce: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        hkdf(nonce, self.storage_key.as_ref(), &[labels::WRAP])
    }

    /// Sealing: fresh one-time keys, wrapped and signed. The private halves exist afterwards
    /// only inside `wrapped`.
    pub fn create_package<R: CryptoRng + ?Sized>(
        &self,
        chain_id: u64,
        processor_id: [u8; 20],
        commitments: Commitments,
        rng: &mut R,
    ) -> SignedPackage {
        let secret = HybridSecret::generate(rng);
        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);
        let mut body =
            PackageBody { chain_id, processor_id, keys: secret.public(), wrapped_hash: [0u8; 32], commitments, nonce };
        let wrapped = seal_once(&self.wrap_key(&nonce), &body.wrap_aad(), secret.to_bytes().as_ref());
        let wrapped: [u8; WRAPPED_LEN] = exact("wrapped keys", &wrapped).expect("fixed plaintext length");
        body.wrapped_hash = keccak(&[&wrapped]);
        let signature = self.signing.sign(labels::PACKAGE_SIG, &body.to_bytes());
        SignedPackage { body, wrapped, signature }
    }

    /// Unsealing, first half. Succeeds only if this processor created the package (the wrapped
    /// keys open under its storage key with the body as associated data) and the openings
    /// match the commitments in it.
    pub fn open_request(&self, body: &[u8], wrapped: &[u8], openings: &Openings) -> Result<OpenedRequest> {
        let body = PackageBody::from_bytes(body)?;
        let wrapped: [u8; WRAPPED_LEN] = exact("wrapped keys", wrapped)?;
        if keccak(&[&wrapped]) != body.wrapped_hash {
            return Err(Error::WrappedKeysHash);
        }
        let plain = open_once(&self.wrap_key(&body.nonce), &body.wrap_aad(), &wrapped)
            .map_err(|_| Error::WrappedKeys)?;
        let secret = HybridSecret::from_bytes(&plain).map_err(|_| Error::WrappedKeys)?;
        if secret.public() != body.keys {
            return Err(Error::WrappedKeys);
        }
        if openings.commitments() != body.commitments {
            return Err(Error::Openings);
        }
        Ok(OpenedRequest {
            secret,
            package_hash: body.hash(),
            unseal_root: openings.unseal_root,
            reveal_value: openings.reveal_value(&body.nonce),
            metadata_root_hash: openings.metadata_root_hash(),
            openings: openings.clone(),
            body,
        })
    }
}

/// A request that belongs to one of this processor's packages. Holds the one-time private keys.
pub struct OpenedRequest {
    secret: HybridSecret,
    pub body: PackageBody,
    pub package_hash: [u8; 32],
    /// The root the chained proof must reach (through the Merkle proof of the path used).
    pub unseal_root: [u8; 32],
    /// The value whose presence in the datastream the chained proof must show.
    pub reveal_value: [u8; 32],
    /// The public hash of the metadata root, as the opening step outputs it.
    pub metadata_root_hash: [u8; 32],
    openings: Openings,
}

/// Released keys and the hash the release receipt states.
pub struct Release {
    /// The keys encrypted to the requester's key or, when `clear` is set, the 130 key bytes
    /// themselves.
    pub reply: Vec<u8>,
    pub keys_hash: [u8; 32],
    /// The requester asked for a release in the clear (`Requester::Public`).
    pub clear: bool,
}

impl OpenedRequest {
    /// The public inputs the opening step of this request must carry for `requester`.
    ///
    /// The caller compares them with the first step of the condition path before it verifies
    /// the path, and then releases to the same `requester`. That is what ties the released
    /// keys to the key the path was proven for.
    pub fn opening_inputs(&self, requester: &Requester) -> [[u8; 32]; OPENING_INPUTS] {
        opening_inputs(&self.openings, &self.body.commitments, &self.body.nonce, &requester.key_hash())
    }

    /// Unsealing, second half: release the one-time keys to `requester`.
    ///
    /// Call this only after the chained proof has been verified with `opening_inputs(requester)`
    /// as the inputs of its first step. `request_hash` identifies the request and is bound
    /// into an encrypted reply.
    pub fn release<R: CryptoRng + ?Sized>(
        self,
        requester: &Requester,
        request_hash: &[u8; 32],
        rng: &mut R,
    ) -> Result<Release> {
        let keys = self.secret.to_bytes();
        let keys_hash = keccak(&[keys.as_ref()]);
        match requester {
            Requester::Key(reply_key) => {
                let reply = encrypt_reply(reply_key, &self.package_hash, request_hash, &keys, rng)?;
                Ok(Release { reply, keys_hash, clear: false })
            }
            Requester::Public => Ok(Release { reply: keys.to_vec(), keys_hash, clear: true }),
        }
    }
}

/// Encrypts 130 bytes of key material to a reply key, bound to a package and a request.
///
/// `OpenedRequest::release` is the honest use. It is public because nothing stops a processor
/// from encrypting other bytes than its package's keys: a reply is not evidence of anything, the
/// signed receipt is. Tests use it to build the reply of a processor that misbehaves.
pub fn encrypt_reply<R: CryptoRng + ?Sized>(
    reply_key: &HybridPublic,
    package_hash: &[u8; 32],
    request_hash: &[u8; 32],
    keys: &[u8; crate::hybrid_kem::HYBRID_SECRET_LEN],
    rng: &mut R,
) -> Result<Vec<u8>> {
    encrypt_to(reply_key, labels::REPLY, &reply_aad(package_hash, request_hash), keys, rng)
}

pub(crate) fn reply_aad(package_hash: &[u8; 32], request_hash: &[u8; 32]) -> Vec<u8> {
    [package_hash.as_slice(), request_hash].concat()
}

/// The client's check at sealing: the hybrid signature over the body, by the processor's
/// registered hybrid key.
pub fn verify_package(key: &HybridVerifyingKey, body: &[u8], signature: &[u8]) -> Result<PackageBody> {
    let parsed = PackageBody::from_bytes(body)?;
    key.verify(labels::PACKAGE_SIG, body, signature)?;
    Ok(parsed)
}
