//! The in-enclave response signer: an ephemeral secp256k1 key generated at boot from the
//! kernel RNG. It is never exported or persisted; a restart yields a new signer (and a
//! new boot quote binding it).

use alloy_primitives::{Address, B256, Bytes, Signature, keccak256};
use k256::ecdsa::SigningKey;

use crate::payload::AbiPayload;
use crate::{Attestation, Envelope, SignedEnvelope};

pub struct EnvelopeSigner {
    key: SigningKey,
    address: Address,
    chain_id: u64,
    policy_hash: B256,
}

impl std::fmt::Debug for EnvelopeSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeSigner")
            .field("address", &self.address)
            .field("chain_id", &self.chain_id)
            .field("policy_hash", &self.policy_hash)
            .finish_non_exhaustive()
    }
}

/// The unsigned parts of a response, before signing.
#[derive(Debug, Clone)]
pub struct Unsigned {
    pub payload_type: B256,
    pub payload_abi: Bytes,
    pub payload_json: serde_json::Value,
    pub request_hash: B256,
    pub nonce: B256,
    pub anchor_block: u64,
}

impl Unsigned {
    pub fn from_payload<P: AbiPayload>(p: &P, request_hash: B256, nonce: B256, anchor_block: u64) -> Self {
        Self {
            payload_type: P::payload_type(),
            payload_abi: p.abi_encode().into(),
            payload_json: serde_json::to_value(p).unwrap_or(serde_json::Value::Null),
            request_hash,
            nonce,
            anchor_block,
        }
    }
}

impl EnvelopeSigner {
    /// Fresh key from the OS RNG (`getrandom(2)`; in a TDX guest the kernel pool is
    /// seeded from RDSEED/RDRAND).
    pub fn generate(chain_id: u64, policy_hash: B256) -> Result<Self, getrandom::Error> {
        loop {
            let mut sk = [0u8; 32];
            getrandom::fill(&mut sk)?;
            if let Ok(s) = Self::from_secret(&sk, chain_id, policy_hash) {
                return Ok(s);
            }
        }
    }

    /// Deterministic key, for tests.
    pub fn from_secret(secret: &[u8; 32], chain_id: u64, policy_hash: B256) -> Result<Self, k256::ecdsa::Error> {
        let key = SigningKey::from_bytes(secret.into())?;
        let address = Address::from_public_key(key.verifying_key());
        Ok(Self { key, address, chain_id, policy_hash })
    }

    pub fn address(&self) -> Address {
        self.address
    }

    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    pub fn policy_hash(&self) -> B256 {
        self.policy_hash
    }

    pub fn envelope_struct(&self, u: &Unsigned) -> Envelope {
        Envelope {
            chainId: self.chain_id,
            payloadType: u.payload_type,
            payloadHash: keccak256(&u.payload_abi),
            requestHash: u.request_hash,
            nonce: u.nonce,
            anchorBlock: u.anchor_block,
            policyHash: self.policy_hash,
        }
    }

    /// Signs `u` and returns the wire envelope plus the EIP-712 digest (needed to bind a
    /// fresh quote to this exact response).
    pub fn sign(&self, u: Unsigned, attestation: Attestation) -> (SignedEnvelope, B256) {
        let digest = self.envelope_struct(&u).digest();
        let (sig, recid) = self
            .key
            .sign_prehash_recoverable(digest.as_slice())
            .expect("a 32-byte prehash is always signable");
        let sig = Signature::from_signature_and_parity(sig, recid.is_y_odd());
        let env = SignedEnvelope {
            payload_abi: u.payload_abi,
            payload: u.payload_json,
            payload_type: u.payload_type,
            request_hash: u.request_hash,
            nonce: u.nonce,
            anchor_block: u.anchor_block,
            signer: self.address,
            signature: Bytes::copy_from_slice(&sig.as_bytes()),
            attestation,
        };
        (env, digest)
    }
}
