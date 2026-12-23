//! Attested response envelope (spec §7).
//!
//! Every HTTP response of the TEE service is a [`SignedEnvelope`]: an ABI-encoded payload
//! (authoritative), a JSON rendering of it (convenience only, never authoritative), and an
//! EIP-712 signature over
//!
//! ```text
//! Envelope(uint64 chainId, bytes32 payloadType, bytes32 payloadHash, bytes32 requestHash,
//!          bytes32 nonce, uint64 anchorBlock, bytes32 policyHash)
//! domain { name: "CPV2-TEE", version: "1", chainId }
//! ```
//!
//! by the ephemeral key that the attestation's `report_data` binds (see
//! `tee_attest::report_data`). No wall-clock time is signed: the enclave has no trusted
//! time, so freshness is anchored on the finalized block number.
//!
//! - [`payload`]: the payload ABI types and their `payloadType` tags.
//! - [`sign`]: the in-enclave signer.
//! - [`verify`](mod@verify): signature/payload verification used by clients.
//! - `server` (feature): the axum middleware that envelopes every response.

pub mod payload;
pub mod sign;
pub mod verify;

#[cfg(feature = "server")]
pub mod server;

use alloy_primitives::{Address, B256, Bytes};
use alloy_sol_types::{Eip712Domain, SolStruct, eip712_domain, sol};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tee_attest::{Platform, QuoteBundle};

pub use payload::{AbiPayload, AttestationPayload, ErrorPayload, StatusPayload};
pub use sign::EnvelopeSigner;
pub use verify::{EnvelopeError, Verified, verify};

sol! {
    /// The EIP-712 struct the enclave signs.
    #[derive(Debug, PartialEq, Eq)]
    struct Envelope {
        uint64 chainId;
        bytes32 payloadType;
        bytes32 payloadHash;
        bytes32 requestHash;
        bytes32 nonce;
        uint64 anchorBlock;
        bytes32 policyHash;
    }
}

pub const DOMAIN_NAME: &str = "CPV2-TEE";
pub const DOMAIN_VERSION: &str = "1";

pub fn domain(chain_id: u64) -> Eip712Domain {
    eip712_domain! { name: DOMAIN_NAME, version: DOMAIN_VERSION, chain_id: chain_id, }
}

impl Envelope {
    /// The EIP-712 signing digest; also the `envelope_digest` bound by fresh quotes.
    pub fn digest(&self) -> B256 {
        self.eip712_signing_hash(&domain(self.chainId))
    }
}

/// The JSON wire format of every response body (spec §7).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEnvelope {
    /// Authoritative, ABI-encoded payload.
    pub payload_abi: Bytes,
    /// Convenience rendering of `payload_abi`. NOT authoritative: clients decode
    /// `payload_abi` and ignore this field for any decision.
    pub payload: serde_json::Value,
    pub payload_type: B256,
    /// keccak256 of the raw request body, or zero for an empty body.
    pub request_hash: B256,
    /// Echoed client nonce, or zero.
    pub nonce: B256,
    /// Finalized execution block number at response time (freshness anchor).
    pub anchor_block: u64,
    pub signer: Address,
    /// 65 bytes `r || s || v` with `v ∈ {27, 28}`.
    pub signature: Bytes,
    pub attestation: Attestation,
}

/// Platform evidence binding `signer` to a measured image (spec §6). Not covered by the
/// envelope signature; it authenticates itself through the quote's `report_data`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attestation {
    pub platform: Platform,
    pub quote: Bytes,
    /// dstack event log, verbatim JSON.
    pub event_log: Box<RawValue>,
    /// dstack VM configuration, verbatim JSON.
    pub vm_config: Box<RawValue>,
    /// Zero for the boot quote (`report_data[32..64] == 0`); otherwise the client's
    /// `fresh_quote` nonce, with `report_data[32..64] = keccak256(nonce || digest)`.
    pub report_data_nonce: B256,
}

impl Attestation {
    pub fn from_bundle(b: &QuoteBundle, report_data_nonce: B256) -> Result<Self, serde_json::Error> {
        Ok(Self {
            platform: b.platform,
            quote: b.quote.clone(),
            event_log: RawValue::from_string(b.event_log.clone())?,
            vm_config: RawValue::from_string(b.vm_config.clone())?,
            report_data_nonce,
        })
    }

    pub fn to_bundle(&self) -> QuoteBundle {
        QuoteBundle {
            platform: self.platform,
            quote: self.quote.clone(),
            event_log: self.event_log.get().to_owned(),
            vm_config: self.vm_config.get().to_owned(),
        }
    }
}

impl SignedEnvelope {
    /// The signed struct, as reconstructed from the wire fields plus the values the
    /// verifier knows independently (`chain_id`, `policy_hash`).
    pub fn signed_struct(&self, chain_id: u64, policy_hash: B256) -> Envelope {
        Envelope {
            chainId: chain_id,
            payloadType: self.payload_type,
            payloadHash: alloy_primitives::keccak256(&self.payload_abi),
            requestHash: self.request_hash,
            nonce: self.nonce,
            anchorBlock: self.anchor_block,
            policyHash: policy_hash,
        }
    }
}

/// `request_hash` of a raw request body: keccak256, or zero when there is no body.
pub fn request_hash(body: &[u8]) -> B256 {
    if body.is_empty() { B256::ZERO } else { alloy_primitives::keccak256(body) }
}
