//! Payload ABI types. `payloadType = keccak256("CPV2/<Name>/v1")`.
//!
//! Payloads are encoded with `SolValue::abi_encode` and must re-encode byte-identically
//! on decode (see [`crate::verify::Verified::decode`]), so there is exactly one valid
//! `payload_abi` per payload value.

use alloy_primitives::{B256, keccak256};
use alloy_sol_types::{SolType, SolValue, sol};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub trait AbiPayload:
    SolValue + From<<<Self as SolValue>::SolType as SolType>::RustType> + Serialize + DeserializeOwned + Send + 'static
{
    const NAME: &'static str;

    fn payload_type() -> B256 {
        keccak256(format!("CPV2/{}/v1", Self::NAME))
    }
}

sol! {
    /// `GET /status`.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct StatusPayload {
        uint64 chainId;
        bytes32 policyHash;
        bytes32 imageId;
        uint8 platform;
        /// 0 unknown (not yet checked), 1 acceptable, 2 not acceptable (revoked / not active).
        uint8 imageStatus;
        /// 0 syncing, 1 synced.
        uint8 syncState;
        uint64 finalizedSlot;
        bytes32 finalizedBeaconRoot;
        uint64 finalizedBlock;
        bytes32 finalizedBlockHash;
        bytes32 finalizedStateRoot;
        string version;
        bytes20 sourceCommit;
    }

    /// `GET /attestation?nonce=`. The quote itself travels in the envelope's
    /// `attestation` field; this payload states what it is meant to prove.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct AttestationPayload {
        address signer;
        bytes32 policyHash;
        bytes32 imageId;
        uint8 platform;
    }

    /// Every error, including 404/405/extractor rejections produced outside handlers.
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct ErrorPayload {
        uint16 status;
        string code;
        string message;
    }
}

impl AbiPayload for StatusPayload {
    const NAME: &'static str = "Status";
}

impl AbiPayload for AttestationPayload {
    const NAME: &'static str = "Attestation";
}

impl AbiPayload for ErrorPayload {
    const NAME: &'static str = "Error";
}

/// Stable `ErrorPayload.code` values.
pub mod codes {
    pub const NOT_FOUND: &str = "not_found";
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
    pub const BAD_REQUEST: &str = "bad_request";
    pub const BAD_NONCE: &str = "bad_nonce";
    pub const PAYLOAD_TOO_LARGE: &str = "payload_too_large";
    pub const RATE_LIMITED: &str = "rate_limited";
    pub const ATTESTATION_FAILED: &str = "attestation_failed";
    pub const IMAGE_REVOKED: &str = "image_revoked";
    pub const IMAGE_UNVERIFIED: &str = "image_unverified";
    pub const NOT_SYNCED: &str = "not_synced";
    pub const UNENVELOPED: &str = "unenveloped_response";
    pub const INTERNAL: &str = "internal";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_types_are_distinct_and_stable() {
        assert_eq!(StatusPayload::payload_type(), keccak256("CPV2/Status/v1"));
        assert_ne!(StatusPayload::payload_type(), ErrorPayload::payload_type());
        assert_ne!(AttestationPayload::payload_type(), ErrorPayload::payload_type());
    }
}
