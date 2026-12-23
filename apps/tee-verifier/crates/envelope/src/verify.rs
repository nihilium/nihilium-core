//! Client-side envelope verification (spec §10 step 5). Checking the attestation itself
//! (quote, imageId, registry, report_data binding) is `client-verifier`'s job; this
//! module only answers "did `signer` sign exactly this payload for this request".

use alloy_primitives::{Address, B256, Bytes, Signature};

use crate::SignedEnvelope;
use crate::payload::AbiPayload;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("malformed signature")]
    MalformedSignature,
    #[error("signature does not recover to the stated signer (recovered {recovered})")]
    WrongSigner { recovered: Address },
    #[error("payload type {got} is not the expected {expected}")]
    PayloadType { expected: B256, got: B256 },
    #[error("payload_abi does not decode canonically as the expected type")]
    PayloadDecode,
    #[error("request hash mismatch")]
    RequestHash,
    #[error("nonce mismatch")]
    Nonce,
    #[error("anchor block {got} is older than the required {min}")]
    Stale { min: u64, got: u64 },
}

/// The signed, authenticated content of an envelope. Everything here is covered by the
/// signature; the JSON `payload` field is deliberately absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub signer: Address,
    pub payload_type: B256,
    pub payload_abi: Bytes,
    pub request_hash: B256,
    pub nonce: B256,
    pub anchor_block: u64,
    /// EIP-712 digest; `report_data[32..64]` of a fresh quote binds it.
    pub digest: B256,
}

/// Verifies the EIP-712 signature. `chain_id` and `policy_hash` are the values the client
/// expects (from its pinned policy), never values taken from the response.
pub fn verify(env: &SignedEnvelope, chain_id: u64, policy_hash: B256) -> Result<Verified, EnvelopeError> {
    let digest = env.signed_struct(chain_id, policy_hash).digest();
    let sig = Signature::try_from(env.signature.as_ref()).map_err(|_| EnvelopeError::MalformedSignature)?;
    let recovered = sig
        .recover_address_from_prehash(&digest)
        .map_err(|_| EnvelopeError::MalformedSignature)?;
    if recovered != env.signer {
        return Err(EnvelopeError::WrongSigner { recovered });
    }
    Ok(Verified {
        signer: env.signer,
        payload_type: env.payload_type,
        payload_abi: env.payload_abi.clone(),
        request_hash: env.request_hash,
        nonce: env.nonce,
        anchor_block: env.anchor_block,
        digest,
    })
}

impl Verified {
    /// Decodes the authoritative ABI payload as `P`. Rejects a different payload type and
    /// any non-canonical encoding (must re-encode to the identical bytes).
    pub fn decode<P: AbiPayload>(&self) -> Result<P, EnvelopeError> {
        if self.payload_type != P::payload_type() {
            return Err(EnvelopeError::PayloadType { expected: P::payload_type(), got: self.payload_type });
        }
        let p = P::abi_decode(&self.payload_abi).map_err(|_| EnvelopeError::PayloadDecode)?;
        if p.abi_encode() != self.payload_abi.as_ref() {
            return Err(EnvelopeError::PayloadDecode);
        }
        Ok(p)
    }

    /// Request binding: the hash of the body the client sent and the nonce it chose.
    pub fn check_request(&self, request_hash: B256, nonce: B256) -> Result<(), EnvelopeError> {
        if self.request_hash != request_hash {
            return Err(EnvelopeError::RequestHash);
        }
        if self.nonce != nonce {
            return Err(EnvelopeError::Nonce);
        }
        Ok(())
    }

    /// Freshness: `anchor_block` must be at least `min` (e.g. the client's own view of
    /// the finalized head minus a tolerance).
    pub fn check_anchor(&self, min: u64) -> Result<(), EnvelopeError> {
        if self.anchor_block < min {
            return Err(EnvelopeError::Stale { min, got: self.anchor_block });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::{ErrorPayload, StatusPayload};
    use crate::sign::{EnvelopeSigner, Unsigned};
    use crate::{Attestation, request_hash};
    use alloy_primitives::{U256, keccak256};
    use alloy_sol_types::SolValue;
    use tee_attest::{Attester, mock::MockAttester};

    const CHAIN: u64 = 11155111;

    fn policy() -> B256 {
        B256::repeat_byte(0x77)
    }

    fn signer() -> EnvelopeSigner {
        EnvelopeSigner::from_secret(&[7u8; 32], CHAIN, policy()).unwrap()
    }

    fn att() -> Attestation {
        let b = MockAttester::default().quote([0; 64]).unwrap();
        Attestation::from_bundle(&b, B256::ZERO).unwrap()
    }

    fn sample() -> (SignedEnvelope, ErrorPayload) {
        let p = ErrorPayload { status: 418, code: "teapot".into(), message: "short and stout".into() };
        let u = Unsigned::from_payload(&p, request_hash(b"body"), B256::repeat_byte(9), 1234);
        (signer().sign(u, att()).0, p)
    }

    #[test]
    fn round_trip() {
        let (env, p) = sample();
        // Through JSON, as a client sees it.
        let env: SignedEnvelope = serde_json::from_slice(&serde_json::to_vec(&env).unwrap()).unwrap();
        let v = verify(&env, CHAIN, policy()).unwrap();
        assert_eq!(v.signer, signer().address());
        assert_eq!(v.decode::<ErrorPayload>().unwrap(), p);
        v.check_request(keccak256(b"body"), B256::repeat_byte(9)).unwrap();
        v.check_anchor(1234).unwrap();
        assert_eq!(v.check_anchor(1235), Err(EnvelopeError::Stale { min: 1235, got: 1234 }));
        assert!(v.decode::<StatusPayload>().is_err());
        assert_eq!(env.attestation.to_bundle(), MockAttester::default().quote([0; 64]).unwrap());
    }

    #[test]
    fn every_signed_field_is_bound() {
        let (env, _) = sample();
        type Tamper = Box<dyn Fn(&mut SignedEnvelope)>;
        let tampers: Vec<Tamper> = vec![
            Box::new(|e| e.payload_abi = keccak256("x").to_vec().into()),
            Box::new(|e| e.payload_type = keccak256("CPV2/Status/v1")),
            Box::new(|e| e.request_hash = B256::ZERO),
            Box::new(|e| e.nonce = B256::ZERO),
            Box::new(|e| e.anchor_block += 1),
            Box::new(|e| e.signer = Address::repeat_byte(1)),
            Box::new(|e| {
                let mut s = e.signature.to_vec();
                s[10] ^= 1;
                e.signature = s.into();
            }),
            Box::new(|e| e.signature = e.signature.slice(..64)),
        ];
        for (i, t) in tampers.iter().enumerate() {
            let mut e = env.clone();
            t(&mut e);
            assert!(verify(&e, CHAIN, policy()).is_err(), "tamper #{i} accepted");
        }
        // Wrong expected chain / policy.
        assert!(verify(&env, 1, policy()).is_err());
        assert!(verify(&env, CHAIN, B256::ZERO).is_err());
    }

    #[test]
    fn json_payload_is_not_authoritative() {
        let (mut env, p) = sample();
        env.payload = serde_json::json!({"status": 200, "code": "ok", "message": "all good"});
        let v = verify(&env, CHAIN, policy()).unwrap();
        assert_eq!(v.decode::<ErrorPayload>().unwrap(), p);
    }

    #[test]
    fn non_canonical_abi_rejected() {
        let s = signer();
        let p = ErrorPayload { status: 1, code: "a".into(), message: "b".into() };
        let mut abi = p.abi_encode();
        abi.extend_from_slice(&[0u8; 32]); // trailing garbage, still decodable
        let u = Unsigned {
            payload_type: ErrorPayload::payload_type(),
            payload_abi: abi.into(),
            payload_json: serde_json::Value::Null,
            request_hash: B256::ZERO,
            nonce: B256::ZERO,
            anchor_block: 0,
        };
        let (env, _) = s.sign(u, att());
        let v = verify(&env, CHAIN, policy()).unwrap();
        assert_eq!(v.decode::<ErrorPayload>(), Err(EnvelopeError::PayloadDecode));
    }

    #[test]
    fn digest_matches_eip712_reference() {
        // Pins the domain and type string: a change here breaks every client.
        let e = crate::Envelope {
            chainId: CHAIN,
            payloadType: B256::repeat_byte(1),
            payloadHash: B256::repeat_byte(2),
            requestHash: B256::repeat_byte(3),
            nonce: B256::repeat_byte(4),
            anchorBlock: 5,
            policyHash: B256::repeat_byte(6),
        };
        let type_hash = keccak256(
            "Envelope(uint64 chainId,bytes32 payloadType,bytes32 payloadHash,bytes32 requestHash,bytes32 nonce,uint64 anchorBlock,bytes32 policyHash)",
        );
        let mut enc = type_hash.to_vec();
        enc.extend_from_slice(&U256::from(CHAIN).to_be_bytes::<32>());
        for b in 1..=4u8 {
            enc.extend_from_slice(B256::repeat_byte(b).as_slice());
        }
        enc.extend_from_slice(&U256::from(5).to_be_bytes::<32>());
        enc.extend_from_slice(B256::repeat_byte(6).as_slice());
        let struct_hash = keccak256(enc);
        let dom_type = keccak256("EIP712Domain(string name,string version,uint256 chainId)");
        let mut d = dom_type.to_vec();
        d.extend_from_slice(keccak256("CPV2-TEE").as_slice());
        d.extend_from_slice(keccak256("1").as_slice());
        d.extend_from_slice(&U256::from(CHAIN).to_be_bytes::<32>());
        let dom_sep = keccak256(d);
        let mut m = vec![0x19, 0x01];
        m.extend_from_slice(dom_sep.as_slice());
        m.extend_from_slice(struct_hash.as_slice());
        assert_eq!(e.digest(), keccak256(m));
    }
}
