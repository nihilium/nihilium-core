//! Pure Merkle-Patricia proof checks (no I/O), so they can be tested in isolation.

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_rpc_types_eth::EIP1186AccountProofResponse;
use alloy_trie::{Nibbles, TrieAccount, proof::verify_proof};

use crate::ProofDbError;

/// An account whose fields were proven against a state root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenAccount {
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: B256,
    pub code_hash: B256,
}

/// Verify the account part of an `eth_getProof` response against `state_root`.
///
/// Returns `Ok(None)` only when the proof is a valid *exclusion* proof for
/// `address`. Whatever the response claims about the account's fields is ignored
/// unless the inclusion proof for exactly those fields verifies.
pub fn verify_account(
    state_root: B256,
    address: Address,
    resp: &EIP1186AccountProofResponse,
) -> Result<Option<ProvenAccount>, ProofDbError> {
    if resp.address != address {
        return Err(ProofDbError::InvalidAccountProof {
            address,
            reason: format!("response is for {}", resp.address),
        });
    }
    let key = Nibbles::unpack(keccak256(address));
    let claimed =
        TrieAccount::new(resp.nonce, resp.balance, resp.storage_hash, resp.code_hash);
    let encoded = alloy_rlp::encode(claimed);

    if verify_proof(state_root, key, Some(encoded), &resp.account_proof).is_ok() {
        return Ok(Some(ProvenAccount {
            nonce: resp.nonce,
            balance: resp.balance,
            storage_root: resp.storage_hash,
            code_hash: resp.code_hash,
        }));
    }
    match verify_proof(state_root, key, None, &resp.account_proof) {
        Ok(()) => Ok(None),
        Err(e) => Err(ProofDbError::InvalidAccountProof { address, reason: e.to_string() }),
    }
}

/// Verify one storage slot against a *proven* `storage_root`. A zero value must come
/// with a valid exclusion proof; a non-zero value with an inclusion proof of its RLP.
pub fn verify_storage(
    storage_root: B256,
    address: Address,
    slot: U256,
    claimed: U256,
    proof: &[Bytes],
) -> Result<U256, ProofDbError> {
    let key = Nibbles::unpack(keccak256(B256::from(slot)));
    if !claimed.is_zero() {
        verify_proof(storage_root, key, Some(alloy_rlp::encode(claimed)), proof).map_err(|e| {
            ProofDbError::InvalidStorageProof { address, slot, reason: e.to_string() }
        })?;
        return Ok(claimed);
    }
    // Zero: canonically an exclusion proof. Some dev nodes (anvil) keep explicit
    // zero-valued leaves in their trie instead; an inclusion proof of `rlp(0)` is
    // accepted too. That is safe: it only verifies if the trie under `storage_root`
    // really holds that leaf, and a zero leaf means the slot reads as zero.
    match verify_proof(storage_root, key, None, proof) {
        Ok(()) => Ok(U256::ZERO),
        Err(e) => verify_proof(storage_root, key, Some(alloy_rlp::encode(U256::ZERO)), proof)
            .map(|()| U256::ZERO)
            .map_err(|_| ProofDbError::InvalidStorageProof { address, slot, reason: e.to_string() }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloy_primitives::address;
    use alloy_rpc_types_eth::EIP1186StorageProof;
    use alloy_trie::{HashBuilder, proof::ProofRetainer};

    /// Build a trie over `(hashed key, rlp value)` leaves and return the root plus
    /// the proof for `target` (which need not be present).
    pub fn trie_with_proof(leaves: &[(B256, Vec<u8>)], target: B256) -> (B256, Vec<Bytes>) {
        let mut sorted: Vec<(Nibbles, Vec<u8>)> =
            leaves.iter().map(|(k, v)| (Nibbles::unpack(*k), v.clone())).collect();
        sorted.sort_by_key(|a| a.0);
        let target_n = Nibbles::unpack(target);
        let mut hb = HashBuilder::default()
            .with_proof_retainer(ProofRetainer::from_iter([target_n]));
        for (k, v) in &sorted {
            hb.add_leaf(*k, v);
        }
        let root = hb.root();
        let proof =
            hb.take_proof_nodes().matching_nodes_sorted(&target_n).into_iter().map(|(_, b)| b);
        (root, proof.collect())
    }

    const ALICE: Address = address!("00000000000000000000000000000000000a11ce");
    const BOB: Address = address!("0000000000000000000000000000000000000b0b");

    fn acct(n: u64) -> TrieAccount {
        TrieAccount::new(n, U256::from(n * 1000), alloy_trie::EMPTY_ROOT_HASH, B256::repeat_byte(n as u8))
    }

    fn world() -> Vec<(B256, Vec<u8>)> {
        (1..40u64)
            .map(|i| {
                let a = Address::with_last_byte(i as u8);
                (keccak256(a), alloy_rlp::encode(acct(i)))
            })
            .chain([(keccak256(ALICE), alloy_rlp::encode(acct(7)))])
            .collect()
    }

    fn resp_for(address: Address, a: TrieAccount, proof: Vec<Bytes>) -> EIP1186AccountProofResponse {
        EIP1186AccountProofResponse {
            address,
            balance: a.balance,
            code_hash: a.code_hash,
            nonce: a.nonce,
            storage_hash: a.storage_root,
            account_proof: proof,
            storage_proof: vec![],
        }
    }

    #[test]
    fn inclusion_proof_accepted() {
        let (root, proof) = trie_with_proof(&world(), keccak256(ALICE));
        let got = verify_account(root, ALICE, &resp_for(ALICE, acct(7), proof)).unwrap();
        assert_eq!(got.unwrap().nonce, 7);
    }

    #[test]
    fn wrong_claimed_fields_rejected() {
        let (root, proof) = trie_with_proof(&world(), keccak256(ALICE));
        let mut lie = acct(7);
        lie.balance = U256::from(1);
        let err = verify_account(root, ALICE, &resp_for(ALICE, lie, proof)).unwrap_err();
        assert!(matches!(err, ProofDbError::InvalidAccountProof { .. }));
    }

    #[test]
    fn wrong_root_rejected() {
        let (_, proof) = trie_with_proof(&world(), keccak256(ALICE));
        let err =
            verify_account(B256::repeat_byte(9), ALICE, &resp_for(ALICE, acct(7), proof)).unwrap_err();
        assert!(matches!(err, ProofDbError::InvalidAccountProof { .. }));
    }

    #[test]
    fn tampered_node_rejected() {
        let (root, mut proof) = trie_with_proof(&world(), keccak256(ALICE));
        let last = proof.len() - 1;
        let mut node = proof[last].to_vec();
        let i = node.len() - 1;
        node[i] ^= 1;
        proof[last] = node.into();
        assert!(verify_account(root, ALICE, &resp_for(ALICE, acct(7), proof)).is_err());
    }

    #[test]
    fn exclusion_proof_gives_none() {
        let (root, proof) = trie_with_proof(&world(), keccak256(BOB));
        // The response may claim anything about a missing account: it is ignored.
        let got = verify_account(root, BOB, &resp_for(BOB, acct(3), proof)).unwrap();
        assert_eq!(got, None);
    }

    #[test]
    fn fake_exclusion_of_existing_account_rejected() {
        // Proof nodes for a different key cannot "exclude" ALICE.
        let (root, proof) = trie_with_proof(&world(), keccak256(BOB));
        let err = verify_account(root, ALICE, &resp_for(ALICE, acct(7), proof));
        assert!(err.is_err());
    }

    #[test]
    fn response_for_other_address_rejected() {
        let (root, proof) = trie_with_proof(&world(), keccak256(ALICE));
        assert!(verify_account(root, BOB, &resp_for(ALICE, acct(7), proof)).is_err());
    }

    fn storage_world() -> Vec<(B256, Vec<u8>)> {
        (1..30u64)
            .map(|i| (keccak256(B256::from(U256::from(i))), alloy_rlp::encode(U256::from(i * 11))))
            .collect()
    }

    #[test]
    fn storage_inclusion_and_value_tamper() {
        let slot = U256::from(5);
        let (root, proof) = trie_with_proof(&storage_world(), keccak256(B256::from(slot)));
        assert_eq!(verify_storage(root, ALICE, slot, U256::from(55), &proof).unwrap(), U256::from(55));
        assert!(verify_storage(root, ALICE, slot, U256::from(56), &proof).is_err());
        // Claiming "zero" for a set slot must fail too.
        assert!(verify_storage(root, ALICE, slot, U256::ZERO, &proof).is_err());
    }

    #[test]
    fn storage_wrong_storage_root_rejected() {
        let slot = U256::from(5);
        let (_, proof) = trie_with_proof(&storage_world(), keccak256(B256::from(slot)));
        assert!(verify_storage(B256::repeat_byte(1), ALICE, slot, U256::from(55), &proof).is_err());
    }

    #[test]
    fn storage_exclusion() {
        let slot = U256::from(999);
        let (root, proof) = trie_with_proof(&storage_world(), keccak256(B256::from(slot)));
        assert_eq!(verify_storage(root, ALICE, slot, U256::ZERO, &proof).unwrap(), U256::ZERO);
        // A non-zero claim for an absent slot fails.
        assert!(verify_storage(root, ALICE, slot, U256::from(1), &proof).is_err());
    }

    #[test]
    fn explicit_zero_leaf_reads_as_zero() {
        let slot = U256::from(5);
        let mut w = storage_world();
        let k = keccak256(B256::from(slot));
        for leaf in &mut w {
            if leaf.0 == k {
                leaf.1 = alloy_rlp::encode(U256::ZERO);
            }
        }
        let (root, proof) = trie_with_proof(&w, k);
        assert_eq!(verify_storage(root, ALICE, slot, U256::ZERO, &proof).unwrap(), U256::ZERO);
        assert!(verify_storage(root, ALICE, slot, U256::from(55), &proof).is_err());
    }

    #[allow(dead_code)]
    fn _types(_: EIP1186StorageProof) {}
}
