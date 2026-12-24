//! The two statements the staked Ethereum identity signs (EIP-712), and that contracts check.
//!
//! Domain: `EIP712Domain(string name,string version,uint256 chainId)` with name "Nihilium" and
//! version "0.6". There is no verifying contract: a commitment is a statement about a package,
//! valid for whichever slashing contract the registry points at.

use crate::labels;
use crate::primitives::keccak;

fn u256(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

pub fn domain_separator(chain_id: u64) -> [u8; 32] {
    keccak(&[
        &keccak(&[b"EIP712Domain(string name,string version,uint256 chainId)"]),
        &keccak(&[labels::EIP712_NAME]),
        &keccak(&[labels::EIP712_VERSION]),
        &u256(chain_id),
    ])
}

fn digest(chain_id: u64, struct_hash: &[u8; 32]) -> [u8; 32] {
    keccak(&[&[0x19, 0x01], &domain_separator(chain_id), struct_hash])
}

/// `SealPackage(bytes32 packageHash)`: the commitment signature over a package.
pub fn package_digest(chain_id: u64, package_hash: &[u8; 32]) -> [u8; 32] {
    digest(chain_id, &keccak(&[&keccak(&[b"SealPackage(bytes32 packageHash)"]), package_hash]))
}

/// `ReleaseReceipt(bytes32 packageHash,bytes32 keysHash,bytes32 requestHash)`: signed when the
/// one-time keys of a package are released in answer to a request.
pub fn receipt_digest(
    chain_id: u64,
    package_hash: &[u8; 32],
    keys_hash: &[u8; 32],
    request_hash: &[u8; 32],
) -> [u8; 32] {
    digest(
        chain_id,
        &keccak(&[
            &keccak(&[b"ReleaseReceipt(bytes32 packageHash,bytes32 keysHash,bytes32 requestHash)"]),
            package_hash,
            keys_hash,
            request_hash,
        ]),
    )
}
