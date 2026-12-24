//! Commitments bound into a package at sealing, and the public reveal value (whitepaper §4).
//!
//! Everything here is Keccak-256 over fixed-width inputs, so the opening verifier contract
//! recomputes it with `keccak256(abi.encodePacked(...))`.

use crate::labels;
use crate::primitives::keccak;

/// What the client reveals at unsealing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Openings {
    pub rv_pre: [u8; 32],
    pub unseal_root: [u8; 32],
    pub metadata_root: [u8; 32],
}

/// What the client sends at sealing: three commitments that hide the openings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Commitments {
    pub c_rv: [u8; 32],
    pub c_root: [u8; 32],
    pub c_meta: [u8; 32],
}

/// The 32-byte tag a label hashes to. Solidity uses the same constants.
pub fn tag(label: &[u8]) -> [u8; 32] {
    keccak(&[label])
}

impl Openings {
    pub fn commitments(&self) -> Commitments {
        Commitments {
            c_rv: keccak(&[&tag(labels::COMMIT_RV), &self.rv_pre]),
            c_root: keccak(&[&tag(labels::COMMIT_ROOT), &self.unseal_root, &self.rv_pre]),
            c_meta: keccak(&[&tag(labels::COMMIT_META), &self.metadata_root, &self.rv_pre]),
        }
    }

    /// `RV = H("reveal" || rv_pre || N)` cut to 248 bits: the value that must be in the
    /// datastream. 248 bits so that the same value can be an input of condition steps whose
    /// inputs must fit a proof system's field.
    pub fn reveal_value(&self, nonce: &[u8; 32]) -> [u8; 32] {
        shift_to_248(&keccak(&[&tag(labels::REVEAL), &self.rv_pre, nonce]))
    }

    /// The public hash of the metadata root, also 248 bits, for the same reason.
    pub fn metadata_root_hash(&self) -> [u8; 32] {
        shift_to_248(&keccak(&[&tag(labels::METADATA_ROOT_HASH), &self.metadata_root]))
    }
}

/// `value >> 8` as a 256-bit big-endian number: always below 2^248.
pub fn shift_to_248(value: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[1..].copy_from_slice(&value[..31]);
    out
}
