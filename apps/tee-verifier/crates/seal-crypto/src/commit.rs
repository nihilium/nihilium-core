//! Commitments bound into a package at sealing, and the public reveal value (whitepaper §4).
//!
//! Everything here is Keccak-256 over fixed-width inputs, so the opening verifier contract
//! recomputes it with `keccak256(abi.encodePacked(...))`.

use crate::error::Result;
use crate::hybrid_kem::HybridPublic;
use crate::labels;
use crate::primitives::keccak;

/// The number of public inputs of the opening step.
pub const OPENING_INPUTS: usize = 10;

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

/// Who the one-time keys of a request are released to.
///
/// One value of this type feeds both the opening step's inputs (`opening_inputs`) and the
/// release, so the key a condition path was proven for and the key that is encrypted to
/// cannot differ.
#[derive(Clone, PartialEq, Eq)]
pub enum Requester {
    /// The requester's one-time reply key. The keys are encrypted to it. Boxed: the key is 1701
    /// bytes and the other variant carries nothing. Build it with `Requester::key`.
    Key(Box<HybridPublic>),
    /// The requester asks for the keys in the clear, to be posted on-chain. Whoever proves a
    /// condition path for this value consents to publication.
    Public,
}

impl Requester {
    /// A requester with a reply key.
    pub fn key(reply_key: HybridPublic) -> Self {
        Self::Key(Box::new(reply_key))
    }

    /// From the `reply_key` field of a request: empty means a release in the clear.
    pub fn from_reply_key(reply_key: &[u8]) -> Result<Self> {
        if reply_key.is_empty() { Ok(Self::Public) } else { HybridPublic::from_bytes(reply_key).map(Self::key) }
    }

    /// The value the opening step carries for this requester (input 7), 248 bits.
    pub fn key_hash(&self) -> [u8; 32] {
        match self {
            Self::Key(key) => shift_to_248(&keccak(&[&tag(labels::REQUESTER), &key.to_bytes()])),
            Self::Public => requester_public(),
        }
    }
}

/// The reserved requester value that means "release in the clear".
pub fn requester_public() -> [u8; 32] {
    shift_to_248(&tag(labels::REQUESTER_PUBLIC))
}

/// The reveal value bound to a requester (opening input 8): one package, one requester.
pub fn bound_reveal_value(reveal_value: &[u8; 32], requester_key_hash: &[u8; 32]) -> [u8; 32] {
    shift_to_248(&keccak(&[&tag(labels::BOUND_RV), reveal_value, requester_key_hash]))
}

/// The metadata root hash bound to a requester (opening input 9): one seal, one requester.
pub fn bound_metadata_root_hash(metadata_root_hash: &[u8; 32], requester_key_hash: &[u8; 32]) -> [u8; 32] {
    shift_to_248(&keccak(&[&tag(labels::BOUND_META), metadata_root_hash, requester_key_hash]))
}

/// The public inputs of the opening step, in the order `OpeningVerifier.sol` defines.
pub fn opening_inputs(
    openings: &Openings,
    commitments: &Commitments,
    nonce: &[u8; 32],
    requester_key_hash: &[u8; 32],
) -> [[u8; 32]; OPENING_INPUTS] {
    let reveal_value = openings.reveal_value(nonce);
    let metadata_root_hash = openings.metadata_root_hash();
    [
        reveal_value,
        openings.unseal_root,
        metadata_root_hash,
        commitments.c_rv,
        commitments.c_root,
        commitments.c_meta,
        *nonce,
        *requester_key_hash,
        bound_reveal_value(&reveal_value, requester_key_hash),
        bound_metadata_root_hash(&metadata_root_hash, requester_key_hash),
    ]
}

/// `value >> 8` as a 256-bit big-endian number: always below 2^248.
pub fn shift_to_248(value: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[1..].copy_from_slice(&value[..31]);
    out
}
