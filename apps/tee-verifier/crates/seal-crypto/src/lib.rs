//! Seal cryptography for Nihilium (whitepaper v0.6).
//!
//! One implementation, used natively by the enclave key service and through wasm by the
//! TypeScript client and the non-TEE processor.
//!
//! | Step | Who | Function |
//! |---|---|---|
//! | Commit to the openings | client | [`Openings::commitments`] |
//! | Create a package | processor | [`ProcessorKeys::create_package`] |
//! | Check a package | client | [`verify_package`] |
//! | Encrypt to an access structure | client | [`seal_encrypt`] |
//! | Match a request to a package | processor | [`ProcessorKeys::open_request`] |
//! | Tie the path to the requester's key | processor | [`OpenedRequest::opening_inputs`] |
//! | Release the one-time keys | processor | [`OpenedRequest::release`] |
//! | Open and check a release | client | [`open_reply`], [`ReleasedKeys::check`] |
//! | Recover the vault seed | client | [`recover_vault_seed`] |
//!
//! Confidentiality of a seal holds if either P-521 or ML-KEM-1024 holds. The underlying
//! RustCrypto implementations have not been independently audited.
//!
//! Every function that needs randomness takes the generator as an argument. Callers pass the
//! platform's secure generator; `test_util::DeterministicRng` exists only for vectors.

#![forbid(unsafe_code)]

pub mod client;
pub mod commit;
pub mod eip712;
pub mod encoding;
pub mod error;
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod labels;
mod primitives;
pub mod processor;
#[cfg(feature = "test-util")]
pub mod test_util;
pub mod vault;

/// A P-521 scalar, big-endian.
pub const SCALAR_LEN: usize = 66;
/// A P-521 point, SEC1 uncompressed.
pub const POINT_LEN: usize = 133;
/// An ML-KEM-1024 encapsulation key.
pub const EK_LEN: usize = 1568;
/// An ML-KEM-1024 ciphertext.
pub const KEM_CT_LEN: usize = 1568;
/// The ML-KEM seed pair `(d, z)` of FIPS 203.
pub const KEM_SEED_LEN: usize = 64;

pub use client::{open_reply, recover_vault_seed, reply_keygen, seal_encrypt, KeyCheck, ReleasedKeys, SealCiphertext};
pub use commit::{
    bound_metadata_root_hash, bound_reveal_value, opening_inputs, requester_public, Commitments, Openings, Requester,
    OPENING_INPUTS,
};
pub use encoding::{PackageBody, BODY_LEN, VERSION};
pub use error::{Error, Result};
pub use hybrid_kem::{HybridPublic, HybridSecret};
pub use hybrid_sig::{HybridSigningKey, HybridVerifyingKey};
pub use primitives::keccak;
pub use processor::{encrypt_reply, verify_package, OpenedRequest, ProcessorKeys, Release, SignedPackage};
