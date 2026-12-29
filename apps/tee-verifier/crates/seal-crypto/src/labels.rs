//! Domain-separation strings. Every hash, KDF and signature in the protocol uses exactly one.

pub const COMMIT_RV: &[u8] = b"NIHILIUM-v0.6/rv";
pub const COMMIT_ROOT: &[u8] = b"NIHILIUM-v0.6/root";
pub const COMMIT_META: &[u8] = b"NIHILIUM-v0.6/meta";
pub const REVEAL: &[u8] = b"NIHILIUM-v0.6/reveal";
pub const METADATA_ROOT_HASH: &[u8] = b"NIHILIUM-v0.6/metadata-root-hash";

/// The hash of the requester's reply key, as the opening step carries it.
pub const REQUESTER: &[u8] = b"NIHILIUM-v0.6/requester";
/// Stands in for that hash when the requester asks for a release in the clear.
pub const REQUESTER_PUBLIC: &[u8] = b"NIHILIUM-v0.6/requester/public";
pub const BOUND_RV: &[u8] = b"NIHILIUM-v0.6/bound-rv";
pub const BOUND_META: &[u8] = b"NIHILIUM-v0.6/bound-meta";

pub const PACKAGE_SIG: &[u8] = b"NIHILIUM-v0.6/package";
pub const SIG_P521: &[u8] = b"NIHILIUM-v0.6/sig/p521";
pub const SIG_MLDSA: &[u8] = b"NIHILIUM-v0.6/sig/mldsa";

pub const WRAP: &[u8] = b"NIHILIUM-v0.6/wrap";
pub const K: &[u8] = b"NIHILIUM-v0.6/k";
pub const SEAL_ID: &[u8] = b"NIHILIUM-v0.6/seal-id";
pub const K_S: &[u8] = b"NIHILIUM-v0.6/K_S";
pub const REPLY: &[u8] = b"NIHILIUM-v0.6/reply";

pub const PAYLOAD: &[u8] = b"NIHILIUM-v0.6/payload";
pub const DEPOSIT: &[u8] = b"NIHILIUM-v0.6/deposit";
pub const DEPOSIT_P521: &[u8] = b"NIHILIUM-v0.6/deposit/p521";
pub const DEPOSIT_MLKEM: &[u8] = b"NIHILIUM-v0.6/deposit/mlkem";

pub const EIP712_NAME: &[u8] = b"Nihilium";
pub const EIP712_VERSION: &[u8] = b"0.6";
