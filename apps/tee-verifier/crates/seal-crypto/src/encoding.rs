//! The package body: one fixed-width byte string that both signatures cover.

use crate::commit::Commitments;
use crate::error::{exact, Error, Result};
use crate::hybrid_kem::HybridPublic;
use crate::primitives::keccak;
use crate::{EK_LEN, POINT_LEN};

/// The only package version this crate reads or writes.
pub const VERSION: u16 = 1;
pub const BODY_LEN: usize = 1915;

const OFF_CHAIN: usize = 2;
const OFF_PROCESSOR: usize = 34;
const OFF_POINT: usize = 54;
const OFF_EK: usize = 187;
const OFF_WRAPPED_HASH: usize = 1755;
const OFF_C_RV: usize = 1787;
const OFF_C_ROOT: usize = 1819;
const OFF_C_META: usize = 1851;
const OFF_NONCE: usize = 1883;

/// A processor's statement for one seal. Field offsets are fixed, so a contract reads fields by
/// slicing and hashes the whole body once.
///
/// | offset | bytes | field |
/// |---|---|---|
/// | 0 | 2 | version, big-endian |
/// | 2 | 32 | chain id, big-endian |
/// | 34 | 20 | processor id: the address of the staked identity |
/// | 54 | 133 | one-time P-521 public key, SEC1 uncompressed |
/// | 187 | 1568 | one-time ML-KEM-1024 encapsulation key |
/// | 1755 | 32 | Keccak-256 of the wrapped private keys |
/// | 1787 | 32 | `c_rv` |
/// | 1819 | 32 | `c_root` |
/// | 1851 | 32 | `c_meta` |
/// | 1883 | 32 | nonce `N` |
#[derive(Clone, PartialEq, Eq)]
pub struct PackageBody {
    pub chain_id: u64,
    pub processor_id: [u8; 20],
    pub keys: HybridPublic,
    pub wrapped_hash: [u8; 32],
    pub commitments: Commitments,
    pub nonce: [u8; 32],
}

impl core::fmt::Debug for PackageBody {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PackageBody")
            .field("chain_id", &self.chain_id)
            .field("processor_id", &self.processor_id)
            .field("hash", &self.hash())
            .finish_non_exhaustive()
    }
}

impl PackageBody {
    pub fn to_bytes(&self) -> [u8; BODY_LEN] {
        let mut out = [0u8; BODY_LEN];
        out[..OFF_CHAIN].copy_from_slice(&VERSION.to_be_bytes());
        out[OFF_PROCESSOR - 8..OFF_PROCESSOR].copy_from_slice(&self.chain_id.to_be_bytes());
        out[OFF_PROCESSOR..OFF_POINT].copy_from_slice(&self.processor_id);
        out[OFF_POINT..OFF_EK].copy_from_slice(&self.keys.point);
        out[OFF_EK..OFF_WRAPPED_HASH].copy_from_slice(&self.keys.ek);
        out[OFF_WRAPPED_HASH..OFF_C_RV].copy_from_slice(&self.wrapped_hash);
        out[OFF_C_RV..OFF_C_ROOT].copy_from_slice(&self.commitments.c_rv);
        out[OFF_C_ROOT..OFF_C_META].copy_from_slice(&self.commitments.c_root);
        out[OFF_C_META..OFF_NONCE].copy_from_slice(&self.commitments.c_meta);
        out[OFF_NONCE..].copy_from_slice(&self.nonce);
        out
    }

    /// Parses and validates: version, a chain id that fits 64 bits, a point on the curve, and
    /// an encapsulation key with canonical coefficients.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: [u8; BODY_LEN] = exact("package body", bytes)?;
        let version = u16::from_be_bytes([b[0], b[1]]);
        if version != VERSION {
            return Err(Error::Version(version));
        }
        if b[OFF_CHAIN..OFF_PROCESSOR - 8].iter().any(|&x| x != 0) {
            return Err(Error::Length { what: "chain id", expected: 8, got: 32 });
        }
        Ok(Self {
            chain_id: u64::from_be_bytes(exact("chain id", &b[OFF_PROCESSOR - 8..OFF_PROCESSOR])?),
            processor_id: exact("processor id", &b[OFF_PROCESSOR..OFF_POINT])?,
            keys: HybridPublic::from_parts(
                exact::<POINT_LEN>("point", &b[OFF_POINT..OFF_EK])?,
                exact::<EK_LEN>("encapsulation key", &b[OFF_EK..OFF_WRAPPED_HASH])?,
            )?,
            wrapped_hash: exact("wrapped hash", &b[OFF_WRAPPED_HASH..OFF_C_RV])?,
            commitments: Commitments {
                c_rv: exact("c_rv", &b[OFF_C_RV..OFF_C_ROOT])?,
                c_root: exact("c_root", &b[OFF_C_ROOT..OFF_C_META])?,
                c_meta: exact("c_meta", &b[OFF_C_META..OFF_NONCE])?,
            },
            nonce: exact("nonce", &b[OFF_NONCE..])?,
        })
    }

    /// `H(pkg)`: what the commitment signature and every later reference to the package use.
    pub fn hash(&self) -> [u8; 32] {
        keccak(&[&self.to_bytes()])
    }

    /// The body with the wrapped-keys hash left out: the associated data of the wrapped keys.
    pub(crate) fn wrap_aad(&self) -> Vec<u8> {
        let b = self.to_bytes();
        [&b[..OFF_WRAPPED_HASH], &b[OFF_C_RV..]].concat()
    }
}
