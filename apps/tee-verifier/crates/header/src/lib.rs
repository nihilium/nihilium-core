//! Verified finalized execution headers (spec §5.1, §5.3).
//!
//! The light client yields a *trusted execution block hash* for the finalized head.
//! Since Gloas (ePBS) the light-client header proves only that hash, not a full
//! execution payload header. Every [`VerifiedExecHeader`] is therefore built the same
//! way: fetch the header from the (untrusted) execution RPC and require
//! `keccak256(rlp(header)) == trusted_hash`. Historical blocks get their trusted hash
//! from the EIP-2935 history contract, proven at the finalized head's state root.

pub mod ancestry;
pub mod light_client;
pub mod mock;
pub mod time;

use alloy_consensus::Header;
use alloy_primitives::{Address, B256};
use tee_proofdb::{ExecRpc, ProofDbError};

pub use ancestry::header_at;
pub use light_client::{LightClient, StartError, SyncStatus};
pub use mock::MockHeaderSource;
pub use time::TrustedClock;

/// An execution header whose hash chains to a finalized, sync-committee-signed beacon
/// header (or to EIP-2935 history proven at such a header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExecHeader {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    pub timestamp: u64,
    pub base_fee: u128,
    pub prev_randao: B256,
    pub gas_limit: u64,
    pub coinbase: Address,
    pub excess_blob_gas: Option<u64>,
    pub slot_number: Option<u64>,
}

impl VerifiedExecHeader {
    /// Accept `header` only if it hashes to `trusted_hash`.
    pub fn from_header(header: &Header, trusted_hash: B256) -> Result<Self, HeaderError> {
        let got = header.hash_slow();
        if got != trusted_hash {
            return Err(HeaderError::HashMismatch { expected: trusted_hash, got });
        }
        Ok(Self {
            number: header.number,
            hash: got,
            state_root: header.state_root,
            timestamp: header.timestamp,
            base_fee: header.base_fee_per_gas.unwrap_or_default() as u128,
            prev_randao: header.mix_hash,
            gas_limit: header.gas_limit,
            coinbase: header.beneficiary,
            excess_blob_gas: header.excess_blob_gas,
            slot_number: header.slot_number,
        })
    }

    /// Fetch the header with hash `trusted_hash` from an untrusted RPC and verify it.
    pub fn fetch<R: ExecRpc>(rpc: &R, trusted_hash: B256) -> Result<Self, HeaderError> {
        let h = rpc
            .get_header_by_hash(trusted_hash)
            .map_err(|e| HeaderError::Rpc(e.to_string()))?
            .ok_or(HeaderError::Missing(trusted_hash))?;
        Self::from_header(&h, trusted_hash)
    }
}

/// Which block to evaluate at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSel {
    Finalized,
    Number(u64),
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum HeaderError {
    #[error("light client not synced")]
    NotSynced,
    #[error("block {0} is not finalized yet")]
    NotFinalized(u64),
    #[error("block {0} is older than the EIP-2935 window")]
    TooOld(u64),
    #[error("header hash mismatch: expected {expected}, got {got}")]
    HashMismatch { expected: B256, got: B256 },
    #[error("header {0} not returned by the execution RPC")]
    Missing(B256),
    #[error("finalized root disagreement between beacon sources")]
    SourceDisagreement,
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("proof: {0}")]
    Proof(String),
}

impl From<ProofDbError> for HeaderError {
    fn from(e: ProofDbError) -> Self {
        match e {
            ProofDbError::BlockTooOld(n) => HeaderError::TooOld(n),
            ProofDbError::Rpc(s) => HeaderError::Rpc(s),
            other => HeaderError::Proof(other.to_string()),
        }
    }
}

/// Source of verified headers. A trait so the light client can be swapped (EIP-8390,
/// ZK consensus proofs) and mocked in tests.
pub trait HeaderSource: Send + Sync {
    /// The latest finalized execution header.
    fn finalized(&self) -> Result<VerifiedExecHeader, HeaderError>;
    /// A finalized header by number, via EIP-2935 ancestry from the finalized head.
    fn by_number(&self, n: u64) -> Result<VerifiedExecHeader, HeaderError>;

    fn select(&self, sel: BlockSel) -> Result<VerifiedExecHeader, HeaderError> {
        match sel {
            BlockSel::Finalized => self.finalized(),
            BlockSel::Number(n) => self.by_number(n),
        }
    }
}
