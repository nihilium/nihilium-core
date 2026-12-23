//! Proof-backed revm database (spec §5.2).
//!
//! A [`ProofDb`] is bound to one block: one `state_root`, taken from a verified
//! header. Every account, storage slot and code blob it hands to revm is checked
//! against that root before use:
//!
//! - accounts: `eth_getProof` account proof against `state_root`. A missing account
//!   is only accepted with a valid exclusion proof.
//! - storage: the storage proof against the *proven* account's `storageRoot`.
//! - code: `eth_getCode`, accepted only if `keccak256(code)` equals the proven
//!   `code_hash`.
//! - block hashes (`BLOCKHASH`): read from the EIP-2935 history contract's storage,
//!   proven against the same `state_root`. The post-state of block B holds the
//!   hashes of B-8191..B-1, which covers the opcode's 256-block range.
//!
//! Every failure (RPC down, bad proof, mismatching code) is a [`ProofDbError`]. The
//! evaluator maps it to `Unavailable`, never to `DoesNotHold`.

pub mod rpc;
pub mod verify;

use std::collections::HashMap;
use std::sync::Mutex;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use revm::bytecode::Bytecode;
use revm::database_interface::{DBErrorMarker, DatabaseRef};
use revm::primitives::KECCAK_EMPTY;
use revm::state::AccountInfo;

pub use rpc::{ExecRpc, HttpRpc, RpcError};
pub use verify::{ProvenAccount, verify_account, verify_storage};

#[derive(Debug, Clone, thiserror::Error)]
pub enum ProofDbError {
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("invalid account proof for {address}: {reason}")]
    InvalidAccountProof { address: Address, reason: String },
    #[error("invalid storage proof for {address} slot {slot}: {reason}")]
    InvalidStorageProof { address: Address, slot: U256, reason: String },
    #[error("code for {address} does not hash to the proven code hash {expected}")]
    CodeHashMismatch { address: Address, expected: B256 },
    #[error("code hash {0} requested before any account with that code was proven")]
    UnknownCodeHash(B256),
    #[error("block {0} is outside the EIP-2935 window")]
    BlockTooOld(u64),
    #[error("block hash for {0} unavailable: {1}")]
    BlockHashUnavailable(u64, String),
}

impl DBErrorMarker for ProofDbError {}

impl From<RpcError> for ProofDbError {
    fn from(e: RpcError) -> Self {
        ProofDbError::Rpc(e.to_string())
    }
}

/// EIP-2935 history storage system contract.
pub const HISTORY_STORAGE_ADDRESS: Address =
    alloy_primitives::address!("0000F90827F1C53a10cb7A02335B175320002935");
/// EIP-2935 ring-buffer length.
pub const HISTORY_SERVE_WINDOW: u64 = 8191;

#[derive(Default)]
struct Cache {
    accounts: HashMap<Address, Option<ProvenAccount>>,
    storage: HashMap<(Address, U256), U256>,
    code: HashMap<B256, Bytecode>,
    /// One address known to hold each proven code hash, so `code_by_hash` can fetch it.
    code_owner: HashMap<B256, Address>,
}

/// revm database over verified `eth_getProof` data at one fixed block.
pub struct ProofDb<R> {
    rpc: R,
    block: u64,
    state_root: B256,
    cache: Mutex<Cache>,
}

impl<R: ExecRpc> ProofDb<R> {
    /// `state_root` must come from a verified header for `block`.
    pub fn new(rpc: R, block: u64, state_root: B256) -> Self {
        Self { rpc, block, state_root, cache: Mutex::new(Cache::default()) }
    }

    /// Hash of block `number`, proven from the EIP-2935 history contract's storage in
    /// this database's state. Valid for `block - HISTORY_SERVE_WINDOW <= number < block`.
    pub fn history_block_hash(&self, number: u64) -> Result<B256, ProofDbError> {
        if number >= self.block || self.block - number > HISTORY_SERVE_WINDOW {
            return Err(ProofDbError::BlockTooOld(number));
        }
        let v = self.storage(HISTORY_STORAGE_ADDRESS, U256::from(number % HISTORY_SERVE_WINDOW))?;
        if v.is_zero() {
            return Err(ProofDbError::BlockHashUnavailable(
                number,
                "EIP-2935 history slot is empty".into(),
            ));
        }
        Ok(B256::from(v))
    }

    pub fn block(&self) -> u64 {
        self.block
    }

    pub fn state_root(&self) -> B256 {
        self.state_root
    }

    /// Verified account, or `None` if a valid exclusion proof shows it does not exist.
    pub fn account(&self, address: Address) -> Result<Option<ProvenAccount>, ProofDbError> {
        if let Some(a) = self.cache.lock().unwrap().accounts.get(&address) {
            return Ok(*a);
        }
        let resp = self.rpc.get_proof(address, &[], self.block)?;
        let acct = verify_account(self.state_root, address, &resp)?;
        let mut c = self.cache.lock().unwrap();
        c.accounts.insert(address, acct);
        if let Some(a) = acct {
            c.code_owner.entry(a.code_hash).or_insert(address);
        }
        Ok(acct)
    }

    /// Verified storage value (zero for a missing account or an unset slot).
    pub fn storage(&self, address: Address, slot: U256) -> Result<U256, ProofDbError> {
        if let Some(v) = self.cache.lock().unwrap().storage.get(&(address, slot)) {
            return Ok(*v);
        }
        let key = B256::from(slot);
        let resp = self.rpc.get_proof(address, &[key], self.block)?;
        let acct = verify_account(self.state_root, address, &resp)?;
        let value = match acct {
            None => U256::ZERO,
            Some(a) => {
                let sp = resp
                    .storage_proof
                    .iter()
                    .find(|p| p.key.as_b256() == key)
                    .ok_or_else(|| ProofDbError::InvalidStorageProof {
                        address,
                        slot,
                        reason: "requested slot missing from response".into(),
                    })?;
                verify_storage(a.storage_root, address, slot, sp.value, &sp.proof)?
            }
        };
        let mut c = self.cache.lock().unwrap();
        c.accounts.insert(address, acct);
        if let Some(a) = acct {
            c.code_owner.entry(a.code_hash).or_insert(address);
        }
        c.storage.insert((address, slot), value);
        Ok(value)
    }

    /// Code of `address`, checked against its proven code hash.
    pub fn code(&self, address: Address) -> Result<Bytes, ProofDbError> {
        match self.account(address)? {
            None => Ok(Bytes::new()),
            Some(a) => Ok(self.code_for(a.code_hash, address)?.original_bytes()),
        }
    }

    fn code_for(&self, code_hash: B256, owner: Address) -> Result<Bytecode, ProofDbError> {
        if code_hash == KECCAK_EMPTY || code_hash.is_zero() {
            return Ok(Bytecode::default());
        }
        if let Some(c) = self.cache.lock().unwrap().code.get(&code_hash) {
            return Ok(c.clone());
        }
        let raw = self.rpc.get_code(owner, self.block)?;
        if keccak256(&raw) != code_hash {
            return Err(ProofDbError::CodeHashMismatch { address: owner, expected: code_hash });
        }
        // `new_raw` panics on malformed EIP-7702 designators; with panic=abort that would
        // take the whole service down, so decode checked.
        let code = Bytecode::new_raw_checked(raw).map_err(|_| {
            ProofDbError::CodeHashMismatch { address: owner, expected: code_hash }
        })?;
        self.cache.lock().unwrap().code.insert(code_hash, code.clone());
        Ok(code)
    }
}

impl<R: ExecRpc> DatabaseRef for ProofDb<R> {
    type Error = ProofDbError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        Ok(self.account(address)?.map(|a| {
            // Code is loaded lazily through `code_by_hash_ref`.
            let mut info = AccountInfo::default().with_code_hash(a.code_hash);
            info.balance = a.balance;
            info.nonce = a.nonce;
            info.code = None;
            info
        }))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        if code_hash == KECCAK_EMPTY || code_hash.is_zero() {
            return Ok(Bytecode::default());
        }
        let owner = self
            .cache
            .lock()
            .unwrap()
            .code_owner
            .get(&code_hash)
            .copied()
            .ok_or(ProofDbError::UnknownCodeHash(code_hash))?;
        self.code_for(code_hash, owner)
    }

    fn storage_ref(&self, address: Address, index: U256) -> Result<U256, Self::Error> {
        self.storage(address, index)
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        self.history_block_hash(number)
    }
}
