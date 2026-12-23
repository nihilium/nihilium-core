//! A malicious execution RPC: wraps a real one and rewrites its answers. Every
//! tampering mode must end in `Unavailable`, never in `Holds`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rpc_types_eth::EIP1186AccountProofResponse;
use tee_proofdb::{ExecRpc, HttpRpc, RpcError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tamper {
    /// Add 1 to every returned storage value (keeps the honest proof).
    StorageValue,
    /// Claim every storage slot is zero.
    StorageZero,
    /// Change the claimed account nonce.
    AccountNonce,
    /// Claim a different storage root for the account.
    StorageRoot,
    /// Flip a byte in the last account-proof node.
    AccountProofNode,
    /// Return different code than the proven code hash.
    Code,
    /// Pretend the account does not exist (empty proof).
    DropAccount,
    /// Fail every request.
    Down,
}

#[derive(Clone)]
pub struct TamperingRpc {
    inner: Arc<HttpRpc>,
    mode: Tamper,
    /// Only start lying after `arm()`: lets setup reads through honestly.
    armed: Arc<AtomicBool>,
}

impl TamperingRpc {
    pub fn new(inner: Arc<HttpRpc>, mode: Tamper) -> Self {
        Self { inner, mode, armed: Arc::new(AtomicBool::new(false)) }
    }

    pub fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn on(&self) -> bool {
        self.armed.load(Ordering::SeqCst)
    }
}

impl ExecRpc for TamperingRpc {
    fn get_proof(
        &self,
        address: Address,
        slots: &[B256],
        block: u64,
    ) -> Result<EIP1186AccountProofResponse, RpcError> {
        if self.on() && self.mode == Tamper::Down {
            return Err(RpcError::Transport("down".into()));
        }
        let mut r = self.inner.get_proof(address, slots, block)?;
        if !self.on() {
            return Ok(r);
        }
        match self.mode {
            Tamper::StorageValue => {
                for p in &mut r.storage_proof {
                    p.value += U256::from(1);
                }
            }
            Tamper::StorageZero => {
                for p in &mut r.storage_proof {
                    p.value = U256::ZERO;
                }
            }
            Tamper::AccountNonce => r.nonce += 1,
            Tamper::StorageRoot => r.storage_hash = B256::repeat_byte(0x42),
            Tamper::AccountProofNode => {
                if let Some(last) = r.account_proof.last_mut() {
                    let mut v = last.to_vec();
                    let i = v.len() / 2;
                    v[i] ^= 0x01;
                    *last = v.into();
                }
            }
            Tamper::DropAccount => r.account_proof.clear(),
            Tamper::Code | Tamper::Down => {}
        }
        Ok(r)
    }

    fn get_code(&self, address: Address, block: u64) -> Result<Bytes, RpcError> {
        if self.on() && self.mode == Tamper::Down {
            return Err(RpcError::Transport("down".into()));
        }
        let c = self.inner.get_code(address, block)?;
        if self.on() && self.mode == Tamper::Code {
            let mut v = c.to_vec();
            v.push(0x00);
            return Ok(v.into());
        }
        Ok(c)
    }

    fn get_header_by_number(&self, number: u64) -> Result<Option<Header>, RpcError> {
        self.inner.get_header_by_number(number)
    }

    fn get_header_by_hash(&self, hash: B256) -> Result<Option<Header>, RpcError> {
        self.inner.get_header_by_hash(hash)
    }
}
