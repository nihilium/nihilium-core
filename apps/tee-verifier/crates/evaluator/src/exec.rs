//! One read-only EVM call against a [`ProofDb`], with the environment taken only from
//! the verified header and the policy (spec §5.5 item 1).

use alloy_primitives::{Address, Bytes, TxKind, U256};
use revm::context::{BlockEnv, CfgEnv, TxEnv};
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::context_interface::result::{EVMError, ExecutionResult, Output};
use revm::primitives::eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_PRAGUE;
use revm::primitives::hardfork::SpecId;
use revm::{Context, ExecuteEvm, InspectEvm, MainBuilder, MainContext};
use tee_header::VerifiedExecHeader;
use tee_policy::{ExecFork, PolicyConfig};
use tee_proofdb::{ExecRpc, ProofDb, ProofDbError};

use crate::inspector::TouchRecorder;
use crate::types::UnavailableReason;

pub(crate) enum CallResult {
    Success(Bytes),
    Revert(Bytes),
    Halt(String),
}

pub(crate) fn spec_for(fork: ExecFork) -> SpecId {
    match fork {
        ExecFork::Cancun => SpecId::CANCUN,
        ExecFork::Prague => SpecId::PRAGUE,
        ExecFork::Osaka => SpecId::OSAKA,
        ExecFork::Amsterdam => SpecId::AMSTERDAM,
    }
}

pub(crate) fn unavailable_from_db(e: ProofDbError) -> UnavailableReason {
    match e {
        ProofDbError::Rpc(s) => UnavailableReason::Rpc(s),
        ProofDbError::BlockTooOld(n) => UnavailableReason::TooOld(n),
        other => UnavailableReason::Proof(other.to_string()),
    }
}

/// Everything needed to run calls at one verified block.
pub(crate) struct Env<'a, R> {
    pub db: &'a ProofDb<R>,
    block: BlockEnv,
    cfg: CfgEnv,
    gas_cap: u64,
    chain_id: u64,
}

impl<'a, R: ExecRpc> Env<'a, R> {
    pub fn new(
        db: &'a ProofDb<R>,
        header: &VerifiedExecHeader,
        policy: &PolicyConfig,
        spec: SpecId,
    ) -> Self {
        let block = BlockEnv {
            number: U256::from(header.number),
            beneficiary: header.coinbase,
            timestamp: U256::from(header.timestamp),
            gas_limit: header.gas_limit,
            basefee: u64::try_from(header.base_fee).unwrap_or(u64::MAX),
            difficulty: U256::ZERO,
            prevrandao: Some(header.prev_randao),
            // Only there to satisfy Cancun+ header validation; the blob opcodes that
            // would read it are refused by the inspector.
            blob_excess_gas_and_price: Some(BlobExcessGasAndPrice::new(
                header.excess_blob_gas.unwrap_or_default(),
                BLOB_BASE_FEE_UPDATE_FRACTION_PRAGUE,
            )),
            slot_num: header.slot_number.unwrap_or_default(),
        };
        let mut cfg = CfgEnv::new_with_spec(spec);
        cfg.chain_id = policy.chain_id;
        // A read-only call from address(0) with gas price 0: no nonce, balance or
        // base-fee checks, like eth_call.
        cfg.disable_nonce_check = true;
        cfg.disable_balance_check = true;
        cfg.disable_base_fee = true;
        cfg.disable_block_gas_limit = true;
        Self { db, block, cfg, gas_cap: policy.gas_cap_per_call, chain_id: policy.chain_id }
    }

    fn tx(&self, to: Address, data: Bytes) -> TxEnv {
        TxEnv {
            caller: Address::ZERO,
            gas_limit: self.gas_cap,
            gas_price: 0,
            kind: TxKind::Call(to),
            value: U256::ZERO,
            data,
            nonce: 0,
            chain_id: Some(self.chain_id),
            ..Default::default()
        }
    }

    fn map(
        r: Result<ExecutionResult, EVMError<ProofDbError>>,
    ) -> Result<CallResult, UnavailableReason> {
        match r {
            Ok(ExecutionResult::Success { output: Output::Call(b), .. }) => Ok(CallResult::Success(b)),
            Ok(ExecutionResult::Success { .. }) => {
                Err(UnavailableReason::Internal("unexpected create output".into()))
            }
            Ok(ExecutionResult::Revert { output, .. }) => Ok(CallResult::Revert(output)),
            Ok(ExecutionResult::Halt { reason, .. }) => Ok(CallResult::Halt(format!("{reason:?}"))),
            // Database errors mean "could not read verified state": never DoesNotHold.
            Err(EVMError::Database(e)) => Err(unavailable_from_db(e)),
            Err(e) => Err(UnavailableReason::Internal(e.to_string())),
        }
    }

    /// Plain call (registry queries, `hashProvingState`).
    pub fn call(&self, to: Address, data: Bytes) -> Result<CallResult, UnavailableReason> {
        let mut evm = Context::mainnet()
            .with_ref_db(self.db)
            .with_block(self.block.clone())
            .with_cfg(self.cfg.clone())
            .build_mainnet();
        Self::map(evm.transact_one(self.tx(to, data)))
    }

    /// Call with a [`TouchRecorder`] attached (condition steps).
    pub fn call_recorded(
        &self,
        to: Address,
        data: Bytes,
        rec: &mut TouchRecorder,
    ) -> Result<CallResult, UnavailableReason> {
        let mut evm = Context::mainnet()
            .with_ref_db(self.db)
            .with_block(self.block.clone())
            .with_cfg(self.cfg.clone())
            .build_mainnet_with_inspector(rec);
        Self::map(evm.inspect_one_tx(self.tx(to, data)))
    }
}
