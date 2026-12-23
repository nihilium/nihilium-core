//! `ImageRegistry.isAcceptable` at the finalized head, through the client's own RPC
//! (spec §10 step 3). A client with its own light client can implement [`Registry`]
//! on top of it instead.

use alloy_primitives::{Address, B256, Bytes, U64};
use alloy_sol_types::{SolCall, SolValue};
use serde_json::{Value, json};
use tee_abi::IImageRegistry;
use tee_proofdb::HttpRpc;

pub trait Registry: Send + Sync {
    fn finalized_block(&self) -> Result<u64, String>;
    fn is_acceptable(&self, registry: Address, image_id: B256, block: u64) -> Result<bool, String>;
}

/// Trusted-RPC implementation (the client trusts its own RPC choice).
pub struct RpcRegistry {
    rpc: HttpRpc,
}

impl RpcRegistry {
    pub fn new(url: impl Into<String>) -> Self {
        Self { rpc: HttpRpc::new(url) }
    }
}

impl Registry for RpcRegistry {
    fn finalized_block(&self) -> Result<u64, String> {
        let b: Value = self.rpc.call("eth_getBlockByNumber", json!(["finalized", false])).map_err(|e| e.to_string())?;
        let n: U64 = serde_json::from_value(b["number"].clone()).map_err(|e| format!("finalized block: {e}"))?;
        Ok(n.to())
    }

    fn is_acceptable(&self, registry: Address, image_id: B256, block: u64) -> Result<bool, String> {
        if registry.is_zero() {
            return Err("no ImageRegistry configured".into());
        }
        let data = IImageRegistry::isAcceptableCall { imageId: image_id }.abi_encode();
        let out: Bytes = self
            .rpc
            .call("eth_call", json!([{ "to": registry, "data": Bytes::from(data) }, U64::from(block)]))
            .map_err(|e| e.to_string())?;
        if out.is_empty() {
            return Err(format!("no ImageRegistry code at {registry} in block {block}"));
        }
        bool::abi_decode(&out).map_err(|e| format!("isAcceptable: {e}"))
    }
}
