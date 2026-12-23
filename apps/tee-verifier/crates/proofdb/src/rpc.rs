//! Untrusted execution-layer JSON-RPC.
//!
//! Nothing returned from here is believed until it is checked against a verified
//! root: accounts and storage against `state_root` via MPT proofs, code against the
//! proven `code_hash`, headers against a trusted block hash.

use std::sync::Arc;
use std::time::Duration;

use alloy_consensus::Header;
use alloy_primitives::{Address, B256, Bytes};
use alloy_rpc_types_eth::EIP1186AccountProofResponse;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("transport: {0}")]
    Transport(String),
    #[error("json-rpc error {code}: {message}")]
    JsonRpc { code: i64, message: String },
    #[error("malformed response: {0}")]
    Malformed(String),
}

/// The calls the verifier makes against an execution node. Synchronous on purpose:
/// revm's database interface is synchronous, and evaluations run on blocking threads.
pub trait ExecRpc: Send + Sync {
    fn get_proof(
        &self,
        address: Address,
        slots: &[B256],
        block: u64,
    ) -> Result<EIP1186AccountProofResponse, RpcError>;
    fn get_code(&self, address: Address, block: u64) -> Result<Bytes, RpcError>;
    fn get_header_by_number(&self, number: u64) -> Result<Option<Header>, RpcError>;
    fn get_header_by_hash(&self, hash: B256) -> Result<Option<Header>, RpcError>;
}

impl<T: ExecRpc + ?Sized> ExecRpc for Arc<T> {
    fn get_proof(
        &self,
        address: Address,
        slots: &[B256],
        block: u64,
    ) -> Result<EIP1186AccountProofResponse, RpcError> {
        (**self).get_proof(address, slots, block)
    }
    fn get_code(&self, address: Address, block: u64) -> Result<Bytes, RpcError> {
        (**self).get_code(address, block)
    }
    fn get_header_by_number(&self, number: u64) -> Result<Option<Header>, RpcError> {
        (**self).get_header_by_number(number)
    }
    fn get_header_by_hash(&self, hash: B256) -> Result<Option<Header>, RpcError> {
        (**self).get_header_by_hash(hash)
    }
}

/// JSON-RPC over HTTP(S). HTTPS uses rustls with the `ring` provider and the Mozilla
/// roots from the pinned `webpki-roots` crate (the TLS trust anchors are part of the
/// policy, spec §4). TLS here is transport hygiene only: authenticity of every value
/// comes from proofs.
pub struct HttpRpc {
    url: String,
    agent: ureq::Agent,
}

impl HttpRpc {
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into(), agent: http_agent(Duration::from_secs(30)) }
    }

    /// JSON-RPC call with bounded retry on transport errors (rate limits, 5xx,
    /// timeouts). Retries only affect liveness: every answer is still verified.
    pub fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, RpcError> {
        let mut delay = Duration::from_millis(250);
        let mut attempt = 0;
        loop {
            match self.call_once(method, params.clone()) {
                Err(RpcError::Transport(e)) if attempt < 5 => {
                    tracing::debug!(method, attempt, error = %e, "rpc transport error, retrying");
                    std::thread::sleep(delay);
                    delay *= 2;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    fn call_once<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, RpcError> {
        #[derive(Deserialize)]
        struct ErrObj {
            code: i64,
            message: String,
        }
        #[derive(Deserialize)]
        struct Resp {
            result: Option<Value>,
            error: Option<ErrObj>,
        }
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let resp: Resp = self
            .agent
            .post(&self.url)
            .send_json(&body)
            .map_err(|e| RpcError::Transport(e.to_string()))?
            .body_mut()
            .read_json()
            .map_err(|e| RpcError::Malformed(e.to_string()))?;
        if let Some(e) = resp.error {
            return Err(RpcError::JsonRpc { code: e.code, message: e.message });
        }
        serde_json::from_value(resp.result.unwrap_or(Value::Null))
            .map_err(|e| RpcError::Malformed(format!("{method}: {e}")))
    }
}

/// A ureq agent whose HTTPS uses rustls + ring + webpki-roots only.
///
/// `ring` is used instead of `aws-lc-rs` because it is the smaller C/asm surface to
/// keep reproducible (spec §9). rustls deprecates ring's default provider only for
/// lacking post-quantum key exchange, which does not matter for these connections:
/// they carry no secrets, and authenticity comes from proofs and signatures.
pub fn http_agent(timeout: Duration) -> ureq::Agent {
    http_agent_with(timeout, true)
}

/// As [`http_agent`]; with `status_as_error = false` non-2xx responses are returned
/// rather than turned into errors (for reading enveloped error bodies).
#[allow(deprecated)]
pub fn http_agent_with(timeout: Duration, status_as_error: bool) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .tls_config(tls)
        .http_status_as_error(status_as_error)
        .build()
        .new_agent()
}

fn hex_block(n: u64) -> String {
    format!("0x{n:x}")
}

impl ExecRpc for HttpRpc {
    fn get_proof(
        &self,
        address: Address,
        slots: &[B256],
        block: u64,
    ) -> Result<EIP1186AccountProofResponse, RpcError> {
        self.call("eth_getProof", json!([address, slots, hex_block(block)]))
    }

    fn get_code(&self, address: Address, block: u64) -> Result<Bytes, RpcError> {
        self.call("eth_getCode", json!([address, hex_block(block)]))
    }

    fn get_header_by_number(&self, number: u64) -> Result<Option<Header>, RpcError> {
        let h: Option<alloy_rpc_types_eth::Header> =
            self.call("eth_getBlockByNumber", json!([hex_block(number), false]))?;
        Ok(h.map(|h| h.inner))
    }

    fn get_header_by_hash(&self, hash: B256) -> Result<Option<Header>, RpcError> {
        let h: Option<alloy_rpc_types_eth::Header> =
            self.call("eth_getBlockByHash", json!([hash, false]))?;
        Ok(h.map(|h| h.inner))
    }
}
