//! Client-side verification of tee-service responses (spec §10).
//!
//! For each response, [`ClientVerifier::check`]:
//!
//! 1. verifies the EIP-712 envelope signature against the client's own `chain_id` and
//!    `policy_hash`, plus the request hash and nonce it chose;
//! 2. parses the quote, replays RTMR3 and recomputes `imageId` (§8.1); rejects debug TDs;
//! 3. checks that `report_data` binds `signer` and `policy_hash`, and for a fresh quote
//!    `keccak256(nonce || envelope_digest)`;
//! 4. verifies the quote with DCAP (`dcap-qvl`) against current collateral and the
//!    accepted TCB set (default `UpToDate`), unless this `(signer, imageId)` was already
//!    verified and no fresh quote was asked for;
//! 5. checks `ImageRegistry.isAcceptable(imageId)` at the finalized head through the
//!    client's own RPC, and that `anchor_block` is recent relative to that head.
//!
//! The caller then decodes `Accepted::verified` with `Verified::decode::<P>()`: the
//! JSON `payload` field is never used.

pub mod dcap;
pub mod registry;

use std::collections::HashSet;
use std::sync::Mutex;

use alloy_primitives::{Address, B256};
use tee_attest::image::measurements;
use tee_attest::quote::TdReport;
use tee_attest::{Platform, QuoteBundle, report_data};
use tee_envelope::{EnvelopeError, SignedEnvelope, Verified, verify};
use tee_policy::PolicyConfig;

pub use dcap::{CollateralSource, Dcap, QuoteCheck, QuoteVerdict};
pub use registry::{Registry, RpcRegistry};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("envelope: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("attestation: {0}")]
    Attestation(String),
    #[error("mock platform not allowed")]
    MockNotAllowed,
    #[error("debug TD")]
    DebugTd,
    #[error("report_data does not bind this signer and policy")]
    Binding,
    #[error("report_data fresh-quote suffix mismatch")]
    FreshBinding,
    #[error("expected a fresh quote for nonce {0}")]
    FreshMissing(B256),
    #[error("quote verification: {0}")]
    Quote(String),
    #[error("TCB status {0} not accepted")]
    Tcb(String),
    #[error("DCAP report differs from the parsed quote")]
    ReportMismatch,
    #[error("registry: {0}")]
    Registry(String),
    #[error("image {0} is not acceptable in the ImageRegistry")]
    NotAcceptable(B256),
}

/// What the client pins (from the policy it expects the service to run).
#[derive(Debug, Clone)]
pub struct ClientPolicy {
    pub chain_id: u64,
    pub policy_hash: B256,
    pub image_registry: Address,
    /// TCB statuses accepted from DCAP. Default: `["UpToDate"]`.
    pub accepted_tcb: Vec<String>,
    /// Accept `Platform::Mock` (tests and dev only).
    pub allow_mock: bool,
    /// `anchor_block` must be ≥ the client's finalized head minus this many blocks.
    pub max_anchor_lag: u64,
}

impl ClientPolicy {
    pub fn from_policy(p: &PolicyConfig) -> Self {
        Self {
            chain_id: p.chain_id,
            policy_hash: p.policy_hash(),
            image_registry: p.image_registry,
            accepted_tcb: vec!["UpToDate".into()],
            allow_mock: false,
            // ~2 epochs; both sides follow finality, so they should be within one.
            max_anchor_lag: 64,
        }
    }
}

/// What this request expects back.
#[derive(Debug, Clone, Copy, Default)]
pub struct Expect {
    pub request_hash: B256,
    pub nonce: B256,
    /// Set when the request carried `fresh_quote=<nonce>`.
    pub fresh_quote: Option<B256>,
}

/// A response that passed every check.
#[derive(Debug, Clone)]
pub struct Accepted {
    pub verified: Verified,
    pub image_id: B256,
    pub platform: Platform,
    /// DCAP TCB status; `None` when the quote check was skipped (cached) or Mock.
    pub tcb_status: Option<String>,
    /// The finalized block at which the registry was read.
    pub registry_block: u64,
}

pub struct ClientVerifier {
    policy: ClientPolicy,
    quotes: Box<dyn QuoteCheck>,
    registry: Box<dyn Registry>,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
    verified: Mutex<HashSet<(Address, B256)>>,
}

fn system_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl ClientVerifier {
    pub fn new(policy: ClientPolicy, quotes: Box<dyn QuoteCheck>, registry: Box<dyn Registry>) -> Self {
        Self { policy, quotes, registry, now: Box::new(system_now), verified: Mutex::new(HashSet::new()) }
    }

    /// Override the clock used for DCAP collateral validity (tests).
    pub fn with_clock(mut self, now: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        self.now = Box::new(now);
        self
    }

    pub fn policy(&self) -> &ClientPolicy {
        &self.policy
    }

    pub fn check(&self, env: &SignedEnvelope, expect: &Expect) -> Result<Accepted, ClientError> {
        let p = &self.policy;

        // 1. Envelope.
        let v = verify(env, p.chain_id, p.policy_hash)?;
        v.check_request(expect.request_hash, expect.nonce)?;

        // 2. Measurements and imageId.
        let bundle: QuoteBundle = env.attestation.to_bundle();
        if bundle.platform == Platform::Mock && !p.allow_mock {
            return Err(ClientError::MockNotAllowed);
        }
        let (m, report) = measurements(&bundle).map_err(|e| ClientError::Attestation(e.to_string()))?;
        if report.is_debug() {
            return Err(ClientError::DebugTd);
        }
        let image_id = m.image_id(p.policy_hash);

        // 3. report_data binding.
        check_binding(&report, env, &v, expect, p.policy_hash)?;

        // 4. Quote authenticity.
        let key = (env.signer, image_id);
        let cached = self.verified.lock().unwrap_or_else(|e| e.into_inner()).contains(&key);
        let mut tcb_status = None;
        if bundle.platform == Platform::Tdx && (!cached || expect.fresh_quote.is_some()) {
            let verdict = self.quotes.check(&bundle, (self.now)())?;
            if !p.accepted_tcb.contains(&verdict.tcb_status) {
                return Err(ClientError::Tcb(verdict.tcb_status));
            }
            if verdict.report_data != report.report_data
                || verdict.mrtd != report.mrtd
                || verdict.rtmr != report.rtmr
                || verdict.td_attributes != report.td_attributes
            {
                return Err(ClientError::ReportMismatch);
            }
            tcb_status = Some(verdict.tcb_status);
        }

        // 5. Registry and freshness, always.
        let head = self.registry.finalized_block().map_err(ClientError::Registry)?;
        if !self.registry.is_acceptable(p.image_registry, image_id, head).map_err(ClientError::Registry)? {
            return Err(ClientError::NotAcceptable(image_id));
        }
        v.check_anchor(head.saturating_sub(p.max_anchor_lag))?;

        self.verified.lock().unwrap_or_else(|e| e.into_inner()).insert(key);
        Ok(Accepted { verified: v, image_id, platform: bundle.platform, tcb_status, registry_block: head })
    }
}

fn check_binding(
    report: &TdReport,
    env: &SignedEnvelope,
    v: &Verified,
    expect: &Expect,
    policy_hash: B256,
) -> Result<(), ClientError> {
    let rd = &report.report_data;
    if rd[..32] != report_data::binding(env.signer, policy_hash)[..] {
        return Err(ClientError::Binding);
    }
    let rdn = env.attestation.report_data_nonce;
    if let Some(want) = expect.fresh_quote
        && rdn != want
    {
        return Err(ClientError::FreshMissing(want));
    }
    let suffix = if rdn.is_zero() { B256::ZERO } else { report_data::fresh_suffix(rdn, v.digest) };
    if rd[32..] != suffix[..] {
        return Err(ClientError::FreshBinding);
    }
    Ok(())
}
