//! The TEE service (spec §0, §6, §7). It hosts the verifier and exposes only:
//!
//! - `GET /status`: finalized head, sync state, `policy_hash`, `imageId`, own registry status;
//! - `GET /attestation?nonce=` (and `&fresh_quote=` on any route);
//! - whatever routes a [`KeyReleaseModule`] adds: none by default, or those of
//!   [`key_release::KeyRelease`] (`/key/identity`, `/key/package`, `/key/release`).
//!
//! There is deliberately **no public evaluate endpoint**: `evaluate_condition` is an
//! in-process interface for the key-release module, which owns its own request types.
//!
//! Every response is a signed envelope (`tee-envelope`), and every route except
//! `/status` returns an enveloped `503` unless the image self-check has found this
//! image acceptable at a recent finalized head.

pub mod chain;
pub mod key_release;
pub mod selfcheck;

use std::sync::Arc;

use alloy_primitives::{Address, B256, FixedBytes};
use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tee_attest::Platform;
use tee_envelope::payload::codes;
use tee_envelope::server::{EnvelopeRouter, EnvelopeState, Enveloped, error};
use tee_envelope::{AttestationPayload, StatusPayload};
use tee_evaluator::{ConditionSpec, Evaluator, ImageGate, ImageStatus, Outcome, Step, UnavailableReason};
use tee_header::{BlockSel, VerifiedExecHeader};
use tee_proofdb::ExecRpc;

pub use chain::{Chain, ChainSnapshot, HeaderChain, SyncingChain};

/// The in-process verifier interface handed to the key-release module.
pub trait Verifier: Send + Sync {
    /// Spec §5.6. Blocking: call it from `spawn_blocking`.
    fn evaluate_condition(&self, spec: &ConditionSpec, steps: &[Step], block: BlockSel) -> Outcome;
    /// `ImageRegistry.isAcceptable(image_id)` at a verified block. Blocking.
    fn image_acceptable(
        &self,
        image_id: B256,
        block: BlockSel,
    ) -> Result<(bool, VerifiedExecHeader), UnavailableReason>;
}

impl<R: ExecRpc + Clone + Send + Sync + 'static> Verifier for Evaluator<R> {
    fn evaluate_condition(&self, spec: &ConditionSpec, steps: &[Step], block: BlockSel) -> Outcome {
        Evaluator::evaluate_condition(self, spec, steps, block)
    }

    fn image_acceptable(
        &self,
        image_id: B256,
        block: BlockSel,
    ) -> Result<(bool, VerifiedExecHeader), UnavailableReason> {
        Evaluator::image_acceptable(self, image_id, block)
    }
}

/// Shared service state.
pub struct App {
    pub verifier: Arc<dyn Verifier>,
    pub chain: Arc<dyn Chain>,
    pub gate: Arc<ImageGate>,
    pub image_id: B256,
    pub platform: Platform,
    pub signer: Address,
    pub chain_id: u64,
    pub policy_hash: B256,
    pub source_commit: FixedBytes<20>,
}

/// Extension point for the (separately specified) key-release module. Its routes are
/// enveloped and gated exactly like the verifier's own.
pub trait KeyReleaseModule: Send + Sync {
    fn routes(&self, _app: Arc<App>) -> EnvelopeRouter {
        EnvelopeRouter::new()
    }
}

/// The default: no key-release routes.
pub struct NoKeyRelease;

impl KeyReleaseModule for NoKeyRelease {}

/// `GIT_COMMIT` passed explicitly at build time (spec §9); zero when absent.
pub fn source_commit() -> FixedBytes<20> {
    option_env!("GIT_COMMIT").and_then(|s| s.parse().ok()).unwrap_or_default()
}

pub fn router(app: Arc<App>, envelope: Arc<EnvelopeState>, krm: &dyn KeyReleaseModule) -> Router {
    let gate_state = app.clone();
    EnvelopeRouter::new()
        .route("/status", get(status).with_state(app.clone()))
        .route("/attestation", get(attestation).with_state(app.clone()))
        .merge(krm.routes(app))
        .map_inner(|r| r.layer(middleware::from_fn_with_state(gate_state, gate_mw)))
        .into_router(envelope)
}

/// Availability gate (spec §6): everything but `/status` is `503` unless the image is
/// currently acceptable. Runs inside the envelope middleware.
async fn gate_mw(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    if req.uri().path() == "/status" {
        return next.run(req).await;
    }
    match app.gate.get() {
        ImageStatus::Acceptable => next.run(req).await,
        ImageStatus::NotAcceptable => {
            error(StatusCode::SERVICE_UNAVAILABLE, codes::IMAGE_REVOKED, "this image is not acceptable in the ImageRegistry")
                .into_response()
        }
        ImageStatus::Unknown => error(
            StatusCode::SERVICE_UNAVAILABLE,
            if app.chain.snapshot().is_none() { codes::NOT_SYNCED } else { codes::IMAGE_UNVERIFIED },
            "the image registry status has not been verified at a recent finalized head",
        )
        .into_response(),
    }
}

async fn status(State(app): State<Arc<App>>) -> Enveloped<StatusPayload> {
    let snap = app.chain.snapshot();
    let gate = app.gate.get();
    let p = StatusPayload {
        chainId: app.chain_id,
        policyHash: app.policy_hash,
        imageId: app.image_id,
        platform: app.platform as u8,
        imageStatus: gate as u8,
        syncState: snap.is_some() as u8,
        finalizedSlot: snap.as_ref().map_or(0, |s| s.finalized_slot),
        finalizedBeaconRoot: snap.as_ref().map_or(B256::ZERO, |s| s.finalized_beacon_root),
        finalizedBlock: snap.as_ref().map_or(0, |s| s.exec.number),
        finalizedBlockHash: snap.as_ref().map_or(B256::ZERO, |s| s.exec.hash),
        finalizedStateRoot: snap.as_ref().map_or(B256::ZERO, |s| s.exec.state_root),
        version: env!("CARGO_PKG_VERSION").into(),
        sourceCommit: app.source_commit,
    };
    let code = if snap.is_some() && gate == ImageStatus::Acceptable {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Enveloped::with_status(code, p)
}

async fn attestation(State(app): State<Arc<App>>) -> Enveloped<AttestationPayload> {
    Enveloped::ok(AttestationPayload {
        signer: app.signer,
        policyHash: app.policy_hash,
        imageId: app.image_id,
        platform: app.platform as u8,
    })
}
