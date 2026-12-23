//! The envelope middleware cannot be bypassed: every response, including router-level
//! errors and misbehaving handlers, is a verifiable signed envelope.
#![cfg(feature = "server")]

use std::sync::Arc;

use alloy_primitives::{B256, keccak256};
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Query};
use axum::http::{Request, StatusCode};
use axum::routing::{get, post};
use tee_attest::image::measurements;
use tee_attest::mock::MockAttester;
use tee_attest::report_data;
use tee_envelope::payload::codes;
use tee_envelope::server::{EnvelopeConfig, EnvelopeRouter, EnvelopeState, Enveloped, RequestContext};
use tee_envelope::{AttestationPayload, EnvelopeSigner, ErrorPayload, SignedEnvelope, verify};
use tower::ServiceExt;

const CHAIN: u64 = 31337;
const ANCHOR: u64 = 4242;

fn policy() -> B256 {
    B256::repeat_byte(0x42)
}

fn state(cfg: EnvelopeConfig) -> Arc<EnvelopeState> {
    let signer = EnvelopeSigner::from_secret(&[3u8; 32], CHAIN, policy()).unwrap();
    Arc::new(EnvelopeState::new(signer, Arc::new(MockAttester::default()), Arc::new(|| ANCHOR), cfg).unwrap())
}

#[derive(serde::Deserialize)]
struct Need {
    #[allow(dead_code)]
    x: u64,
}

fn app(st: Arc<EnvelopeState>) -> axum::Router {
    let signer = st.signer().address();
    EnvelopeRouter::new()
        .route(
            "/ok",
            get(move || async move {
                Enveloped::ok(AttestationPayload { signer, policyHash: policy(), imageId: B256::ZERO, platform: 255 })
            }),
        )
        .route(
            "/echo",
            post(|Extension(ctx): Extension<RequestContext>, body: String| async move {
                Enveloped::ok(ErrorPayload { status: 200, code: format!("{}", ctx.request_hash), message: body })
            }),
        )
        .route("/needs-query", get(|Query(_): Query<Need>| async { Enveloped::ok(ErrorPayload { status: 200, code: String::new(), message: String::new() }) }))
        .route("/plain", get(|| async { "unenveloped secret" }))
        .route("/plain-err", get(|| async { (StatusCode::IM_A_TEAPOT, "teapot") }))
        .into_router(st)
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, SignedEnvelope) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    assert_eq!(resp.headers()["content-type"], "application/json");
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let env: SignedEnvelope = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("not an envelope ({e}): {}", String::from_utf8_lossy(&bytes)));
    (status, env)
}

fn get_req(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

fn verified_error(env: &SignedEnvelope) -> ErrorPayload {
    verify(env, CHAIN, policy()).unwrap().decode::<ErrorPayload>().unwrap()
}

#[tokio::test]
async fn enveloped_success_round_trip() {
    let st = state(EnvelopeConfig::default());
    let signer = st.signer().address();
    let app = app(st);
    let nonce = B256::repeat_byte(0xab);
    let (status, env) = call(&app, get_req(&format!("/ok?nonce={nonce}"))).await;
    assert_eq!(status, StatusCode::OK);
    let v = verify(&env, CHAIN, policy()).unwrap();
    assert_eq!(v.signer, signer);
    v.check_request(B256::ZERO, nonce).unwrap();
    assert_eq!(v.anchor_block, ANCHOR);
    assert_eq!(v.decode::<AttestationPayload>().unwrap().signer, signer);
    // Boot attestation binds signer + policy, with a zero suffix.
    assert_eq!(env.attestation.report_data_nonce, B256::ZERO);
    let (_, report) = measurements(&env.attestation.to_bundle()).unwrap();
    assert_eq!(report.report_data, report_data::boot(signer, policy()));
}

#[tokio::test]
async fn request_body_and_header_nonce_are_bound() {
    let app = app(state(EnvelopeConfig::default()));
    let nonce = B256::repeat_byte(7);
    let req = Request::post("/echo").header("x-cpv2-nonce", nonce.to_string()).body(Body::from("hello")).unwrap();
    let (status, env) = call(&app, req).await;
    assert_eq!(status, StatusCode::OK);
    let v = verify(&env, CHAIN, policy()).unwrap();
    v.check_request(keccak256("hello"), nonce).unwrap();
    let p = v.decode::<ErrorPayload>().unwrap();
    assert_eq!(p.message, "hello");
    assert_eq!(p.code, keccak256("hello").to_string());
}

#[tokio::test]
async fn nothing_bypasses_the_envelope() {
    let app = app(state(EnvelopeConfig { max_body_bytes: 16, ..Default::default() }));
    let cases: Vec<(Request<Body>, StatusCode, &str)> = vec![
        (get_req("/nope"), StatusCode::NOT_FOUND, codes::NOT_FOUND),
        (Request::delete("/ok").body(Body::empty()).unwrap(), StatusCode::METHOD_NOT_ALLOWED, codes::METHOD_NOT_ALLOWED),
        (get_req("/needs-query?y=1"), StatusCode::BAD_REQUEST, codes::BAD_REQUEST),
        (get_req("/plain"), StatusCode::INTERNAL_SERVER_ERROR, codes::UNENVELOPED),
        (get_req("/plain-err"), StatusCode::IM_A_TEAPOT, codes::BAD_REQUEST),
        (get_req("/ok?nonce=zz"), StatusCode::BAD_REQUEST, codes::BAD_NONCE),
        (get_req(&format!("/ok?nonce={0}&nonce={0}", B256::ZERO)), StatusCode::BAD_REQUEST, codes::BAD_NONCE),
        (get_req(&format!("/ok?fresh_quote={}", B256::ZERO)), StatusCode::BAD_REQUEST, codes::BAD_NONCE),
        (
            Request::post("/echo").body(Body::from(vec![b'a'; 17])).unwrap(),
            StatusCode::PAYLOAD_TOO_LARGE,
            codes::PAYLOAD_TOO_LARGE,
        ),
    ];
    for (req, want_status, want_code) in cases {
        let uri = req.uri().clone();
        let (status, env) = call(&app, req).await;
        assert_eq!(status, want_status, "{uri}");
        let e = verified_error(&env);
        assert_eq!(e.code, want_code, "{uri}");
        assert_eq!(e.status, want_status.as_u16(), "{uri}");
        assert!(!e.message.contains("unenveloped secret"));
    }
}

#[tokio::test]
async fn fresh_quote_binds_nonce_and_digest_and_is_rate_limited() {
    let st = state(EnvelopeConfig { fresh_quote_burst: 2, fresh_quote_per_minute: 0, ..Default::default() });
    let signer = st.signer().address();
    let app = app(st);
    let fq = B256::repeat_byte(0x5a);
    for _ in 0..2 {
        let (status, env) = call(&app, get_req(&format!("/ok?fresh_quote={fq}"))).await;
        assert_eq!(status, StatusCode::OK);
        let v = verify(&env, CHAIN, policy()).unwrap();
        assert_eq!(env.attestation.report_data_nonce, fq);
        let (_, report) = measurements(&env.attestation.to_bundle()).unwrap();
        assert_eq!(report.report_data, report_data::fresh(signer, policy(), fq, v.digest));
    }
    let (status, env) = call(&app, get_req(&format!("/ok?fresh_quote={fq}"))).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(verified_error(&env).code, codes::RATE_LIMITED);
    assert_eq!(env.attestation.report_data_nonce, B256::ZERO);
}
