//! The service's image self-check against a real ImageRegistry on anvil (spec §6, §12):
//! not proposed / timelocked / revoked → enveloped 503 and `Unavailable(ImageRevoked)`;
//! active → 200.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, FixedBytes};
use alloy_sol_types::{SolCall, SolValue, sol};
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::json;
use tee_attest::image::measurements;
use tee_attest::mock::MockAttester;
use tee_envelope::payload::codes;
use tee_envelope::server::{EnvelopeConfig, EnvelopeState};
use tee_envelope::{AttestationPayload, EnvelopeSigner, ErrorPayload, SignedEnvelope, StatusPayload, verify};
use tee_evaluator::{ConditionSpec, DoesNotHold, Evaluator, ImageGate, ImageStatus, Outcome, UnavailableReason, PathProof};
use tee_header::{BlockSel, MockHeaderSource};
use tee_integration_tests::World;
use tee_proofdb::HttpRpc;
use tee_service::selfcheck::{SelfCheck, SelfCheckConfig};
use tee_service::{App, Chain, HeaderChain, NoKeyRelease, Verifier, router};
use tee_client_verifier::{ClientError, ClientPolicy, ClientVerifier, Expect, QuoteCheck, QuoteVerdict, RpcRegistry};
use tower::ServiceExt;

/// The mock platform has no quote signature; DCAP is never reached.
struct NoDcap;

impl QuoteCheck for NoDcap {
    fn check(&self, _: &tee_attest::QuoteBundle, _: u64) -> Result<QuoteVerdict, ClientError> {
        unreachable!("mock quotes are not DCAP-verified")
    }
}

sol! {
    struct Image {
        bytes32 imageId;
        bytes20 sourceCommit;
        bytes32 buildManifestHash;
        bytes32 policyHash;
        uint64 proposedAt;
        uint64 activeFrom;
        uint64 revokedAt;
    }
    interface IImageRegistryAdmin {
        function propose(Image img) external;
        function revoke(bytes32 imageId, string reason) external;
    }
}

const DELAY: u64 = 100;

struct Harness {
    w: World,
    registry: alloy_primitives::Address,
    headers: Arc<MockHeaderSource<Arc<HttpRpc>>>,
    app: Arc<App>,
    router: axum::Router,
    rt: tokio::runtime::Runtime,
    chain_id: u64,
    policy_hash: B256,
}

impl Harness {
    fn new() -> Self {
        let w = World::new();
        let reg = w.deploy("ImageRegistry.sol", "ImageRegistry", (w.from, w.from, DELAY).abi_encode_params());
        let mut policy = w.policy();
        policy.image_registry = reg;
        policy.image_registry_codehash = w.codehash(reg);
        let policy_hash = policy.policy_hash();
        let chain_id = policy.chain_id;

        let headers = MockHeaderSource::new(w.rpc.clone());
        headers.set_finalized(w.latest_header());
        let gate = Arc::new(ImageGate::default());
        let evaluator = Arc::new(Evaluator::new(Arc::new(policy), headers.clone(), w.rpc.clone(), gate.clone()));
        let chain: Arc<dyn Chain> = Arc::new(HeaderChain(headers.clone()));

        let signer = EnvelopeSigner::from_secret(&[5u8; 32], chain_id, policy_hash).unwrap();
        let signer_addr = signer.address();
        let anchor = {
            let c = chain.clone();
            Arc::new(move || c.snapshot().map_or(0, |s| s.exec.number))
        };
        let attester = Arc::new(MockAttester::default());
        let envelope = Arc::new(EnvelopeState::new(signer, attester, anchor, EnvelopeConfig::default()).unwrap());
        let (m, _) = measurements(envelope.boot_bundle()).unwrap();

        let app = Arc::new(App {
            verifier: evaluator,
            chain,
            gate,
            image_id: m.image_id(policy_hash),
            platform: m.platform,
            signer: signer_addr,
            chain_id,
            policy_hash,
            source_commit: FixedBytes::ZERO,
        });
        let router = router(app.clone(), envelope, &NoKeyRelease);
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        Harness { w, registry: reg, headers, app, router, rt, chain_id, policy_hash }
    }

    /// Mine and move the mock finalized head to latest.
    fn finalize(&self) {
        self.w.mine();
        self.headers.set_finalized(self.w.latest_header());
    }

    fn get(&self, uri: &str) -> (StatusCode, SignedEnvelope) {
        self.rt.block_on(async {
            let resp = self.router.clone().oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap())
        })
    }

    fn get_error(&self, uri: &str) -> (StatusCode, ErrorPayload) {
        let (s, env) = self.get(uri);
        (s, verify(&env, self.chain_id, self.policy_hash).unwrap().decode().unwrap())
    }

    fn get_status(&self) -> (StatusCode, StatusPayload) {
        let (s, env) = self.get("/status");
        (s, verify(&env, self.chain_id, self.policy_hash).unwrap().decode().unwrap())
    }

    fn gate_rejects(&self) -> Outcome {
        self.app.verifier.evaluate_condition(
            &ConditionSpec { expected_unseal_root: B256::ZERO, path_proof: PathProof::default(), initiator: self.w.from, required_outputs: vec![] },
            &[],
            BlockSel::Finalized,
        )
    }
}

#[test]
fn self_check_drives_availability() {
    let h = Harness::new();
    let mut check = SelfCheck::new(SelfCheckConfig::default());
    let revoked = Outcome::Unavailable(UnavailableReason::ImageRevoked);

    // Before any check: fail closed.
    let (s, e) = h.get_error("/attestation");
    assert_eq!((s, e.code.as_str()), (StatusCode::SERVICE_UNAVAILABLE, codes::IMAGE_UNVERIFIED));
    let (s, st) = h.get_status();
    assert_eq!((s, st.imageStatus), (StatusCode::SERVICE_UNAVAILABLE, ImageStatus::Unknown as u8));
    assert_eq!(h.gate_rejects(), revoked);

    // Not proposed.
    assert_eq!(check.run_once(&h.app), ImageStatus::NotAcceptable);
    let (s, e) = h.get_error("/attestation");
    assert_eq!((s, e.code.as_str()), (StatusCode::SERVICE_UNAVAILABLE, codes::IMAGE_REVOKED));

    // Proposed but still timelocked.
    let img = Image {
        imageId: h.app.image_id,
        sourceCommit: FixedBytes::ZERO,
        buildManifestHash: B256::repeat_byte(0x3c),
        policyHash: h.policy_hash,
        proposedAt: 0,
        activeFrom: 0,
        revokedAt: 0,
    };
    h.w.send(h.app_registry(), IImageRegistryAdmin::proposeCall { img }.abi_encode());
    h.finalize();
    assert_eq!(check.run_once(&h.app), ImageStatus::NotAcceptable);

    // Timelock elapsed: available.
    let _: serde_json::Value = h.w.rpc.call("evm_increaseTime", json!([DELAY + 1])).unwrap();
    h.finalize();
    assert_eq!(check.run_once(&h.app), ImageStatus::Acceptable);
    let nonce = B256::repeat_byte(0x99);
    let (s, env) = h.get(&format!("/attestation?nonce={nonce}"));
    assert_eq!(s, StatusCode::OK);
    let v = verify(&env, h.chain_id, h.policy_hash).unwrap();
    v.check_request(B256::ZERO, nonce).unwrap();
    assert_eq!(v.anchor_block, h.w.block_number());
    let a: AttestationPayload = v.decode().unwrap();
    assert_eq!((a.imageId, a.signer), (h.app.image_id, h.app.signer));
    let (s, st) = h.get_status();
    assert_eq!((s, st.imageStatus, st.finalizedBlock), (StatusCode::OK, 1, h.w.block_number()));

    // The client side (spec §10) accepts it against the same on-chain registry.
    let client = ClientVerifier::new(
        ClientPolicy {
            chain_id: h.chain_id,
            policy_hash: h.policy_hash,
            image_registry: h.registry,
            accepted_tcb: vec![],
            allow_mock: true,
            max_anchor_lag: 64,
        },
        Box::new(NoDcap),
        Box::new(RpcRegistry::new(h.w.anvil.url.clone())),
    );
    let expect = Expect { nonce, ..Default::default() };
    h.anvil_finalize_past_head();
    let acc = client.check(&env, &expect).unwrap();
    assert_eq!(acc.image_id, h.app.image_id);
    assert_eq!(h.gate_rejects(), Outcome::DoesNotHold { step_index: None, reason: DoesNotHold::EmptyChain });

    // Revoked: immediately unavailable at the next finalized head.
    h.w.send(
        h.app_registry(),
        IImageRegistryAdmin::revokeCall { imageId: h.app.image_id, reason: "test".into() }.abi_encode(),
    );
    h.finalize();
    assert_eq!(check.run_once(&h.app), ImageStatus::NotAcceptable);
    let (s, e) = h.get_error("/attestation");
    assert_eq!((s, e.code.as_str()), (StatusCode::SERVICE_UNAVAILABLE, codes::IMAGE_REVOKED));
    let (s, st) = h.get_status();
    assert_eq!((s, st.imageStatus), (StatusCode::SERVICE_UNAVAILABLE, 2));
    assert_eq!(h.gate_rejects(), revoked);
    // ...and the client now rejects even the earlier, validly signed response.
    h.anvil_finalize_past_head();
    assert!(matches!(client.check(&env, &expect), Err(ClientError::NotAcceptable(_))));
    // There is no public evaluate endpoint; unknown routes are still enveloped.
    let (s, e) = h.get_error("/evaluate");
    assert_eq!((s, e.code.as_str()), (StatusCode::NOT_FOUND, codes::NOT_FOUND));
}

#[test]
fn stalled_finality_and_wrong_pin_fail_closed() {
    let h = Harness::new();
    h.w.send(
        h.app_registry(),
        IImageRegistryAdmin::proposeCall {
            img: Image {
                imageId: h.app.image_id,
                sourceCommit: FixedBytes::ZERO,
                buildManifestHash: B256::ZERO,
                policyHash: h.policy_hash,
                proposedAt: 0,
                activeFrom: 0,
                revokedAt: 0,
            },
        }
        .abi_encode(),
    );
    let _: serde_json::Value = h.w.rpc.call("evm_increaseTime", json!([DELAY + 1])).unwrap();
    h.finalize();

    let mut check = SelfCheck::new(SelfCheckConfig { max_stall: Duration::from_millis(50), ..Default::default() });
    assert_eq!(check.run_once(&h.app), ImageStatus::Acceptable);
    std::thread::sleep(Duration::from_millis(100));
    // Same finalized head for longer than max_stall: a withheld revocation is possible.
    assert_eq!(check.run_once(&h.app), ImageStatus::Unknown);
    h.finalize();
    assert_eq!(check.run_once(&h.app), ImageStatus::Acceptable);

    // A registry whose code does not match the pinned code hash is never consulted.
    let mut policy = h.w.policy();
    policy.image_registry = h.app_registry();
    policy.image_registry_codehash = B256::repeat_byte(1);
    let ev = Evaluator::new(
        Arc::new(policy),
        h.headers.clone(),
        h.w.rpc.clone(),
        Arc::new(ImageGate::new(ImageStatus::Acceptable)),
    );
    assert_eq!(
        Verifier::image_acceptable(&ev, h.app.image_id, BlockSel::Finalized).unwrap_err(),
        UnavailableReason::PolicyPinMismatch(h.app_registry())
    );
}

impl Harness {
    /// anvil's `finalized` tag is `latest - 64`: mine past it so the client's view of the
    /// finalized registry includes everything done so far.
    fn anvil_finalize_past_head(&self) {
        let _: serde_json::Value = self.w.rpc.call("anvil_mine", json!([70])).unwrap();
    }

    fn app_registry(&self) -> alloy_primitives::Address {
        self.registry
    }
}
