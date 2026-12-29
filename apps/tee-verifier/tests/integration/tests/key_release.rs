//! Key release inside the enclave, end to end on anvil with the mock attester: a client seals
//! to a package the enclave made, publishes its reveal value, and the enclave releases the
//! package's one-time keys only once the condition path holds at the finalized head.
//!
//! The condition path is the real one: the opening step on the package, then the data stream
//! inclusion steps (entry hash, round tree, value tree, accumulator) and the data root check,
//! all through the deployed contracts.

use std::sync::Arc;

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::SolCall;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use nihilium_seal as seal;
use seal::test_util::DeterministicRng;
use serde_json::{Value, json};
use tee_attest::image::measurements;
use tee_attest::mock::MockAttester;
use tee_envelope::server::{EnvelopeConfig, EnvelopeState};
use tee_envelope::{EnvelopeSigner, ErrorPayload, SignedEnvelope, verify};
use tee_evaluator::{Evaluator, ImageGate, ImageStatus};
use tee_header::MockHeaderSource;
use tee_integration_tests::{IFixtures, ROLE_CONDITION, World};
use tee_proofdb::HttpRpc;
use tee_service::key_release::{KeyIdentityPayload, KeyRelease, PackagePayload, ReleasePayload, key_codes};
use tee_service::{App, Chain, HeaderChain, router};
use tower::ServiceExt;

const PROCESSOR_ID: Address = Address::repeat_byte(0x9c);

struct Harness {
    w: World,
    headers: Arc<MockHeaderSource<Arc<HttpRpc>>>,
    router: axum::Router,
    rt: tokio::runtime::Runtime,
    chain_id: u64,
    policy_hash: B256,
    opening: Address,
    entry: Address,
    merkle: Address,
    top: Address,
}

impl Harness {
    fn new() -> Self {
        Self::with_keys(seal::ProcessorKeys::from_seeds(&[1u8; 32], &[2u8; 32]))
    }

    fn with_keys(keys: seal::ProcessorKeys) -> Self {
        let w = World::new();
        let opening = w.deploy("OpeningVerifier.sol", "OpeningVerifier", vec![]);
        let entry = w.deploy("KeccakTreeEntry.sol", "KeccakTreeEntry", vec![]);
        let merkle = w.deploy("MerkleTreeProof.sol", "MerkleTreeProof", vec![]);
        let top = w.deploy("TopLevelMerkleProof.sol", "TopLevelMerkleProof", vec![]);
        for (a, name) in [(opening, "opening"), (entry, "entry"), (merkle, "merkle"), (top, "top")] {
            w.register(a, ROLE_CONDITION, name);
        }
        let mut policy = w.policy();
        policy.opening_verifier = opening;
        policy.keccak_tree_entry = entry;
        policy.merkle_tree_proof = merkle;
        policy.top_level_merkle_proof = top;
        let policy_hash = policy.policy_hash();
        let chain_id = policy.chain_id;
        let policy = Arc::new(policy);

        let headers = MockHeaderSource::new(w.rpc.clone());
        headers.set_finalized(w.latest_header());
        let gate = Arc::new(ImageGate::new(ImageStatus::Acceptable));
        let evaluator = Arc::new(Evaluator::new(policy.clone(), headers.clone(), w.rpc.clone(), gate.clone()));
        let chain: Arc<dyn Chain> = Arc::new(HeaderChain(headers.clone()));

        let signer = EnvelopeSigner::from_secret(&[5u8; 32], chain_id, policy_hash).unwrap();
        let signer_addr = signer.address();
        let anchor = {
            let c = chain.clone();
            Arc::new(move || c.snapshot().map_or(0, |s| s.exec.number))
        };
        let envelope = Arc::new(
            EnvelopeState::new(signer, Arc::new(MockAttester::default()), anchor, EnvelopeConfig::default()).unwrap(),
        );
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
            source_commit: Default::default(),
        });
        let router = router(app, envelope, &KeyRelease::new(policy, keys));
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        Harness { w, headers, router, rt, chain_id, policy_hash, opening, entry, merkle, top }
    }

    /// Mine and move the mock finalized head to latest.
    fn finalize(&self) {
        self.w.mine();
        self.headers.set_finalized(self.w.latest_header());
    }

    fn call(&self, req: Request<Body>) -> (StatusCode, SignedEnvelope) {
        self.rt.block_on(async {
            let resp = self.router.clone().oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice(&bytes).unwrap())
        })
    }

    fn get(&self, uri: &str) -> (StatusCode, SignedEnvelope) {
        self.call(Request::get(uri).body(Body::empty()).unwrap())
    }

    fn post(&self, uri: &str, body: &Value) -> (StatusCode, SignedEnvelope) {
        self.call(Request::post(uri).body(Body::from(body.to_string())).unwrap())
    }

    /// Every answer is an envelope signed by the enclave's attested key.
    fn ok<P: tee_envelope::payload::AbiPayload>(&self, r: (StatusCode, SignedEnvelope)) -> P {
        let v = verify(&r.1, self.chain_id, self.policy_hash).unwrap();
        assert_eq!(r.0, StatusCode::OK, "{:?}", v.decode::<ErrorPayload>());
        v.decode().unwrap()
    }

    fn err(&self, r: (StatusCode, SignedEnvelope)) -> (StatusCode, ErrorPayload) {
        (r.0, verify(&r.1, self.chain_id, self.policy_hash).unwrap().decode().unwrap())
    }

    fn verifying_key(&self) -> seal::HybridVerifyingKey {
        let id: KeyIdentityPayload = self.ok(self.get("/key/identity"));
        assert_eq!(id.hybridKeyId, keccak256(&id.hybridVerifyingKey));
        seal::HybridVerifyingKey::from_bytes(&id.hybridVerifyingKey).unwrap()
    }

    /// The actions of the default condition path: the opening step, then the four inclusion
    /// steps, each keeping only the output the next one reads, and the data root check.
    /// `values` fills in what a request carries; without it this is the path's shape.
    fn path(&self, values: Option<&PathValues>) -> Vec<Value> {
        let word = |v: B256| json!(v);
        let zero = B256::ZERO;
        let v = values.cloned().unwrap_or_default();
        let prepare = |verifier: Address, inputs: Vec<B256>, proof: Bytes| {
            json!({ "action": "prepare_next_proof", "verifier": verifier, "must_be_true": true,
                    "public_inputs": inputs.into_iter().map(word).collect::<Vec<_>>(), "proof": proof })
        };
        let pass = |input: u64| {
            json!({ "action": "pass_signal", "public_input_indexes": [U256::from(input), U256::from(1)],
                    "output_signal_indexes": [U256::ZERO, U256::from(1)] })
        };
        let verify = |mask: u64| json!({ "action": "chain_proof_verify", "mask": U256::from(mask) });
        vec![
            prepare(self.opening, v.opening_inputs.clone(), v.opening_proof.clone()),
            verify(0b1), // keep the reveal value
            prepare(self.entry, vec![zero, v.entry], Bytes::new()),
            pass(0),
            verify(0b100), // keep the entry hash
            prepare(self.merkle, vec![v.entry, zero, zero], Bytes::new()),
            pass(1),
            verify(0b10), // keep the round root
            prepare(self.top, vec![v.value_root, v.timestamp, zero, zero, v.block_hash], Bytes::new()),
            pass(2),
            verify(0b10), // keep the value root
            prepare(self.merkle, vec![v.value_root, zero, zero], Bytes::new()),
            pass(1),
            verify(0b10), // keep the accumulator root
            json!({ "action": "validate_data_root", "datastream": self.w.datastream, "output_signal_index": U256::ZERO }),
        ]
    }

    /// The hash ChainedProofV2 chains for the default path. It depends on the actions only,
    /// not on the values proven, so the client can commit to it before a package exists.
    fn path_hash(&self) -> B256 {
        let cat = |parts: &[&[u8]]| keccak256(parts.concat());
        let u = |v: u64| U256::from(v).to_be_bytes::<32>();
        let steps: [(Address, Option<u64>, u64); 5] = [
            (self.opening, None, 0b1),
            (self.entry, Some(0), 0b100),
            (self.merkle, Some(1), 0b10),
            (self.top, Some(2), 0b10),
            (self.merkle, Some(1), 0b10),
        ];
        let mut h = keccak256(self.opening.as_slice());
        for (verifier, passed, mask) in steps {
            h = cat(&[h.as_slice(), verifier.as_slice(), &[1u8]]);
            if let Some(input) = passed {
                h = cat(&[h.as_slice(), b"pass_signal"]);
                h = cat(&[h.as_slice(), &u(input), &u(0)]);
            }
            h = cat(&[h.as_slice(), verifier.as_slice(), &u(mask)]);
        }
        cat(&[h.as_slice(), b"validate_data_root", self.w.datastream.as_slice(), &u(0)])
    }
}

/// What a request for the default path carries.
#[derive(Clone, Default)]
struct PathValues {
    opening_inputs: Vec<B256>,
    opening_proof: Bytes,
    entry: B256,
    value_root: B256,
    timestamp: B256,
    block_hash: B256,
}

/// One sealed package, as its client holds it.
struct Sealed {
    openings: seal::Openings,
    body: Vec<u8>,
    wrapped: Vec<u8>,
    package: seal::PackageBody,
}

impl Sealed {
    /// Asks the enclave for a package bound to `unseal_root` and checks it like a client does.
    fn new(h: &Harness, vk: &seal::HybridVerifyingKey, unseal_root: B256, tag: u8) -> Self {
        let openings = seal::Openings { rv_pre: [tag; 32], unseal_root: unseal_root.0, metadata_root: [0x4d; 32] };
        let c = openings.commitments();
        let p: PackagePayload = h.ok(h.post(
            "/key/package",
            &json!({ "processor_id": PROCESSOR_ID, "commitments": Bytes::from([c.c_rv, c.c_root, c.c_meta].concat()) }),
        ));
        let package = seal::verify_package(vk, &p.body, &p.hybridSignature).expect("the enclave's hybrid signature");
        assert_eq!(package.chain_id, h.chain_id);
        assert_eq!(package.processor_id, PROCESSOR_ID.into_array());
        assert_eq!(package.commitments, c);
        Sealed { openings, body: p.body.to_vec(), wrapped: p.wrapped.to_vec(), package }
    }

    /// Publishes the reveal value: a round with this one entry, in the mock data stream.
    fn publish(&self, h: &Harness) -> PathValues {
        let reveal_value = B256::from(self.openings.reveal_value(&self.package.nonce));
        let entry = keccak256([reveal_value.as_slice(), B256::ZERO.as_slice()].concat());
        let timestamp = B256::from(U256::from(1_800_000_000u64));
        let block_hash = B256::repeat_byte(0xb1);
        let inner = keccak256([timestamp.as_slice(), block_hash.as_slice()].concat());
        let value_root = keccak256([entry.as_slice(), inner.as_slice()].concat());
        h.w.send(h.w.datastream, IFixtures::setKnownCall { root: value_root }.abi_encode());
        PathValues {
            // The three inputs that name the requester are filled in by `request`.
            opening_inputs: self.opening_inputs(&seal::Requester::Public),
            opening_proof: [self.openings.rv_pre, self.openings.unseal_root, self.openings.metadata_root].concat().into(),
            entry,
            value_root,
            timestamp,
            block_hash,
        }
    }

    /// The ten inputs of the opening step of this package, for a requester.
    fn opening_inputs(&self, requester: &seal::Requester) -> Vec<B256> {
        seal::opening_inputs(&self.openings, &self.package.commitments, &self.package.nonce, &requester.key_hash())
            .map(B256::from)
            .to_vec()
    }

    /// A request as an honest client sends it: the path is proven for the key it asks a reply to.
    fn request(&self, steps: Vec<Value>, reply_key: &seal::HybridPublic, request_hash: B256) -> Value {
        self.request_as(steps, &seal::Requester::key(reply_key.clone()), reply_key.to_bytes().to_vec(), request_hash)
    }

    /// A request whose path is proven for `proven_for` and that asks for a reply to `reply_key`
    /// (empty: in the clear). Only the requester inputs of the opening step are set here, so a
    /// test can still change the others.
    fn request_as(
        &self,
        mut steps: Vec<Value>,
        proven_for: &seal::Requester,
        reply_key: Vec<u8>,
        request_hash: B256,
    ) -> Value {
        if let Some(inputs) = steps.first_mut().and_then(|s| s["public_inputs"].as_array_mut())
            && inputs.len() == seal::OPENING_INPUTS
        {
            for (i, v) in self.opening_inputs(proven_for).into_iter().enumerate().skip(7) {
                inputs[i] = json!(v);
            }
        }
        json!({
            "body": Bytes::from(self.body.clone()),
            "wrapped": Bytes::from(self.wrapped.clone()),
            "openings": {
                "rv_pre": B256::from(self.openings.rv_pre),
                "unseal_root": B256::from(self.openings.unseal_root),
                "metadata_root": B256::from(self.openings.metadata_root),
            },
            "reply_key": Bytes::from(reply_key),
            "request_hash": request_hash,
            "steps": steps,
            "path_proof": { "elements": [], "index": U256::ZERO },
        })
    }
}

#[test]
fn seals_and_releases_only_at_a_finalized_block_where_the_path_holds() {
    let h = Harness::new();
    let vk = h.verifying_key();
    let mut rng = DeterministicRng::new([7u8; 32]);

    // Seal: one package, bound to the default path; the vault seed encrypted to its keys.
    let sealed = Sealed::new(&h, &vk, h.path_hash(), 0xa0);
    let vault_seed = [0x5e; 32];
    let ciphertext = seal::seal_encrypt(std::slice::from_ref(&sealed.package), &[vec![0]], &vault_seed, &mut rng).unwrap();

    // Unseal. The reveal value is published, but in a block that is not final yet.
    let values = sealed.publish(&h);
    let reply_secret = seal::reply_keygen(&mut rng);
    let request_hash = B256::repeat_byte(0x7e);
    let request = sealed.request(h.path(Some(&values)), &reply_secret.public(), request_hash);
    let (status, e) = h.err(h.post("/key/release", &request));
    assert_eq!((status, e.code.as_str()), (StatusCode::CONFLICT, key_codes::DOES_NOT_HOLD), "{}", e.message);

    // Once the block is final the enclave releases, and says at which block it looked.
    h.finalize();
    let r: ReleasePayload = h.ok(h.post("/key/release", &request));
    assert_eq!(r.packageHash, B256::from(sealed.package.hash()));
    assert_eq!(r.requestHash, request_hash);
    assert_eq!(r.blockNumber, h.w.block_number());

    let released = seal::open_reply(&reply_secret, &sealed.package, &request_hash.0, &r.reply).unwrap();
    assert!(released.check(&sealed.package).ok());
    assert_eq!(B256::from(released.keys_hash()), r.keysHash);
    let recovered = seal::recover_vault_seed(&ciphertext, std::slice::from_ref(&sealed.package), &[(0, released)]).unwrap();
    assert_eq!(*recovered, vault_seed);

    // The reply is bound to the request: it does not open as the answer to another one.
    assert!(seal::open_reply(&reply_secret, &sealed.package, &[0x11; 32], &r.reply).is_err());
    // And only the requester's key opens it.
    assert!(seal::open_reply(&seal::reply_keygen(&mut rng), &sealed.package, &request_hash.0, &r.reply).is_err());
    assert!(!r.clear);
}

/// The keys go only to the key the condition path was proven for. Whoever relays a request, or
/// the operator in front of this enclave, cannot resend its proofs with a reply key of their own.
#[test]
fn releases_only_to_the_requester_the_path_was_proven_for() {
    let h = Harness::new();
    let vk = h.verifying_key();
    let mut rng = DeterministicRng::new([6u8; 32]);
    let sealed = Sealed::new(&h, &vk, h.path_hash(), 0xa6);
    let values = sealed.publish(&h);
    h.finalize();
    let request_hash = B256::repeat_byte(0x7e);
    let alice = seal::reply_keygen(&mut rng);
    let mallory = seal::reply_keygen(&mut rng);
    let proven_for_alice = seal::Requester::key(alice.public());
    let mallory_key = || mallory.public().to_bytes().to_vec();
    let refused = |req: &Value| {
        let (status, e) = h.err(h.post("/key/release", req));
        assert_eq!((status, e.code.as_str()), (StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH), "{}", e.message);
        assert!(e.message.contains("not proven for the reply key"), "{}", e.message);
    };

    // Alice's proofs, resent with another reply key.
    let steps = || h.path(Some(&values));
    refused(&sealed.request_as(steps(), &proven_for_alice, mallory_key(), request_hash));
    // Alice's proofs, resent as a request for a release in the clear.
    refused(&sealed.request_as(steps(), &proven_for_alice, vec![], request_hash));
    // A path proven for a release in the clear does not get an encrypted reply either: the
    // request has to say what it is.
    refused(&sealed.request_as(steps(), &seal::Requester::Public, mallory_key(), request_hash));

    // The opening step is a pure function of the openings, so a second party that has seen them
    // can redo it for a key of its own. With only public steps after it, as in this path,
    // nothing stops that: such a path is not protected against replay, and this pins it down.
    let r: ReleasePayload = h.ok(h.post("/key/release", &sealed.request(steps(), &mallory.public(), request_hash)));
    assert!(seal::open_reply(&mallory, &sealed.package, &request_hash.0, &r.reply).is_ok());

    // A path proven for a release in the clear: the requester chose publication.
    let public = sealed.request_as(steps(), &seal::Requester::Public, vec![], request_hash);
    let r: ReleasePayload = h.ok(h.post("/key/release", &public));
    assert!(r.clear);
    let keys = seal::ReleasedKeys::from_bytes(&r.reply).unwrap();
    assert!(keys.check(&sealed.package).ok());
    assert_eq!(B256::from(keys.keys_hash()), r.keysHash);

    // Alice's own request is answered to Alice.
    let r: ReleasePayload = h.ok(h.post("/key/release", &sealed.request(steps(), &alice.public(), request_hash)));
    assert!(!r.clear);
    assert!(seal::open_reply(&alice, &sealed.package, &request_hash.0, &r.reply).is_ok());
    assert!(seal::open_reply(&mallory, &sealed.package, &request_hash.0, &r.reply).is_err());
}

#[test]
fn refuses_paths_the_package_is_not_bound_to_or_that_do_not_publish() {
    let h = Harness::new();
    let vk = h.verifying_key();
    let mut rng = DeterministicRng::new([8u8; 32]);
    let reply = seal::reply_keygen(&mut rng).public();
    let request_hash = B256::repeat_byte(0x7e);
    let refused = |r: (StatusCode, SignedEnvelope)| {
        let (status, e) = h.err(r);
        (status, e.code, e.message)
    };

    // A package bound to another root: the path holds, but it is not one of the package's.
    let other = Sealed::new(&h, &vk, B256::repeat_byte(0x42), 0xa1);
    let values = other.publish(&h);
    h.finalize();
    let (status, code, message) = refused(h.post("/key/release", &other.request(h.path(Some(&values)), &reply, request_hash)));
    assert_eq!((status, code.as_str()), (StatusCode::CONFLICT, key_codes::DOES_NOT_HOLD), "{message}");
    assert!(message.contains("not under the unseal root"), "{message}");

    // A package bound to the opening step alone. That path holds and is under the root, but
    // nothing shows the reveal value published.
    let opening_only = {
        let hsh = |parts: &[&[u8]]| keccak256(parts.concat());
        let mut p = keccak256(h.opening.as_slice());
        p = hsh(&[p.as_slice(), h.opening.as_slice(), &[1u8]]);
        hsh(&[p.as_slice(), h.opening.as_slice(), &U256::from(1).to_be_bytes::<32>()])
    };
    let bare = Sealed::new(&h, &vk, opening_only, 0xa2);
    let values = bare.publish(&h);
    h.finalize();
    let steps = h.path(Some(&values))[..2].to_vec();
    let (status, code, message) = refused(h.post("/key/release", &bare.request(steps, &reply, request_hash)));
    assert_eq!((status, code.as_str()), (StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH), "{message}");
    assert!(message.contains("published"), "{message}");

    // The right package and path, with the data root checked against a value that is not
    // derived from the reveal value: the entry step's input is not passed from the opening step.
    let good = Sealed::new(&h, &vk, h.path_hash(), 0xa3);
    let values = good.publish(&h);
    h.finalize();
    let mut steps = h.path(Some(&values));
    steps.remove(3);
    let (status, code, _) = refused(h.post("/key/release", &good.request(steps, &reply, request_hash)));
    assert_eq!((status, code.as_str()), (StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH));

    // The opening step on other inputs than this package's.
    let mut steps = h.path(Some(&values));
    steps[0]["public_inputs"][1] = json!(B256::repeat_byte(0x99));
    let (status, code, message) = refused(h.post("/key/release", &good.request(steps, &reply, request_hash)));
    assert_eq!((status, code.as_str()), (StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH));
    assert!(message.contains("opening step"), "{message}");

    // A path that does not start with the opening step.
    let steps = h.path(Some(&values))[2..].to_vec();
    let (status, code, _) = refused(h.post("/key/release", &good.request(steps, &reply, request_hash)));
    assert_eq!((status, code.as_str()), (StatusCode::UNPROCESSABLE_ENTITY, key_codes::BAD_PATH));

    // A value that was never published: the path fails at the data root check.
    let unpublished = Sealed::new(&h, &vk, h.path_hash(), 0xa4);
    let mut never = unpublished.publish(&h);
    never.block_hash = B256::repeat_byte(0xb2); // a round the data stream does not know
    never.value_root = {
        let inner = keccak256([never.timestamp.as_slice(), never.block_hash.as_slice()].concat());
        keccak256([never.entry.as_slice(), inner.as_slice()].concat())
    };
    h.finalize();
    let (status, code, _) =
        refused(h.post("/key/release", &unpublished.request(h.path(Some(&never)), &reply, request_hash)));
    assert_eq!((status, code.as_str()), (StatusCode::CONFLICT, key_codes::DOES_NOT_HOLD));

    // The good request still works after all of that.
    let _: ReleasePayload = h.ok(h.post("/key/release", &good.request(h.path(Some(&values)), &reply, request_hash)));
}

#[test]
fn refuses_packages_that_are_not_its_own_and_openings_that_are_not_the_packages() {
    let h = Harness::new();
    let vk = h.verifying_key();
    let mut rng = DeterministicRng::new([9u8; 32]);
    let reply = seal::reply_keygen(&mut rng).public();
    let request_hash = B256::repeat_byte(0x7e);
    let sealed = Sealed::new(&h, &vk, h.path_hash(), 0xa5);
    let values = sealed.publish(&h);
    h.finalize();
    let good = sealed.request(h.path(Some(&values)), &reply, request_hash);
    let code = |req: &Value| {
        let (status, e) = h.err(h.post("/key/release", req));
        (status, e.code)
    };
    let not_ours = (StatusCode::FORBIDDEN, key_codes::NOT_OUR_PACKAGE.to_string());

    // another preimage than the one the package committed to
    let mut req = good.clone();
    req["openings"]["rv_pre"] = json!(B256::repeat_byte(0x01));
    assert_eq!(code(&req), not_ours);
    // another unseal root: the opening no longer matches c_root
    let mut req = good.clone();
    req["openings"]["unseal_root"] = json!(B256::repeat_byte(0x02));
    assert_eq!(code(&req), not_ours);
    // the wrapped keys of another package of the same enclave
    let other = Sealed::new(&h, &vk, h.path_hash(), 0xa6);
    let mut req = good.clone();
    req["wrapped"] = json!(Bytes::from(other.wrapped.clone()));
    assert_eq!(code(&req), not_ours);
    // a body changed after the enclave signed it
    let mut body = sealed.body.clone();
    body[40] ^= 1; // inside the processor id
    let mut req = good.clone();
    req["body"] = json!(Bytes::from(body));
    assert_eq!(code(&req), not_ours);
    // a malformed reply key
    let mut req = good.clone();
    req["reply_key"] = json!(Bytes::from(vec![0u8; 1701]));
    assert_eq!(code(&req).0, StatusCode::BAD_REQUEST);
    // not JSON
    let (status, _) = h.err(h.call(Request::post("/key/release").body(Body::from("{")).unwrap()));
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // An enclave with other keys does not open this package, whatever the request says.
    let stranger = Harness::with_keys(seal::ProcessorKeys::from_seeds(&[3u8; 32], &[4u8; 32]));
    let (status, e) = stranger.err(stranger.post("/key/release", &good));
    assert_eq!((status, e.code.as_str()), (StatusCode::FORBIDDEN, key_codes::NOT_OUR_PACKAGE));
    // Same storage key, another signing key: it could open the package it did not sign, but
    // the path it is given names this harness's contracts, which the stranger's chain lacks.
    assert_ne!(stranger.verifying_key().to_bytes(), vk.to_bytes());
}
