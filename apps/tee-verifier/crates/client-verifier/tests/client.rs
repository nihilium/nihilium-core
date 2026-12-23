//! Client verification (spec §10, §12 "Envelope and attestation").

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{Address, B256, keccak256};
use dcap_qvl::QuoteCollateralV3;
use tee_attest::mock::MockAttester;
use tee_attest::quote::parse_td_quote;
use tee_attest::{Attester, Platform, QuoteBundle, report_data};
use tee_client_verifier::dcap::FixedCollateral;
use tee_client_verifier::{
    ClientError, ClientPolicy, ClientVerifier, Dcap, Expect, QuoteCheck, QuoteVerdict, Registry,
};
use tee_envelope::sign::Unsigned;
use tee_envelope::{Attestation, EnvelopeError, EnvelopeSigner, ErrorPayload, SignedEnvelope, StatusPayload};

const CHAIN: u64 = 11155111;
const HEAD: u64 = 1000;
const REGISTRY: Address = Address::repeat_byte(0xee);

fn policy_hash() -> B256 {
    B256::repeat_byte(0x61)
}

fn client_policy() -> ClientPolicy {
    ClientPolicy {
        chain_id: CHAIN,
        policy_hash: policy_hash(),
        image_registry: REGISTRY,
        accepted_tcb: vec!["UpToDate".into()],
        allow_mock: true,
        max_anchor_lag: 64,
    }
}

struct FakeRegistry {
    acceptable: HashSet<B256>,
}

impl Registry for FakeRegistry {
    fn finalized_block(&self) -> Result<u64, String> {
        Ok(HEAD)
    }
    fn is_acceptable(&self, registry: Address, image_id: B256, block: u64) -> Result<bool, String> {
        assert_eq!((registry, block), (REGISTRY, HEAD));
        Ok(self.acceptable.contains(&image_id))
    }
}

/// Stands in for DCAP: vouches for whatever the quote body says, with a fixed status.
struct FakeDcap {
    status: &'static str,
    tamper_report_data: bool,
    calls: Arc<AtomicUsize>,
}

impl QuoteCheck for FakeDcap {
    fn check(&self, bundle: &QuoteBundle, _now: u64) -> Result<QuoteVerdict, ClientError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let r = parse_td_quote(&bundle.quote).map_err(|e| ClientError::Quote(e.to_string()))?;
        let mut report_data = r.report_data;
        if self.tamper_report_data {
            report_data[63] ^= 1;
        }
        Ok(QuoteVerdict {
            tcb_status: self.status.into(),
            advisory_ids: vec![],
            mrtd: r.mrtd,
            rtmr: r.rtmr,
            td_attributes: r.td_attributes,
            report_data,
        })
    }
}

fn signer(seed: u8) -> EnvelopeSigner {
    EnvelopeSigner::from_secret(&[seed; 32], CHAIN, policy_hash()).unwrap()
}

fn image_id_of(b: &QuoteBundle) -> B256 {
    tee_attest::image::measurements(b).unwrap().0.image_id(policy_hash())
}

struct Resp {
    env: SignedEnvelope,
    image_id: B256,
}

/// Builds a response the way the service does. `quote_signer` is whose key the quote's
/// report_data binds (normally the same signer).
fn respond(
    s: &EnvelopeSigner,
    quote_signer: Address,
    attester: &MockAttester,
    platform: Platform,
    nonce: B256,
    anchor: u64,
    fresh: Option<B256>,
) -> Resp {
    let p = StatusPayload { chainId: CHAIN, version: "2.2.0".into(), ..Default::default() };
    let u = Unsigned::from_payload(&p, B256::ZERO, nonce, anchor);
    let rd = match fresh {
        None => report_data::boot(quote_signer, policy_hash()),
        Some(f) => report_data::fresh(quote_signer, policy_hash(), f, s.envelope_struct(&u).digest()),
    };
    let mut bundle = attester.quote(rd).unwrap();
    bundle.platform = platform;
    let image_id = image_id_of(&bundle);
    let att = Attestation::from_bundle(&bundle, fresh.unwrap_or_default()).unwrap();
    Resp { env: s.sign(u, att).0, image_id }
}

fn client(acceptable: &[B256], dcap: FakeDcap) -> ClientVerifier {
    ClientVerifier::new(
        client_policy(),
        Box::new(dcap),
        Box::new(FakeRegistry { acceptable: acceptable.iter().copied().collect() }),
    )
}

fn fake_dcap(status: &'static str) -> (FakeDcap, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    (FakeDcap { status, tamper_report_data: false, calls: calls.clone() }, calls)
}

#[test]
fn accepts_and_decodes_from_abi_only() {
    let s = signer(1);
    let nonce = B256::repeat_byte(9);
    let mut r = respond(&s, s.address(), &MockAttester::default(), Platform::Mock, nonce, HEAD, None);
    r.env.payload = serde_json::json!({ "chainId": 1, "version": "forged" });
    let c = client(&[r.image_id], fake_dcap("UpToDate").0);
    let acc = c.check(&r.env, &Expect { nonce, ..Default::default() }).unwrap();
    assert_eq!(acc.image_id, r.image_id);
    let p: StatusPayload = acc.verified.decode().unwrap();
    assert_eq!((p.chainId, p.version.as_str()), (CHAIN, "2.2.0"));
    assert!(acc.verified.decode::<ErrorPayload>().is_err());
}

#[test]
fn rejections() {
    let s = signer(1);
    let att = MockAttester::default();
    let good = respond(&s, s.address(), &att, Platform::Mock, B256::ZERO, HEAD, None);
    let ok = [good.image_id];
    let e = Expect::default();

    // Mock not allowed.
    let mut pol = client_policy();
    pol.allow_mock = false;
    let c = ClientVerifier::new(
        pol,
        Box::new(fake_dcap("UpToDate").0),
        Box::new(FakeRegistry { acceptable: ok.iter().copied().collect() }),
    );
    assert!(matches!(c.check(&good.env, &e), Err(ClientError::MockNotAllowed)));

    // Unregistered / revoked image.
    assert!(matches!(client(&[], fake_dcap("UpToDate").0).check(&good.env, &e), Err(ClientError::NotAcceptable(_))));

    let c = client(&ok, fake_dcap("UpToDate").0);
    // Wrong nonce / request hash.
    let bad = Expect { nonce: B256::repeat_byte(1), ..e };
    assert!(matches!(c.check(&good.env, &bad), Err(ClientError::Envelope(EnvelopeError::Nonce))));
    let bad = Expect { request_hash: keccak256("x"), ..e };
    assert!(matches!(c.check(&good.env, &bad), Err(ClientError::Envelope(EnvelopeError::RequestHash))));

    // Quote binds a different key than the envelope signer.
    let other = respond(&s, signer(2).address(), &att, Platform::Mock, B256::ZERO, HEAD, None);
    assert!(matches!(c.check(&other.env, &e), Err(ClientError::Binding)));

    // Attestation swapped in from another signer's response.
    let s2 = signer(2);
    let theirs = respond(&s2, s2.address(), &att, Platform::Mock, B256::ZERO, HEAD, None);
    let mut swapped = good.env.clone();
    swapped.attestation = theirs.env.attestation.clone();
    assert!(matches!(c.check(&swapped, &e), Err(ClientError::Binding)));

    // Stale anchor.
    let stale = respond(&s, s.address(), &att, Platform::Mock, B256::ZERO, HEAD - 65, None);
    assert!(matches!(c.check(&stale.env, &e), Err(ClientError::Envelope(EnvelopeError::Stale { .. }))));

    // Debug TD.
    let dbg = MockAttester { debug: true, ..MockAttester::default() };
    let d = respond(&s, s.address(), &dbg, Platform::Mock, B256::ZERO, HEAD, None);
    assert!(matches!(client(&[d.image_id], fake_dcap("UpToDate").0).check(&d.env, &e), Err(ClientError::DebugTd)));
}

#[test]
fn fresh_quote_binding() {
    let s = signer(1);
    let att = MockAttester::default();
    let f = B256::repeat_byte(0x33);
    let r = respond(&s, s.address(), &att, Platform::Mock, B256::ZERO, HEAD, Some(f));
    let c = client(&[r.image_id], fake_dcap("UpToDate").0);
    c.check(&r.env, &Expect { fresh_quote: Some(f), ..Default::default() }).unwrap();

    // Asked for a fresh quote, got the boot quote.
    let boot = respond(&s, s.address(), &att, Platform::Mock, B256::ZERO, HEAD, None);
    assert!(matches!(
        c.check(&boot.env, &Expect { fresh_quote: Some(f), ..Default::default() }),
        Err(ClientError::FreshMissing(_))
    ));

    // A fresh quote bound to a different envelope (replayed onto this one).
    let n = B256::repeat_byte(0x44);
    let other = respond(&s, s.address(), &att, Platform::Mock, n, HEAD, None);
    let mut replayed = other.env.clone();
    replayed.attestation = r.env.attestation.clone();
    assert!(matches!(
        c.check(&replayed, &Expect { nonce: n, fresh_quote: Some(f), ..Default::default() }),
        Err(ClientError::FreshBinding)
    ));
}

#[test]
fn tdx_path_checks_tcb_report_and_caches() {
    let s = signer(1);
    let att = MockAttester::default();
    let r = respond(&s, s.address(), &att, Platform::Tdx, B256::ZERO, HEAD, None);
    let e = Expect::default();

    assert!(matches!(client(&[r.image_id], fake_dcap("OutOfDate").0).check(&r.env, &e), Err(ClientError::Tcb(_))));

    let calls = Arc::new(AtomicUsize::new(0));
    let tampered = FakeDcap { status: "UpToDate", tamper_report_data: true, calls };
    assert!(matches!(client(&[r.image_id], tampered).check(&r.env, &e), Err(ClientError::ReportMismatch)));

    let (dcap, calls) = fake_dcap("UpToDate");
    let c = client(&[r.image_id], dcap);
    assert_eq!(c.check(&r.env, &e).unwrap().tcb_status.as_deref(), Some("UpToDate"));
    // Same (signer, imageId): only the registry is re-checked.
    assert_eq!(c.check(&r.env, &e).unwrap().tcb_status, None);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A fresh quote is always verified.
    let f = B256::repeat_byte(4);
    let fr = respond(&s, s.address(), &att, Platform::Tdx, B256::ZERO, HEAD, Some(f));
    c.check(&fr.env, &Expect { fresh_quote: Some(f), ..e }).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

// --- Real DCAP on dcap-qvl's sample TDX quote ---------------------------------------

const SAMPLE_QUOTE: &[u8] = include_bytes!("fixtures/dcap-qvl-tdx-quote.bin");
const SAMPLE_COLLATERAL: &str = include_str!("fixtures/dcap-qvl-tdx-quote-collateral.json");
/// 2025-07-01, inside the sample collateral's validity window.
const SAMPLE_NOW: u64 = 1_751_328_000;

fn sample_dcap() -> Dcap<FixedCollateral> {
    let c: QuoteCollateralV3 = serde_json::from_str(SAMPLE_COLLATERAL).unwrap();
    Dcap { source: FixedCollateral(c) }
}

fn sample_bundle(quote: Vec<u8>) -> QuoteBundle {
    QuoteBundle { platform: Platform::Tdx, quote: quote.into(), event_log: "[]".into(), vm_config: "{}".into() }
}

#[test]
fn dcap_verifies_real_quote_and_agrees_with_our_parser() {
    let v = sample_dcap().check(&sample_bundle(SAMPLE_QUOTE.to_vec()), SAMPLE_NOW).unwrap();
    let ours = parse_td_quote(SAMPLE_QUOTE).unwrap();
    assert_eq!(v.mrtd, ours.mrtd);
    assert_eq!(v.rtmr, ours.rtmr);
    assert_eq!(v.report_data, ours.report_data);
    assert_eq!(v.td_attributes, ours.td_attributes);
    assert!(!v.tcb_status.is_empty());
}

#[test]
fn dcap_rejects_tampered_quote_and_expired_collateral() {
    // Flip a report_data byte: the QE signature over the body no longer verifies.
    let mut q = SAMPLE_QUOTE.to_vec();
    q[48 + 520] ^= 1;
    assert!(sample_dcap().check(&sample_bundle(q), SAMPLE_NOW).is_err());
    // Collateral long expired.
    assert!(sample_dcap().check(&sample_bundle(SAMPLE_QUOTE.to_vec()), SAMPLE_NOW + 3 * 365 * 86400).is_err());
}
