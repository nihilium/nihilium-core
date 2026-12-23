//! `cpv2-verify`: query a tee-service endpoint with a random nonce and verify the
//! response end to end (spec §10). Prints the authenticated payload, decoded from
//! `payload_abi`, as JSON. Exit status 0 only if every check passed.
//!
//! ```text
//! cpv2-verify <service-base-url> [--path /status] [--fresh] [--rpc URL] [--registry ADDR]
//!             [--pccs URL] [--allow-mock] [--max-anchor-lag N]
//! ```
//!
//! `--rpc` (or `CPV2_RPC_URL`) is the client's own trusted execution RPC, used to read
//! `ImageRegistry.isAcceptable` at the finalized head. `--registry` overrides the
//! registry address pinned in the compiled-in policy.

use std::process::ExitCode;
use std::time::Duration;

use alloy_primitives::{Address, B256};
use dcap_qvl::collateral::INTEL_PCS_URL;
use tee_client_verifier::dcap::Pccs;
use tee_client_verifier::{Accepted, ClientPolicy, ClientVerifier, Dcap, Expect, RpcRegistry};
use tee_envelope::{AbiPayload, AttestationPayload, ErrorPayload, SignedEnvelope, StatusPayload};

struct Args {
    base: String,
    path: String,
    fresh: bool,
    rpc: String,
    registry: Option<Address>,
    pccs: String,
    allow_mock: bool,
    max_anchor_lag: Option<u64>,
}

const USAGE: &str = "usage: cpv2-verify <service-base-url> [--path /status] [--fresh] [--rpc URL] \
                     [--registry ADDR] [--pccs URL] [--allow-mock] [--max-anchor-lag N]";

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        base: String::new(),
        path: "/status".into(),
        fresh: false,
        rpc: std::env::var("CPV2_RPC_URL").unwrap_or_default(),
        registry: None,
        pccs: std::env::var("PCCS_URL").unwrap_or_else(|_| INTEL_PCS_URL.into()),
        allow_mock: false,
        max_anchor_lag: None,
    };
    while let Some(arg) = it.next() {
        let mut val = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "--path" => a.path = val("--path")?,
            "--fresh" => a.fresh = true,
            "--rpc" => a.rpc = val("--rpc")?,
            "--registry" => a.registry = Some(val("--registry")?.parse().map_err(|e| format!("--registry: {e}"))?),
            "--pccs" => a.pccs = val("--pccs")?,
            "--allow-mock" => a.allow_mock = true,
            "--max-anchor-lag" => {
                a.max_anchor_lag = Some(val("--max-anchor-lag")?.parse().map_err(|e| format!("--max-anchor-lag: {e}"))?)
            }
            "-h" | "--help" => return Err(USAGE.into()),
            s if s.starts_with('-') => return Err(format!("unknown flag {s}\n{USAGE}")),
            s if a.base.is_empty() => a.base = s.trim_end_matches('/').to_string(),
            s => return Err(format!("unexpected argument {s}\n{USAGE}")),
        }
    }
    if a.base.is_empty() {
        return Err(USAGE.into());
    }
    if a.rpc.is_empty() {
        return Err("--rpc or CPV2_RPC_URL is required".into());
    }
    Ok(a)
}

fn random_b256() -> B256 {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS RNG");
    B256::from(b)
}

fn decoded(acc: &Accepted) -> Result<serde_json::Value, String> {
    let v = &acc.verified;
    let t = v.payload_type;
    let r = if t == StatusPayload::payload_type() {
        serde_json::to_value(v.decode::<StatusPayload>().map_err(|e| e.to_string())?)
    } else if t == AttestationPayload::payload_type() {
        serde_json::to_value(v.decode::<AttestationPayload>().map_err(|e| e.to_string())?)
    } else if t == ErrorPayload::payload_type() {
        serde_json::to_value(v.decode::<ErrorPayload>().map_err(|e| e.to_string())?)
    } else {
        return Ok(serde_json::json!({ "unknown_payload_type": t, "payload_abi": v.payload_abi }));
    };
    r.map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let a = parse_args()?;
    let mut policy = ClientPolicy::from_policy(tee_policy::active());
    if let Some(r) = a.registry {
        policy.image_registry = r;
    }
    policy.allow_mock = a.allow_mock;
    if let Some(l) = a.max_anchor_lag {
        policy.max_anchor_lag = l;
    }
    let verifier = ClientVerifier::new(
        policy,
        Box::new(Dcap { source: Pccs { url: a.pccs.clone() } }),
        Box::new(RpcRegistry::new(a.rpc.clone())),
    );

    let nonce = random_b256();
    let fresh = a.fresh.then(random_b256);
    let sep = if a.path.contains('?') { '&' } else { '?' };
    let mut url = format!("{}{}{sep}nonce={nonce}", a.base, a.path);
    if let Some(f) = fresh {
        url.push_str(&format!("&fresh_quote={f}"));
    }
    let agent = tee_proofdb::rpc::http_agent_with(Duration::from_secs(60), false);
    let mut resp = agent.get(&url).call().map_err(|e| format!("GET {url}: {e}"))?;
    let http_status = resp.status().as_u16();
    let body = resp.body_mut().read_to_vec().map_err(|e| format!("read body: {e}"))?;
    let env: SignedEnvelope =
        serde_json::from_slice(&body).map_err(|e| format!("HTTP {http_status}: not an envelope ({e})"))?;

    let acc = verifier
        .check(&env, &Expect { request_hash: B256::ZERO, nonce, fresh_quote: fresh })
        .map_err(|e| format!("REJECTED: {e}"))?;
    let out = serde_json::json!({
        "http_status": http_status,
        "signer": acc.verified.signer,
        "image_id": acc.image_id,
        "platform": acc.platform,
        "tcb_status": acc.tcb_status,
        "anchor_block": acc.verified.anchor_block,
        "registry_block": acc.registry_block,
        "fresh_quote": fresh,
        "payload": decoded(&acc)?,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
