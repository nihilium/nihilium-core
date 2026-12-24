//! tee-service entry point.
//!
//! Runtime configuration (environment, set in the measured dstack compose file). None
//! of it is trusted: the execution RPC is verified against the light client, and the
//! listen address only decides where envelopes are served.
//!
//! - `EXEC_RPC_URL` (required): execution JSON-RPC serving `eth_getProof` at least
//!   ~100 blocks behind head (finality lag).
//! - `LISTEN_ADDR` (default `0.0.0.0:8080`).
//! - `ATTESTER` (`dev` builds only): `mock` to use the mock attester.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tee_attest::Attester;
use tee_attest::dstack::DstackTdx;
use tee_attest::image::measurements;
use tee_envelope::EnvelopeSigner;
use tee_envelope::server::{EnvelopeConfig, EnvelopeState};
use tee_evaluator::{Evaluator, ImageGate};
use tee_header::{HeaderSource, LightClient, StartError};
use tee_proofdb::HttpRpc;
use tee_service::selfcheck::{SelfCheck, SelfCheckConfig};
use tee_service::key_release::KeyRelease;
use tee_service::{App, Chain, KeyReleaseModule, NoKeyRelease, SyncingChain, router, source_commit};

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_ansi(false).with_target(false).init();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn attester() -> Result<Arc<dyn Attester>, String> {
    if cfg!(feature = "dev") && std::env::var("ATTESTER").as_deref() == Ok("mock") {
        tracing::warn!("DEV BUILD: mock attester");
        return Ok(Arc::new(tee_attest::mock::MockAttester::default()));
    }
    DstackTdx::discover()
        .map(|d| Arc::new(d) as Arc<dyn Attester>)
        .ok_or_else(|| "dstack guest agent socket not found".into())
}

/// Key release is served by `dev` builds only, with key material drawn at boot: a restart
/// loses it, and every package issued before with it. A release image serves no key routes
/// until the enclave can recover its keys across restarts.
fn key_release_module(policy: Arc<tee_policy::PolicyConfig>) -> Box<dyn KeyReleaseModule> {
    if cfg!(feature = "dev") {
        tracing::warn!("DEV BUILD: key release with keys that do not survive a restart");
        Box::new(KeyRelease::ephemeral(policy))
    } else {
        Box::new(NoKeyRelease)
    }
}

fn run() -> Result<(), String> {
    let rpc_url = std::env::var("EXEC_RPC_URL").map_err(|_| "EXEC_RPC_URL is required")?;
    let listen: SocketAddr = std::env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .map_err(|e| format!("LISTEN_ADDR: {e}"))?;

    let policy = Arc::new(tee_policy::active().clone());
    let key_release = key_release_module(policy.clone());
    let problems = policy.release_problems();
    if !problems.is_empty() {
        if cfg!(feature = "dev") {
            tracing::warn!(?problems, "DEV BUILD: policy is not release-ready");
        } else {
            return Err(format!("policy is not release-ready: {problems:?}"));
        }
    }
    let policy_hash = policy.policy_hash();

    let signer = EnvelopeSigner::generate(policy.chain_id, policy_hash).map_err(|e| format!("rng: {e}"))?;
    let signer_addr = signer.address();
    let attester = attester()?;
    let platform = attester.platform();

    let rpc = Arc::new(HttpRpc::new(rpc_url));
    let chain = SyncingChain::<Arc<HttpRpc>>::new();
    let gate = Arc::new(ImageGate::default());
    let headers: Arc<dyn HeaderSource> = chain.clone();
    let evaluator = Arc::new(Evaluator::new(policy.clone(), headers, rpc.clone(), gate.clone()));

    let anchor = {
        let c = chain.clone();
        Arc::new(move || c.snapshot().map_or(0, |s| s.exec.number))
    };
    let envelope = Arc::new(
        EnvelopeState::new(signer, attester, anchor, EnvelopeConfig::default()).map_err(|e| format!("boot quote: {e}"))?,
    );
    let (m, _) = measurements(envelope.boot_bundle()).map_err(|e| format!("own measurements: {e}"))?;
    let image_id = m.image_id(policy_hash);
    tracing::info!(%signer_addr, %image_id, %policy_hash, ?platform, "booted");

    let app = Arc::new(App {
        verifier: evaluator,
        chain: chain.clone(),
        gate,
        image_id,
        platform,
        signer: signer_addr,
        chain_id: policy.chain_id,
        policy_hash,
        source_commit: source_commit(),
    });

    // Chain follower + self-check on a plain thread (all of it is blocking I/O).
    let (fatal_tx, fatal_rx) = std::sync::mpsc::channel::<String>();
    {
        let app = app.clone();
        std::thread::Builder::new()
            .name("chain".into())
            .spawn(move || {
                if let Err(e) = follow_chain(policy, rpc, chain, &app) {
                    let _ = fatal_tx.send(e);
                }
            })
            .map_err(|e| e.to_string())?;
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("bind {listen}: {e}"))?;
        tracing::info!(%listen, "serving");
        let fatal = tokio::task::spawn_blocking(move || fatal_rx.recv().ok());
        let app_router = router(app, envelope, key_release.as_ref());
        tokio::select! {
            r = axum::serve(listener, app_router) => r.map_err(|e| e.to_string()),
            f = fatal => Err(f.ok().flatten().unwrap_or_else(|| "chain thread exited".into())),
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    })
}

/// Start the light client (retrying transient failures), then advance + self-check
/// forever. Returns only on a fatal error.
fn follow_chain(
    policy: Arc<tee_policy::PolicyConfig>,
    rpc: Arc<HttpRpc>,
    chain: Arc<SyncingChain<Arc<HttpRpc>>>,
    app: &App,
) -> Result<(), String> {
    let cfg = SelfCheckConfig::default();
    loop {
        match LightClient::start(policy.clone(), rpc.clone()) {
            Ok(lc) => {
                chain.set(lc);
                break;
            }
            // Only a new build (fresh checkpoint) fixes this.
            Err(e @ StartError::CheckpointTooOld { .. }) => return Err(e.to_string()),
            Err(e) => {
                tracing::warn!("light client start failed, retrying: {e}");
                std::thread::sleep(cfg.interval);
            }
        }
    }
    tracing::info!("light client synced");
    let interval = cfg.interval;
    let mut check = SelfCheck::new(cfg);
    loop {
        if let Err(e) = chain.advance() {
            tracing::warn!("advance: {e}");
        }
        check.run_once(app);
        std::thread::sleep(interval.max(Duration::from_secs(1)));
    }
}
