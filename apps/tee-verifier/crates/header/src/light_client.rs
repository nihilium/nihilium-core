//! Sync-committee light client (spec §5.1, §5.4), on helios' consensus core.
//!
//! - Bootstraps only from the compiled-in `ws_checkpoint`. Bootstrap data comes from
//!   untrusted beacon APIs, but `verify_bootstrap` checks it hashes to the checkpoint.
//! - Refuses to start if trusted time (see [`crate::time`]) shows the checkpoint is
//!   older than `max_checkpoint_age_secs`: that needs a new build and registry entry.
//! - Follows **finalized** headers only, through sync-committee-signed updates.
//! - Turns the finalized beacon header into a trusted execution block hash (Gloas
//!   proves it directly; earlier forks through the execution payload header), then
//!   fetches and hash-checks the execution header.
//! - Before serving a finalized head, cross-checks it against `beacon_sources`
//!   (spec §5.4).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy_primitives::{B256, FixedBytes};
use helios_consensus_core::{
    apply_bootstrap, apply_finality_update, apply_update, calc_sync_period, verify_bootstrap,
    verify_finality_update, verify_update,
};
use helios_consensus_core::consensus_spec::{ConsensusSpec, MainnetConsensusSpec};
use helios_consensus_core::types::{
    Bootstrap, FinalityUpdate, Fork, Forks, LightClientHeader, LightClientStore, Update,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use tee_policy::{BeaconFork, PolicyConfig};
use tee_proofdb::ExecRpc;
use tee_proofdb::rpc::http_agent;
use tree_hash::TreeHash;

use crate::time::TrustedClock;
use crate::{HeaderError, HeaderSource, VerifiedExecHeader, ancestry};

type Spec = MainnetConsensusSpec;

const SECONDS_PER_SLOT: u64 = 12;
const MAX_UPDATES_PER_REQUEST: u64 = 128;

/// Untrusted beacon REST API.
struct BeaconApi {
    base: String,
    agent: ureq::Agent,
}

#[derive(Deserialize)]
struct Versioned<T> {
    data: T,
}

#[derive(Deserialize)]
struct HeaderMessage {
    slot: String,
}

#[derive(Deserialize)]
struct SignedHeader {
    message: HeaderMessage,
}

#[derive(Deserialize)]
struct HeaderData {
    root: B256,
    canonical: Option<bool>,
    header: SignedHeader,
}

impl BeaconApi {
    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let url = format!("{}{}", self.base.trim_end_matches('/'), path);
        self.agent
            .get(&url)
            .call()
            .map_err(|e| format!("{url}: {e}"))?
            .body_mut()
            .with_config()
            .limit(64 * 1024 * 1024)
            .read_json()
            .map_err(|e| format!("{url}: {e}"))
    }

    fn bootstrap(&self, root: B256) -> Result<Bootstrap<Spec>, String> {
        Ok(self.get::<Versioned<_>>(&format!("/eth/v1/beacon/light_client/bootstrap/{root}"))?.data)
    }

    fn updates(&self, period: u64, count: u64) -> Result<Vec<Update<Spec>>, String> {
        let v: Vec<Versioned<Update<Spec>>> = self.get(&format!(
            "/eth/v1/beacon/light_client/updates?start_period={period}&count={count}"
        ))?;
        Ok(v.into_iter().map(|x| x.data).collect())
    }

    fn finality_update(&self) -> Result<FinalityUpdate<Spec>, String> {
        Ok(self.get::<Versioned<_>>("/eth/v1/beacon/light_client/finality_update")?.data)
    }

    /// `(root, slot)` of the header at `id` (`finalized` or a slot number).
    fn header(&self, id: &str) -> Result<(B256, u64, bool), String> {
        let h: Versioned<HeaderData> = self.get(&format!("/eth/v1/beacon/headers/{id}"))?;
        let slot = h.data.header.message.slot.parse().map_err(|_| "bad slot".to_string())?;
        Ok((h.data.root, slot, h.data.canonical.unwrap_or(true)))
    }
}

fn fork(f: BeaconFork) -> Fork {
    Fork { epoch: f.epoch, fork_version: FixedBytes(f.version) }
}

pub fn forks_from_policy(p: &PolicyConfig) -> Forks {
    let b = &p.beacon;
    Forks {
        genesis: fork(b.genesis),
        altair: fork(b.altair),
        bellatrix: fork(b.bellatrix),
        capella: fork(b.capella),
        deneb: fork(b.deneb),
        electra: fork(b.electra),
        fulu: fork(b.fulu),
        gloas: fork(b.gloas),
    }
}

/// The execution block hash a (verified) light-client header commits to.
pub fn trusted_execution_block_hash(h: &LightClientHeader) -> Result<B256, HeaderError> {
    match h {
        LightClientHeader::Gloas(g) => Ok(g.execution_block_hash),
        other => other
            .execution()
            .map(|e| *e.block_hash())
            .map_err(|_| HeaderError::Proof("light-client header has no execution payload".into())),
    }
}

/// Snapshot of the sync state, for `/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatus {
    pub finalized_slot: u64,
    pub finalized_beacon_root: B256,
    pub execution: Option<VerifiedExecHeader>,
}

struct State {
    store: LightClientStore<Spec>,
    exec: Option<VerifiedExecHeader>,
    /// Beacon root that last passed the multi-source cross-check.
    agreed_root: Option<B256>,
}

pub struct LightClient<R> {
    policy: Arc<PolicyConfig>,
    forks: Forks,
    clock: TrustedClock,
    sources: Vec<BeaconApi>,
    rpc: R,
    state: Mutex<State>,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum StartError {
    #[error(transparent)]
    Time(#[from] crate::time::TimeError),
    #[error("weak-subjectivity checkpoint is {age_secs}s old (max {max_secs}s): a new build is required")]
    CheckpointTooOld { age_secs: u64, max_secs: u64 },
    #[error("no beacon source served a bootstrap matching the checkpoint: {0}")]
    Bootstrap(String),
    #[error(transparent)]
    Header(#[from] HeaderError),
}

impl<R: ExecRpc + Clone> LightClient<R> {
    /// Trusted time, checkpoint age, bootstrap and initial sync. Blocking.
    pub fn start(policy: Arc<PolicyConfig>, rpc: R) -> Result<Self, StartError> {
        let agent = http_agent(Duration::from_secs(30));
        let clock = TrustedClock::from_sources(&policy.time_sources, &agent)?;
        Self::start_with_clock(policy, rpc, clock)
    }

    pub fn start_with_clock(
        policy: Arc<PolicyConfig>,
        rpc: R,
        clock: TrustedClock,
    ) -> Result<Self, StartError> {
        let checkpoint_time =
            policy.beacon.genesis_time + policy.ws_checkpoint_slot * SECONDS_PER_SLOT;
        let age_secs = clock.now_unix().saturating_sub(checkpoint_time);
        if age_secs > policy.max_checkpoint_age_secs {
            return Err(StartError::CheckpointTooOld {
                age_secs,
                max_secs: policy.max_checkpoint_age_secs,
            });
        }

        let agent = http_agent(Duration::from_secs(60));
        let sources: Vec<BeaconApi> = policy
            .beacon_sources
            .iter()
            .map(|b| BeaconApi { base: b.clone(), agent: agent.clone() })
            .collect();
        let forks = forks_from_policy(&policy);

        let mut store = LightClientStore::<Spec>::default();
        let mut errors = Vec::new();
        let mut boot = None;
        for s in &sources {
            match s.bootstrap(policy.ws_checkpoint) {
                Ok(b) => match verify_bootstrap(&b, policy.ws_checkpoint, &forks) {
                    Ok(()) => {
                        boot = Some(b);
                        break;
                    }
                    Err(e) => errors.push(format!("{}: {e}", s.base)),
                },
                Err(e) => errors.push(e),
            }
        }
        let boot = boot.ok_or_else(|| StartError::Bootstrap(errors.join("; ")))?;
        apply_bootstrap(&mut store, &boot);

        let lc = Self {
            policy,
            forks,
            clock,
            sources,
            rpc,
            state: Mutex::new(State { store, exec: None, agreed_root: None }),
        };
        lc.sync_committee_updates()?;
        lc.advance()?;
        Ok(lc)
    }

    fn expected_current_slot(&self) -> u64 {
        self.clock.now_unix().saturating_sub(self.policy.beacon.genesis_time) / SECONDS_PER_SLOT
    }

    /// Apply sync-committee period updates from the store's period up to now.
    fn sync_committee_updates(&self) -> Result<(), HeaderError> {
        let current_period = calc_sync_period::<Spec>(self.expected_current_slot());
        loop {
            let mut st = self.state.lock().unwrap();
            let from = calc_sync_period::<Spec>(st.store.finalized_header.beacon().slot);
            if from > current_period {
                return Ok(());
            }
            let count = (current_period - from + 1).min(MAX_UPDATES_PER_REQUEST);
            let updates = self.first_ok(|s| s.updates(from, count))?;
            if updates.is_empty() {
                return Ok(());
            }
            let mut progressed = false;
            for u in &updates {
                if verify_update(u, self.expected_current_slot(), &st.store, self.genesis_root(), &self.forks)
                    .is_ok()
                {
                    apply_update(&mut st.store, u);
                    progressed = true;
                }
            }
            let after = calc_sync_period::<Spec>(st.store.finalized_header.beacon().slot);
            if !progressed || after == from {
                return Ok(());
            }
        }
    }

    fn genesis_root(&self) -> B256 {
        self.policy.beacon.genesis_validators_root
    }

    fn first_ok<T>(&self, f: impl Fn(&BeaconApi) -> Result<T, String>) -> Result<T, HeaderError> {
        let mut errs = Vec::new();
        for s in &self.sources {
            match f(s) {
                Ok(v) => return Ok(v),
                Err(e) => errs.push(e),
            }
        }
        Err(HeaderError::Rpc(errs.join("; ")))
    }

    /// Follow finality (and the next sync committee when due). Returns true if the
    /// finalized execution head changed. Call periodically.
    pub fn advance(&self) -> Result<bool, HeaderError> {
        let upd = self.first_ok(|s| s.finality_update())?;
        {
            let mut st = self.state.lock().unwrap();
            verify_finality_update(&upd, self.expected_current_slot(), &st.store, self.genesis_root(), &self.forks)
                .map_err(|e| HeaderError::Proof(format!("finality update: {e}")))?;
            apply_finality_update(&mut st.store, &upd);
        }
        let needs_committee = self.state.lock().unwrap().store.next_sync_committee.is_none();
        if needs_committee {
            // Best effort: the next committee may not be published yet.
            let _ = self.sync_committee_updates();
        }

        let header = self.state.lock().unwrap().store.finalized_header.clone();
        let hash = trusted_execution_block_hash(&header)?;
        let mut st = self.state.lock().unwrap();
        if st.exec.as_ref().is_some_and(|e| e.hash == hash) {
            return Ok(false);
        }
        drop(st);
        let exec = VerifiedExecHeader::fetch(&self.rpc, hash)?;
        st = self.state.lock().unwrap();
        st.exec = Some(exec);
        Ok(true)
    }

    pub fn status(&self) -> SyncStatus {
        let st = self.state.lock().unwrap();
        let b = st.store.finalized_header.beacon();
        SyncStatus {
            finalized_slot: b.slot,
            finalized_beacon_root: b.tree_hash_root(),
            execution: st.exec.clone(),
        }
    }

    /// Spec §5.4: `min_beacon_agreement` sources must report our finalized root, or a
    /// later finalized head whose canonical header at our slot is our root.
    fn cross_check(&self, our_root: B256, our_slot: u64) -> Result<(), HeaderError> {
        if self.state.lock().unwrap().agreed_root == Some(our_root) {
            return Ok(());
        }
        let mut agree = 0u64;
        for s in &self.sources {
            let ok = match s.header("finalized") {
                Ok((root, _, _)) if root == our_root => true,
                Ok((_, slot, _)) if slot > our_slot => {
                    matches!(s.header(&our_slot.to_string()), Ok((r, _, true)) if r == our_root)
                }
                _ => false,
            };
            agree += ok as u64;
        }
        if agree < self.policy.min_beacon_agreement {
            return Err(HeaderError::SourceDisagreement);
        }
        self.state.lock().unwrap().agreed_root = Some(our_root);
        Ok(())
    }
}

impl<R: ExecRpc + Clone> HeaderSource for LightClient<R> {
    fn finalized(&self) -> Result<VerifiedExecHeader, HeaderError> {
        let (root, slot, exec) = {
            let st = self.state.lock().unwrap();
            let b = st.store.finalized_header.beacon();
            (b.tree_hash_root(), b.slot, st.exec.clone())
        };
        let exec = exec.ok_or(HeaderError::NotSynced)?;
        self.cross_check(root, slot)?;
        Ok(exec)
    }

    fn by_number(&self, n: u64) -> Result<VerifiedExecHeader, HeaderError> {
        let head = self.finalized()?;
        ancestry::header_at(&self.rpc, &head, n)
    }
}

#[allow(dead_code)]
fn _assert_spec_is_mainnet() {
    // Sepolia and Hoodi use the mainnet preset (512-member committees, 32-slot epochs).
    assert_eq!(<Spec as ConsensusSpec>::slots_per_epoch(), 32);
}
