//! The service's view of the chain: a [`HeaderSource`] for the evaluator plus a snapshot
//! for `/status` and the envelope anchor.

use std::sync::{Arc, OnceLock};

use alloy_primitives::B256;
use tee_header::light_client::LightClient;
use tee_header::{HeaderError, HeaderSource, VerifiedExecHeader};
use tee_proofdb::ExecRpc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSnapshot {
    pub finalized_slot: u64,
    pub finalized_beacon_root: B256,
    pub exec: VerifiedExecHeader,
}

pub trait Chain: HeaderSource {
    /// `None` until the first finalized execution header has been verified.
    fn snapshot(&self) -> Option<ChainSnapshot>;
    /// Follow finality. Blocking.
    fn advance(&self) -> Result<(), HeaderError>;
}

/// The production chain: not synced until the light client has started, then the
/// light client.
pub struct SyncingChain<R> {
    lc: OnceLock<LightClient<R>>,
}

impl<R> Default for SyncingChain<R> {
    fn default() -> Self {
        Self { lc: OnceLock::new() }
    }
}

impl<R: ExecRpc + Clone + Send + Sync> SyncingChain<R> {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Install the started light client. Only the first call has an effect.
    pub fn set(&self, lc: LightClient<R>) {
        let _ = self.lc.set(lc);
    }

    fn lc(&self) -> Result<&LightClient<R>, HeaderError> {
        self.lc.get().ok_or(HeaderError::NotSynced)
    }
}

impl<R: ExecRpc + Clone + Send + Sync> HeaderSource for SyncingChain<R> {
    fn finalized(&self) -> Result<VerifiedExecHeader, HeaderError> {
        self.lc()?.finalized()
    }

    fn by_number(&self, n: u64) -> Result<VerifiedExecHeader, HeaderError> {
        self.lc()?.by_number(n)
    }
}

impl<R: ExecRpc + Clone + Send + Sync> Chain for SyncingChain<R> {
    fn snapshot(&self) -> Option<ChainSnapshot> {
        let s = self.lc.get()?.status();
        Some(ChainSnapshot {
            finalized_slot: s.finalized_slot,
            finalized_beacon_root: s.finalized_beacon_root,
            exec: s.execution?,
        })
    }

    fn advance(&self) -> Result<(), HeaderError> {
        self.lc()?.advance().map(|_| ())
    }
}

/// Adapter for tests: any [`HeaderSource`] (e.g. `MockHeaderSource`) as a [`Chain`], with
/// no beacon slot/root.
pub struct HeaderChain<H: ?Sized>(pub Arc<H>);

impl<H: HeaderSource + ?Sized> HeaderSource for HeaderChain<H> {
    fn finalized(&self) -> Result<VerifiedExecHeader, HeaderError> {
        self.0.finalized()
    }

    fn by_number(&self, n: u64) -> Result<VerifiedExecHeader, HeaderError> {
        self.0.by_number(n)
    }
}

impl<H: HeaderSource + ?Sized> Chain for HeaderChain<H> {
    fn snapshot(&self) -> Option<ChainSnapshot> {
        let exec = self.0.finalized().ok()?;
        Some(ChainSnapshot { finalized_slot: 0, finalized_beacon_root: B256::ZERO, exec })
    }

    fn advance(&self) -> Result<(), HeaderError> {
        Ok(())
    }
}
