//! Test header source: the finalized head is whatever the test says it is.

use std::sync::{Arc, Mutex};

use tee_proofdb::ExecRpc;

use crate::{HeaderError, HeaderSource, VerifiedExecHeader, ancestry};

/// A [`HeaderSource`] whose finalized head is set directly by the test. Historical
/// lookups still go through real EIP-2935 ancestry against `rpc`.
pub struct MockHeaderSource<R> {
    rpc: R,
    head: Mutex<Option<VerifiedExecHeader>>,
}

impl<R: ExecRpc + Clone> MockHeaderSource<R> {
    pub fn new(rpc: R) -> Arc<Self> {
        Arc::new(Self { rpc, head: Mutex::new(None) })
    }

    pub fn set_finalized(&self, h: VerifiedExecHeader) {
        *self.head.lock().unwrap() = Some(h);
    }
}

impl<R: ExecRpc + Clone> HeaderSource for MockHeaderSource<R> {
    fn finalized(&self) -> Result<VerifiedExecHeader, HeaderError> {
        self.head.lock().unwrap().clone().ok_or(HeaderError::NotSynced)
    }

    fn by_number(&self, n: u64) -> Result<VerifiedExecHeader, HeaderError> {
        let head = self.finalized()?;
        ancestry::header_at(&self.rpc, &head, n)
    }
}
