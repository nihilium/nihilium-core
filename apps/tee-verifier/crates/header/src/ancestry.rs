//! EIP-2935 ancestry (spec §5.3): a finalized block's hash, proven from the history
//! contract's storage at the finalized head, then its header checked against it.

use tee_proofdb::{ExecRpc, HISTORY_SERVE_WINDOW, ProofDb};

use crate::{HeaderError, VerifiedExecHeader};

/// The verified header of block `n`, given the verified finalized `head`.
///
/// Valid for `head.number - n < HISTORY_SERVE_WINDOW` (the spec's conservative
/// bound); older blocks are `TooOld` and need an archive-backed design.
pub fn header_at<R: ExecRpc + Clone>(
    rpc: &R,
    head: &VerifiedExecHeader,
    n: u64,
) -> Result<VerifiedExecHeader, HeaderError> {
    if n == head.number {
        return Ok(head.clone());
    }
    if n > head.number {
        return Err(HeaderError::NotFinalized(n));
    }
    if head.number - n >= HISTORY_SERVE_WINDOW {
        return Err(HeaderError::TooOld(n));
    }
    let db = ProofDb::new(rpc.clone(), head.number, head.state_root);
    let proven = db.history_block_hash(n)?;
    let h = rpc
        .get_header_by_number(n)
        .map_err(|e| HeaderError::Rpc(e.to_string()))?
        .ok_or(HeaderError::Missing(proven))?;
    let v = VerifiedExecHeader::from_header(&h, proven)?;
    if v.number != n {
        return Err(HeaderError::Proof(format!("header number {} != {n}", v.number)));
    }
    Ok(v)
}
