//! Attestation (spec §6, §8.1). This is the only module that knows about a specific
//! TEE platform.
//!
//! - [`report_data`]: the 64-byte `report_data` layout binding the response-signing key
//!   and the policy hash (and, for fresh quotes, a client nonce).
//! - [`Attester`]: platform abstraction with a dstack/TDX implementation
//!   ([`dstack::DstackTdx`]) and a mock ([`mock::MockAttester`]).
//! - [`quote`]: TD quote body parsing (MRTD, RTMR0-3, report_data, attributes).
//! - [`eventlog`]: RTMR3 replay of the dstack runtime event log and `compose-hash`.
//! - [`image`]: `imageId` derivation, shared by the service's self-check and clients.

pub mod dstack;
pub mod eventlog;
pub mod image;
pub mod mock;
pub mod quote;
pub mod report_data;

use alloy_primitives::Bytes;
use serde::{Deserialize, Serialize};

/// Platform tag used in `imageId` (spec §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Platform {
    Tdx = 1,
    /// Test-only. Never registered in a production ImageRegistry.
    Mock = 255,
}

/// Everything a client needs to verify a quote and recompute `imageId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteBundle {
    pub platform: Platform,
    pub quote: Bytes,
    /// dstack event log (JSON array) as returned by the guest agent.
    pub event_log: String,
    /// dstack VM configuration (JSON), for recomputing RTMR0-2.
    pub vm_config: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AttestError {
    #[error("guest agent: {0}")]
    Agent(String),
    #[error("malformed quote: {0}")]
    Quote(String),
    #[error("event log: {0}")]
    EventLog(String),
}

/// The TEE platform behind a trait, so everything else is platform-independent.
pub trait Attester: Send + Sync {
    fn platform(&self) -> Platform;
    fn quote(&self, report_data: [u8; 64]) -> Result<QuoteBundle, AttestError>;
}
