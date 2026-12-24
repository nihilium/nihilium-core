//! Public types of the in-process interface (spec §5.5, §5.6).

use alloy_primitives::{Address, B256, Bytes, U256};

/// One step of a `ChainedProofV2` condition chain.
///
/// `ChainProofVerify` has no `ignore_proof` field: the evaluator always passes
/// `false`. Because `ignore_proof` is not hashed into `current_hash`, allowing it
/// would let a chain skip verification and still reach the committed root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    PrepareNextProof {
        verifier: Address,
        must_be_true: bool,
        public_inputs: Vec<B256>,
        proof: Bytes,
    },
    ValidateDataRoot {
        datastream: Address,
        output_signal_index: U256,
    },
    StaticInput {
        value: B256,
        public_input_index: U256,
    },
    PassSignal {
        public_input_indexes: [U256; 2],
        output_indexes: [U256; 2],
    },
    ChainProofVerify {
        mask: U256,
    },
}

/// Shows that a condition path is one of the paths a seal package is bound to: a Keccak
/// Merkle proof from the path's hash to the package's unseal root.
///
/// A package commits to a tree of paths, so that a seal can offer alternatives (forks). The
/// hash of a path is `current_hash` after its last step; an inner node is
/// `keccak256(left || right)`. An empty proof says the root is the path hash itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PathProof {
    /// The sibling at each level, from the leaf up. At most 256.
    pub elements: Vec<B256>,
    /// The position of the path in the tree: bit `i` set means the path is the right child
    /// at level `i`.
    pub index: U256,
}

/// What a sealed secret's condition commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionSpec {
    /// The unseal root of the seal package: the Merkle root over the hashes of the condition
    /// paths the package is bound to. The opening step of the path outputs it.
    pub expected_unseal_root: B256,
    /// Where the evaluated path sits under that root.
    pub path_proof: PathProof,
    /// `ProvingStateV2.initiator` of the canonical initial state.
    pub initiator: Address,
    /// Optional constraints on `final.outputs[index]`.
    pub required_outputs: Vec<(u32, B256)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Holds {
        block_number: u64,
        block_hash: B256,
        state_root: B256,
        /// `hashProvingState(final)`.
        final_state_hash: B256,
    },
    DoesNotHold {
        step_index: Option<usize>,
        reason: DoesNotHold,
    },
    /// Could not decide. Never a reason to release, and never to be read as
    /// `DoesNotHold` either.
    Unavailable(UnavailableReason),
}

impl Outcome {
    pub fn holds(&self) -> bool {
        matches!(self, Outcome::Holds { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DoesNotHold {
    #[error("empty condition chain")]
    EmptyChain,
    #[error("too many steps ({got} > {max})")]
    TooManySteps { got: usize, max: u64 },
    #[error("contract {address} is not eligible: {why}")]
    NotEligible { address: Address, why: &'static str },
    #[error("step reverted (0x{data})", data = alloy_primitives::hex::encode(.0))]
    Reverted(Bytes),
    #[error("step halted: {0}")]
    Halted(String),
    #[error("step used an opcode the evaluator does not support: 0x{0:02x}")]
    UnsupportedOpcode(u8),
    #[error("step returned data that is not a ProvingStateV2")]
    BadReturnData,
    #[error("chain does not end with a verify step")]
    UnfinishedChain,
    #[error("the path is not under the unseal root")]
    RootMismatch,
    #[error("path proof has more than 256 levels")]
    BadPathProof,
    #[error("required output {index} missing or different")]
    RequiredOutputMismatch { index: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnavailableReason {
    #[error("light client not synced")]
    NotSynced,
    #[error("block {0} is not finalized")]
    NotFinalized(u64),
    #[error("block {0} is outside the EIP-2935 window")]
    TooOld(u64),
    #[error("beacon sources disagree")]
    SourceDisagreement,
    #[error("this image is revoked or not (yet) acceptable in the image registry")]
    ImageRevoked,
    #[error("no execution fork known for timestamp {0}")]
    UnsupportedFork(u64),
    #[error("pinned contract {0} does not have the pinned code hash at this block")]
    PolicyPinMismatch(Address),
    #[error("rpc: {0}")]
    Rpc(String),
    #[error("proof: {0}")]
    Proof(String),
    #[error("internal: {0}")]
    Internal(String),
}
