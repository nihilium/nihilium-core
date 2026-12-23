//! Measured policy configuration (spec §4).
//!
//! Every value here is compiled into the image: there are no runtime overrides. The
//! untrusted execution RPC endpoint and listen address are runtime settings and are
//! deliberately *not* part of the policy.
//!
//! `policy_hash = keccak256(abi.encode(PolicyAbi))` goes into every signed response
//! and every image-registry entry.

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolValue, sol};

#[cfg(feature = "sepolia")]
pub mod sepolia;

/// BLS12-381 scalar field modulus `r`. The unseal root is `current_hash mod r`
/// (`SlashingAuthority._reducedRoot`, `NihiliumParams.FIELD_MODULUS`).
pub const UNSEAL_FIELD_MODULUS: U256 = U256::from_be_slice(&[
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
]);

/// Execution-layer hard forks the evaluator knows how to run. Mapped onto revm's
/// `SpecId` by the evaluator, so this crate stays free of revm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ExecFork {
    Cancun = 1,
    Prague = 2,
    Osaka = 3,
    Amsterdam = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecForkActivation {
    pub timestamp: u64,
    pub fork: ExecFork,
}

/// One beacon-chain fork (epoch + 4-byte version), as the light client needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconFork {
    pub epoch: u64,
    pub version: [u8; 4],
}

/// Beacon-chain constants for the sync-committee light client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconChainSpec {
    pub genesis_time: u64,
    pub genesis_validators_root: B256,
    pub genesis: BeaconFork,
    pub altair: BeaconFork,
    pub bellatrix: BeaconFork,
    pub capella: BeaconFork,
    pub deneb: BeaconFork,
    pub electra: BeaconFork,
    pub fulu: BeaconFork,
    pub gloas: BeaconFork,
}

impl BeaconChainSpec {
    fn forks(&self) -> [BeaconFork; 8] {
        [
            self.genesis,
            self.altair,
            self.bellatrix,
            self.capella,
            self.deneb,
            self.electra,
            self.fulu,
            self.gloas,
        ]
    }
}

/// Which TLS trust anchors the in-TEE HTTPS clients use. Only the Mozilla set shipped
/// by the pinned `webpki-roots` crate exists today; its content hash is part of the
/// policy hash, so a roots change is a policy change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRoots {
    WebpkiMozilla,
}

impl TlsRoots {
    /// keccak over the (subject, spki, name_constraints) of every anchor, in order.
    pub fn content_hash(&self) -> B256 {
        match self {
            TlsRoots::WebpkiMozilla => {
                let mut buf = Vec::new();
                for ta in webpki_roots::TLS_SERVER_ROOTS {
                    for part in [
                        ta.subject.as_ref(),
                        ta.subject_public_key_info.as_ref(),
                        ta.name_constraints.as_ref().map(|c| c.as_ref()).unwrap_or(&[]),
                    ] {
                        buf.extend_from_slice(&(part.len() as u32).to_be_bytes());
                        buf.extend_from_slice(part);
                    }
                }
                keccak256(&buf)
            }
        }
    }
}

/// The measured configuration. Constructed at compile time for release images
/// (see [`active`]); tests build their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub chain_id: u64,
    /// Weak-subjectivity checkpoint: a finalized beacon block root at an epoch boundary.
    pub ws_checkpoint: B256,
    pub ws_checkpoint_slot: u64,
    pub max_checkpoint_age_secs: u64,
    pub chained_proof: Address,
    pub chained_proof_codehash: B256,
    /// ConditionVerifierRegistry (verifier + dependency eligibility).
    pub contract_registry: Address,
    pub contract_registry_codehash: B256,
    /// DatastreamRegistry (eligibility of `ValidateDataRoot` datastreams). Zero means
    /// "not deployed": every datastream is then ineligible.
    pub datastream_registry: Address,
    pub datastream_registry_codehash: B256,
    /// ImageRegistry (spec §8). Zero means "not deployed": the image self-check then
    /// fails closed.
    pub image_registry: Address,
    pub image_registry_codehash: B256,
    pub beacon: BeaconChainSpec,
    pub exec_forks: Vec<ExecForkActivation>,
    pub beacon_sources: Vec<String>,
    pub min_beacon_agreement: u64,
    pub tls_roots: TlsRoots,
    /// HTTPS endpoints whose `Date` header is used for the startup checkpoint-age check.
    pub time_sources: Vec<String>,
    pub gas_cap_per_call: u64,
    pub max_steps: u64,
}

sol! {
    struct BeaconForkAbi { uint64 epoch; bytes4 version; }
    struct ExecForkAbi { uint64 timestamp; uint8 fork; }
    struct PolicyAbi {
        uint64 chainId;
        bytes32 wsCheckpoint;
        uint64 wsCheckpointSlot;
        uint64 maxCheckpointAgeSecs;
        address chainedProof;
        bytes32 chainedProofCodehash;
        address contractRegistry;
        bytes32 contractRegistryCodehash;
        address datastreamRegistry;
        bytes32 datastreamRegistryCodehash;
        address imageRegistry;
        bytes32 imageRegistryCodehash;
        uint64 beaconGenesisTime;
        bytes32 beaconGenesisValidatorsRoot;
        BeaconForkAbi[] beaconForks;
        ExecForkAbi[] execForks;
        string[] beaconSources;
        uint64 minBeaconAgreement;
        bytes32 tlsRootsHash;
        string[] timeSources;
        uint64 gasCapPerCall;
        uint64 maxSteps;
        uint256 unsealFieldModulus;
    }
}

impl PolicyConfig {
    pub fn to_abi(&self) -> PolicyAbi {
        PolicyAbi {
            chainId: self.chain_id,
            wsCheckpoint: self.ws_checkpoint,
            wsCheckpointSlot: self.ws_checkpoint_slot,
            maxCheckpointAgeSecs: self.max_checkpoint_age_secs,
            chainedProof: self.chained_proof,
            chainedProofCodehash: self.chained_proof_codehash,
            contractRegistry: self.contract_registry,
            contractRegistryCodehash: self.contract_registry_codehash,
            datastreamRegistry: self.datastream_registry,
            datastreamRegistryCodehash: self.datastream_registry_codehash,
            imageRegistry: self.image_registry,
            imageRegistryCodehash: self.image_registry_codehash,
            beaconGenesisTime: self.beacon.genesis_time,
            beaconGenesisValidatorsRoot: self.beacon.genesis_validators_root,
            beaconForks: self
                .beacon
                .forks()
                .iter()
                .map(|f| BeaconForkAbi { epoch: f.epoch, version: f.version.into() })
                .collect(),
            execForks: self
                .exec_forks
                .iter()
                .map(|f| ExecForkAbi { timestamp: f.timestamp, fork: f.fork as u8 })
                .collect(),
            beaconSources: self.beacon_sources.clone(),
            minBeaconAgreement: self.min_beacon_agreement,
            tlsRootsHash: self.tls_roots.content_hash(),
            timeSources: self.time_sources.clone(),
            gasCapPerCall: self.gas_cap_per_call,
            maxSteps: self.max_steps,
            unsealFieldModulus: UNSEAL_FIELD_MODULUS,
        }
    }

    /// `keccak256(abi.encode(PolicyAbi))`.
    pub fn policy_hash(&self) -> B256 {
        keccak256(self.to_abi().abi_encode())
    }

    /// The execution fork active at `timestamp`, or `None` if the timestamp precedes
    /// every known activation.
    ///
    /// A fork the image does not know about yet cannot be detected here (its
    /// activation timestamp is unknown at build time); the beacon light client stops
    /// following the chain at an unknown beacon fork version instead, which fails
    /// closed (`Unavailable`).
    pub fn exec_fork_at(&self, timestamp: u64) -> Option<ExecFork> {
        self.exec_forks
            .iter()
            .filter(|f| f.timestamp <= timestamp)
            .max_by_key(|f| f.timestamp)
            .map(|f| f.fork)
    }

    /// Release images must have every contract deployed and pinned. Used by the
    /// release tooling; development and test policies may leave registries unset.
    pub fn release_problems(&self) -> Vec<&'static str> {
        let mut p = Vec::new();
        let pins = [
            (self.chained_proof, self.chained_proof_codehash, "chained_proof"),
            (self.contract_registry, self.contract_registry_codehash, "contract_registry"),
            (self.datastream_registry, self.datastream_registry_codehash, "datastream_registry"),
            (self.image_registry, self.image_registry_codehash, "image_registry"),
        ];
        for (a, h, name) in pins {
            if a.is_zero() || h.is_zero() {
                p.push(name);
            }
        }
        if self.ws_checkpoint.is_zero() {
            p.push("ws_checkpoint");
        }
        if (self.min_beacon_agreement as usize) > self.beacon_sources.len() {
            p.push("min_beacon_agreement > beacon_sources");
        }
        if self.time_sources.len() < 3 {
            p.push("time_sources (need >= 3 for a majority)");
        }
        p
    }
}

/// The policy compiled into this build.
#[cfg(feature = "sepolia")]
pub fn active() -> &'static PolicyConfig {
    use std::sync::LazyLock;
    static P: LazyLock<PolicyConfig> = LazyLock::new(sepolia::policy);
    &P
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modulus_matches_bls12_381_fr() {
        let r = U256::from_str_radix(
            "52435875175126190479447740508185965837690552500527637822603658699938581184513",
            10,
        )
        .unwrap();
        assert_eq!(UNSEAL_FIELD_MODULUS, r);
    }

    #[cfg(feature = "sepolia")]
    #[test]
    fn policy_hash_is_stable_and_sensitive() {
        let p = sepolia::policy();
        let h = p.policy_hash();
        assert_eq!(h, sepolia::policy().policy_hash());
        let mut q = p.clone();
        q.max_steps += 1;
        assert_ne!(h, q.policy_hash());
    }

    #[cfg(feature = "sepolia")]
    #[test]
    fn fork_lookup() {
        let p = sepolia::policy();
        assert_eq!(p.exec_fork_at(1741159776), Some(ExecFork::Prague));
        assert_eq!(p.exec_fork_at(1791294816), Some(ExecFork::Amsterdam));
        assert_eq!(p.exec_fork_at(0), None);
    }
}
