//! Sepolia (chain 11155111) policy.
//!
//! Contract pins verified against Sepolia on 2026-12-15 (`cast codehash`).
//! `ws_checkpoint` is the finalized beacon root at that time; refresh it with
//! `cargo xtask checkpoint` before every release (it must be younger than
//! `max_checkpoint_age_secs` when the image boots).
//!
//! DatastreamRegistry (`packages/registry/deployments-11155111.json`) and
//! ImageRegistry (`contracts/deployments-11155111.json`) were deployed and pinned
//! the same day.

use alloy_primitives::{address, b256};

use crate::*;

pub fn policy() -> PolicyConfig {
    PolicyConfig {
        chain_id: 11155111,
        ws_checkpoint: b256!("a97c9524d9ee2ba28e9aeaa3cbdb12982f120b397626be2acdcba098566c2b76"),
        ws_checkpoint_slot: 11800736,
        max_checkpoint_age_secs: 14 * 24 * 3600,
        chained_proof: address!("0858B09B9Ca5824185a35b9Ce3a18f49fA077e7e"),
        chained_proof_codehash: b256!(
            "718b5b2eb13140c7222a2e5a350d92e2c87e17faf4aed3bb926cc526b1b2363f"
        ),
        contract_registry: address!("f9481Ea865977c3de8107dAA448Db80C9E5dBc45"),
        contract_registry_codehash: b256!(
            "3b3994349205935a2b27633d759082019304973e54798599b249ceeae23a3385"
        ),
        datastream_registry: address!("682604a1122d27A088b1c1E8812AB77bD73f6f9E"),
        datastream_registry_codehash: b256!(
            "8fec8a1a5ed75a8b292c144d17999202211b766963ce20a30672adc96239d00f"
        ),
        image_registry: address!("6988158332002f14a00E0431349710433a805757"),
        image_registry_codehash: b256!(
            "e5e2113c876210b6d470667f53570b73ffe80ca471a18dd49a380161354cf287"
        ),
        beacon: BeaconChainSpec {
            genesis_time: 1655733600,
            genesis_validators_root: b256!(
                "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078"
            ),
            genesis: BeaconFork { epoch: 0, version: [0x90, 0x00, 0x00, 0x69] },
            altair: BeaconFork { epoch: 50, version: [0x90, 0x00, 0x00, 0x70] },
            bellatrix: BeaconFork { epoch: 100, version: [0x90, 0x00, 0x00, 0x71] },
            capella: BeaconFork { epoch: 56832, version: [0x90, 0x00, 0x00, 0x72] },
            deneb: BeaconFork { epoch: 132608, version: [0x90, 0x00, 0x00, 0x73] },
            electra: BeaconFork { epoch: 222464, version: [0x90, 0x00, 0x00, 0x74] },
            fulu: BeaconFork { epoch: 272640, version: [0x90, 0x00, 0x00, 0x75] },
            gloas: BeaconFork { epoch: 353024, version: [0x90, 0x00, 0x00, 0x76] },
        },
        exec_forks: vec![
            ExecForkActivation { timestamp: 1706655072, fork: ExecFork::Cancun },
            ExecForkActivation { timestamp: 1741159776, fork: ExecFork::Prague },
            ExecForkActivation { timestamp: 1760427360, fork: ExecFork::Osaka },
            ExecForkActivation { timestamp: 1791294816, fork: ExecFork::Amsterdam },
        ],
        beacon_sources: vec![
            "https://ethereum-sepolia-beacon-api.publicnode.com".into(),
            "https://lodestar-sepolia.chainsafe.io".into(),
            "https://sepolia.beaconstate.info".into(),
        ],
        min_beacon_agreement: 2,
        tls_roots: TlsRoots::WebpkiMozilla,
        time_sources: vec![
            "https://www.cloudflare.com".into(),
            "https://www.google.com".into(),
            "https://www.apple.com".into(),
            "https://www.microsoft.com".into(),
            "https://www.amazon.com".into(),
        ],
        // EIP-7825 transaction gas cap; also the most the on-chain SlashingAuthority
        // can spend per step.
        gas_cap_per_call: 1 << 24,
        max_steps: 64,
    }
}
