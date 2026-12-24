//! Test harness: a private anvil chain with the real `ChainedProofV2` and
//! `ConditionVerifierRegistry` deployed, plus fixtures from
//! `contracts/test/fixtures/Fixtures.sol`.
//!
//! Needs `anvil` and `forge` (Foundry) on PATH and `node_modules` installed at the
//! repository root (the fixtures import OpenZeppelin).

pub mod tamper;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use serde_json::{Value, json};
use tee_abi::{IChainedProofV2, ProvingStateV2};
use tee_evaluator::{Evaluator, ImageGate, ImageStatus, Step};
use tee_header::{MockHeaderSource, VerifiedExecHeader};
use tee_policy::{
    BeaconChainSpec, BeaconFork, ExecFork, ExecForkActivation, PolicyConfig, TlsRoots,
};
use tee_proofdb::{ExecRpc, HttpRpc};

sol! {
    interface ICvrAdmin {
        function register(address addr, uint8 role, uint8 kind, address[] stateDeps, string name, string description) external;
        function deregister(address addr) external;
    }
    interface IFixtures {
        function register(address a) external;
        function setKnown(bytes32 root) external;
    }
}

pub const ROLE_CONDITION: u8 = 0;
pub const ROLE_DEPENDENCY: u8 = 1;
pub const KIND_PURE: u8 = 0;
pub const KIND_VIEW: u8 = 1;

fn contracts_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts")
}

static FORGE: Once = Once::new();

/// `forge build` once per test binary.
pub fn forge_build() {
    FORGE.call_once(|| {
        let st = Command::new("forge")
            .arg("build")
            .current_dir(contracts_dir())
            .stdout(Stdio::null())
            .status()
            .expect("forge on PATH");
        assert!(st.success(), "forge build failed");
    });
}

/// Creation bytecode of `name` from `out/<file>/<name>.json`.
pub fn artifact(file: &str, name: &str) -> Vec<u8> {
    forge_build();
    let p = contracts_dir().join("out").join(file).join(format!("{name}.json"));
    let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap_or_else(|_| panic!("{p:?}")))
        .unwrap();
    let hex = v["bytecode"]["object"].as_str().unwrap();
    alloy_primitives::hex::decode(hex).unwrap()
}

pub struct Anvil {
    child: Child,
    pub url: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn spawn_anvil(hardfork: &str) -> Anvil {
    use std::io::{BufRead, BufReader};
    // Port 0: anvil binds a free port itself and prints it, so parallel tests can
    // never race for (or talk to) each other's node.
    let mut child = Command::new("anvil")
        .args(["--port", "0", "--hardfork", hardfork])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("anvil on PATH");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let addr = loop {
        let line = lines.next().expect("anvil exited before listening").unwrap();
        if let Some(a) = line.strip_prefix("Listening on ") {
            break a.trim().to_string();
        }
    };
    // Keep draining stdout so anvil never blocks on a full pipe.
    std::thread::spawn(move || for _ in lines {});
    let url = format!("http://{addr}");
    let rpc = HttpRpc::new(url.clone());
    let deadline = Instant::now() + Duration::from_secs(20);
    while rpc.call::<Value>("eth_chainId", json!([])).is_err() {
        assert!(Instant::now() < deadline, "anvil did not answer");
        std::thread::sleep(Duration::from_millis(50));
    }
    Anvil { child, url }
}

/// A deployed test world.
pub struct World {
    pub anvil: Anvil,
    pub rpc: Arc<HttpRpc>,
    pub from: Address,
    pub chained_proof: Address,
    pub cvr: Address,
    pub dsr: Address,
    pub manual_choice: Address,
    pub value_injection: Address,
    pub datastream: Address,
}

impl World {
    pub fn new() -> Self {
        Self::with_hardfork("prague")
    }

    pub fn with_hardfork(hardfork: &str) -> Self {
        let anvil = spawn_anvil(hardfork);
        let rpc = Arc::new(HttpRpc::new(anvil.url.clone()));
        let accounts: Vec<Address> = rpc.call("eth_accounts", json!([])).unwrap();
        let from = accounts[0];
        let mut w = World {
            anvil,
            rpc,
            from,
            chained_proof: Address::ZERO,
            cvr: Address::ZERO,
            dsr: Address::ZERO,
            manual_choice: Address::ZERO,
            value_injection: Address::ZERO,
            datastream: Address::ZERO,
        };
        w.chained_proof = w.deploy(
            "ChainedProofV2.sol",
            "ChainedProofV2",
            (Address::repeat_byte(1), Address::repeat_byte(1)).abi_encode_params(),
        );
        w.cvr = w.deploy("ConditionVerifierRegistry.sol", "ConditionVerifierRegistry", from.abi_encode());
        w.dsr = w.deploy_fixture("MockDatastreamRegistry", vec![]);
        w.manual_choice = w.deploy("ManualChoice.sol", "ManualChoice", vec![]);
        w.value_injection = w.deploy("ValueInjection.sol", "ValueInjection", vec![]);
        w.datastream = w.deploy_fixture("MockDatastream", vec![]);
        w.register(w.manual_choice, ROLE_CONDITION, "manual_choice");
        w.register(w.value_injection, ROLE_CONDITION, "value_injection");
        w.send(w.dsr, IFixtures::registerCall { a: w.datastream }.abi_encode());
        w
    }

    pub fn deploy(&self, file: &str, name: &str, ctor_args: Vec<u8>) -> Address {
        let mut code = artifact(file, name);
        code.extend_from_slice(&ctor_args);
        let r = self.tx(json!({ "from": self.from, "data": Bytes::from(code), "gas": "0x1c9c380" }));
        serde_json::from_value(r["contractAddress"].clone()).unwrap()
    }

    pub fn deploy_fixture(&self, name: &str, ctor_args: Vec<u8>) -> Address {
        self.deploy("Fixtures.sol", name, ctor_args)
    }

    pub fn send(&self, to: Address, data: Vec<u8>) -> Value {
        self.tx(json!({ "from": self.from, "to": to, "data": Bytes::from(data), "gas": "0x1c9c380" }))
    }

    fn tx(&self, tx: Value) -> Value {
        let h: B256 = self.rpc.call("eth_sendTransaction", json!([tx])).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let r: Value = self.rpc.call("eth_getTransactionReceipt", json!([h])).unwrap();
            if !r.is_null() {
                assert_eq!(r["status"], "0x1", "tx failed: {r}");
                return r;
            }
            assert!(Instant::now() < deadline, "no receipt for {h}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn register(&self, addr: Address, role: u8, name: &str) {
        self.register_with(addr, role, KIND_PURE, vec![], name);
    }

    pub fn register_with(&self, addr: Address, role: u8, kind: u8, deps: Vec<Address>, name: &str) {
        self.send(
            self.cvr,
            ICvrAdmin::registerCall {
                addr,
                role,
                kind,
                stateDeps: deps,
                name: name.into(),
                description: String::new(),
            }
            .abi_encode(),
        );
    }

    pub fn mine(&self) {
        let _: Value = self.rpc.call("evm_mine", json!([])).unwrap();
    }

    /// anvil does not run the EIP-2935 system call. Emulate it: write the hash of every
    /// block so far into the history contract's ring buffer, then mine a block so the
    /// new head's state root commits to them.
    pub fn emulate_eip2935(&self) {
        let head = self.block_number();
        for n in 0..=head {
            let h = self.rpc.get_header_by_number(n).unwrap().unwrap().hash_slow();
            let slot = B256::from(U256::from(n % tee_proofdb::HISTORY_SERVE_WINDOW));
            let _: Value = self
                .rpc
                .call("anvil_setStorageAt", json!([tee_proofdb::HISTORY_STORAGE_ADDRESS, slot, h]))
                .unwrap();
        }
        self.mine();
    }

    pub fn block_number(&self) -> u64 {
        let n: U256 = self.rpc.call("eth_blockNumber", json!([])).unwrap();
        n.to()
    }

    /// The latest anvil header, trusted as "finalized" (the mock light client).
    pub fn latest_header(&self) -> VerifiedExecHeader {
        let h = self.rpc.get_header_by_number(self.block_number()).unwrap().unwrap();
        VerifiedExecHeader::from_header(&h, h.hash_slow()).unwrap()
    }

    pub fn codehash(&self, a: Address) -> B256 {
        let code: Bytes = self.rpc.call("eth_getCode", json!([a, "latest"])).unwrap();
        keccak256(&code)
    }

    pub fn policy(&self) -> PolicyConfig {
        let fork = BeaconFork { epoch: 0, version: [0; 4] };
        PolicyConfig {
            chain_id: 31337,
            ws_checkpoint: B256::ZERO,
            ws_checkpoint_slot: 0,
            max_checkpoint_age_secs: 0,
            chained_proof: self.chained_proof,
            chained_proof_codehash: self.codehash(self.chained_proof),
            contract_registry: self.cvr,
            contract_registry_codehash: self.codehash(self.cvr),
            datastream_registry: self.dsr,
            datastream_registry_codehash: self.codehash(self.dsr),
            image_registry: Address::ZERO,
            image_registry_codehash: B256::ZERO,
            opening_verifier: Address::ZERO,
            keccak_tree_entry: Address::ZERO,
            merkle_tree_proof: Address::ZERO,
            top_level_merkle_proof: Address::ZERO,
            beacon: BeaconChainSpec {
                genesis_time: 0,
                genesis_validators_root: B256::ZERO,
                genesis: fork,
                altair: fork,
                bellatrix: fork,
                capella: fork,
                deneb: fork,
                electra: fork,
                fulu: fork,
                gloas: fork,
            },
            exec_forks: vec![ExecForkActivation { timestamp: 0, fork: ExecFork::Prague }],
            beacon_sources: vec![],
            min_beacon_agreement: 0,
            tls_roots: TlsRoots::WebpkiMozilla,
            time_sources: vec![],
            gas_cap_per_call: 1 << 24,
            max_steps: 64,
        }
    }

    /// Evaluator over this chain with the given policy and RPC, finalized head = latest.
    pub fn evaluator_with<R: ExecRpc + Clone + 'static>(
        &self,
        policy: PolicyConfig,
        rpc: R,
    ) -> (Evaluator<R>, Arc<MockHeaderSource<R>>) {
        let headers = MockHeaderSource::new(rpc.clone());
        headers.set_finalized(self.latest_header());
        let ev = Evaluator::new(
            Arc::new(policy),
            headers.clone(),
            rpc,
            Arc::new(ImageGate::new(ImageStatus::Acceptable)),
        );
        (ev, headers)
    }

    pub fn evaluator(&self) -> (Evaluator<Arc<HttpRpc>>, Arc<MockHeaderSource<Arc<HttpRpc>>>) {
        self.evaluator_with(self.policy(), self.rpc.clone())
    }

    /// Reference evaluation: the same steps as plain `eth_call`s of the `_dryrun_*`
    /// functions on anvil at `latest` (ignore_proof = false). Returns the final state,
    /// or `None` if any step reverts.
    pub fn reference(&self, initiator: Address, steps: &[Step]) -> Option<ProvingStateV2> {
        use IChainedProofV2 as C;
        let mut state = ProvingStateV2 { initiator, ..Default::default() };
        for s in steps {
            let data: Vec<u8> = match s.clone() {
                Step::PrepareNextProof { verifier, must_be_true, public_inputs, proof } => {
                    C::_dryrun_prepare_next_proofCall {
                        state,
                        _verifier: verifier,
                        _verifierMustBeTrue: must_be_true,
                        _publicInputs: public_inputs,
                        _proof: proof,
                    }
                    .abi_encode()
                }
                Step::ValidateDataRoot { datastream, output_signal_index } => {
                    C::_dryrun_validate_data_rootCall { state, datastream, output_signal_index }
                        .abi_encode()
                }
                Step::StaticInput { value, public_input_index } => {
                    C::_dryrun_chain_static_inputCall { state, value, public_input_index }.abi_encode()
                }
                Step::PassSignal { public_input_indexes, output_indexes } => {
                    C::_dryrun_chain_pass_signalCall { state, public_input_indexes, output_indexes }
                        .abi_encode()
                }
                Step::ChainProofVerify { mask } => {
                    C::_dryrun_chain_proof_verifyCall { state, mask, ignore_proof: false }.abi_encode()
                }
            };
            let out: Bytes = self
                .rpc
                .call(
                    "eth_call",
                    json!([{ "to": self.chained_proof, "data": Bytes::from(data), "gas": "0x1000000" }, "latest"]),
                )
                .ok()?;
            state = ProvingStateV2::abi_decode(&out).ok()?;
        }
        Some(state)
    }
}

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

/// `Prepare(verifier, true, inputs, "")` followed by `Verify(mask)`.
pub fn prepare_verify(verifier: Address, inputs: Vec<B256>, mask: u64) -> Vec<Step> {
    vec![
        Step::PrepareNextProof {
            verifier,
            must_be_true: true,
            public_inputs: inputs,
            proof: Bytes::new(),
        },
        Step::ChainProofVerify { mask: U256::from(mask) },
    ]
}

pub fn word(n: u64) -> B256 {
    B256::from(U256::from(n))
}
