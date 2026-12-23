//! Live smoke test against public Sepolia endpoints. Network access required:
//! `cargo test -p tee-header --test sepolia_live -- --ignored --nocapture`
//! (set SEPOLIA_RPC to override the execution endpoint).

use std::sync::Arc;

use tee_header::{HeaderSource, LightClient};
use tee_proofdb::HttpRpc;

#[test]
#[ignore = "needs network"]
fn sync_from_pinned_checkpoint() {
    let policy = Arc::new(tee_policy::sepolia::policy());
    let url = std::env::var("SEPOLIA_RPC")
        .unwrap_or_else(|_| "https://ethereum-sepolia-rpc.publicnode.com".into());
    let rpc = Arc::new(HttpRpc::new(url));
    let lc = LightClient::start(policy, rpc).expect("light client start");
    let st = lc.status();
    println!("finalized beacon slot {} root {}", st.finalized_slot, st.finalized_beacon_root);
    let head = lc.finalized().expect("finalized + cross-check");
    println!("finalized execution block {} {}", head.number, head.hash);
    assert!(st.finalized_slot > tee_policy::sepolia::policy().ws_checkpoint_slot);
    let old = lc.by_number(head.number - 100).expect("EIP-2935 ancestry");
    println!("ancestor {} {}", old.number, old.hash);
    assert_eq!(old.number, head.number - 100);
}
