//! Refresh the weak-subjectivity checkpoint pinned in the policy source.
//!
//! Asks every configured beacon source for its finalized header; a root reported by at
//! least `min_beacon_agreement` sources, for which a light-client bootstrap is served,
//! replaces `ws_checkpoint` / `ws_checkpoint_slot` in `crates/policy/src/<network>.rs`.
//! The change is a source edit to be reviewed and committed (it changes `policy_hash`,
//! hence every `imageId`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value> {
    Ok(agent.get(url).call().with_context(|| format!("GET {url}"))?.body_mut().read_json()?)
}

pub fn refresh(root: &Path) -> Result<()> {
    let policy = tee_policy::active();
    let agent: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(30))).build().into();

    let mut votes: BTreeMap<(String, u64), Vec<String>> = BTreeMap::new();
    for src in &policy.beacon_sources {
        match get_json(&agent, &format!("{src}/eth/v1/beacon/headers/finalized")) {
            Ok(v) => {
                let root_hex = v["data"]["root"].as_str().unwrap_or_default().to_string();
                let slot: u64 = v["data"]["header"]["message"]["slot"].as_str().unwrap_or("0").parse()?;
                eprintln!("{src}: finalized slot {slot} root {root_hex}");
                votes.entry((root_hex, slot)).or_default().push(src.clone());
            }
            Err(e) => eprintln!("{src}: {e:#}"),
        }
    }
    let Some(((root_hex, slot), srcs)) = votes
        .into_iter()
        .filter(|(_, s)| s.len() as u64 >= policy.min_beacon_agreement)
        .max_by_key(|((_, slot), _)| *slot)
    else {
        bail!("fewer than {} sources agree on a finalized root; retry", policy.min_beacon_agreement);
    };
    ensure!(root_hex.len() == 66 && root_hex.starts_with("0x"), "bad root {root_hex}");
    let served = srcs.iter().any(|s| {
        agent.get(&format!("{s}/eth/v1/beacon/light_client/bootstrap/{root_hex}")).call().is_ok()
    });
    ensure!(served, "no agreeing source serves a light-client bootstrap for {root_hex}");

    let file = root.join("crates/policy/src/sepolia.rs");
    let src = fs::read_to_string(&file)?;
    let mut out = String::with_capacity(src.len());
    let (mut n_root, mut n_slot) = (0, 0);
    for line in src.lines() {
        let indent = &line[..line.len() - line.trim_start().len()];
        if line.trim_start().starts_with("ws_checkpoint: b256!(") {
            out.push_str(&format!("{indent}ws_checkpoint: b256!(\"{}\"),", &root_hex[2..]));
            n_root += 1;
        } else if line.trim_start().starts_with("ws_checkpoint_slot:") {
            out.push_str(&format!("{indent}ws_checkpoint_slot: {slot},"));
            n_slot += 1;
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    ensure!(n_root == 1 && n_slot == 1, "could not find the checkpoint lines in {}", file.display());
    fs::write(&file, out)?;
    println!("ws_checkpoint = {root_hex} (slot {slot}), agreed by {srcs:?}");
    println!("updated {}; review, run the tests and commit", file.display());
    Ok(())
}
