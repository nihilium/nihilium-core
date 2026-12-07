//! ark-setup dev <circuit.r1cs> --out-dir <dir> --name <name> [--seed <64 hex> | --seed-label <label>]
//!                [--suite-id <n>] [--compress]
//!
//! Deterministic single-party Groth16 setup over the circom R1CS. Writes <name>.arkkey (proving key + matrices),
//! <name>.arkvk (verifying key) and <name>.vk.json (readable). INSECURE: the toxic waste is derived from the seed,
//! and the keys are flagged as such (the generated verifier exposes INSECURE_DEV_SETUP = true).
use groth16_ark::{arkkey, r1cs, setup};
use std::collections::HashMap;
use std::path::PathBuf;

fn die(msg: &str) -> ! {
    eprintln!("ark-setup: {msg}");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("dev") || args.len() < 2 {
        die("usage: ark-setup dev <circuit.r1cs> --out-dir <dir> --name <name> [--seed <hex>|--seed-label <label>] [--suite-id <n>] [--compress]");
    }
    let r1cs_path = PathBuf::from(&args[1]);
    let mut flags: HashMap<String, String> = HashMap::new();
    let mut i = 2;
    while i < args.len() {
        let k = args[i].strip_prefix("--").unwrap_or_else(|| die(&format!("unexpected {:?}", args[i])));
        if k == "compress" {
            flags.insert(k.into(), String::new());
            i += 1;
        } else {
            flags.insert(k.into(), args.get(i + 1).cloned().unwrap_or_else(|| die(&format!("--{k} needs a value"))));
            i += 2;
        }
    }
    let name = flags.get("name").cloned().unwrap_or_else(|| die("missing --name"));
    let out_dir = PathBuf::from(flags.get("out-dir").cloned().unwrap_or_else(|| die("missing --out-dir")));
    let seed: [u8; 32] = match (flags.get("seed"), flags.get("seed-label")) {
        (Some(h), None) => hex::decode(h.trim_start_matches("0x"))
            .ok()
            .and_then(|b| b.try_into().ok())
            .unwrap_or_else(|| die("--seed must be 32 bytes of hex")),
        (None, label) => setup::seed_from_label(label.map(String::as_str).unwrap_or(&name)),
        _ => die("give --seed or --seed-label, not both"),
    };
    let suite_id: u64 = flags.get("suite-id").map(|s| s.parse().unwrap_or_else(|_| die("bad --suite-id"))).unwrap_or(1);

    let bytes = std::fs::read(&r1cs_path).unwrap_or_else(|e| die(&format!("read {}: {e}", r1cs_path.display())));
    let r = r1cs::read_r1cs(&bytes).unwrap_or_else(|e| die(&e));
    eprintln!(
        "ark-setup: {} constraints, {} wires, {} public; INSECURE dev setup",
        r.constraints.len(),
        r.n_wires,
        r.n_public()
    );
    let t = std::time::Instant::now();
    let key = setup::dev_setup(&r, seed, suite_id).unwrap_or_else(|e| die(&e));
    std::fs::create_dir_all(&out_dir).unwrap();
    let pk_bytes = arkkey::write_ark_key(&key, flags.contains_key("compress")).unwrap();
    let va = key.verifying_artifact();
    std::fs::write(out_dir.join(format!("{name}.arkkey")), &pk_bytes).unwrap();
    std::fs::write(out_dir.join(format!("{name}.arkvk")), arkkey::write_ark_vk(&va)).unwrap();
    std::fs::write(
        out_dir.join(format!("{name}.vk.json")),
        serde_json::to_string_pretty(&arkkey::vk_json(&va)).unwrap() + "\n",
    )
    .unwrap();
    eprintln!("ark-setup: wrote {name}.arkkey ({} KiB), .arkvk, .vk.json in {:.1}s", pk_bytes.len() / 1024, t.elapsed().as_secs_f64());
}
