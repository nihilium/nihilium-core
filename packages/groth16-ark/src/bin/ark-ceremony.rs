//! ark-ceremony: the multi-party trusted setup for the Groth16 keys (see packages/groth16-ark/CEREMONY.md).
//!
//!   ark-ceremony phase1-new        --power <p> --out <file>
//!   ark-ceremony phase1-contribute --in <file> --out <file> [--entropy <text>]
//!   ark-ceremony phase1-beacon     --in <file> --out <file> --beacon <hex> --iterations-exp <k>
//!   ark-ceremony phase1-verify     --in <file>
//!   ark-ceremony phase2-new        --phase1 <file> --r1cs <circuit.r1cs> --out <file>
//!   ark-ceremony phase2-contribute --in <file> --out <file> [--entropy <text>]
//!   ark-ceremony phase2-beacon     --in <file> --out <file> --beacon <hex> --iterations-exp <k>
//!   ark-ceremony phase2-verify     --phase1 <file> --r1cs <circuit.r1cs> --in <file>
//!   ark-ceremony export            --phase1 <file> --r1cs <circuit.r1cs> --in <phase2 file> --out-dir <dir>
//!                                  --name <name> [--suite-id <n>] [--compress]
//!
//! A contribution prints its hash: the contributor publishes it, and anyone can find it in `*-verify` output.
//! Contributions draw on the OS random source mixed with --entropy; the secret never leaves memory.
use groth16_ark::arkkey::{self, ProvingArtifact};
use groth16_ark::ceremony::phase1::Phase1;
use groth16_ark::ceremony::phase2::Phase2;
use groth16_ark::ceremony::{beacon_rng, contribution_rng, hex64};
use groth16_ark::{r1cs, setup};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn die(msg: &str) -> ! {
    eprintln!("ark-ceremony: {msg}");
    std::process::exit(2)
}

struct Args(HashMap<String, String>);

impl Args {
    fn parse(rest: &[String]) -> Args {
        let mut m = HashMap::new();
        let mut i = 0;
        while i < rest.len() {
            let k = rest[i].strip_prefix("--").unwrap_or_else(|| die(&format!("unexpected {:?}", rest[i])));
            if k == "compress" {
                m.insert(k.to_string(), String::new());
                i += 1;
            } else {
                let v = rest.get(i + 1).unwrap_or_else(|| die(&format!("--{k} needs a value")));
                m.insert(k.to_string(), v.clone());
                i += 2;
            }
        }
        Args(m)
    }
    fn get(&self, k: &str) -> String {
        self.0.get(k).cloned().unwrap_or_else(|| die(&format!("missing --{k}")))
    }
    fn opt(&self, k: &str) -> Option<String> {
        self.0.get(k).cloned()
    }
    fn path(&self, k: &str) -> PathBuf {
        PathBuf::from(self.get(k))
    }
}

fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| die(&format!("read {}: {e}", p.display())))
}

fn write(p: &Path, bytes: &[u8]) {
    if p.exists() {
        die(&format!("{} exists; refusing to overwrite a ceremony file", p.display()));
    }
    std::fs::write(p, bytes).unwrap_or_else(|e| die(&format!("write {}: {e}", p.display())));
}

fn phase1(p: &Path) -> Phase1 {
    Phase1::from_bytes(&read(p)).unwrap_or_else(|e| die(&e))
}

fn phase2(p: &Path) -> Phase2 {
    Phase2::from_bytes(&read(p)).unwrap_or_else(|e| die(&e))
}

fn circuit(p: &Path) -> r1cs::R1cs {
    r1cs::read_r1cs(&read(p)).unwrap_or_else(|e| die(&e))
}

fn beacon(a: &Args) -> rand_chacha::ChaCha20Rng {
    let b = hex::decode(a.get("beacon").trim_start_matches("0x")).unwrap_or_else(|_| die("--beacon must be hex"));
    let k: u32 = a.get("iterations-exp").parse().unwrap_or_else(|_| die("bad --iterations-exp"));
    if k > 40 {
        die("--iterations-exp at most 40");
    }
    eprintln!("ark-ceremony: deriving the beacon contribution (2^{k} SHA-256 iterations)");
    beacon_rng(&b, k)
}

fn print_hashes(phase: &str, hashes: &[[u8; 64]]) {
    for (i, h) in hashes.iter().enumerate() {
        println!("{phase} contribution {}: {}", i + 1, hex64(h));
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let cmd = argv.first().cloned().unwrap_or_else(|| die("missing command (see the header of src/bin/ark-ceremony.rs)"));
    let a = Args::parse(&argv[1..]);
    let t = Instant::now();
    match cmd.as_str() {
        "phase1-new" => {
            let power: u8 = a.get("power").parse().unwrap_or_else(|_| die("bad --power"));
            let p = Phase1::new(power).unwrap_or_else(|e| die(&e));
            write(&a.path("out"), &p.to_bytes());
            eprintln!("ark-ceremony: phase 1 for domains up to 2^{power} started");
        }
        "phase1-contribute" | "phase1-beacon" => {
            let mut p = phase1(&a.path("in"));
            let h = if cmd == "phase1-beacon" {
                p.contribute(&mut beacon(&a))
            } else {
                p.contribute(&mut contribution_rng(a.opt("entropy").unwrap_or_default().as_bytes()))
            };
            write(&a.path("out"), &p.to_bytes());
            println!("phase1 contribution {}: {}", p.records.len(), hex64(&h));
        }
        "phase1-verify" => {
            let p = phase1(&a.path("in"));
            let hashes = p.verify().unwrap_or_else(|e| die(&e));
            print_hashes("phase1", &hashes);
            println!("phase1 OK: 2^{} powers, {} contributions", p.power, hashes.len());
        }
        "phase2-new" => {
            let p1 = phase1(&a.path("phase1"));
            p1.verify().unwrap_or_else(|e| die(&e));
            let p2 = Phase2::new(&p1, &circuit(&a.path("r1cs"))).unwrap_or_else(|e| die(&e));
            write(&a.path("out"), &p2.to_bytes());
            println!("phase2 started: circuit/phase-1 hash {}", hex64(&p2.cs_hash));
        }
        "phase2-contribute" | "phase2-beacon" => {
            let mut p = phase2(&a.path("in"));
            let h = if cmd == "phase2-beacon" {
                p.contribute(&mut beacon(&a))
            } else {
                p.contribute(&mut contribution_rng(a.opt("entropy").unwrap_or_default().as_bytes()))
            };
            write(&a.path("out"), &p.to_bytes());
            println!("phase2 contribution {}: {}", p.records.len(), hex64(&h));
        }
        "phase2-verify" | "export" => {
            let p1 = phase1(&a.path("phase1"));
            print_hashes("phase1", &p1.verify().unwrap_or_else(|e| die(&e)));
            let r = circuit(&a.path("r1cs"));
            let p2 = phase2(&a.path("in"));
            let hashes = p2.verify(&p1, &r).unwrap_or_else(|e| die(&e));
            print_hashes("phase2", &hashes);
            println!("phase2 OK: {} contributions on circuit/phase-1 hash {}", hashes.len(), hex64(&p2.cs_hash));
            if cmd == "export" {
                let name = a.get("name");
                let out_dir = a.path("out-dir");
                let suite_id: u64 = a.opt("suite-id").map(|s| s.parse().unwrap_or_else(|_| die("bad --suite-id"))).unwrap_or(1);
                let key = ProvingArtifact {
                    pk: p2.pk,
                    matrices: setup::matrices(&r).unwrap_or_else(|e| die(&e)),
                    n_vars: r.n_wires,
                    n_public: r.n_public(),
                    suite_id,
                    insecure_dev: false,
                };
                std::fs::create_dir_all(&out_dir).unwrap();
                let va = key.verifying_artifact();
                let pk_bytes = arkkey::write_ark_key(&key, a.opt("compress").is_some()).unwrap();
                std::fs::write(out_dir.join(format!("{name}.arkkey")), &pk_bytes).unwrap();
                std::fs::write(out_dir.join(format!("{name}.arkvk")), arkkey::write_ark_vk(&va)).unwrap();
                std::fs::write(
                    out_dir.join(format!("{name}.vk.json")),
                    serde_json::to_string_pretty(&arkkey::vk_json(&va)).unwrap() + "\n",
                )
                .unwrap();
                println!("exported {name}.arkkey ({} KiB), .arkvk, .vk.json to {}", pk_bytes.len() / 1024, out_dir.display());
            }
        }
        other => die(&format!("unknown command {other}")),
    }
    eprintln!("ark-ceremony: {cmd} done in {:.1}s", t.elapsed().as_secs_f64());
}
