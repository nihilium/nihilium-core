//! ark-prove <circuit.arkkey> <witness.wtns> [--out proof.json] [--randomness <r> <s>]
//! Native prover: prints `{ proof: "0x…" (512-byte EIP-2537), publicSignals: [...] }`.
//!
//! `--randomness` fixes the blinding factors (decimal) so a proof can be compared bit for bit with the wasm prover.
//! It exists only in builds with the `fixed-randomness` feature (tests): two proofs sharing r, s leak the witness.
use groth16_ark::{proof_json, read_ark_key, wtns};

fn fail(code: i32, msg: impl std::fmt::Display) -> ! {
    eprintln!("ark-prove: {msg}");
    std::process::exit(code)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        fail(2, "usage: ark-prove <circuit.arkkey> <witness.wtns> [--out proof.json] [--randomness <r> <s>]");
    }
    let key = read_ark_key(&std::fs::read(&args[0]).expect("read arkkey")).unwrap_or_else(|e| fail(2, e));
    let w = wtns::read_wtns(&std::fs::read(&args[1]).expect("read wtns")).unwrap_or_else(|e| fail(2, e));
    let randomness = args.iter().position(|a| a == "--randomness").map(|i| {
        let get = |j: usize| args.get(i + j).unwrap_or_else(|| fail(2, "--randomness needs <r> <s>"));
        (get(1).clone(), get(2).clone())
    });
    let (proof, public) = match randomness {
        None => groth16_ark::prove(&key, &w),
        #[cfg(feature = "fixed-randomness")]
        Some((r, s)) => {
            let fr = |v: &str| groth16_ark::fr_from_str(v).unwrap_or_else(|e| fail(2, e));
            groth16_ark::prove_with_randomness(&key, &w, fr(&r), fr(&s))
        }
        #[cfg(not(feature = "fixed-randomness"))]
        Some(_) => fail(2, "--randomness needs a build with the fixed-randomness feature"),
    }
    .unwrap_or_else(|e| fail(1, e));
    let out = serde_json::to_string_pretty(&proof_json(&proof, &public)).unwrap();
    match args.iter().position(|a| a == "--out").and_then(|i| args.get(i + 1)) {
        Some(path) => std::fs::write(path, out + "\n").expect("write proof"),
        None => println!("{out}"),
    }
}
