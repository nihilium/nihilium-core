//! ark-verify <circuit.arkvk> <proof.json | ->
//! Verify `{ proof: "0x…", publicSignals: [...] }` natively. Prints "true" or "false"; exit 0 either way, 2 on usage
//! or file errors. Test oracle for the Solidity verifier.
use groth16_ark::{read_ark_vk, verify};
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: ark-verify <circuit.arkvk> <proof.json|->");
        std::process::exit(2);
    }
    let vk = read_ark_vk(&std::fs::read(&args[0]).expect("read arkvk")).unwrap_or_else(|e| {
        eprintln!("ark-verify: {e}");
        std::process::exit(2)
    });
    let mut text = String::new();
    if args[1] == "-" {
        std::io::stdin().read_to_string(&mut text).expect("stdin");
    } else {
        text = std::fs::read_to_string(&args[1]).expect("read proof");
    }
    let v: serde_json::Value = serde_json::from_str(&text).expect("proof JSON");
    let proof = hex::decode(v["proof"].as_str().unwrap_or("").trim_start_matches("0x")).unwrap_or_default();
    let public: Vec<String> =
        v["publicSignals"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
    println!("{}", verify::verify_strs(&vk.vk, &proof, &public));
}
