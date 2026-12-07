//! vk2sol <circuit.arkvk> --name <ContractName> [--out <file.sol>]
//! Generate the Solidity Groth16 verifier (BLS12-381, EIP-2537). Writes to stdout unless --out is given.
use groth16_ark::{arkkey, solidity};

fn die(msg: &str) -> ! {
    eprintln!("vk2sol: {msg}");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = args.first().unwrap_or_else(|| die("usage: vk2sol <circuit.arkvk> --name <Contract> [--out <file.sol>]"));
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let name = get("--name").unwrap_or_else(|| die("missing --name"));
    let bytes = std::fs::read(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")));
    let vk = arkkey::read_ark_vk(&bytes).unwrap_or_else(|e| die(&e));
    let sol = solidity::generate(&vk, &name).unwrap_or_else(|e| die(&e));
    match get("--out") {
        Some(out) => std::fs::write(&out, sol).unwrap_or_else(|e| die(&format!("write {out}: {e}"))),
        None => print!("{sol}"),
    }
}
