//! Converts a snarkjs `.zkey` into the native ark key format (see `arkkey`).
//! Usage: zkey2ark <in.zkey> <out.arkkey> [--compressed]
use groth16_ark::{arkkey::write_ark_key, read_zkey};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} <in.zkey> <out.arkkey> [--compressed]", args[0]);
        std::process::exit(2);
    }
    let compress = args.iter().any(|a| a == "--compressed");
    let zkey_bytes = std::fs::read(&args[1]).expect("read zkey");
    let zkey = read_zkey(&zkey_bytes).expect("parse zkey");
    let out = write_ark_key(&zkey, compress).expect("serialize");
    std::fs::write(&args[2], &out).expect("write");
    println!(
        "{} -> {} ({} -> {} bytes, {:.1}%)",
        args[1],
        args[2],
        zkey_bytes.len(),
        out.len(),
        100.0 * out.len() as f64 / zkey_bytes.len() as f64
    );
}
