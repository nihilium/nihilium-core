//! r1cs-check <circuit.r1cs> <witness.wtns | witness.json>
//! Check with arkworks field arithmetic that a witness satisfies every constraint. Exit 0 and print "ok" if it
//! does; exit 1 and name the first failing constraint otherwise. The circuit tests use it on tampered witnesses to
//! catch under-constrained gadgets that witness generation alone would not reveal.
use groth16_ark::{r1cs, wtns};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: r1cs-check <circuit.r1cs> <witness.wtns|witness.json>");
        std::process::exit(2);
    }
    let r = r1cs::read_r1cs(&std::fs::read(&args[0]).expect("read r1cs")).unwrap_or_else(|e| {
        eprintln!("r1cs-check: {e}");
        std::process::exit(2)
    });
    let raw = std::fs::read(&args[1]).expect("read witness");
    let witness = if raw.starts_with(b"wtns") {
        wtns::read_wtns(&raw)
    } else {
        wtns::read_json_witness(&String::from_utf8_lossy(&raw))
    }
    .unwrap_or_else(|e| {
        eprintln!("r1cs-check: {e}");
        std::process::exit(2)
    });
    match r.check(&witness) {
        Ok(()) => println!("ok ({} constraints)", r.constraints.len()),
        Err(e) => {
            println!("FAIL: {e}");
            std::process::exit(1)
        }
    }
}
