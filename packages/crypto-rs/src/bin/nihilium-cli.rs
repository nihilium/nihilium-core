//! nihilium-cli: the command-line front end of nihilium-crypto, used by scripts and CI.
//!
//!   nihilium-cli vectors [--check]
//!       Regenerate params/vectors/*.json, or exit 1 if they are stale.
use nihilium_crypto::vectors;
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::exit;

fn die(msg: &str) -> ! {
    eprintln!("nihilium-cli: {msg}");
    exit(2)
}

fn flags(args: &[String]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(name) = a.strip_prefix("--") else { die(&format!("unexpected argument {a:?}")) };
        if name == "check" {
            out.insert(name.to_string(), String::new());
            i += 1;
            continue;
        }
        let v = args.get(i + 1).unwrap_or_else(|| die(&format!("--{name} needs a value")));
        out.insert(name.to_string(), v.clone());
        i += 2;
    }
    out
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../params/vectors")
}

fn cmd_vectors(f: &HashMap<String, String>) {
    let dir = vectors_dir();
    let check = f.contains_key("check");
    let mut stale = Vec::new();
    for (name, content) in vectors::generate_all() {
        let path = dir.join(name);
        if std::fs::read_to_string(&path).ok().as_deref() == Some(content.as_str()) {
            continue;
        }
        if check {
            stale.push(name);
        } else {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, content).unwrap();
            println!("wrote params/vectors/{name}");
        }
    }
    if check {
        if stale.is_empty() {
            println!("nihilium-cli: vectors up to date");
        } else {
            eprintln!("nihilium-cli: stale vectors (run `nihilium-cli vectors`): {}", stale.join(", "));
            exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        die("usage: nihilium-cli vectors [--check]")
    };
    let f = flags(&args[1..]);
    match cmd.as_str() {
        "vectors" => cmd_vectors(&f),
        other => die(&format!("unknown command {other:?}")),
    }
}
