//! nihilium-cli: the command-line front end of nihilium-crypto, used by forge ffi tests, scripts and CI.
//!
//!   nihilium-cli vectors [--check]
//!       Regenerate params/vectors/*.json, or exit 1 if they are stale.
//!   nihilium-cli registry-pok --sk <scalar> --chain-id <n> --registry <0x..> --sender <0x..> --key-type <0|1>
//!                             [--nonce <scalar>] [--mutate none|r|s|q|pt|identity]
//!       Print the ABI-encoded addKey arguments (keyX, keyY, keyType, Rx, Ry, s, Qx, Qy) as 0x-hex.
//!       --mutate produces deliberately invalid proofs for negative tests.
//!   nihilium-cli keygen [--secret <hex>]
//!       Print the HE and signing keypairs (derived from --secret, or fresh random) as JSON.
use nihilium_crypto::curve::{self, Affine};
use nihilium_crypto::field::{fs_from_str, fs_to_dec, Fs};
use nihilium_crypto::keys::{self, Keypair};
use nihilium_crypto::pok::{self, Pok, PokContext};
use nihilium_crypto::vectors;
use rand::rngs::OsRng;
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

fn req<'a>(f: &'a HashMap<String, String>, k: &str) -> &'a str {
    f.get(k).map(String::as_str).unwrap_or_else(|| die(&format!("missing --{k}")))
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

fn cmd_registry_pok(f: &HashMap<String, String>) {
    let sk = fs_from_str(req(f, "sk")).unwrap_or_else(|e| die(&e.to_string()));
    let chain_id: u64 = req(f, "chain-id").parse().unwrap_or_else(|_| die("bad --chain-id"));
    let ctx = PokContext {
        chain_id,
        registry: pok::parse_address(req(f, "registry")).unwrap_or_else(|e| die(&e.to_string())),
        sender: pok::parse_address(req(f, "sender")).unwrap_or_else(|e| die(&e.to_string())),
        key_type: req(f, "key-type").parse().unwrap_or_else(|_| die("bad --key-type")),
    };
    let mut p = match f.get("nonce") {
        Some(k) => pok::prove_with_nonce(&sk, &ctx, &fs_from_str(k).unwrap_or_else(|e| die(&e.to_string()))),
        None => pok::prove(&sk, &ctx, &mut OsRng),
    }
    .unwrap_or_else(|e| die(&e.to_string()));
    let neg_t = |a: &Affine| Affine::new_unchecked(-a.x, -a.y);
    match f.get("mutate").map(String::as_str).unwrap_or("none") {
        "none" => {}
        "r" => p.r = curve::add(&p.r, &curve::generator()),
        "s" => p.s += Fs::from(1u64),
        "q" => p.q = curve::add(&p.q, &curve::generator()),
        // key + T is outside the subgroup; no Q satisfies 4Q = key + T, so keep the honest Q.
        "pt" => p = Pok { key: neg_t(&p.key), ..p },
        "identity" => p = Pok { key: curve::identity(), q: curve::identity(), ..p },
        other => die(&format!("unknown --mutate {other:?}")),
    }
    println!("0x{}", hex::encode(pok::abi_encode_args(&ctx, &p)));
}

fn cmd_keygen(f: &HashMap<String, String>) {
    let (he, sig): (Keypair, Keypair) = match f.get("secret") {
        Some(s) => (
            keys::derive_he_keypair(s).unwrap_or_else(|e| die(&e.to_string())),
            keys::derive_signing_keypair(s).unwrap_or_else(|e| die(&e.to_string())),
        ),
        None => (Keypair::generate(&mut OsRng), Keypair::generate(&mut OsRng)),
    };
    let out = serde_json::json!({
        "he": { "sk": fs_to_dec(&he.sk), "pk": curve::to_dec(&he.pk) },
        "signing": { "sk": fs_to_dec(&sig.sk), "pk": curve::to_dec(&sig.pk) },
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        die("usage: nihilium-cli <vectors|registry-pok|keygen> [flags]")
    };
    let f = flags(&args[1..]);
    match cmd.as_str() {
        "vectors" => cmd_vectors(&f),
        "registry-pok" => cmd_registry_pok(&f),
        "keygen" => cmd_keygen(&f),
        other => die(&format!("unknown command {other:?}")),
    }
}
