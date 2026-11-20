//! Native single-threaded reference benchmark (build without the `parallel` feature).
//! Usage: bench <zkey|arkkey> <wtns> [iters]   -> prints one JSON line of timings in ms.
use ark_bn254::Bn254;
use ark_groth16::{prepare_verifying_key, Groth16};
use groth16_ark::{prove, read_any_key, wtns::read_wtns, CircomReduction};
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: {} <zkey> <wtns> [iters]", args[0]);
        std::process::exit(2);
    }
    let iters: usize = args.get(3).map(|s| s.parse().unwrap()).unwrap_or(10);
    // BENCH_MARKERS=1: JSON lines on stderr, so an external sampler can attribute memory per proof.
    let markers = std::env::var_os("BENCH_MARKERS").is_some();
    if markers {
        eprintln!("BENCH:{{\"event\":\"start\"}}");
    }
    let zkey_bytes = std::fs::read(&args[1]).expect("read zkey");
    let wtns_bytes = std::fs::read(&args[2]).expect("read wtns");

    let t = Instant::now();
    let zkey = read_any_key(&zkey_bytes).expect("parse key");
    let load_ms = t.elapsed().as_secs_f64() * 1e3;

    let witness = read_wtns(&wtns_bytes).expect("parse wtns");
    let pvk = prepare_verifying_key(&zkey.pk.vk);

    // warm-up + correctness
    for _ in 0..2 {
        let (proof, public) = prove(&zkey, &witness).expect("prove");
        assert!(Groth16::<Bn254, CircomReduction>::verify_proof(&pvk, &proof, &public).unwrap());
    }

    if markers {
        eprintln!("BENCH:{{\"event\":\"ready\",\"ok\":true}}");
    }
    let mut times: Vec<f64> = (0..iters)
        .map(|i| {
            if markers {
                eprintln!("BENCH:{{\"event\":\"iter-start\",\"i\":{i},\"timed\":true}}");
            }
            let t = Instant::now();
            prove(&zkey, &witness).expect("prove");
            let ms = t.elapsed().as_secs_f64() * 1e3;
            if markers {
                eprintln!("BENCH:{{\"event\":\"iter-end\",\"i\":{i},\"timed\":true,\"ms\":{ms}}}");
            }
            ms
        })
        .collect();
    if markers {
        eprintln!("BENCH:{{\"event\":\"done\"}}");
    }
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    println!(
        "{{\"load_ms\":{load_ms:.2},\"min_ms\":{:.2},\"median_ms\":{:.2},\"mean_ms\":{mean:.2},\"iters\":{iters},\"parallel\":{}}}",
        times[0],
        times[times.len() / 2],
        cfg!(feature = "parallel")
    );
}
