//! Golden test vectors, generated deterministically from fixed ChaCha20 seeds. They live in `params/vectors/` and
//! are consumed by the circom equivalence tests, the Solidity and forge tests, and the TypeScript tests.
//! `nihilium-cli vectors` regenerates them; `--check` (also run by `cargo test`) fails if they are stale.
use crate::curve::{self, Affine};
use crate::field::{fq_to_dec, fs_to_dec, random_fq, random_fs, Fq, Fs};
use crate::params::{self, domain};
use crate::poseidon2;
use ark_ff::{AdditiveGroup, Field, One, Zero};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

fn pt(p: &Affine) -> Value {
    json!(curve::to_dec(p))
}

fn header(name: &str) -> Value {
    json!({
        "suite": params::SUITE_NAME,
        "suite_id": params::SUITE_ID,
        "generated_by": "nihilium-cli vectors",
        "file": name,
    })
}

fn poseidon2_vectors() -> Value {
    let mut r = rng(1);
    let mut cases = Vec::new();
    for (dom, n) in [
        (domain::SEVERED_COMMIT, 1),
        (domain::METADATA_ROOT, 1),
        (domain::METADATA_COMMIT, 2),
        (domain::UNSEAL_ROOT_COMMIT, 2),
        (domain::REVEAL_VALUE, 2),
        (domain::USER_PREIMAGE, 3),
        (domain::SCHNORR_CHALLENGE, 5),
        (domain::SEAL_MESSAGE, 8),
        (domain::CT_POINTS, 16),
        (domain::CT_EPHEMERAL, 16),
        (domain::HASH_TIE, 1),
    ] {
        let inputs: Vec<Fq> = (0..n).map(|_| random_fq(&mut r)).collect();
        let out = poseidon2::hash(dom, &inputs).unwrap();
        cases.push(json!({
            "domain": dom,
            "inputs": inputs.iter().map(fq_to_dec).collect::<Vec<_>>(),
            "output": fq_to_dec(&out),
        }));
    }
    // edge values: zeros and p - 1
    let pm1 = -Fq::one();
    for inputs in [vec![Fq::zero()], vec![pm1, pm1], vec![Fq::zero(), Fq::zero(), Fq::zero()]] {
        let out = poseidon2::hash(domain::METADATA_COMMIT, &inputs).unwrap();
        cases.push(json!({
            "domain": domain::METADATA_COMMIT,
            "inputs": inputs.iter().map(fq_to_dec).collect::<Vec<_>>(),
            "output": fq_to_dec(&out),
        }));
    }
    let mut perm = Vec::new();
    for _ in 0..4 {
        let mut s = [random_fq(&mut r), random_fq(&mut r), random_fq(&mut r)];
        let input: Vec<String> = s.iter().map(fq_to_dec).collect();
        poseidon2::permute3(&mut s);
        perm.push(json!({ "input": input, "output": s.iter().map(fq_to_dec).collect::<Vec<_>>() }));
    }
    json!({ "meta": header("poseidon2.json"), "sponge": cases, "permutation_t3": perm })
}

fn curve_vectors() -> Value {
    let mut r = rng(2);
    let mut cases = Vec::new();
    let scalars: Vec<Fs> = vec![Fs::one(), Fs::from(2u64), Fs::from(4u64), -Fs::one(), random_fs(&mut r), random_fs(&mut r)];
    for k in &scalars {
        let p = curve::mul_base(k);
        cases.push(json!({ "k": fs_to_dec(k), "point": pt(&p), "quarter": pt(&curve::quarter(&p).unwrap()) }));
    }
    let mut adds = Vec::new();
    for _ in 0..4 {
        let p = curve::mul_base(&random_fs(&mut r));
        let q = curve::mul_base(&random_fs(&mut r));
        adds.push(json!({ "p": pt(&p), "q": pt(&q), "sum": pt(&curve::add(&p, &q)), "double_p": pt(&curve::add(&p, &p)) }));
    }
    // points on the curve but outside the subgroup: P + T with T = (0, -1)
    let p = curve::mul_base(&random_fs(&mut r));
    let non_subgroup = vec![
        json!([fq_to_dec(&-p.x), fq_to_dec(&-p.y)]),
        json!(["0", fq_to_dec(&-Fq::one())]),
    ];
    let off_curve = json!([fq_to_dec(&p.x), fq_to_dec(&(p.y + Fq::one()))]);
    json!({
        "meta": header("curve.json"),
        "generator": pt(&curve::generator()),
        "identity": ["0", "1"],
        "scalar_mul": cases,
        "add": adds,
        "non_subgroup": non_subgroup,
        "off_curve": off_curve,
        "exceptional_pair": exceptional_pair(),
    })
}

/// A subgroup point P and a non-subgroup point Q where the affine addition denominators vanish.
fn exceptional_pair() -> Value {
    let (a, d) = (curve::coeff_a(), curve::coeff_d());
    for k in 1u64..1000 {
        let p = curve::mul_base(&Fs::from(k));
        for sign in [Fq::one(), -Fq::one()] {
            let t = sign * (d * p.x * p.y).inverse().unwrap();
            let b = -(Fq::one() + d * t.square());
            let disc = b.square() - Fq::from(4u64) * a * t.square();
            let Some(sd) = disc.sqrt() else { continue };
            for root in [sd, -sd] {
                let xx = (-b + root) * a.double().inverse().unwrap();
                let Some(x2) = xx.sqrt() else { continue };
                if x2.is_zero() {
                    continue;
                }
                let y2 = t * x2.inverse().unwrap();
                return json!({ "p": pt(&p), "q": [fq_to_dec(&x2), fq_to_dec(&y2)] });
            }
        }
    }
    panic!("no exceptional pair found");
}

/// File name to pretty-printed JSON (ending in a newline).
pub fn generate_all() -> BTreeMap<&'static str, String> {
    let all: [(&str, Value); 2] = [
        ("poseidon2.json", poseidon2_vectors()),
        ("curve.json", curve_vectors()),
    ];
    all.into_iter().map(|(k, v)| (k, serde_json::to_string_pretty(&v).unwrap() + "\n")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The committed vectors must equal what the code generates (also `nihilium-cli vectors --check`).
    #[test]
    fn committed_vectors_are_current() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../params/vectors");
        for (name, content) in generate_all() {
            let path = dir.join(name);
            let on_disk = std::fs::read_to_string(&path)
                .unwrap_or_else(|_| panic!("{} missing: run `cargo run -p nihilium-crypto --bin nihilium-cli -- vectors`", path.display()));
            assert!(on_disk == content, "{name} is stale: run `cargo run -p nihilium-crypto --bin nihilium-cli -- vectors`");
        }
    }

    #[test]
    fn generation_is_deterministic() {
        assert_eq!(generate_all(), generate_all());
    }
}
