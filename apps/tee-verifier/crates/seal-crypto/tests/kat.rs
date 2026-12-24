//! Known-answer tests: the pinned primitive implementations against published vectors
//! (NIST ACVP and Wycheproof, see `tests/kat/README.md`).

// ACVP gives decapsulation and signing keys in expanded form. The libraries deprecate loading
// expanded keys in favour of seeds, which is what the crate itself uses; here it is needed.
#![allow(deprecated)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use ml_dsa::signature::Keypair;
use ml_dsa::MlDsa87;
use ml_kem::kem::{Decapsulate, KeyExport, TryKeyInit};
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024};
use p521::ecdsa::signature::Verifier;
use serde_json::Value;
use sha2::Sha512;

fn load(name: &str) -> Value {
    let path = format!("{}/tests/kat/{name}.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn cases<'a>(file: &'a Value, group: &str) -> &'a Vec<Value> {
    let list = file[group].as_array().unwrap();
    assert!(!list.is_empty(), "no vectors in {group}");
    list
}

#[test]
fn mlkem1024_key_generation() {
    let f = load("mlkem1024");
    for t in cases(&f, "keygen") {
        let seed = [hex(&t["d"]), hex(&t["z"])].concat();
        let dk = DecapsulationKey1024::from_seed(ml_kem::Seed::try_from(seed.as_slice()).unwrap());
        assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), hex(&t["ek"]).as_slice());
    }
}

#[test]
fn mlkem1024_encapsulation_and_decapsulation() {
    let f = load("mlkem1024");
    for t in cases(&f, "encaps") {
        let ek = EncapsulationKey1024::new_from_slice(&hex(&t["ek"])).unwrap();
        let m = ml_kem::B32::try_from(hex(&t["m"]).as_slice()).unwrap();
        let (c, k) = ek.encapsulate_deterministic(&m);
        assert_eq!(c.as_slice(), hex(&t["c"]).as_slice());
        assert_eq!(k.as_slice(), hex(&t["k"]).as_slice());
    }
    for t in cases(&f, "decaps") {
        let expanded = ml_kem::ml_kem_1024::ExpandedDecapsulationKey::try_from(hex(&t["dk"]).as_slice()).unwrap();
        let dk = DecapsulationKey1024::from_expanded(&expanded).unwrap();
        // includes ciphertexts that are rejected implicitly: the expected key is the fallback
        let k = dk.decapsulate_slice(&hex(&t["c"])).unwrap();
        assert_eq!(k.as_slice(), hex(&t["k"]).as_slice());
    }
}

#[test]
fn mlkem1024_rejects_invalid_encapsulation_keys() {
    let f = load("mlkem1024");
    let (mut accepted, mut rejected) = (0, 0);
    for t in cases(&f, "ek_check") {
        let ok = EncapsulationKey1024::new_from_slice(&hex(&t["ek"])).is_ok();
        assert_eq!(ok, t["testPassed"].as_bool().unwrap());
        if ok { accepted += 1 } else { rejected += 1 }
    }
    assert!(accepted > 0 && rejected > 0, "the vectors must cover both outcomes");
}

#[test]
fn mldsa87_key_generation() {
    let f = load("mldsa87");
    for t in cases(&f, "keygen") {
        let seed = ml_dsa::Seed::try_from(hex(&t["seed"]).as_slice()).unwrap();
        let sk = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed);
        assert_eq!(sk.verifying_key().to_bytes().as_slice(), hex(&t["pk"]).as_slice());
    }
}

#[test]
fn mldsa87_verification() {
    let f = load("mldsa87");
    let (mut accepted, mut rejected) = (0, 0);
    for t in cases(&f, "sigver") {
        let enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(hex(&t["pk"]).as_slice()).unwrap();
        let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
        let ok = match ml_dsa::Signature::<MlDsa87>::try_from(hex(&t["signature"]).as_slice()) {
            Ok(sig) => vk.verify_with_context(&hex(&t["message"]), &hex(&t["context"]), &sig),
            Err(_) => false,
        };
        assert_eq!(ok, t["testPassed"].as_bool().unwrap());
        if ok { accepted += 1 } else { rejected += 1 }
    }
    assert!(accepted > 0 && rejected > 0, "the vectors must cover both outcomes");
}

#[test]
fn mldsa87_deterministic_signing() {
    let f = load("mldsa87");
    for t in cases(&f, "siggen") {
        let enc = ml_dsa::ExpandedSigningKeyBytes::<MlDsa87>::try_from(hex(&t["sk"]).as_slice()).unwrap();
        let sk = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_expanded(&enc);
        let sig = sk.sign_deterministic(&hex(&t["message"]), &hex(&t["context"])).unwrap();
        assert_eq!(sig.encode().as_slice(), hex(&t["signature"]).as_slice());
    }
}

fn point(qx: &Value, qy: &Value) -> Vec<u8> {
    [vec![0x04], hex(qx), hex(qy)].concat()
}

#[test]
fn p521_ecdsa_verification() {
    let f = load("p521");
    let (mut accepted, mut rejected) = (0, 0);
    for t in cases(&f, "ecdsa_sigver") {
        let ok = (|| {
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&point(&t["qx"], &t["qy"])).ok()?;
            let sig = p521::ecdsa::Signature::from_slice(&[hex(&t["r"]), hex(&t["s"])].concat()).ok()?;
            vk.verify(&hex(&t["message"]), &sig).ok()
        })()
        .is_some();
        assert_eq!(ok, t["testPassed"].as_bool().unwrap());
        if ok { accepted += 1 } else { rejected += 1 }
    }
    assert!(accepted > 0 && rejected > 0, "the vectors must cover both outcomes");
}

#[test]
fn p521_public_key_from_scalar() {
    let f = load("p521");
    for t in cases(&f, "keygen") {
        let sk = p521::SecretKey::from_slice(&hex(&t["d"])).unwrap();
        assert_eq!(sk.public_key().to_sec1_bytes().as_ref(), point(&t["qx"], &t["qy"]).as_slice());
    }
}

#[test]
fn p521_ecdh_including_invalid_points() {
    let f = load("p521");
    let (mut valid, mut invalid) = (0, 0);
    for t in cases(&f, "ecdh") {
        let id = &t["tcId"];
        let public = p521::PublicKey::from_sec1_bytes(&hex(&t["public"]));
        if t["result"] == "valid" {
            // private keys come with or without a leading zero byte; normalise to 66 bytes
            let raw = hex(&t["private"]);
            let mut scalar = [0u8; 66];
            let tail = &raw[raw.len().saturating_sub(66)..];
            scalar[66 - tail.len()..].copy_from_slice(tail);
            let sk = p521::SecretKey::from_slice(&scalar).unwrap();
            let shared = sk.diffie_hellman(&public.unwrap_or_else(|_| panic!("valid point rejected, tcId {id}")));
            assert_eq!(shared.raw_secret_bytes().as_slice(), hex(&t["shared"]).as_slice(), "tcId {id}");
            valid += 1;
        } else {
            assert!(public.is_err(), "invalid point accepted, tcId {id}");
            invalid += 1;
        }
    }
    assert!(valid > 0 && invalid > 0, "the vectors must cover both outcomes");
}

#[test]
fn hkdf_sha512() {
    let f = load("symmetric");
    for t in cases(&f, "hkdf_sha512") {
        let salt = hex(&t["salt"]);
        let mut okm = vec![0u8; t["size"].as_u64().unwrap() as usize];
        let hk = Hkdf::<Sha512>::new(if salt.is_empty() { None } else { Some(&salt) }, &hex(&t["ikm"]));
        let res = hk.expand(&hex(&t["info"]), &mut okm);
        if t["result"] == "valid" {
            res.unwrap();
            assert_eq!(okm, hex(&t["okm"]), "tcId {}", t["tcId"]);
        } else {
            assert!(res.is_err(), "tcId {}", t["tcId"]);
        }
    }
}

#[test]
fn aes256_gcm() {
    let f = load("symmetric");
    let (mut valid, mut invalid) = (0, 0);
    for t in cases(&f, "aes256gcm") {
        let cipher = Aes256Gcm::new_from_slice(&hex(&t["key"])).unwrap();
        let nonce = Nonce::try_from(hex(&t["iv"]).as_slice()).unwrap();
        let (aad, msg) = (hex(&t["aad"]), hex(&t["msg"]));
        let sealed = [hex(&t["ct"]), hex(&t["tag"])].concat();
        let opened = cipher.decrypt(&nonce, Payload { msg: &sealed, aad: &aad });
        if t["result"] == "valid" {
            assert_eq!(opened.unwrap(), msg, "tcId {}", t["tcId"]);
            assert_eq!(cipher.encrypt(&nonce, Payload { msg: &msg, aad: &aad }).unwrap(), sealed, "tcId {}", t["tcId"]);
            valid += 1;
        } else {
            assert!(opened.is_err(), "tcId {}", t["tcId"]);
            invalid += 1;
        }
    }
    assert!(valid > 0 && invalid > 0, "the vectors must cover both outcomes");
}
