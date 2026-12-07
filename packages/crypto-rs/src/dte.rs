//! Combinatorial threshold encryption with search width m. A port of `dte_hard.ts` (whitepaper §6.4–6.5, §9.3,
//! §9.5) that uses authenticated Bandersnatch ECIES in place of the old unauthenticated XOR-KDF.
//!
//! For each qualifying k-subset (combination) of the n member keys:
//! - Lanes: each member i gets m random scalars w[i][0..m], each ECIES-encrypted to that member. Recovering member i's
//!   lanes requires member i's key, which is what enforces k-of-n.
//! - Hidden path: one lane is chosen per member (p_0..p_{k-1}), and sk_vault = Σ w[i][p_i]. A random scalar z is
//!   ECIES-encrypted under pk_vault, and pk_z = z·G is published as the verification anchor.
//! - Payload: AES-256-GCM under HKDF(z).
//!
//! Recovery decrypts all m×k lanes and searches the m^k paths for the one whose vault key opens z with z·G == pk_z.
//! The path is not stored, so the m^k search is part of recovering from the package.
use crate::curve::{self, Affine};
use crate::ecies::{self, EciesBlob};
use crate::field::{fs_from_biguint, fs_to_be32, random_fs, Fs};
use crate::params::tag;
use crate::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use num_bigint::BigUint;
use rand::{CryptoRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SymBlob {
    pub iv: String,
    pub ct: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CombinationSeal {
    /// Member public keys (64-byte hex), sorted. This order fixes the lane positions.
    pub members: Vec<String>,
    /// lanes[member][lane] = ECIES_{pk_member}(w[member][lane])
    pub lanes: Vec<Vec<EciesBlob>>,
    #[serde(rename = "pkZ")]
    pub pk_z: String,
    pub z_seal: EciesBlob,
    pub payload: SymBlob,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FdtSealedPackage {
    pub m: usize,
    pub threshold: usize,
    /// Keyed by `combination_index(members)`.
    pub combinations: BTreeMap<String, CombinationSeal>,
}

/// Upper bound on m^k paths a recovering subset will search.
pub const MAX_PATHS: u64 = 1 << 24;

fn payload_key(z: &Fs) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(tag::DTE.as_bytes()), &fs_to_be32(z));
    let mut k = [0u8; 32];
    hk.expand(b"payload", &mut k).expect("valid length");
    k
}

/// Stable identifier of a combination: sha256 over the sorted 64-byte member encodings.
pub fn combination_index(sorted_members: &[Affine]) -> String {
    let mut h = Sha256::new();
    for p in sorted_members {
        h.update(curve::to_bytes(p));
    }
    hex::encode(h.finalize())
}

/// All k-subsets of {0..n} in lexicographic order.
pub fn index_combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    fn rec(start: usize, n: usize, k: usize, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if path.len() == k {
            out.push(path.clone());
            return;
        }
        for i in start..=n - (k - path.len()) {
            path.push(i);
            rec(i + 1, n, k, path, out);
            path.pop();
        }
    }
    let mut out = Vec::new();
    if k <= n {
        rec(0, n, k, &mut Vec::new(), &mut out);
    }
    out
}

fn sort_members(mut pts: Vec<Affine>) -> Vec<Affine> {
    pts.sort_by_key(curve::to_bytes);
    pts
}

pub fn encrypt<R: RngCore + CryptoRng>(
    message: &[u8],
    pub_keys: &[Affine],
    threshold: usize,
    m: usize,
    rng: &mut R,
) -> Result<FdtSealedPackage> {
    if threshold < 1 || threshold > pub_keys.len() {
        return Err(Error::Invalid(format!("threshold {threshold} not in 1..={}", pub_keys.len())));
    }
    if m < 1 {
        return Err(Error::Invalid("search width m must be at least 1".into()));
    }
    if (m as u64).checked_pow(threshold as u32).map_or(true, |p| p > MAX_PATHS) {
        return Err(Error::Invalid(format!("m^k exceeds the recovery search limit {MAX_PATHS}")));
    }
    let mut combinations = BTreeMap::new();
    for set in index_combinations(pub_keys.len(), threshold) {
        let members = sort_members(set.iter().map(|&i| pub_keys[i]).collect());
        let mut lanes = Vec::with_capacity(members.len());
        let mut vault_sk = Fs::from(0u64);
        for member in &members {
            let scalars: Vec<Fs> = (0..m).map(|_| random_fs(rng)).collect();
            lanes.push(
                scalars
                    .iter()
                    .map(|w| Ok(EciesBlob::from_ciphertext(&ecies::encrypt(member, &fs_to_be32(w), rng)?)))
                    .collect::<Result<Vec<_>>>()?,
            );
            vault_sk += scalars[rng.gen_range(0..m)];
        }
        if vault_sk == Fs::from(0u64) {
            return Err(Error::Invalid("degenerate vault key (probability 2^-252)".into()));
        }
        let vault_pk = curve::mul_base(&vault_sk);
        let z = random_fs(rng);
        let z_seal = EciesBlob::from_ciphertext(&ecies::encrypt(&vault_pk, &fs_to_be32(&z), rng)?);
        let mut iv = [0u8; 12];
        rng.fill_bytes(&mut iv);
        let cipher = Aes256Gcm::new_from_slice(&payload_key(&z)).expect("32-byte key");
        let ct = cipher
            .encrypt(Nonce::from_slice(&iv), Payload { msg: message, aad: b"" })
            .map_err(|_| Error::Invalid("AES-GCM failed".into()))?;
        combinations.insert(
            combination_index(&members),
            CombinationSeal {
                members: members.iter().map(curve::to_hex).collect(),
                lanes,
                pk_z: curve::to_hex(&curve::mul_base(&z)),
                z_seal,
                payload: SymBlob { iv: hex::encode(iv), ct: hex::encode(ct) },
            },
        );
    }
    Ok(FdtSealedPackage { m, threshold, combinations })
}

fn scalar_from_plain(bytes: &[u8]) -> Result<Fs> {
    if bytes.len() != 32 {
        return Err(Error::Invalid("lane plaintext must be 32 bytes".into()));
    }
    fs_from_biguint(&BigUint::from_bytes_be(bytes))
}

pub fn decrypt(private_keys: &[Fs], pkg: &FdtSealedPackage) -> Result<Vec<u8>> {
    let mut pairs: Vec<(Fs, Affine)> = private_keys.iter().map(|sk| (*sk, curve::mul_base(sk))).collect();
    pairs.sort_by_key(|(_, pk)| curve::to_bytes(pk));
    let members: Vec<Affine> = pairs.iter().map(|(_, pk)| *pk).collect();
    let seal = pkg
        .combinations
        .get(&combination_index(&members))
        .ok_or_else(|| Error::Invalid("no sealed combination matches this set of private keys".into()))?;
    let k = pairs.len();
    let m = pkg.m;
    if seal.lanes.len() != k || seal.lanes.iter().any(|l| l.len() != m) {
        return Err(Error::Invalid("malformed combination seal".into()));
    }
    let total = (m as u64).checked_pow(k as u32).filter(|t| *t <= MAX_PATHS);
    let total = total.ok_or_else(|| Error::Invalid("m^k exceeds the recovery search limit".into()))?;

    let mut lane_scalars = Vec::with_capacity(k);
    for (pos, (sk, _)) in pairs.iter().enumerate() {
        let mut row = Vec::with_capacity(m);
        for blob in &seal.lanes[pos] {
            row.push(scalar_from_plain(&ecies::decrypt(sk, &blob.to_ciphertext()?)?)?);
        }
        lane_scalars.push(row);
    }
    let pk_z = curve::from_hex(&seal.pk_z)?;
    let z_ct = seal.z_seal.to_ciphertext()?;
    for n in 0..total {
        let mut rem = n;
        let mut cand = Fs::from(0u64);
        for row in &lane_scalars {
            cand += row[(rem % m as u64) as usize];
            rem /= m as u64;
        }
        let Ok(z_bytes) = ecies::decrypt(&cand, &z_ct) else { continue };
        let z = scalar_from_plain(&z_bytes)?;
        if curve::mul_base(&z) != pk_z {
            continue;
        }
        let iv = hex::decode(&seal.payload.iv).map_err(|e| Error::Parse(e.to_string()))?;
        if iv.len() != 12 {
            return Err(Error::Invalid("payload iv must be 12 bytes".into()));
        }
        let ct = hex::decode(&seal.payload.ct).map_err(|e| Error::Parse(e.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(&payload_key(&z)).expect("32-byte key");
        return cipher
            .decrypt(Nonce::from_slice(&iv), Payload { msg: &ct, aad: b"" })
            .map_err(|_| Error::Decryption("payload authentication failed".into()));
    }
    Err(Error::Decryption("no candidate path recovered the vault key (corrupt package?)".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn combinations() {
        assert_eq!(index_combinations(4, 2).len(), 6);
        assert_eq!(index_combinations(3, 3), vec![vec![0, 1, 2]]);
        assert!(index_combinations(2, 3).is_empty());
    }

    #[test]
    fn threshold_roundtrip_with_search() {
        let mut rng = ChaCha20Rng::seed_from_u64(41);
        let keys: Vec<Keypair> = (0..4).map(|_| Keypair::generate(&mut rng)).collect();
        let pks: Vec<Affine> = keys.iter().map(|k| k.pk).collect();
        let msg = b"the vault secret";
        let pkg = encrypt(msg, &pks, 3, 3, &mut rng).unwrap();
        assert_eq!(pkg.combinations.len(), 4);
        // JSON round trip, as TypeScript stores it
        let pkg: FdtSealedPackage = serde_json::from_str(&serde_json::to_string(&pkg).unwrap()).unwrap();
        for set in index_combinations(4, 3) {
            let sks: Vec<Fs> = set.iter().map(|&i| keys[i].sk).collect();
            assert_eq!(decrypt(&sks, &pkg).unwrap(), msg);
        }
        // too few keys, or a foreign key
        assert!(decrypt(&[keys[0].sk, keys[1].sk], &pkg).is_err());
        let stranger = Keypair::generate(&mut rng);
        assert!(decrypt(&[keys[0].sk, keys[1].sk, stranger.sk], &pkg).is_err());
    }

    #[test]
    fn tampered_package_fails() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let keys: Vec<Keypair> = (0..2).map(|_| Keypair::generate(&mut rng)).collect();
        let pks: Vec<Affine> = keys.iter().map(|k| k.pk).collect();
        let mut pkg = encrypt(b"m", &pks, 2, 2, &mut rng).unwrap();
        let seal = pkg.combinations.values_mut().next().unwrap();
        let mut ct = hex::decode(&seal.payload.ct).unwrap();
        ct[0] ^= 1;
        seal.payload.ct = hex::encode(ct);
        assert!(decrypt(&[keys[0].sk, keys[1].sk], &pkg).is_err());
        assert!(encrypt(b"m", &pks, 3, 1, &mut rng).is_err());
        assert!(encrypt(b"m", &pks, 2, 0, &mut rng).is_err());
    }
}
