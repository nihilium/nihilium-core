//! The client's side: encrypt a vault seed to an access structure at sealing, and recover it
//! from released keys at unsealing.

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::encoding::PackageBody;
use crate::error::{exact, Error, Result};
use crate::hybrid_kem::{
    decrypt_with, ek_from_seed, Ephemeral, HybridSecret, HYBRID_SECRET_LEN,
};
use crate::labels;
use crate::primitives::{hkdf, keccak, open_once, seal_once};
use crate::processor::reply_aad;
use crate::{KEM_CT_LEN, KEM_SEED_LEN, POINT_LEN, SCALAR_LEN};

/// One wrapped vault seed: 32 bytes and the 16-byte AEAD tag.
pub const WRAP_LEN: usize = 48;

/// The public result of sealing. Together with the packages it is all a client stores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealCiphertext {
    /// Binds the ephemeral key and every package of the seal.
    pub seal_id: [u8; 32],
    /// The client's ephemeral P-521 public key `E`.
    pub ephemeral: [u8; POINT_LEN],
    /// One ML-KEM ciphertext per processor, in package order.
    pub kem_ciphertexts: Vec<[u8; KEM_CT_LEN]>,
    /// The access structure: each entry is a qualifying subset of processor indices.
    pub subsets: Vec<Vec<u16>>,
    /// The vault seed wrapped once per subset, in the same order as `subsets`.
    pub wraps: Vec<[u8; WRAP_LEN]>,
}

impl SealCiphertext {
    /// The storage encoding, all integers big-endian:
    /// `seal_id (32) || E (133) || n (u16) || n ciphertexts (1568 each) || m (u32) ||`
    /// then for each of the m subsets `size (u16) || indices (u16 each) || wrap (48)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.seal_id);
        out.extend_from_slice(&self.ephemeral);
        out.extend_from_slice(&(self.kem_ciphertexts.len() as u16).to_be_bytes());
        for ct in &self.kem_ciphertexts {
            out.extend_from_slice(ct);
        }
        out.extend_from_slice(&(self.subsets.len() as u32).to_be_bytes());
        for (subset, wrap) in self.subsets.iter().zip(&self.wraps) {
            out.extend_from_slice(&(subset.len() as u16).to_be_bytes());
            for i in subset {
                out.extend_from_slice(&i.to_be_bytes());
            }
            out.extend_from_slice(wrap);
        }
        out
    }

    /// Parses the storage encoding and validates the access structure. Trailing bytes are an
    /// error.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = || Error::Length { what: "seal ciphertext", expected: 0, got: bytes.len() };
        let mut rest = bytes;
        let mut take = |n: usize| -> Result<&[u8]> {
            if rest.len() < n {
                return Err(bad());
            }
            let (head, tail) = rest.split_at(n);
            rest = tail;
            Ok(head)
        };
        let seal_id = exact("seal id", take(32)?)?;
        let ephemeral = exact("ephemeral point", take(POINT_LEN)?)?;
        let n = u16::from_be_bytes(exact("count", take(2)?)?) as usize;
        let mut kem_ciphertexts = Vec::with_capacity(n);
        for _ in 0..n {
            kem_ciphertexts.push(exact("ML-KEM ciphertext", take(KEM_CT_LEN)?)?);
        }
        let m = u32::from_be_bytes(exact("count", take(4)?)?) as usize;
        let (mut subsets, mut wraps) = (Vec::new(), Vec::new());
        for _ in 0..m {
            let size = u16::from_be_bytes(exact("count", take(2)?)?) as usize;
            let mut subset = Vec::with_capacity(size);
            for _ in 0..size {
                subset.push(u16::from_be_bytes(exact("index", take(2)?)?));
            }
            subsets.push(subset);
            wraps.push(exact("wrap", take(WRAP_LEN)?)?);
        }
        if !rest.is_empty() {
            return Err(bad());
        }
        check_subsets(n, &subsets)?;
        Ok(Self { seal_id, ephemeral, kem_ciphertexts, subsets, wraps })
    }
}

fn seal_id(ephemeral: &[u8; POINT_LEN], hashes: &[[u8; 32]]) -> [u8; 32] {
    let n = (hashes.len() as u16).to_be_bytes();
    let mut parts: Vec<&[u8]> = vec![labels::SEAL_ID, ephemeral, &n];
    parts.extend(hashes.iter().map(|h| h.as_slice()));
    keccak(&parts)
}

/// `seal_id || |S| || indices`: identifies one subset of one seal.
fn subset_context(seal_id: &[u8; 32], subset: &[u16]) -> Vec<u8> {
    let mut out = seal_id.to_vec();
    out.extend_from_slice(&(subset.len() as u16).to_be_bytes());
    for i in subset {
        out.extend_from_slice(&i.to_be_bytes());
    }
    out
}

/// `K_S`: all members' keys in index order, bound to the seal, the subset and its packages.
fn subset_key(
    seal_id: &[u8; 32],
    subset: &[u16],
    member_key: impl Fn(u16) -> Zeroizing<[u8; 32]>,
    hashes: &[[u8; 32]],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * subset.len()));
    let mut member_hashes = Vec::with_capacity(32 * subset.len());
    for &i in subset {
        ikm.extend_from_slice(member_key(i).as_ref());
        member_hashes.extend_from_slice(&hashes[i as usize]);
    }
    hkdf(labels::K_S, &ikm, &[&subset_context(seal_id, subset), &member_hashes])
}

fn check_subsets(n: usize, subsets: &[Vec<u16>]) -> Result<()> {
    if n == 0 || n > u16::MAX as usize {
        return Err(Error::AccessStructure("the number of processors must be between 1 and 65535"));
    }
    if subsets.is_empty() {
        return Err(Error::AccessStructure("at least one qualifying subset is required"));
    }
    for s in subsets {
        if s.is_empty() {
            return Err(Error::AccessStructure("a qualifying subset cannot be empty"));
        }
        if s.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::AccessStructure("subset indices must be strictly ascending"));
        }
        if *s.last().expect("non-empty") as usize >= n {
            return Err(Error::AccessStructure("subset index out of range"));
        }
    }
    Ok(())
}

/// Sealing: one key exchange per processor, then one wrap of `vault_seed` per subset.
///
/// `packages` must already be verified (`processor::verify_package`). Any group that contains
/// every member of some subset can recover the seed; no other group can.
pub fn seal_encrypt<R: CryptoRng + ?Sized>(
    packages: &[PackageBody],
    subsets: &[Vec<u16>],
    vault_seed: &[u8; 32],
    rng: &mut R,
) -> Result<SealCiphertext> {
    check_subsets(packages.len(), subsets)?;
    let ephemeral = Ephemeral::generate(rng);
    let hashes: Vec<[u8; 32]> = packages.iter().map(PackageBody::hash).collect();
    let mut kem_ciphertexts = Vec::with_capacity(packages.len());
    let mut keys = Vec::with_capacity(packages.len());
    for p in packages {
        let (ct, k) = ephemeral.shared_key(labels::K, &p.keys, rng)?;
        kem_ciphertexts.push(ct);
        keys.push(k);
    }
    let seal_id = seal_id(&ephemeral.point, &hashes);
    let wraps = subsets
        .iter()
        .map(|s| {
            let key = subset_key(&seal_id, s, |i| keys[i as usize].clone(), &hashes);
            exact("wrap", &seal_once(&key, &subset_context(&seal_id, s), vault_seed)).expect("fixed plaintext length")
        })
        .collect();
    Ok(SealCiphertext { seal_id, ephemeral: ephemeral.point, kem_ciphertexts, subsets: subsets.to_vec(), wraps })
}

/// The one-time private keys a processor released, exactly as received: `x || d || z`.
/// Not yet checked against the package.
#[derive(Clone)]
pub struct ReleasedKeys(Zeroizing<[u8; HYBRID_SECRET_LEN]>);

/// Which halves of a release match the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyCheck {
    /// `x * G == P`
    pub p521: bool,
    /// ML-KEM key generation from `(d, z)` yields `ek`
    pub mlkem: bool,
}

impl KeyCheck {
    pub fn ok(&self) -> bool {
        self.p521 & self.mlkem
    }
}

impl ReleasedKeys {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Zeroizing::new(exact("released keys", bytes)?)))
    }

    pub fn as_bytes(&self) -> &[u8; HYBRID_SECRET_LEN] {
        &self.0
    }

    /// What the release receipt must state. A receipt for this hash plus keys that fail
    /// `check` is evidence of a wrong release.
    pub fn keys_hash(&self) -> [u8; 32] {
        keccak(&[self.0.as_ref()])
    }

    pub fn check(&self, package: &PackageBody) -> KeyCheck {
        let x: [u8; SCALAR_LEN] = exact("scalar", &self.0[..SCALAR_LEN]).expect("fixed split");
        let dz: Zeroizing<[u8; KEM_SEED_LEN]> =
            Zeroizing::new(exact("ML-KEM seed", &self.0[SCALAR_LEN..]).expect("fixed split"));
        let p521 = p521::SecretKey::from_slice(&x)
            .map(|sk| sk.public_key().to_sec1_bytes().as_ref() == package.keys.point.as_slice())
            .unwrap_or(false);
        KeyCheck { p521, mlkem: ek_from_seed(&dz) == package.keys.ek }
    }
}

/// A fresh key pair for one unsealing request; the public half goes into the request.
pub fn reply_keygen<R: CryptoRng + ?Sized>(rng: &mut R) -> HybridSecret {
    HybridSecret::generate(rng)
}

/// Decrypts a processor's reply. The result still has to pass `ReleasedKeys::check`.
pub fn open_reply(
    reply_secret: &HybridSecret,
    package: &PackageBody,
    request_hash: &[u8; 32],
    reply: &[u8],
) -> Result<ReleasedKeys> {
    let plain = decrypt_with(reply_secret, labels::REPLY, &reply_aad(&package.hash(), request_hash), reply)?;
    ReleasedKeys::from_bytes(&plain).map_err(|_| Error::Decrypt)
}

/// Unsealing: recomputes each released processor's key and opens the first subset that the
/// released keys cover. Every released key is checked against its package first.
pub fn recover_vault_seed(
    seal: &SealCiphertext,
    packages: &[PackageBody],
    released: &[(u16, ReleasedKeys)],
) -> Result<Zeroizing<[u8; 32]>> {
    check_subsets(packages.len(), &seal.subsets)?;
    if seal.kem_ciphertexts.len() != packages.len() || seal.wraps.len() != seal.subsets.len() {
        return Err(Error::AccessStructure("the seal does not match its packages"));
    }
    let hashes: Vec<[u8; 32]> = packages.iter().map(PackageBody::hash).collect();
    let seal_id = seal_id(&seal.ephemeral, &hashes);
    let mut keys: Vec<Option<Zeroizing<[u8; 32]>>> = vec![None; packages.len()];
    for (index, release) in released {
        let i = *index as usize;
        let package = packages.get(i).ok_or(Error::AccessStructure("released index out of range"))?;
        if !release.check(package).ok() {
            return Err(Error::KeyMismatch(*index));
        }
        let secret = HybridSecret::from_bytes(release.as_bytes()).map_err(|_| Error::KeyMismatch(*index))?;
        keys[i] = Some(secret.shared_key(labels::K, &seal.ephemeral, &seal.kem_ciphertexts[i])?);
    }
    for (subset, wrap) in seal.subsets.iter().zip(&seal.wraps) {
        if subset.iter().all(|&i| keys[i as usize].is_some()) {
            let key = subset_key(&seal_id, subset, |i| keys[i as usize].clone().expect("checked"), &hashes);
            let seed = open_once(&key, &subset_context(&seal_id, subset), wrap)?;
            return Ok(Zeroizing::new(exact("vault seed", &seed)?));
        }
    }
    Err(Error::NoSubset)
}
