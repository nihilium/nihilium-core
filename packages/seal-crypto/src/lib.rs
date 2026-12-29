//! JavaScript surface of `nihilium-seal`.
//!
//! Everything is bytes in, bytes out (`Uint8Array`). Lists of fixed-size items are passed
//! concatenated: package bodies are 1915 bytes each, released keys 130 bytes each. An access
//! structure is a flat `Uint16Array`: for each subset its size, then its indices.
//!
//! Randomness comes from the platform (`crypto.getRandomValues` in browsers and Node).

use nihilium_seal as seal;
use seal::hybrid_kem::{HYBRID_PUBLIC_LEN, HYBRID_SECRET_LEN};
use seal::{Openings, PackageBody, BODY_LEN};
use wasm_bindgen::prelude::*;

/// The platform's secure random generator.
struct SystemRng;

impl rand_core::TryRng for SystemRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // No fallback exists: keys made without the platform generator would be worthless.
        getrandom::getrandom(dst).expect("the platform random generator is unavailable");
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SystemRng {}

fn err(e: seal::Error) -> JsError {
    JsError::new(&e.to_string())
}

fn fixed<const N: usize>(what: &str, bytes: &[u8]) -> Result<[u8; N], JsError> {
    <[u8; N]>::try_from(bytes).map_err(|_| JsError::new(&format!("{what}: expected {N} bytes, got {}", bytes.len())))
}

fn openings(rv_pre: &[u8], unseal_root: &[u8], metadata_root: &[u8]) -> Result<Openings, JsError> {
    Ok(Openings {
        rv_pre: fixed("rv_pre", rv_pre)?,
        unseal_root: fixed("unseal_root", unseal_root)?,
        metadata_root: fixed("metadata_root", metadata_root)?,
    })
}

fn bodies(concatenated: &[u8]) -> Result<Vec<PackageBody>, JsError> {
    if concatenated.is_empty() || concatenated.len() % BODY_LEN != 0 {
        return Err(JsError::new("package bodies: expected a non-empty multiple of 1915 bytes"));
    }
    concatenated.chunks(BODY_LEN).map(|b| PackageBody::from_bytes(b).map_err(err)).collect()
}

fn subsets(flat: &[u16]) -> Result<Vec<Vec<u16>>, JsError> {
    let mut out = Vec::new();
    let mut rest = flat;
    while let Some((&size, tail)) = rest.split_first() {
        if tail.len() < size as usize {
            return Err(JsError::new("access structure: a subset is longer than the remaining data"));
        }
        let (subset, tail) = tail.split_at(size as usize);
        out.push(subset.to_vec());
        rest = tail;
    }
    Ok(out)
}

fn requester(reply_key: &[u8]) -> Result<seal::Requester, JsError> {
    seal::Requester::from_reply_key(reply_key).map_err(err)
}

// ---------------------------------------------------------------- commitments

/// `c_rv || c_root || c_meta` (96 bytes): what the client sends at sealing.
#[wasm_bindgen]
pub fn commitments(rv_pre: &[u8], unseal_root: &[u8], metadata_root: &[u8]) -> Result<Vec<u8>, JsError> {
    let c = openings(rv_pre, unseal_root, metadata_root)?.commitments();
    Ok([c.c_rv, c.c_root, c.c_meta].concat())
}

/// The reveal value `RV` (248 bits) that must be published in the datastream before unsealing.
#[wasm_bindgen(js_name = revealValue)]
pub fn reveal_value(rv_pre: &[u8], nonce: &[u8]) -> Result<Vec<u8>, JsError> {
    let o = Openings { rv_pre: fixed("rv_pre", rv_pre)?, unseal_root: [0; 32], metadata_root: [0; 32] };
    Ok(o.reveal_value(&fixed("nonce", nonce)?).to_vec())
}

/// The public 248-bit hash of the metadata root, as the opening step outputs it.
#[wasm_bindgen(js_name = metadataRootHash)]
pub fn metadata_root_hash(metadata_root: &[u8]) -> Result<Vec<u8>, JsError> {
    let o = Openings { rv_pre: [0; 32], unseal_root: [0; 32], metadata_root: fixed("metadata_root", metadata_root)? };
    Ok(o.metadata_root_hash().to_vec())
}

// ---------------------------------------------------------------- the requester

/// What the opening step of a condition path carries for the key a request asks its reply to
/// (248 bits). An empty `reply_key` asks for a release in the clear and gives `requesterPublic`.
#[wasm_bindgen(js_name = requesterKeyHash)]
pub fn requester_key_hash(reply_key: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(requester(reply_key)?.key_hash().to_vec())
}

/// The reserved requester value of a request for a release in the clear.
#[wasm_bindgen(js_name = requesterPublic)]
pub fn requester_public() -> Vec<u8> {
    seal::requester_public().to_vec()
}

/// The ten public inputs of the opening step (32 bytes each, concatenated) for a package, the
/// openings a request claims for it, and the request's reply key (empty: a release in the clear).
#[wasm_bindgen(js_name = openingInputs)]
pub fn opening_inputs(
    body: &[u8],
    rv_pre: &[u8],
    unseal_root: &[u8],
    metadata_root: &[u8],
    reply_key: &[u8],
) -> Result<Vec<u8>, JsError> {
    let package = PackageBody::from_bytes(body).map_err(err)?;
    let o = openings(rv_pre, unseal_root, metadata_root)?;
    let key_hash = requester(reply_key)?.key_hash();
    Ok(seal::opening_inputs(&o, &package.commitments, &package.nonce, &key_hash).concat())
}

// ------------------------------------------------------------------- packages

/// A package as a processor returns it, before the commitment signature is added.
#[wasm_bindgen]
pub struct Package {
    body: Vec<u8>,
    wrapped: Vec<u8>,
    signature: Vec<u8>,
}

#[wasm_bindgen]
impl Package {
    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn wrapped(&self) -> Vec<u8> {
        self.wrapped.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn signature(&self) -> Vec<u8> {
        self.signature.clone()
    }
}

/// The fields of a package body. Parsing validates the keys in it.
#[wasm_bindgen]
pub struct PackageFields {
    inner: PackageBody,
}

#[wasm_bindgen]
impl PackageFields {
    #[wasm_bindgen(constructor)]
    pub fn new(body: &[u8]) -> Result<PackageFields, JsError> {
        Ok(Self { inner: PackageBody::from_bytes(body).map_err(err)? })
    }
    #[wasm_bindgen(getter)]
    pub fn hash(&self) -> Vec<u8> {
        self.inner.hash().to_vec()
    }
    #[wasm_bindgen(getter, js_name = chainId)]
    pub fn chain_id(&self) -> u64 {
        self.inner.chain_id
    }
    #[wasm_bindgen(getter, js_name = processorId)]
    pub fn processor_id(&self) -> Vec<u8> {
        self.inner.processor_id.to_vec()
    }
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.inner.nonce.to_vec()
    }
    /// `c_rv || c_root || c_meta`
    #[wasm_bindgen(getter)]
    pub fn commitments(&self) -> Vec<u8> {
        let c = self.inner.commitments;
        [c.c_rv, c.c_root, c.c_meta].concat()
    }
    /// The one-time public keys: P-521 point (133) then ML-KEM-1024 encapsulation key (1568).
    #[wasm_bindgen(getter, js_name = publicKeys)]
    pub fn public_keys(&self) -> Vec<u8> {
        self.inner.keys.to_bytes().to_vec()
    }
}

/// Checks the hybrid signature of a package against a processor's verifying key. Throws if it
/// does not verify.
#[wasm_bindgen(js_name = verifyPackage)]
pub fn verify_package(verifying_key: &[u8], body: &[u8], signature: &[u8]) -> Result<(), JsError> {
    let key = seal::HybridVerifyingKey::from_bytes(verifying_key).map_err(err)?;
    seal::verify_package(&key, body, signature).map(|_| ()).map_err(err)
}

/// Keccak-256 of an encoded hybrid verifying key: the identifier a registry stores.
#[wasm_bindgen(js_name = verifyingKeyId)]
pub fn verifying_key_id(verifying_key: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::HybridVerifyingKey::from_bytes(verifying_key).map_err(err)?.key_id().to_vec())
}

// ------------------------------------------------------------------ processor

/// A processor's long-lived secrets, kept inside wasm memory.
#[wasm_bindgen]
pub struct ProcessorKeys {
    inner: seal::ProcessorKeys,
}

#[wasm_bindgen]
impl ProcessorKeys {
    #[wasm_bindgen(constructor)]
    pub fn new(signing_seed: &[u8], storage_key: &[u8]) -> Result<ProcessorKeys, JsError> {
        Ok(Self {
            inner: seal::ProcessorKeys::from_seeds(&fixed("signing seed", signing_seed)?, &fixed("storage key", storage_key)?),
        })
    }

    #[wasm_bindgen(js_name = verifyingKey)]
    pub fn verifying_key(&self) -> Vec<u8> {
        self.inner.verifying_key().to_bytes().to_vec()
    }

    /// Sealing: fresh one-time keys for the given commitments (`c_rv || c_root || c_meta`).
    #[wasm_bindgen(js_name = createPackage)]
    pub fn create_package(&self, chain_id: u64, processor_id: &[u8], commitments: &[u8]) -> Result<Package, JsError> {
        let c: [u8; 96] = fixed("commitments", commitments)?;
        let commitments = seal::Commitments {
            c_rv: fixed("c_rv", &c[..32])?,
            c_root: fixed("c_root", &c[32..64])?,
            c_meta: fixed("c_meta", &c[64..])?,
        };
        let p = self.inner.create_package(chain_id, fixed("processor id", processor_id)?, commitments, &mut SystemRng);
        Ok(Package { body: p.body.to_bytes().to_vec(), wrapped: p.wrapped.to_vec(), signature: p.signature.to_vec() })
    }

    /// Unsealing, first half: checks that the request belongs to a package this processor made
    /// and that the openings match it. Says nothing about whether the conditions hold.
    #[wasm_bindgen(js_name = openRequest)]
    pub fn open_request(
        &self,
        body: &[u8],
        wrapped: &[u8],
        rv_pre: &[u8],
        unseal_root: &[u8],
        metadata_root: &[u8],
    ) -> Result<OpenedRequest, JsError> {
        let o = openings(rv_pre, unseal_root, metadata_root)?;
        Ok(OpenedRequest { inner: Some(self.inner.open_request(body, wrapped, &o).map_err(err)?) })
    }
}

/// A request matched to its package. Holds the one-time private keys until `release`.
#[wasm_bindgen]
pub struct OpenedRequest {
    inner: Option<seal::OpenedRequest>,
}

impl OpenedRequest {
    fn get(&self) -> Result<&seal::OpenedRequest, JsError> {
        self.inner.as_ref().ok_or_else(|| JsError::new("this request has already been released"))
    }
}

#[wasm_bindgen]
impl OpenedRequest {
    #[wasm_bindgen(getter, js_name = packageHash)]
    pub fn package_hash(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.get()?.package_hash.to_vec())
    }
    #[wasm_bindgen(getter, js_name = unsealRoot)]
    pub fn unseal_root(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.get()?.unseal_root.to_vec())
    }
    #[wasm_bindgen(getter, js_name = revealValue)]
    pub fn reveal_value(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.get()?.reveal_value.to_vec())
    }
    #[wasm_bindgen(getter, js_name = metadataRootHash)]
    pub fn metadata_root_hash(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.get()?.metadata_root_hash.to_vec())
    }
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Result<Vec<u8>, JsError> {
        Ok(self.get()?.body.nonce.to_vec())
    }

    /// The ten public inputs (32 bytes each, concatenated) the opening step of this request
    /// must carry for `reply_key` (empty: a release in the clear). The caller compares them
    /// with the first step of the condition path, verifies the path, and releases to the same
    /// `reply_key`.
    #[wasm_bindgen(js_name = openingInputs)]
    pub fn opening_inputs(&self, reply_key: &[u8]) -> Result<Vec<u8>, JsError> {
        Ok(self.get()?.opening_inputs(&requester(reply_key)?).concat())
    }

    /// Unsealing, second half. Call only after the chained proof has been verified with
    /// `openingInputs(reply_key)` as the inputs of its first step. Can be called once.
    ///
    /// An empty `reply_key` releases in the clear; see `Release.clear`.
    pub fn release(&mut self, reply_key: &[u8], request_hash: &[u8]) -> Result<Release, JsError> {
        let requester = requester(reply_key)?;
        let request_hash = fixed("request hash", request_hash)?;
        let opened = self.inner.take().ok_or_else(|| JsError::new("this request has already been released"))?;
        let r = opened.release(&requester, &request_hash, &mut SystemRng).map_err(err)?;
        Ok(Release { reply: r.reply, keys_hash: r.keys_hash.to_vec(), clear: r.clear })
    }
}

#[wasm_bindgen]
pub struct Release {
    reply: Vec<u8>,
    keys_hash: Vec<u8>,
    clear: bool,
}

#[wasm_bindgen]
impl Release {
    /// The released keys, encrypted to the requester's reply key. When `clear` is set: the 130
    /// key bytes themselves.
    #[wasm_bindgen(getter)]
    pub fn reply(&self) -> Vec<u8> {
        self.reply.clone()
    }
    /// The request asked for a release in the clear (empty reply key).
    #[wasm_bindgen(getter)]
    pub fn clear(&self) -> bool {
        self.clear
    }
    /// What the release receipt states.
    #[wasm_bindgen(getter, js_name = keysHash)]
    pub fn keys_hash(&self) -> Vec<u8> {
        self.keys_hash.clone()
    }
}

/// Encrypts 130 bytes of key material to a reply key, bound to a package hash and a request
/// hash. `OpenedRequest.release` is the honest use; this exists so that tests can build the
/// reply of a processor that releases other bytes than its package's keys.
#[wasm_bindgen(js_name = encryptReply)]
pub fn encrypt_reply(reply_key: &[u8], package_hash: &[u8], request_hash: &[u8], keys: &[u8]) -> Result<Vec<u8>, JsError> {
    let reply_key = seal::HybridPublic::from_bytes(reply_key).map_err(err)?;
    seal::encrypt_reply(
        &reply_key,
        &fixed("package hash", package_hash)?,
        &fixed("request hash", request_hash)?,
        &fixed::<HYBRID_SECRET_LEN>("released keys", keys)?,
        &mut SystemRng,
    )
    .map_err(err)
}

// --------------------------------------------------------------------- client

/// Sealing: encrypts `vault_seed` so that exactly the listed subsets can recover it. Returns
/// the seal ciphertext in its storage encoding.
#[wasm_bindgen(js_name = sealEncrypt)]
pub fn seal_encrypt(package_bodies: &[u8], access_structure: &[u16], vault_seed: &[u8]) -> Result<Vec<u8>, JsError> {
    let s = seal::seal_encrypt(
        &bodies(package_bodies)?,
        &subsets(access_structure)?,
        &fixed("vault seed", vault_seed)?,
        &mut SystemRng,
    )
    .map_err(err)?;
    Ok(s.to_bytes())
}

/// The access structure stored in a seal ciphertext, as the flat list `sealEncrypt` takes.
#[wasm_bindgen(js_name = sealAccessStructure)]
pub fn seal_access_structure(seal_ciphertext: &[u8]) -> Result<Vec<u16>, JsError> {
    let s = seal::SealCiphertext::from_bytes(seal_ciphertext).map_err(err)?;
    Ok(s.subsets.iter().flat_map(|sub| std::iter::once(sub.len() as u16).chain(sub.iter().copied())).collect())
}

#[wasm_bindgen(js_name = sealId)]
pub fn seal_id(seal_ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::SealCiphertext::from_bytes(seal_ciphertext).map_err(err)?.seal_id.to_vec())
}

/// A fresh reply key pair for one unsealing request: private (130 bytes) then public (1701).
#[wasm_bindgen(js_name = replyKeygen)]
pub fn reply_keygen() -> Vec<u8> {
    let secret = seal::reply_keygen(&mut SystemRng);
    [secret.to_bytes().as_slice(), secret.public().to_bytes().as_slice()].concat()
}

/// Decrypts a processor's reply to the 130 released key bytes. They still have to pass
/// `checkReleased`.
#[wasm_bindgen(js_name = openReply)]
pub fn open_reply(reply_secret: &[u8], body: &[u8], request_hash: &[u8], reply: &[u8]) -> Result<Vec<u8>, JsError> {
    let secret = seal::HybridSecret::from_bytes(reply_secret).map_err(err)?;
    let package = PackageBody::from_bytes(body).map_err(err)?;
    let keys = seal::open_reply(&secret, &package, &fixed("request hash", request_hash)?, reply).map_err(err)?;
    Ok(keys.as_bytes().to_vec())
}

/// Bit 0: the P-521 key matches the package. Bit 1: the ML-KEM seed matches. 3 means both.
#[wasm_bindgen(js_name = checkReleased)]
pub fn check_released(released: &[u8], body: &[u8]) -> Result<u8, JsError> {
    let c = seal::ReleasedKeys::from_bytes(released).map_err(err)?.check(&PackageBody::from_bytes(body).map_err(err)?);
    Ok(c.p521 as u8 | (c.mlkem as u8) << 1)
}

/// The hash a release receipt must state for these released keys.
#[wasm_bindgen(js_name = keysHash)]
pub fn keys_hash(released: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::ReleasedKeys::from_bytes(released).map_err(err)?.keys_hash().to_vec())
}

/// Unsealing: `indices[i]` is the processor that released `released_keys[130 i .. 130 (i + 1)]`.
#[wasm_bindgen(js_name = recoverVaultSeed)]
pub fn recover_vault_seed(
    seal_ciphertext: &[u8],
    package_bodies: &[u8],
    indices: &[u16],
    released_keys: &[u8],
) -> Result<Vec<u8>, JsError> {
    if released_keys.len() != indices.len() * HYBRID_SECRET_LEN {
        return Err(JsError::new("released keys: expected 130 bytes per index"));
    }
    let released = indices
        .iter()
        .zip(released_keys.chunks(HYBRID_SECRET_LEN))
        .map(|(&i, k)| Ok((i, seal::ReleasedKeys::from_bytes(k).map_err(err)?)))
        .collect::<Result<Vec<_>, JsError>>()?;
    let s = seal::SealCiphertext::from_bytes(seal_ciphertext).map_err(err)?;
    Ok(seal::recover_vault_seed(&s, &bodies(package_bodies)?, &released).map_err(err)?.to_vec())
}

// ---------------------------------------------------------------------- vault

#[wasm_bindgen(js_name = payloadEncrypt)]
pub fn payload_encrypt(vault_seed: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::vault::payload_encrypt(&fixed("vault seed", vault_seed)?, plaintext, &mut SystemRng))
}

#[wasm_bindgen(js_name = payloadDecrypt)]
pub fn payload_decrypt(vault_seed: &[u8], blob: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::vault::payload_decrypt(&fixed("vault seed", vault_seed)?, blob).map_err(err)?.to_vec())
}

/// The public deposit key of a seal (1701 bytes). Safe to publish.
#[wasm_bindgen(js_name = depositPublicKey)]
pub fn deposit_public_key(vault_seed: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::vault::deposit_public_key(&fixed("vault seed", vault_seed)?).to_bytes().to_vec())
}

#[wasm_bindgen(js_name = depositEncrypt)]
pub fn deposit_encrypt(deposit_public_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
    let key: [u8; HYBRID_PUBLIC_LEN] = fixed("deposit public key", deposit_public_key)?;
    let key = seal::HybridPublic::from_bytes(&key).map_err(err)?;
    seal::vault::deposit_encrypt(&key, plaintext, &mut SystemRng).map_err(err)
}

#[wasm_bindgen(js_name = depositDecrypt)]
pub fn deposit_decrypt(vault_seed: &[u8], blob: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::vault::deposit_decrypt(&fixed("vault seed", vault_seed)?, blob).map_err(err)?.to_vec())
}

// -------------------------------------------------------------------- EIP-712

/// The digest the staked Ethereum identity signs to commit to a package.
#[wasm_bindgen(js_name = packageDigest)]
pub fn package_digest(chain_id: u64, package_hash: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::eip712::package_digest(chain_id, &fixed("package hash", package_hash)?).to_vec())
}

/// The digest of a release receipt.
#[wasm_bindgen(js_name = receiptDigest)]
pub fn receipt_digest(chain_id: u64, package_hash: &[u8], keys_hash: &[u8], request_hash: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(seal::eip712::receipt_digest(
        chain_id,
        &fixed("package hash", package_hash)?,
        &fixed("keys hash", keys_hash)?,
        &fixed("request hash", request_hash)?,
    )
    .to_vec())
}
