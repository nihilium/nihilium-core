//! Key file formats.
//!
//! Proving key `.arkkey` (v2):
//!   b"ARKG16" | version u8 (= 2) | curve u8 (= 1, BLS12-381) | compress u8 | flags u8 (bit 0: insecure dev setup)
//!   | suite_id u64 LE | ark-serialized: ProvingKey, n_vars u64, n_public u64, num_constraints u64, A, B
//! A and B are the constraint matrices for the witness map; C is not needed, because c_i = a_i·b_i for a valid
//! witness. Loading skips the point validation (`Validate::No`): the key is trusted build output, pinned by hash.
//! With `compress`, points are stored as x plus a flag and y is recomputed on load.
//!
//! Verifying key `.arkvk`:
//!   b"ARKVK1" | curve u8 | flags u8 | suite_id u64 LE | n_public u64 LE | ark-serialized VerifyingKey (uncompressed,
//!   fully validated on load).
use crate::{Curve, Fr, CURVE_ID};
use ark_ec::AffineRepr;
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Validate};
use ark_std::cfg_chunks;
#[cfg(feature = "parallel")]
use rayon::prelude::*;

pub const MAGIC: &[u8; 6] = b"ARKG16";
pub const VK_MAGIC: &[u8; 6] = b"ARKVK1";
const VERSION: u8 = 2;
const FLAG_INSECURE_DEV: u8 = 1;
const HEADER_LEN: usize = 6 + 1 + 1 + 1 + 1 + 8;

pub struct ProvingArtifact {
    pub pk: ProvingKey<Curve>,
    pub matrices: ConstraintMatrices<Fr>,
    pub n_vars: usize,
    pub n_public: usize,
    pub suite_id: u64,
    pub insecure_dev: bool,
}

pub struct VerifyingArtifact {
    pub vk: VerifyingKey<Curve>,
    pub n_public: usize,
    pub suite_id: u64,
    pub insecure_dev: bool,
}

impl ProvingArtifact {
    pub fn verifying_artifact(&self) -> VerifyingArtifact {
        VerifyingArtifact {
            vk: self.pk.vk.clone(),
            n_public: self.n_public,
            suite_id: self.suite_id,
            insecure_dev: self.insecure_dev,
        }
    }
}

pub fn is_ark_key(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn err(msg: &str) -> String {
    format!("invalid ark key: {msg}")
}

pub fn write_ark_key(key: &ProvingArtifact, compress: bool) -> Result<Vec<u8>, SerializationError> {
    let mode = if compress { Compress::Yes } else { Compress::No };
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(CURVE_ID);
    out.push(compress as u8);
    out.push(if key.insecure_dev { FLAG_INSECURE_DEV } else { 0 });
    out.extend_from_slice(&key.suite_id.to_le_bytes());
    key.pk.serialize_with_mode(&mut out, mode)?;
    (key.n_vars as u64).serialize_with_mode(&mut out, mode)?;
    (key.n_public as u64).serialize_with_mode(&mut out, mode)?;
    (key.matrices.num_constraints as u64).serialize_with_mode(&mut out, mode)?;
    key.matrices.a.serialize_with_mode(&mut out, mode)?;
    key.matrices.b.serialize_with_mode(&mut out, mode)?;
    Ok(out)
}

pub fn read_ark_key(bytes: &[u8]) -> Result<ProvingArtifact, String> {
    if !is_ark_key(bytes) || bytes.len() < HEADER_LEN {
        return Err(err("bad magic"));
    }
    if bytes[6] != VERSION {
        return Err(err(&format!("version {} (expected {VERSION}; v1 keys were BN254 and are retired)", bytes[6])));
    }
    if bytes[7] != CURVE_ID {
        return Err(err(&format!("curve id {} is not BLS12-381", bytes[7])));
    }
    let mode = if bytes[8] == 1 { Compress::Yes } else { Compress::No };
    let insecure_dev = bytes[9] & FLAG_INSECURE_DEV != 0;
    let suite_id = u64::from_le_bytes(bytes[10..18].try_into().unwrap());
    let mut r = &bytes[HEADER_LEN..];
    let e = |x: SerializationError| err(&x.to_string());
    // Field order of ProvingKey's derived CanonicalSerialize.
    let vk = VerifyingKey::<Curve>::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)?;
    let beta_g1 = crate::G1Affine::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)?;
    let delta_g1 = crate::G1Affine::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)?;
    let a_query = read_points::<crate::G1Affine>(&mut r, mode).map_err(e)?;
    let b_g1_query = read_points::<crate::G1Affine>(&mut r, mode).map_err(e)?;
    let b_g2_query = read_points::<crate::G2Affine>(&mut r, mode).map_err(e)?;
    let h_query = read_points::<crate::G1Affine>(&mut r, mode).map_err(e)?;
    let l_query = read_points::<crate::G1Affine>(&mut r, mode).map_err(e)?;
    let pk = ProvingKey { vk, beta_g1, delta_g1, a_query, b_g1_query, b_g2_query, h_query, l_query };
    let n_vars = u64::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)? as usize;
    let n_public = u64::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)? as usize;
    let num_constraints = u64::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)? as usize;
    let a = Vec::<Vec<(Fr, usize)>>::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)?;
    let b = Vec::<Vec<(Fr, usize)>>::deserialize_with_mode(&mut r, mode, Validate::No).map_err(e)?;
    if !r.is_empty() {
        return Err(err("trailing bytes"));
    }
    if n_public + 1 > n_vars || pk.vk.gamma_abc_g1.len() != n_public + 1 {
        return Err(err("inconsistent public input count"));
    }
    let a_num_non_zero = a.iter().map(|lc| lc.len()).sum();
    let b_num_non_zero = b.iter().map(|lc| lc.len()).sum();
    Ok(ProvingArtifact {
        pk,
        matrices: ConstraintMatrices {
            num_instance_variables: n_public + 1,
            num_witness_variables: n_vars - n_public - 1,
            num_constraints,
            a_num_non_zero,
            b_num_non_zero,
            c_num_non_zero: 0,
            a,
            b,
            c: vec![],
        },
        n_vars,
        n_public,
        suite_id,
        insecure_dev,
    })
}

pub fn write_ark_vk(v: &VerifyingArtifact) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(VK_MAGIC);
    out.push(CURVE_ID);
    out.push(if v.insecure_dev { FLAG_INSECURE_DEV } else { 0 });
    out.extend_from_slice(&v.suite_id.to_le_bytes());
    out.extend_from_slice(&(v.n_public as u64).to_le_bytes());
    v.vk.serialize_uncompressed(&mut out).expect("vk serializes");
    out
}

pub fn read_ark_vk(bytes: &[u8]) -> Result<VerifyingArtifact, String> {
    if bytes.len() < 24 || &bytes[..6] != VK_MAGIC {
        return Err("invalid verifying key: bad magic".into());
    }
    if bytes[6] != CURVE_ID {
        return Err("invalid verifying key: not BLS12-381".into());
    }
    let insecure_dev = bytes[7] & FLAG_INSECURE_DEV != 0;
    let suite_id = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let n_public = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
    let mut r = &bytes[24..];
    let vk = VerifyingKey::<Curve>::deserialize_uncompressed(&mut r).map_err(|e| format!("invalid verifying key: {e}"))?;
    if !r.is_empty() || vk.gamma_abc_g1.len() != n_public + 1 {
        return Err("invalid verifying key: inconsistent length".into());
    }
    Ok(VerifyingArtifact { vk, n_public, suite_id, insecure_dev })
}

/// Human-readable form of the verifying key (`<circuit>.vk.json`), for review and diffing.
pub fn vk_json(v: &VerifyingArtifact) -> serde_json::Value {
    use crate::eip2537::{g1_to_bytes, g2_to_bytes};
    let g1 = |p: &crate::G1Affine| format!("0x{}", hex::encode(g1_to_bytes(p)));
    let g2 = |p: &crate::G2Affine| format!("0x{}", hex::encode(g2_to_bytes(p)));
    serde_json::json!({
        "protocol": "groth16",
        "curve": "bls12-381",
        "encoding": "eip2537",
        "suite_id": v.suite_id,
        "insecure_dev_setup": v.insecure_dev,
        "n_public": v.n_public,
        "alpha_g1": g1(&v.vk.alpha_g1),
        "beta_g2": g2(&v.vk.beta_g2),
        "gamma_g2": g2(&v.vk.gamma_g2),
        "delta_g2": g2(&v.vk.delta_g2),
        "ic": v.vk.gamma_abc_g1.iter().map(g1).collect::<Vec<_>>(),
    })
}

/// Same bytes as `Vec<P>::deserialize_with_mode` (u64 length, then fixed-size points), but each point decodes
/// independently, so the work can be spread over threads.
fn read_points<P: AffineRepr>(r: &mut &[u8], mode: Compress) -> Result<Vec<P>, SerializationError> {
    let len = u64::deserialize_with_mode(&mut *r, mode, Validate::No)? as usize;
    let size = P::zero().serialized_size(mode);
    if r.len() < len.checked_mul(size).ok_or(SerializationError::InvalidData)? {
        return Err(SerializationError::InvalidData);
    }
    let (body, rest) = r.split_at(len * size);
    *r = rest;
    cfg_chunks!(body, size).map(|mut c| P::deserialize_with_mode(&mut c, mode, Validate::No)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::tests::{cubic, cubic_witness};
    use crate::{eip2537, prove, setup, verify};

    #[test]
    fn key_roundtrip_and_rejections() {
        let key = setup::dev_setup(&cubic(), [1u8; 32], 1).unwrap();
        for compress in [false, true] {
            let bytes = write_ark_key(&key, compress).unwrap();
            let back = read_ark_key(&bytes).unwrap();
            assert_eq!(back.pk, key.pk);
            assert_eq!(back.matrices.a, key.matrices.a);
            assert!(back.insecure_dev);
            assert_eq!(back.suite_id, 1);
            let (proof, public) = prove(&back, &cubic_witness(4)).unwrap();
            assert!(verify::verify(&key.pk.vk, &eip2537::proof_to_bytes(&proof), &public).unwrap());
        }
        let mut v1 = write_ark_key(&key, false).unwrap();
        v1[6] = 1;
        assert!(read_ark_key(&v1).err().unwrap().contains("retired"));
        let mut wrong_curve = write_ark_key(&key, false).unwrap();
        wrong_curve[7] = 0;
        assert!(read_ark_key(&wrong_curve).err().unwrap().contains("BLS12-381"));
        let bytes = write_ark_key(&key, false).unwrap();
        assert!(read_ark_key(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn vk_roundtrip() {
        let key = setup::dev_setup(&cubic(), [2u8; 32], 1).unwrap();
        let va = key.verifying_artifact();
        let back = read_ark_vk(&write_ark_vk(&va)).unwrap();
        assert_eq!(back.vk, key.pk.vk);
        assert_eq!(back.n_public, 1);
        assert!(back.insecure_dev);
        assert_eq!(vk_json(&back)["ic"].as_array().unwrap().len(), 2);
    }
}
