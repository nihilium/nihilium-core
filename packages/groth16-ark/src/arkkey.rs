//! Native arkworks proving-key format, an alternative to shipping the snarkjs `.zkey`.
//!
//! Same contents as the zkey (proving key + A/B constraint matrices), serialized with
//! ark-serialize. With `compress = true`, G1/G2 points are stored as x plus a flag (half size)
//! and `y` is recomputed with a square root on load, trading load time for artifact size.
//! Loading skips subgroup checks (`Validate::No`), as the zkey reader does.
//!
//! Layout: b"ARKG16" | version u8 | compress u8 | ark-serialized fields (see `write_ark_key`).
//! The point vectors are decoded in parallel when the `parallel` feature is on: decompression
//! (one square root per point) dominates loading a compressed key.
use ark_bn254::{Bn254, Fr, G1Affine, G2Affine};
use ark_ec::AffineRepr;
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_std::cfg_chunks;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Validate};

use crate::zkey::ZKey;

pub const MAGIC: &[u8; 6] = b"ARKG16";
const VERSION: u8 = 1;

pub fn is_ark_key(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

pub fn write_ark_key(zkey: &ZKey, compress: bool) -> Result<Vec<u8>, SerializationError> {
    let mode = if compress { Compress::Yes } else { Compress::No };
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.push(compress as u8);
    zkey.pk.serialize_with_mode(&mut out, mode)?;
    (zkey.n_vars as u64).serialize_with_mode(&mut out, mode)?;
    (zkey.n_public as u64).serialize_with_mode(&mut out, mode)?;
    (zkey.domain_size as u64).serialize_with_mode(&mut out, mode)?;
    (zkey.matrices.num_constraints as u64).serialize_with_mode(&mut out, mode)?;
    zkey.matrices.a.serialize_with_mode(&mut out, mode)?;
    zkey.matrices.b.serialize_with_mode(&mut out, mode)?;
    Ok(out)
}

pub fn read_ark_key(bytes: &[u8]) -> Result<ZKey, SerializationError> {
    if !is_ark_key(bytes) || bytes.len() < 8 || bytes[6] != VERSION {
        return Err(SerializationError::InvalidData);
    }
    let mode = if bytes[7] == 1 { Compress::Yes } else { Compress::No };
    let mut r = &bytes[8..];
    // Field order of ProvingKey's derived CanonicalSerialize.
    let vk = VerifyingKey::<Bn254>::deserialize_with_mode(&mut r, mode, Validate::No)?;
    let beta_g1 = G1Affine::deserialize_with_mode(&mut r, mode, Validate::No)?;
    let delta_g1 = G1Affine::deserialize_with_mode(&mut r, mode, Validate::No)?;
    let a_query = read_points::<G1Affine>(&mut r, mode)?;
    let b_g1_query = read_points::<G1Affine>(&mut r, mode)?;
    let b_g2_query = read_points::<G2Affine>(&mut r, mode)?;
    let h_query = read_points::<G1Affine>(&mut r, mode)?;
    let l_query = read_points::<G1Affine>(&mut r, mode)?;
    let pk = ProvingKey { vk, beta_g1, delta_g1, a_query, b_g1_query, b_g2_query, h_query, l_query };
    let n_vars = u64::deserialize_with_mode(&mut r, mode, Validate::No)? as usize;
    let n_public = u64::deserialize_with_mode(&mut r, mode, Validate::No)? as usize;
    let domain_size = u64::deserialize_with_mode(&mut r, mode, Validate::No)? as usize;
    let num_constraints = u64::deserialize_with_mode(&mut r, mode, Validate::No)? as usize;
    let a = Vec::<Vec<(Fr, usize)>>::deserialize_with_mode(&mut r, mode, Validate::No)?;
    let b = Vec::<Vec<(Fr, usize)>>::deserialize_with_mode(&mut r, mode, Validate::No)?;
    let a_num_non_zero = a.iter().map(|lc| lc.len()).sum();
    let b_num_non_zero = b.iter().map(|lc| lc.len()).sum();
    Ok(ZKey {
        pk,
        matrices: ConstraintMatrices {
            num_instance_variables: n_public + 1,
            num_witness_variables: n_vars - n_public,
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
        domain_size,
    })
}

/// Same bytes as `Vec<P>::deserialize_with_mode` (u64 length, then fixed-size points), but the
/// points are decoded independently so they can be spread over threads.
fn read_points<P: AffineRepr>(r: &mut &[u8], mode: Compress) -> Result<Vec<P>, SerializationError> {
    let len = u64::deserialize_with_mode(&mut *r, mode, Validate::No)? as usize;
    let size = P::zero().serialized_size(mode);
    if r.len() < len * size {
        return Err(SerializationError::InvalidData);
    }
    let (body, rest) = r.split_at(len * size);
    *r = rest;
    cfg_chunks!(body, size)
        .map(|mut c| P::deserialize_with_mode(&mut c, mode, Validate::No))
        .collect()
}
