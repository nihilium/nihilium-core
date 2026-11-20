//! snarkjs `.zkey` (Groth16) reader.
//!
//! Adapted from ark-circom 0.5.0 `src/zkey.rs` (MIT/Apache-2.0, see LICENSE-ark-circom-MIT).
//! Changes: reads from a byte slice, returns the header counts, and skips the G1/G2 subgroup
//! check on load (snarkjs does not do it either; the on-curve check is kept). The full subgroup
//! check on ~37k G2 points dominated load time.
//!
//! Sections:
//!  Header(1)            prover type (1 = Groth16)
//!  HeaderGroth(2)       n8q q n8r r NVars NPub DomainSize alpha1 beta1 beta2 gamma2 delta1 delta2
//!  IC(3) Coefs(4) PointsA(5) PointsB1(6) PointsB2(7) PointsC(8) PointsH(9) Contributions(10)
use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_ff::{BigInteger256, PrimeField, Zero};
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_relations::r1cs::ConstraintMatrices;
use ark_serialize::{CanonicalDeserialize, SerializationError};
use byteorder::{LittleEndian, ReadBytesExt};
use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom};

type IoResult<T> = Result<T, SerializationError>;

pub struct ZKey {
    pub pk: ProvingKey<Bn254>,
    pub matrices: ConstraintMatrices<Fr>,
    pub n_vars: usize,
    pub n_public: usize,
    pub domain_size: usize,
}

/// Parses a snarkjs Groth16 zkey into an arkworks proving key plus the A/B constraint matrices.
pub fn read_zkey(bytes: &[u8]) -> IoResult<ZKey> {
    let mut reader = Cursor::new(bytes);
    let mut bin = BinFile::new(&mut reader)?;
    let header = bin.groth_header()?;
    let pk = bin.proving_key(&header)?;
    let matrices = bin.matrices(&header)?;
    Ok(ZKey {
        pk,
        matrices,
        n_vars: header.n_vars,
        n_public: header.n_public,
        domain_size: header.domain_size as usize,
    })
}

#[derive(Clone, Debug)]
struct Section {
    position: u64,
}

struct BinFile<'a, R> {
    sections: HashMap<u32, Vec<Section>>,
    reader: &'a mut R,
}

impl<'a, R: Read + Seek> BinFile<'a, R> {
    fn new(reader: &'a mut R) -> IoResult<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != b"zkey" {
            return Err(SerializationError::InvalidData);
        }
        let _version = reader.read_u32::<LittleEndian>()?;
        let num_sections = reader.read_u32::<LittleEndian>()?;

        let mut sections = HashMap::new();
        for _ in 0..num_sections {
            let section_id = reader.read_u32::<LittleEndian>()?;
            let section_length = reader.read_u64::<LittleEndian>()?;
            sections.entry(section_id).or_insert_with(Vec::new).push(Section {
                position: reader.stream_position()?,
            });
            reader.seek(SeekFrom::Current(section_length as i64))?;
        }

        let bin = Self { sections, reader };
        // Header(1): prover type must be Groth16.
        let s = bin.get_section(1)?;
        bin.reader.seek(SeekFrom::Start(s.position))?;
        if bin.reader.read_u32::<LittleEndian>()? != 1 {
            return Err(SerializationError::InvalidData);
        }
        Ok(bin)
    }

    fn get_section(&self, id: u32) -> IoResult<Section> {
        self.sections
            .get(&id)
            .and_then(|s| s.first().cloned())
            .ok_or(SerializationError::InvalidData)
    }

    fn proving_key(&mut self, header: &HeaderGroth) -> IoResult<ProvingKey<Bn254>> {
        let ic = self.g1_section(header.n_public + 1, 3)?;
        let a_query = self.g1_section(header.n_vars, 5)?;
        let b_g1_query = self.g1_section(header.n_vars, 6)?;
        let b_g2_query = self.g2_section(header.n_vars, 7)?;
        let l_query = self.g1_section(header.n_vars - header.n_public - 1, 8)?;
        let h_query = self.g1_section(header.domain_size as usize, 9)?;

        let vk = VerifyingKey::<Bn254> {
            alpha_g1: header.alpha_g1,
            beta_g2: header.beta_g2,
            gamma_g2: header.gamma_g2,
            delta_g2: header.delta_g2,
            gamma_abc_g1: ic,
        };
        Ok(ProvingKey::<Bn254> {
            vk,
            beta_g1: header.beta_g1,
            delta_g1: header.delta_g1,
            a_query,
            b_g1_query,
            b_g2_query,
            h_query,
            l_query,
        })
    }

    fn groth_header(&mut self) -> IoResult<HeaderGroth> {
        let section = self.get_section(2)?;
        self.reader.seek(SeekFrom::Start(section.position))?;
        HeaderGroth::read(self.reader)
    }

    fn matrices(&mut self, header: &HeaderGroth) -> IoResult<ConstraintMatrices<Fr>> {
        let section = self.get_section(4)?;
        self.reader.seek(SeekFrom::Start(section.position))?;
        let num_coeffs = self.reader.read_u32::<LittleEndian>()?;

        let mut matrices = vec![vec![vec![]; header.domain_size as usize]; 2];
        let mut max_constraint_index = 0;
        for _ in 0..num_coeffs {
            let matrix = self.reader.read_u32::<LittleEndian>()?;
            let constraint = self.reader.read_u32::<LittleEndian>()?;
            let signal = self.reader.read_u32::<LittleEndian>()?;
            let value = deserialize_field_fr(self.reader)?;
            max_constraint_index = std::cmp::max(max_constraint_index, constraint);
            matrices[matrix as usize][constraint as usize].push((value, signal as usize));
        }

        // snarkjs appends one constraint per public input; arkworks adds those itself.
        let num_constraints = max_constraint_index as usize - header.n_public;
        matrices.iter_mut().for_each(|m| m.truncate(num_constraints));
        let mut it = matrices.into_iter();
        let a = it.next().unwrap();
        let b = it.next().unwrap();
        let a_num_non_zero = a.iter().map(|lc| lc.len()).sum();
        let b_num_non_zero = b.iter().map(|lc| lc.len()).sum();
        Ok(ConstraintMatrices {
            num_instance_variables: header.n_public + 1,
            num_witness_variables: header.n_vars - header.n_public,
            num_constraints,
            a_num_non_zero,
            b_num_non_zero,
            c_num_non_zero: 0,
            a,
            b,
            c: vec![],
        })
    }

    fn g1_section(&mut self, num: usize, section_id: u32) -> IoResult<Vec<G1Affine>> {
        let section = self.get_section(section_id)?;
        self.reader.seek(SeekFrom::Start(section.position))?;
        (0..num).map(|_| deserialize_g1(self.reader)).collect()
    }

    fn g2_section(&mut self, num: usize, section_id: u32) -> IoResult<Vec<G2Affine>> {
        let section = self.get_section(section_id)?;
        self.reader.seek(SeekFrom::Start(section.position))?;
        (0..num).map(|_| deserialize_g2(self.reader)).collect()
    }
}

struct HeaderGroth {
    n_vars: usize,
    n_public: usize,
    domain_size: u32,
    alpha_g1: G1Affine,
    beta_g1: G1Affine,
    beta_g2: G2Affine,
    gamma_g2: G2Affine,
    delta_g1: G1Affine,
    delta_g2: G2Affine,
}

impl HeaderGroth {
    fn read<R: Read>(mut reader: &mut R) -> IoResult<Self> {
        let n8q = u32::deserialize_uncompressed(&mut reader)?;
        let q = BigInteger256::deserialize_uncompressed(&mut reader)?;
        let n8r = u32::deserialize_uncompressed(&mut reader)?;
        let r = BigInteger256::deserialize_uncompressed(&mut reader)?;
        if n8q != 32 || n8r != 32 || q != Fq::MODULUS || r != Fr::MODULUS {
            // Only bn254 (snarkjs "bn128") zkeys are supported.
            return Err(SerializationError::InvalidData);
        }
        let n_vars = u32::deserialize_uncompressed(&mut reader)? as usize;
        let n_public = u32::deserialize_uncompressed(&mut reader)? as usize;
        let domain_size = u32::deserialize_uncompressed(&mut reader)?;

        let alpha_g1 = deserialize_g1(reader)?;
        let beta_g1 = deserialize_g1(reader)?;
        let beta_g2 = deserialize_g2(reader)?;
        let gamma_g2 = deserialize_g2(reader)?;
        let delta_g1 = deserialize_g1(reader)?;
        let delta_g2 = deserialize_g2(reader)?;

        Ok(Self {
            n_vars,
            n_public,
            domain_size,
            alpha_g1,
            beta_g1,
            beta_g2,
            gamma_g2,
            delta_g1,
            delta_g2,
        })
    }
}

// snarkjs stores coefficients multiplied by R^2, so divide by R once.
fn deserialize_field_fr<R: Read>(reader: &mut R) -> IoResult<Fr> {
    let bigint = BigInteger256::deserialize_uncompressed(reader)?;
    Ok(Fr::new_unchecked(Fr::new_unchecked(bigint).into_bigint()))
}

// Circom points are already in Montgomery form; `Fq::new` would multiply by R again.
fn deserialize_field<R: Read>(reader: &mut R) -> IoResult<Fq> {
    let bigint = BigInteger256::deserialize_uncompressed(reader)?;
    Ok(Fq::new_unchecked(bigint))
}

fn deserialize_field2<R: Read>(reader: &mut R) -> IoResult<Fq2> {
    let c0 = deserialize_field(reader)?;
    let c1 = deserialize_field(reader)?;
    Ok(Fq2::new(c0, c1))
}

fn deserialize_g1<R: Read>(reader: &mut R) -> IoResult<G1Affine> {
    let x = deserialize_field(reader)?;
    let y = deserialize_field(reader)?;
    if x.is_zero() && y.is_zero() {
        return Ok(G1Affine::identity());
    }
    let p = G1Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err(SerializationError::InvalidData);
    }
    Ok(p)
}

fn deserialize_g2<R: Read>(reader: &mut R) -> IoResult<G2Affine> {
    let x = deserialize_field2(reader)?;
    let y = deserialize_field2(reader)?;
    if x.is_zero() && y.is_zero() {
        return Ok(G2Affine::identity());
    }
    let p = G2Affine::new_unchecked(x, y);
    if !p.is_on_curve() {
        return Err(SerializationError::InvalidData);
    }
    Ok(p)
}
