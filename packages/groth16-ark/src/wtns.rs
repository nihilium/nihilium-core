//! circom `.wtns` (v2) reader, i.e. the output of `WitnessCalculator.calculateWTNSBin()`.
//!
//! Layout: "wtns" | version u32 | nSections u32 | { id u32, len u64, data }*
//!   section 1: n8 u32 | prime (n8 bytes LE) | nWitness u32
//!   section 2: nWitness * n8 bytes, little-endian, standard (non-Montgomery) form
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use byteorder::{ByteOrder, LittleEndian};

pub fn read_wtns(bytes: &[u8]) -> Result<Vec<Fr>, String> {
    if bytes.len() < 12 || &bytes[0..4] != b"wtns" {
        return Err("not a wtns file".into());
    }
    let num_sections = LittleEndian::read_u32(&bytes[8..12]);

    let mut header: Option<(usize, usize)> = None; // (n8, n_witness)
    let mut data: Option<&[u8]> = None;
    let mut pos = 12usize;
    for _ in 0..num_sections {
        if pos + 12 > bytes.len() {
            return Err("truncated wtns section table".into());
        }
        let id = LittleEndian::read_u32(&bytes[pos..pos + 4]);
        let len = LittleEndian::read_u64(&bytes[pos + 4..pos + 12]) as usize;
        let body = bytes
            .get(pos + 12..pos + 12 + len)
            .ok_or("truncated wtns section")?;
        match id {
            1 => {
                let n8 = LittleEndian::read_u32(&body[0..4]) as usize;
                if n8 != 32 || body[4..36] != Fr::MODULUS.to_bytes_le()[..] {
                    return Err("wtns prime is not bn254 Fr".into());
                }
                let n_witness = LittleEndian::read_u32(&body[36..40]) as usize;
                header = Some((n8, n_witness));
            }
            2 => data = Some(body),
            _ => {}
        }
        pos += 12 + len;
    }

    let (n8, n_witness) = header.ok_or("wtns missing header section")?;
    let data = data.ok_or("wtns missing data section")?;
    if data.len() != n8 * n_witness {
        return Err("wtns data length mismatch".into());
    }
    Ok(data.chunks_exact(n8).map(Fr::from_le_bytes_mod_order).collect())
}
