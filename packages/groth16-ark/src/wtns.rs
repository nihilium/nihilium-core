//! circom `.wtns` (v2) reader and writer: the output of `WitnessCalculator.calculateWTNSBin()`.
//!
//! Layout: "wtns" | version u32 | nSections u32 | { id u32, len u64, data }*
//!   section 1: n8 u32 | prime (n8 bytes LE) | nWitness u32
//!   section 2: nWitness * n8 bytes, little-endian, standard (non-Montgomery) form
use crate::Fr;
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
        let body = bytes.get(pos + 12..pos + 12 + len).ok_or("truncated wtns section")?;
        match id {
            1 => {
                if body.len() < 40 {
                    return Err("truncated wtns header".into());
                }
                let n8 = LittleEndian::read_u32(&body[0..4]) as usize;
                if n8 != 32 || body[4..36] != Fr::MODULUS.to_bytes_le()[..] {
                    return Err("wtns prime is not BLS12-381 Fr".into());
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
    data.chunks_exact(n8)
        .map(|c| {
            let f = Fr::from_le_bytes_mod_order(c);
            if f.into_bigint().to_bytes_le() != c {
                Err("non-canonical witness value".to_string())
            } else {
                Ok(f)
            }
        })
        .collect()
}

pub fn write_wtns(witness: &[Fr]) -> Vec<u8> {
    let mut out = b"wtns".to_vec();
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&40u64.to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    out.extend_from_slice(&Fr::MODULUS.to_bytes_le());
    out.extend_from_slice(&(witness.len() as u32).to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&((witness.len() * 32) as u64).to_le_bytes());
    for w in witness {
        out.extend_from_slice(&w.into_bigint().to_bytes_le());
    }
    out
}

/// Parse a witness given as a JSON array of decimal / 0x-hex strings (convenient for tampering in tests).
pub fn read_json_witness(text: &str) -> Result<Vec<Fr>, String> {
    let v: Vec<String> = serde_json::from_str(text).map_err(|e| format!("witness JSON: {e}"))?;
    v.iter().map(|s| crate::fr_from_str(s)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let w: Vec<Fr> = (1..10u64).map(Fr::from).collect();
        assert_eq!(read_wtns(&write_wtns(&w)).unwrap(), w);
        let mut bad = write_wtns(&w);
        bad[20] ^= 1; // prime
        assert!(read_wtns(&bad).is_err());
    }
}
