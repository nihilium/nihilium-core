//! Phase 1: powers of tau for Groth16 on BLS12-381, for evaluation domains up to n = 2^power.
//!
//! Parameters, for secrets τ, α, β (the product of all contributions):
//!   tau_g1[i]       = τ^i·G1     i < 2n − 1
//!   tau_g2[i]       = τ^i·G2     i < n
//!   alpha_tau_g1[i] = α·τ^i·G1   i < n
//!   beta_tau_g1[i]  = β·τ^i·G1   i < n
//!   beta_g2         = β·G2
//!
//! A contribution with secrets (τ', α', β') multiplies every element by the matching product of secrets. Its record
//! holds the new key points (τ·G1, α·G1, β·G1, β·G2) and a proof of knowledge for each of τ', α', β'.
//!
//! File: b"NIHP1v1\0" | power u8 | records: Vec<Record> | Accumulator (all ark-serialized, uncompressed).
use super::*;

pub const MAGIC: &[u8; 8] = b"NIHP1v1\0";
const TAG_TAU: u8 = 0;
const TAG_ALPHA: u8 = 1;
const TAG_BETA: u8 = 2;
/// Largest supported power (2^24 G1 points ≈ 1.6 GB of parameters).
pub const MAX_POWER: u8 = 24;

#[derive(Clone, Debug, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Accumulator {
    pub tau_g1: Vec<G1Affine>,
    pub tau_g2: Vec<G2Affine>,
    pub alpha_tau_g1: Vec<G1Affine>,
    pub beta_tau_g1: Vec<G1Affine>,
    pub beta_g2: G2Affine,
}

#[derive(Clone, Debug, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Record {
    pub tau_g1: G1Affine,
    pub alpha_g1: G1Affine,
    pub beta_g1: G1Affine,
    pub beta_g2: G2Affine,
    pub pok_tau: Pok,
    pub pok_alpha: Pok,
    pub pok_beta: Pok,
}

impl Record {
    /// What a contributor publishes as their attestation: a hash of their record.
    pub fn hash(&self) -> Digest64 {
        sha512(&[&ser(self)])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Phase1 {
    pub power: u8,
    pub records: Vec<Record>,
    pub acc: Accumulator,
}

/// Key points before the first contribution: every secret is 1.
fn initial_key_points() -> (G1Affine, G1Affine, G1Affine, G2Affine) {
    (g1_gen(), g1_gen(), g1_gen(), g2_gen())
}

impl Phase1 {
    pub fn n(&self) -> usize {
        1usize << self.power
    }

    /// The starting parameters: every secret is 1, so every element is a generator.
    pub fn new(power: u8) -> Result<Phase1, String> {
        if power == 0 || power > MAX_POWER {
            return Err(format!("power must be in 1..={MAX_POWER}"));
        }
        let n = 1usize << power;
        Ok(Phase1 {
            power,
            records: vec![],
            acc: Accumulator {
                tau_g1: vec![g1_gen(); 2 * n - 1],
                tau_g2: vec![g2_gen(); n],
                alpha_tau_g1: vec![g1_gen(); n],
                beta_tau_g1: vec![g1_gen(); n],
                beta_g2: g2_gen(),
            },
        })
    }

    /// Transcript hash before contribution k: binds every earlier record and the ceremony's size.
    pub fn transcript(&self, k: usize) -> Digest64 {
        let mut h = sha512(&[b"nihilium/ceremony/phase1/v1", &[self.power, crate::CURVE_ID]]);
        for r in &self.records[..k] {
            h = sha512(&[&h, &ser(r)]);
        }
        h
    }

    /// Apply a contribution with secrets drawn from `rng`. Returns the new record's hash.
    pub fn contribute<R: Rng>(&mut self, rng: &mut R) -> Digest64 {
        let (tau, alpha, beta) = (Fr::rand(rng), Fr::rand(rng), Fr::rand(rng));
        self.contribute_with(tau, alpha, beta, rng)
    }

    /// Contribution with given secrets (tests use it to build parameters for known τ, α, β).
    pub fn contribute_with<R: Rng>(&mut self, tau: Fr, alpha: Fr, beta: Fr, rng: &mut R) -> Digest64 {
        let n = self.n();
        let t = powers(tau, 2 * n - 1);
        scale(&mut self.acc.tau_g1, &t);
        scale(&mut self.acc.tau_g2, &t[..n]);
        let at: Vec<Fr> = t[..n].iter().map(|x| *x * alpha).collect();
        scale(&mut self.acc.alpha_tau_g1, &at);
        let bt: Vec<Fr> = t[..n].iter().map(|x| *x * beta).collect();
        scale(&mut self.acc.beta_tau_g1, &bt);
        self.acc.beta_g2 = (self.acc.beta_g2 * beta).into_affine();

        let transcript = self.transcript(self.records.len());
        let record = Record {
            tau_g1: self.acc.tau_g1[1],
            alpha_g1: self.acc.alpha_tau_g1[0],
            beta_g1: self.acc.beta_tau_g1[0],
            beta_g2: self.acc.beta_g2,
            pok_tau: Pok::prove(tau, &transcript, TAG_TAU, rng),
            pok_alpha: Pok::prove(alpha, &transcript, TAG_ALPHA, rng),
            pok_beta: Pok::prove(beta, &transcript, TAG_BETA, rng),
        };
        let h = record.hash();
        self.records.push(record);
        h
    }

    /// Verify the whole phase: the chain of contributions, then the structure of the final parameters.
    /// Returns the record hashes, in order.
    pub fn verify(&self) -> Result<Vec<Digest64>, String> {
        let n = self.n();
        let a = &self.acc;
        if a.tau_g1.len() != 2 * n - 1 || a.tau_g2.len() != n || a.alpha_tau_g1.len() != n || a.beta_tau_g1.len() != n {
            return Err("phase 1: parameter lengths do not match the power".into());
        }
        if self.records.is_empty() {
            return Err("phase 1: no contributions".into());
        }

        // 1. The chain: each contribution moved the key points by secrets its contributor knew.
        let (mut tau_g1, mut alpha_g1, mut beta_g1, mut beta_g2) = initial_key_points();
        let mut transcript = self.transcript(0);
        for (k, rec) in self.records.iter().enumerate() {
            let fail = |what: &str| format!("phase 1: contribution {} : {what}", k + 1);
            if rec.tau_g1.is_zero() || rec.alpha_g1.is_zero() || rec.beta_g1.is_zero() || rec.beta_g2.is_zero() {
                return Err(fail("a key point is the identity"));
            }
            let r_tau = rec.pok_tau.verify(&transcript, TAG_TAU).ok_or_else(|| fail("bad proof of knowledge of τ"))?;
            let r_alpha =
                rec.pok_alpha.verify(&transcript, TAG_ALPHA).ok_or_else(|| fail("bad proof of knowledge of α"))?;
            let r_beta = rec.pok_beta.verify(&transcript, TAG_BETA).ok_or_else(|| fail("bad proof of knowledge of β"))?;
            if !same_ratio((tau_g1, rec.tau_g1), (r_tau, rec.pok_tau.r_x)) {
                return Err(fail("τ·G1 did not move by the proven τ"));
            }
            if !same_ratio((alpha_g1, rec.alpha_g1), (r_alpha, rec.pok_alpha.r_x)) {
                return Err(fail("α·G1 did not move by the proven α"));
            }
            if !same_ratio((beta_g1, rec.beta_g1), (r_beta, rec.pok_beta.r_x)) {
                return Err(fail("β·G1 did not move by the proven β"));
            }
            if !same_ratio((rec.pok_beta.s, rec.pok_beta.s_x), (beta_g2, rec.beta_g2)) {
                return Err(fail("β·G2 did not move by the proven β"));
            }
            (tau_g1, alpha_g1, beta_g1, beta_g2) = (rec.tau_g1, rec.alpha_g1, rec.beta_g1, rec.beta_g2);
            transcript = sha512(&[&transcript, &ser(rec)]);
        }

        // 2. The final parameters are powers of the τ, α, β the chain ends with.
        if a.tau_g1[0] != g1_gen() || a.tau_g2[0] != g2_gen() {
            return Err("phase 1: τ^0 is not the generator".into());
        }
        if a.tau_g1[1] != tau_g1 || a.alpha_tau_g1[0] != alpha_g1 || a.beta_tau_g1[0] != beta_g1 || a.beta_g2 != beta_g2 {
            return Err("phase 1: parameters do not match the last contribution".into());
        }
        let tau_ratio_g2 = (a.tau_g2[0], a.tau_g2[1]);
        if !same_ratio(power_pairs(&a.tau_g1), tau_ratio_g2) {
            return Err("phase 1: τ·G1 powers are not consecutive powers of τ".into());
        }
        if !same_ratio((a.tau_g1[0], a.tau_g1[1]), power_pairs(&a.tau_g2)) {
            return Err("phase 1: τ·G2 powers are not consecutive powers of τ".into());
        }
        if !same_ratio(power_pairs(&a.alpha_tau_g1), tau_ratio_g2) {
            return Err("phase 1: α·τ powers are not consecutive powers of τ".into());
        }
        if !same_ratio(power_pairs(&a.beta_tau_g1), tau_ratio_g2) {
            return Err("phase 1: β·τ powers are not consecutive powers of τ".into());
        }
        if !same_ratio((a.tau_g1[0], a.beta_tau_g1[0]), (a.tau_g2[0], a.beta_g2)) {
            return Err("phase 1: β·G1 and β·G2 differ".into());
        }
        Ok(self.records.iter().map(Record::hash).collect())
    }

    /// The parameters for a smaller domain 2^power (a prefix of every vector; the secrets are the same).
    pub fn truncated(&self, power: u8) -> Result<Accumulator, String> {
        if power > self.power {
            return Err(format!("phase 1 has 2^{} powers, the circuit needs 2^{power}", self.power));
        }
        let n = 1usize << power;
        Ok(Accumulator {
            tau_g1: self.acc.tau_g1[..2 * n - 1].to_vec(),
            tau_g2: self.acc.tau_g2[..n].to_vec(),
            alpha_tau_g1: self.acc.alpha_tau_g1[..n].to_vec(),
            beta_tau_g1: self.acc.beta_tau_g1[..n].to_vec(),
            beta_g2: self.acc.beta_g2,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.power);
        out.extend(ser(&self.records));
        out.extend(ser(&self.acc));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Phase1, String> {
        if bytes.len() < 9 || &bytes[..8] != MAGIC {
            return Err("not a phase 1 file".into());
        }
        let power = bytes[8];
        if power == 0 || power > MAX_POWER {
            return Err("phase 1: bad power".into());
        }
        let mut r = &bytes[9..];
        let records: Vec<Record> = de(&mut r)?;
        let acc: Accumulator = de(&mut r)?;
        if !r.is_empty() {
            return Err("phase 1: trailing bytes".into());
        }
        Ok(Phase1 { power, records, acc })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::from_seed([9u8; 32])
    }

    #[test]
    fn contributions_verify_and_roundtrip() {
        let mut p = Phase1::new(3).unwrap();
        assert!(p.verify().is_err(), "no contributions");
        let h1 = p.contribute(&mut rng());
        let h2 = p.contribute(&mut ChaCha20Rng::from_seed([10u8; 32]));
        let hashes = p.verify().unwrap();
        assert_eq!(hashes, vec![h1, h2]);
        let back = Phase1::from_bytes(&p.to_bytes()).unwrap();
        assert_eq!(back, p);
        assert!(Phase1::from_bytes(&p.to_bytes()[..100]).is_err());
    }

    #[test]
    fn known_secrets_give_powers() {
        let mut p = Phase1::new(2).unwrap();
        let (t, a, b) = (Fr::from(3u64), Fr::from(5u64), Fr::from(7u64));
        p.contribute_with(t, a, b, &mut rng());
        assert_eq!(p.acc.tau_g1[6], (g1_gen() * Fr::from(729u64)).into_affine());
        assert_eq!(p.acc.alpha_tau_g1[2], (g1_gen() * Fr::from(45u64)).into_affine());
        assert_eq!(p.acc.beta_g2, (g2_gen() * b).into_affine());
        p.verify().unwrap();
    }

    #[test]
    fn tampering_is_detected() {
        let mut base = Phase1::new(3).unwrap();
        base.contribute(&mut rng());
        base.contribute(&mut ChaCha20Rng::from_seed([11u8; 32]));
        let other = (g1_gen() * Fr::from(12345u64)).into_affine();

        let mut p = base.clone();
        p.acc.tau_g1[5] = other;
        assert!(p.verify().unwrap_err().contains("τ·G1 powers"));

        let mut p = base.clone();
        p.acc.alpha_tau_g1[3] = other;
        assert!(p.verify().unwrap_err().contains("α·τ"));

        let mut p = base.clone();
        p.acc.beta_g2 = (g2_gen() * Fr::from(2u64)).into_affine();
        assert!(p.verify().is_err());

        // a contribution whose proof was made for another transcript position
        let mut p = base.clone();
        p.records.swap(0, 1);
        assert!(p.verify().is_err());

        // a record that claims a contribution it did not prove
        let mut p = base.clone();
        p.records[1].pok_tau.r_x = (p.records[1].pok_tau.r_x * Fr::from(2u64)).into_affine();
        assert!(p.verify().unwrap_err().contains("proof of knowledge of τ"));

        // dropping the last record leaves parameters that do not match the chain
        let mut p = base.clone();
        p.records.pop();
        assert!(p.verify().unwrap_err().contains("do not match"));
    }

    #[test]
    fn beacon_is_reproducible() {
        let mut a = Phase1::new(2).unwrap();
        a.contribute(&mut rng());
        let mut b = a.clone();
        a.contribute(&mut beacon_rng(b"block 123", 4));
        b.contribute(&mut beacon_rng(b"block 123", 4));
        assert_eq!(a.to_bytes(), b.to_bytes());
    }

    #[test]
    fn truncation_keeps_prefixes() {
        let mut p = Phase1::new(3).unwrap();
        p.contribute(&mut rng());
        let t = p.truncated(2).unwrap();
        assert_eq!(t.tau_g1.len(), 7);
        assert_eq!(t.tau_g1[..], p.acc.tau_g1[..7]);
        assert!(p.truncated(4).is_err());
    }
}
