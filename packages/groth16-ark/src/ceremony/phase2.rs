//! Phase 2 (BGM17): the circuit-specific part of the Groth16 setup.
//!
//! The starting proving key is computed from a phase 1 and the circuit's R1CS with γ = δ = 1. It is the key arkworks'
//! generator (`generate_parameters_with_qap`, Libsnark reduction) would produce for the phase-1 secrets τ, α, β and
//! γ = δ = 1, and a test checks exactly that. Contributors then update δ: δ·G1 and δ·G2 are multiplied by their
//! secret δ', the L and H queries by 1/δ'. Nothing else changes, so a verifier recomputes the starting key and checks
//! that every other element is unchanged.
//!
//! γ stays 1 (BGM17): the public-input terms are fixed by phase 1, and the soundness of the key rests on δ.
//!
//! File: b"NIHP2v1\0" | cs_hash (64 bytes) | ProvingKey | records: Vec<Record> (ark-serialized, uncompressed).
//! cs_hash is the hash of the starting key, so it binds the circuit and the phase 1 the ceremony was started from.
use super::phase1::{Accumulator, Phase1};
use super::*;
use crate::r1cs::R1cs;
use crate::setup::matrices;
use ark_groth16::{ProvingKey, VerifyingKey};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_relations::r1cs::ConstraintMatrices;
use ark_ff::Field;

pub const MAGIC: &[u8; 8] = b"NIHP2v1\0";
const TAG_DELTA: u8 = 3;

#[derive(Clone, Debug, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Record {
    pub delta_g1: G1Affine,
    pub pok_delta: Pok,
}

impl Record {
    pub fn hash(&self) -> Digest64 {
        sha512(&[&ser(self)])
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Phase2 {
    pub cs_hash: Digest64,
    pub pk: ProvingKey<Curve>,
    pub records: Vec<Record>,
}

/// log2 of the evaluation domain arkworks uses for this circuit (constraints + public inputs + 1).
pub fn domain_power(m: &ConstraintMatrices<Fr>) -> Result<u8, String> {
    let d = GeneralEvaluationDomain::<Fr>::new(m.num_constraints + m.num_instance_variables)
        .ok_or("circuit too large for the scalar field's FFT domain")?;
    Ok(d.size().trailing_zeros() as u8)
}

/// For every variable j, Σ_i coeff_ij · bases[i] over the constraint rows of one matrix, plus optional extra terms.
fn column_sums<P: AffineRepr<ScalarField = Fr>>(
    rows: &[Vec<(Fr, usize)>],
    num_vars: usize,
    bases: &[P],
) -> Vec<Vec<(Fr, P)>> {
    let mut cols: Vec<Vec<(Fr, P)>> = vec![Vec::new(); num_vars];
    for (i, row) in rows.iter().enumerate() {
        for &(coeff, j) in row {
            cols[j].push((coeff, bases[i]));
        }
    }
    cols
}

fn msm_terms<P: AffineRepr<ScalarField = Fr>>(terms: &[(Fr, P)]) -> P::Group {
    let (scalars, bases): (Vec<Fr>, Vec<P>) = terms.iter().cloned().unzip();
    P::Group::msm_unchecked(&bases, &scalars)
}

fn ifft_points<P: AffineRepr<ScalarField = Fr>>(domain: &GeneralEvaluationDomain<Fr>, v: &[P]) -> Vec<P> {
    let mut proj: Vec<P::Group> = v.iter().map(|p| p.into_group()).collect();
    domain.ifft_in_place(&mut proj);
    P::Group::normalize_batch(&proj)
}

/// The starting proving key (γ = δ = 1) for a circuit, from phase-1 parameters of exactly the circuit's domain size.
pub fn initial_key(acc: &Accumulator, m: &ConstraintMatrices<Fr>) -> Result<ProvingKey<Curve>, String> {
    let nc = m.num_constraints;
    let ni = m.num_instance_variables;
    let nv = ni + m.num_witness_variables;
    let domain = GeneralEvaluationDomain::<Fr>::new(nc + ni).ok_or("domain too large")?;
    let n = domain.size();
    if acc.tau_g2.len() != n || acc.tau_g1.len() != 2 * n - 1 {
        return Err(format!("phase-1 parameters are for 2^{}, the circuit needs {n}", acc.tau_g2.len().trailing_zeros()));
    }

    // Lagrange basis at τ: L_i(τ) = (1/n) Σ_j ω^(-ij) τ^j, an inverse FFT of the powers.
    let l_g1 = ifft_points(&domain, &acc.tau_g1[..n]);
    let l_g2 = ifft_points(&domain, &acc.tau_g2);
    let alpha_l = ifft_points(&domain, &acc.alpha_tau_g1);
    let beta_l = ifft_points(&domain, &acc.beta_tau_g1);

    // u_j(τ), v_j(τ), w_j(τ) per variable, as in LibsnarkReduction::instance_map_with_evaluation: the constraint
    // rows, plus one extra row nc + j with A = 1 for each instance variable j (including the constant one).
    let mut a_cols = column_sums(&m.a, nv, &l_g1);
    let b_cols = column_sums(&m.b, nv, &l_g1);
    let b2_cols = column_sums(&m.b, nv, &l_g2);
    // β·u_j + α·v_j + w_j
    let mut ext_cols = column_sums(&m.a, nv, &beta_l);
    let ext_b = column_sums(&m.b, nv, &alpha_l);
    let ext_c = column_sums(&m.c, nv, &l_g1);
    for j in 0..ni {
        a_cols[j].push((Fr::one(), l_g1[nc + j]));
        ext_cols[j].push((Fr::one(), beta_l[nc + j]));
    }
    for (j, (b, c)) in ext_b.into_iter().zip(ext_c).enumerate() {
        ext_cols[j].extend(b);
        ext_cols[j].extend(c);
    }

    let a_query = G1::normalize_batch(&cfg_into_iter!(0..nv).map(|j| msm_terms(&a_cols[j])).collect::<Vec<_>>());
    let b_g1_query = G1::normalize_batch(&cfg_into_iter!(0..nv).map(|j| msm_terms(&b_cols[j])).collect::<Vec<_>>());
    let b_g2_query = G2::normalize_batch(&cfg_into_iter!(0..nv).map(|j| msm_terms(&b2_cols[j])).collect::<Vec<_>>());
    let ext = G1::normalize_batch(&cfg_into_iter!(0..nv).map(|j| msm_terms(&ext_cols[j])).collect::<Vec<_>>());

    // H query: Z(τ)·τ^i = τ^(n+i) − τ^i, i < n − 1.
    let h_query = G1::normalize_batch(
        &cfg_into_iter!(0..n - 1).map(|i| acc.tau_g1[n + i].into_group() - acc.tau_g1[i]).collect::<Vec<_>>(),
    );

    Ok(ProvingKey {
        vk: VerifyingKey {
            alpha_g1: acc.alpha_tau_g1[0],
            beta_g2: acc.beta_g2,
            gamma_g2: g2_gen(),
            delta_g2: g2_gen(),
            gamma_abc_g1: ext[..ni].to_vec(),
        },
        beta_g1: acc.beta_tau_g1[0],
        delta_g1: g1_gen(),
        a_query,
        b_g1_query,
        b_g2_query,
        h_query,
        l_query: ext[ni..].to_vec(),
    })
}

fn cs_hash(pk: &ProvingKey<Curve>) -> Digest64 {
    sha512(&[b"nihilium/ceremony/phase2/v1", &ser(pk)])
}

impl Phase2 {
    /// Start a phase 2 for a circuit from a (verified) phase 1.
    pub fn new(phase1: &Phase1, r1cs: &R1cs) -> Result<Phase2, String> {
        let m = matrices(r1cs)?;
        let acc = phase1.truncated(domain_power(&m)?)?;
        let pk = initial_key(&acc, &m)?;
        Ok(Phase2 { cs_hash: cs_hash(&pk), pk, records: vec![] })
    }

    pub fn transcript(&self, k: usize) -> Digest64 {
        let mut h = self.cs_hash;
        for r in &self.records[..k] {
            h = sha512(&[&h, &ser(r)]);
        }
        h
    }

    pub fn contribute<R: Rng>(&mut self, rng: &mut R) -> Digest64 {
        let delta = Fr::rand(rng);
        self.contribute_with(delta, rng)
    }

    pub fn contribute_with<R: Rng>(&mut self, delta: Fr, rng: &mut R) -> Digest64 {
        let inv = delta.inverse().expect("nonzero δ");
        self.pk.delta_g1 = (self.pk.delta_g1 * delta).into_affine();
        self.pk.vk.delta_g2 = (self.pk.vk.delta_g2 * delta).into_affine();
        let invs_l = vec![inv; self.pk.l_query.len()];
        scale(&mut self.pk.l_query, &invs_l);
        let invs_h = vec![inv; self.pk.h_query.len()];
        scale(&mut self.pk.h_query, &invs_h);
        let transcript = self.transcript(self.records.len());
        let record = Record { delta_g1: self.pk.delta_g1, pok_delta: Pok::prove(delta, &transcript, TAG_DELTA, rng) };
        let h = record.hash();
        self.records.push(record);
        h
    }

    /// Verify the phase 2 against the phase 1 and the circuit: the starting key is recomputed, everything but δ, L
    /// and H must be unchanged, each δ update must carry a valid proof of knowledge, and L and H must be divided by
    /// the final δ. Returns the record hashes, in order. The phase 1 itself is checked separately (`Phase1::verify`).
    pub fn verify(&self, phase1: &Phase1, r1cs: &R1cs) -> Result<Vec<Digest64>, String> {
        let initial = Phase2::new(phase1, r1cs)?;
        if initial.cs_hash != self.cs_hash {
            return Err("phase 2 was not started from this phase 1 and circuit".into());
        }
        if self.records.is_empty() {
            return Err("phase 2: no contributions".into());
        }
        let (a, b) = (&initial.pk, &self.pk);
        if a.vk.alpha_g1 != b.vk.alpha_g1
            || a.vk.beta_g2 != b.vk.beta_g2
            || a.vk.gamma_g2 != b.vk.gamma_g2
            || a.vk.gamma_abc_g1 != b.vk.gamma_abc_g1
            || a.beta_g1 != b.beta_g1
            || a.a_query != b.a_query
            || a.b_g1_query != b.b_g1_query
            || a.b_g2_query != b.b_g2_query
        {
            return Err("phase 2: elements other than δ, L and H changed".into());
        }
        if a.l_query.len() != b.l_query.len() || a.h_query.len() != b.h_query.len() {
            return Err("phase 2: L or H changed length".into());
        }

        let mut delta = g1_gen();
        let mut transcript = self.cs_hash;
        for (k, rec) in self.records.iter().enumerate() {
            let fail = |what: &str| format!("phase 2: contribution {} : {what}", k + 1);
            let r = rec.pok_delta.verify(&transcript, TAG_DELTA).ok_or_else(|| fail("bad proof of knowledge of δ"))?;
            if !same_ratio((delta, rec.delta_g1), (r, rec.pok_delta.r_x)) {
                return Err(fail("δ did not move by the proven δ"));
            }
            delta = rec.delta_g1;
            transcript = sha512(&[&transcript, &ser(rec)]);
        }
        if b.delta_g1 != delta {
            return Err("phase 2: δ·G1 does not match the last contribution".into());
        }
        if !same_ratio((g1_gen(), b.delta_g1), (g2_gen(), b.vk.delta_g2)) {
            return Err("phase 2: δ·G1 and δ·G2 differ".into());
        }
        // L_final = L_initial / δ  ⇔  e(L_final, δ·G2) = e(L_initial, G2)
        if !same_ratio(merge_pairs(&b.l_query, &a.l_query), (g2_gen(), b.vk.delta_g2)) {
            return Err("phase 2: L query is not divided by δ".into());
        }
        if !same_ratio(merge_pairs(&b.h_query, &a.h_query), (g2_gen(), b.vk.delta_g2)) {
            return Err("phase 2: H query is not divided by δ".into());
        }
        Ok(self.records.iter().map(Record::hash).collect())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.cs_hash);
        out.extend(ser(&self.pk));
        out.extend(ser(&self.records));
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Phase2, String> {
        if bytes.len() < 72 || &bytes[..8] != MAGIC {
            return Err("not a phase 2 file".into());
        }
        let cs_hash: Digest64 = bytes[8..72].try_into().unwrap();
        let mut r = &bytes[72..];
        let pk: ProvingKey<Curve> = de(&mut r)?;
        let records: Vec<Record> = de(&mut r)?;
        if !r.is_empty() {
            return Err("phase 2: trailing bytes".into());
        }
        Ok(Phase2 { cs_hash, pk, records })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arkkey::ProvingArtifact;
    use crate::qap::MatrixReduction;
    use crate::r1cs::tests::{cubic, cubic_witness};
    use crate::setup::R1csCircuit;
    use crate::{eip2537, prove, verify};
    use ark_ff::Field;
    use ark_groth16::Groth16;
    use ark_poly::EvaluationDomain;

    /// Phase 1 with known secrets: τ as arkworks' generator would sample it from `seed`, and α, β.
    fn phase1_for(seed: [u8; 32], power: u8, alpha: Fr, beta: Fr, m: &ConstraintMatrices<Fr>) -> (Phase1, Fr) {
        let domain = GeneralEvaluationDomain::<Fr>::new(m.num_constraints + m.num_instance_variables).unwrap();
        let tau = domain.sample_element_outside_domain(&mut ChaCha20Rng::from_seed(seed));
        let mut p1 = Phase1::new(power).unwrap();
        p1.contribute_with(tau, alpha, beta, &mut ChaCha20Rng::from_seed([1u8; 32]));
        (p1, tau)
    }

    fn arkworks_key(seed: [u8; 32], alpha: Fr, beta: Fr, delta: Fr) -> ProvingKey<Curve> {
        Groth16::<Curve, MatrixReduction>::generate_parameters_with_qap(
            R1csCircuit { r1cs: &cubic(), witness: None },
            alpha,
            beta,
            Fr::one(),
            delta,
            G1::from(g1_gen()),
            G2::from(g2_gen()),
            &mut ChaCha20Rng::from_seed(seed),
        )
        .unwrap()
    }

    #[test]
    fn initial_key_equals_arkworks_generator() {
        let r = cubic();
        let m = matrices(&r).unwrap();
        let (alpha, beta, seed) = (Fr::from(11u64), Fr::from(13u64), [5u8; 32]);
        // a phase 1 larger than the circuit's domain: truncation must give the same key
        let (p1, _) = phase1_for(seed, domain_power(&m).unwrap() + 2, alpha, beta, &m);
        let p2 = Phase2::new(&p1, &r).unwrap();
        assert_eq!(p2.pk, arkworks_key(seed, alpha, beta, Fr::one()));

        // after a δ contribution it equals the generator's key for that δ
        let mut p2 = p2;
        let delta = Fr::from(17u64);
        p2.contribute_with(delta, &mut ChaCha20Rng::from_seed([2u8; 32]));
        assert_eq!(p2.pk, arkworks_key(seed, alpha, beta, delta));
        assert!(delta.inverse().is_some());
    }

    #[test]
    fn ceremony_end_to_end_proves_and_verifies() {
        let r = cubic();
        let mut p1 = Phase1::new(3).unwrap();
        p1.contribute(&mut ChaCha20Rng::from_seed([3u8; 32]));
        p1.contribute(&mut beacon_rng(b"beacon", 2));
        p1.verify().unwrap();

        let mut p2 = Phase2::new(&p1, &r).unwrap();
        assert!(p2.verify(&p1, &r).is_err(), "no contributions yet");
        let h1 = p2.contribute(&mut ChaCha20Rng::from_seed([4u8; 32]));
        let h2 = p2.contribute(&mut beacon_rng(b"beacon2", 2));
        assert_eq!(p2.verify(&p1, &r).unwrap(), vec![h1, h2]);
        let back = Phase2::from_bytes(&p2.to_bytes()).unwrap();
        assert_eq!(back, p2);

        let key = ProvingArtifact {
            pk: p2.pk.clone(),
            matrices: matrices(&r).unwrap(),
            n_vars: r.n_wires,
            n_public: r.n_public(),
            suite_id: 1,
            insecure_dev: false,
        };
        let (proof, public) = prove(&key, &cubic_witness(3)).unwrap();
        assert!(verify::verify(&key.pk.vk, &eip2537::proof_to_bytes(&proof), &public).unwrap());
        assert!(!verify::verify(&key.pk.vk, &eip2537::proof_to_bytes(&proof), &[Fr::from(36u64)]).unwrap());
    }

    #[test]
    fn tampering_is_detected() {
        let r = cubic();
        let mut p1 = Phase1::new(3).unwrap();
        p1.contribute(&mut ChaCha20Rng::from_seed([6u8; 32]));
        let mut base = Phase2::new(&p1, &r).unwrap();
        base.contribute(&mut ChaCha20Rng::from_seed([7u8; 32]));
        base.contribute(&mut ChaCha20Rng::from_seed([8u8; 32]));
        base.verify(&p1, &r).unwrap();
        let junk = (g1_gen() * Fr::from(99u64)).into_affine();

        // δ updated without a matching L / H update (or the reverse)
        let mut p = base.clone();
        p.pk.l_query[0] = junk;
        assert!(p.verify(&p1, &r).unwrap_err().contains("L query"));
        let mut p = base.clone();
        p.pk.h_query[1] = junk;
        assert!(p.verify(&p1, &r).unwrap_err().contains("H query"));

        // an element that must not change
        let mut p = base.clone();
        p.pk.a_query[1] = junk;
        assert!(p.verify(&p1, &r).unwrap_err().contains("other than"));
        let mut p = base.clone();
        p.pk.vk.gamma_abc_g1[0] = junk;
        assert!(p.verify(&p1, &r).is_err());

        // δ·G2 inconsistent with δ·G1
        let mut p = base.clone();
        p.pk.vk.delta_g2 = (g2_gen() * Fr::from(5u64)).into_affine();
        assert!(p.verify(&p1, &r).is_err());

        // a contribution replaced by one with a known δ but no valid proof for this transcript position
        let mut p = base.clone();
        p.records.swap(0, 1);
        assert!(p.verify(&p1, &r).is_err());

        // a different phase 1
        let mut other = Phase1::new(3).unwrap();
        other.contribute(&mut ChaCha20Rng::from_seed([9u8; 32]));
        assert!(base.verify(&other, &r).unwrap_err().contains("not started from"));

        // a phase 1 too small for the circuit
        let mut small = Phase1::new(1).unwrap();
        small.contribute(&mut ChaCha20Rng::from_seed([9u8; 32]));
        assert!(Phase2::new(&small, &r).is_err());
    }
}
